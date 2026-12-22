use axum::{
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Form, Json,
};
use base64::Engine;
use serde::Deserialize;
use serde_json::json;

use super::pkce;
use super::state::{expires_in, random_token, AccessTokenRecord, AppState, TTL_ACCESS};
use crate::audit::{self, AuditEvent, AuditEventKind, AuditOutcome};

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
}

pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let refused = |client_id: Option<&str>, actor: Option<&str>, reason: &str| {
        let mut ev =
            AuditEvent::new(AuditEventKind::TokenRefused, AuditOutcome::Denied).reason(reason);
        if let Some(cid) = client_id {
            ev = ev.client_id(cid);
        }
        if let Some(act) = actor {
            ev = ev.actor(act);
        }
        audit::emit(ev);
    };

    let Some((client_id, client_secret)) = parse_basic(&headers) else {
        refused(None, None, "missing_client_auth");
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client_secret_basic required",
        );
    };
    if client_id != state.client.client_id || !state.client.secret_matches(&client_secret) {
        refused(Some(&client_id), None, "invalid_client_credentials");
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "bad client credentials",
        );
    }
    if form.grant_type != "authorization_code" {
        refused(Some(&client_id), None, "unsupported_grant_type");
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "authorization_code only",
        );
    }
    let Some(code) = form.code.as_deref() else {
        refused(Some(&client_id), None, "missing_code");
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code required");
    };
    let Some(redirect_uri) = form.redirect_uri.as_deref() else {
        refused(Some(&client_id), None, "missing_redirect_uri");
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri required",
        );
    };
    let auth_code = match state.take_code(code) {
        Ok(Some(c)) => c,
        Ok(None) => {
            refused(Some(&client_id), None, "invalid_or_expired_code");
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "code invalid or expired",
            );
        }
        Err(_) => {
            refused(Some(&client_id), None, "store_error");
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "could not redeem the code",
            );
        }
    };
    if auth_code.client_id != client_id || auth_code.redirect_uri != redirect_uri {
        refused(
            Some(&client_id),
            Some(&auth_code.account_id),
            "client_or_redirect_mismatch",
        );
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "code/client/redirect mismatch",
        );
    }
    // PKCE (RFC 7636, S256). The code was taken (burned) above, so a missing,
    // malformed or wrong verifier uses it up: a retry with the right verifier
    // fails too.
    let verified = form
        .code_verifier
        .as_deref()
        .is_some_and(|v| pkce::verifier_matches(v, &auth_code.code_challenge));
    if !verified {
        refused(
            Some(&client_id),
            Some(&auth_code.account_id),
            "pkce_verification_failed",
        );
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "code_verifier missing or does not match the code_challenge",
        );
    }

    let access_token = random_token();
    let issued = state.issue_access_token(AccessTokenRecord {
        token: access_token.clone(),
        account_id: auth_code.account_id.clone(),
        client_id: auth_code.client_id.clone(),
        scope: auth_code.scope.clone(),
        session_id: auth_code.session_id.clone(),
        expires_at: expires_in(TTL_ACCESS),
    });
    match issued {
        Ok(true) => {}
        // The session ended (logout) between issuing the code and now.
        Ok(false) => {
            refused(
                Some(&client_id),
                Some(&auth_code.account_id),
                "session_ended",
            );
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "session ended");
        }
        Err(_) => {
            refused(Some(&client_id), Some(&auth_code.account_id), "store_error");
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "could not save the access token",
            );
        }
    }

    let id_token = match state.mint_id_token_with_auth(
        &auth_code.account_id,
        &auth_code.client_id,
        auth_code.nonce.as_deref(),
        &auth_code.amr,
        auth_code.acr.as_deref(),
    ) {
        Ok(t) => t,
        Err(err) => {
            refused(
                Some(&client_id),
                Some(&auth_code.account_id),
                "signing_error",
            );
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &err);
        }
    };

    audit::emit(
        AuditEvent::new(AuditEventKind::TokenIssued, AuditOutcome::Success)
            .actor(&auth_code.account_id)
            .client_id(&auth_code.client_id)
            .scope(&auth_code.scope)
            .kid(state.signing_kid()),
    );

    Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": TTL_ACCESS,
        "id_token": id_token,
        "scope": auth_code.scope,
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RevocationForm {
    pub token: Option<String>,
    /// Accepted and ignored: only access tokens exist here (RFC 7009 §2.1
    /// lets the server search across types regardless of the hint).
    pub token_type_hint: Option<String>,
}

/// RFC 7009 token revocation (oidc-provider `revocation` feature). Unknown
/// tokens and tokens of other clients get 200, so the response reveals nothing.
pub async fn revocation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RevocationForm>,
) -> Response {
    if headers.get(AUTHORIZATION).is_none() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "no client authentication mechanism provided",
        );
    }
    let authenticated = parse_basic(&headers).filter(|(id, secret)| {
        *id == state.client.client_id && state.client.secret_matches(secret)
    });
    let Some((client_id, _)) = authenticated else {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client authentication failed",
        );
    };
    let Some(token) = form.token.filter(|t| !t.is_empty()) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing required parameter 'token'",
        );
    };
    if state.revoke_access_token(&token, &client_id).is_err() {
        // Not 200: the client must not believe the token is dead.
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not revoke the token",
        );
    }
    StatusCode::OK.into_response()
}

fn parse_basic(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let rest = value.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest)
        .ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (id, secret) = pair.split_once(':')?;
    // RFC 6749 §2.3.1: both halves are form-urlencoded before base64.
    // openid-client encodes even '-' (%2D); oidc-provider decodes, so must we.
    Some((form_urldecode(id)?, form_urldecode(secret)?))
}

/// application/x-www-form-urlencoded decoding of one value ('+' is a space).
fn form_urldecode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    (
        status,
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_header(raw: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        let v = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        );
        h.insert(AUTHORIZATION, v.parse().unwrap());
        h
    }

    #[test]
    fn basic_credentials_are_form_urldecoded() {
        // What openid-client sends for keystone-demo / ci-test-client-secret.
        let h = basic_header("keystone%2Ddemo:ci%2Dtest%2Dclient%2Dsecret");
        assert_eq!(
            parse_basic(&h),
            Some(("keystone-demo".into(), "ci-test-client-secret".into()))
        );
        let h = basic_header("a+b:p%3Aw%25d");
        assert_eq!(parse_basic(&h), Some(("a b".into(), "p:w%d".into())));
        // Unencoded values still work.
        let h = basic_header("keystone-demo:s3cret");
        assert_eq!(
            parse_basic(&h),
            Some(("keystone-demo".into(), "s3cret".into()))
        );
    }

    #[test]
    fn malformed_escapes_are_rejected() {
        assert_eq!(parse_basic(&basic_header("id:bad%2")), None);
        assert_eq!(parse_basic(&basic_header("id:bad%zz")), None);
        assert_eq!(parse_basic(&basic_header("id:%FF")), None, "not UTF-8");
    }
}
