//! Login / error HTML views (parity with JS `views.js`).
//!
//! Markup and CSS are a mechanical port. The one addition is `role="alert"` on
//! the error message so screen readers announce it (WCAG 2.2 SC 4.1.3); it has
//! no visual effect.

pub fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Percent-encode everything but RFC 3986 unreserved characters. Stricter than
/// JS `encodeURIComponent`, which is fine for uids, codes and `state`.
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

const STYLE: &str = r#"    :root { color-scheme: dark; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, sans-serif;
      background: #0f1419;
      color: #e7ecf3;
    }
    main {
      max-width: 420px;
      margin: 12vh auto;
      padding: 32px;
      background: #171e27;
      border: 1px solid #2a3544;
      border-radius: 16px;
    }
    h1 { margin: 0 0 8px; font-size: 1.5rem; }
    p { color: #9aa8b7; }
    label { display: block; margin: 16px 0 6px; font-size: 0.9rem; }
    input {
      width: 100%;
      box-sizing: border-box;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #64748b;
      background: #0f1419;
      color: inherit;
    }
    button {
      margin-top: 20px;
      width: 100%;
      padding: 12px;
      border: 0;
      border-radius: 8px;
      background: #6ee7b7;
      color: #042f1e;
      font-weight: 700;
      cursor: pointer;
    }
    .error {
      background: #3f1d24;
      color: #fecdd3;
      padding: 10px 12px;
      border-radius: 8px;
    }
    .muted { font-size: 0.85rem; }
    button.secondary {
      margin-top: 12px;
      background: transparent;
      color: #e7ecf3;
      border: 1px solid #64748b;
    }
    :focus-visible {
      outline: 2px solid #6ee7b7;
      outline-offset: 2px;
    }
    a {
      color: #6ee7b7;
      display: inline-block;
      min-height: 24px;
      min-width: 24px;
      padding: 4px 0;
    }
    .step { font-size: 0.85rem; color: #9aa8b7; margin: 0 0 8px; }
    .field-error { color: #fecdd3; font-size: 0.85rem; margin: 6px 0 0; }
    .qr-wrap { background: #ffffff; padding: 12px; border-radius: 12px; display: inline-block; margin: 12px 0; max-width: 100%; box-sizing: border-box; }
    .qr-wrap img { display: block; max-width: 100%; height: auto; }
    code.secret {
      display: block;
      padding: 10px 12px;
      background: #0f1419;
      border: 1px solid #64748b;
      border-radius: 8px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.95rem;
      overflow-wrap: anywhere;
      user-select: all;
    }
    ol.codes {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      background: #0f1419;
      border: 1px solid #64748b;
      border-radius: 8px;
      padding: 16px 16px 16px 36px;
      margin: 12px 0;
      line-height: 1.8;
    }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    .actions > * { flex: 1 1 140px; text-align: center; box-sizing: border-box; }
    a.btn-link {
      display: inline-block;
      margin-top: 12px;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid #64748b;
      color: #e7ecf3;
      text-decoration: none;
      font-weight: 700;
      box-sizing: border-box;
      text-align: center;
      width: 100%;
    }
    button.danger, a.danger {
      background: #991b1b;
      color: #ffffff;
      border: 1px solid #fecdd3;
    }
    .checkbox-row {
      display: flex;
      align-items: flex-start;
      gap: 10px;
      margin-top: 16px;
    }
    .checkbox-row input[type="checkbox"] {
      width: 24px;
      height: 24px;
      min-width: 24px;
      margin: 0;
      accent-color: #6ee7b7;
    }
    .checkbox-row label { margin: 2px 0 0; }
    .cancel-form { margin-top: 20px; border-top: 1px solid #2a3544; padding-top: 12px; }
    @media (max-width: 480px) {
      main { margin: 16px; padding: 20px; }
    }"#;

fn layout(title: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
{STYLE}
  </style>
</head>
<body>
  <main>{body}</main>
</body>
</html>"#,
        title = escape_html(title),
    )
}

fn error_html(message: &str) -> String {
    format!(
        r#"<p id="error" class="error" role="alert">{}</p>"#,
        escape_html(message)
    )
}

pub fn login_page(uid: &str, csrf_token: &str, error: Option<&str>) -> String {
    let error_html = error.map(error_html).unwrap_or_default();
    let body = format!(
        r#"
      <h1>Keystone</h1>
      <p>Sign in with a local user to continue.</p>
      {error_html}
      <form method="post" action="/interaction/{uid}/login">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" required autofocus>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form>
    "#,
        uid = percent_encode(uid),
        csrf = escape_html(csrf_token),
    );
    layout("Sign in to Keystone", &body)
}

pub fn error_page(message: &str) -> String {
    layout(
        "Keystone error",
        &format!("<h1>Something went wrong</h1>{}", error_html(message)),
    )
}

/// RP-initiated logout confirmation (oidc-provider `logoutSource`). The form
/// carries the anti-forgery secret; "Yes" posts `logout=yes`, "No" ends only
/// this client's sign-in and keeps the IdP session.
pub fn logout_confirm_page(xsrf: &str, host: &str) -> String {
    let body = format!(
        r#"
      <h1>Sign out?</h1>
      <p>Do you want to sign out of Keystone at {host}?</p>
      <form method="post" action="/session/end/confirm">
        <input type="hidden" name="xsrf" value="{xsrf}">
        <button type="submit" name="logout" value="yes" autofocus>Yes, sign me out</button>
        <button type="submit" class="secondary">No, stay signed in</button>
      </form>
    "#,
        host = escape_html(host),
        xsrf = escape_html(xsrf),
    );
    layout("Sign out of Keystone", &body)
}

/// First-run "create the first admin" form (#6/#7). `return_to` is an
/// already-validated local path the operator came from (a login in progress).
pub fn setup_page(csrf_token: &str, return_to: Option<&str>, error: Option<&str>) -> String {
    let error_html = error.map(error_html).unwrap_or_default();
    // Only the over-72-byte error marks the password field invalid and points
    // it at the error box as well as the hint (#103).
    let password_aria = if error == Some(crate::security::PASSWORD_TOO_LONG) {
        r#"aria-invalid="true" aria-describedby="password_help error""#
    } else {
        r#"aria-describedby="password_help""#
    };
    let return_field = return_to
        .map(|r| {
            format!(
                r#"<input type="hidden" name="return_to" value="{}">"#,
                escape_html(r)
            )
        })
        .unwrap_or_default();
    let body = format!(
        r#"
      <h1>Set up Keystone</h1>
      <p>Keystone has no users yet. Create the first admin account.</p>
      {error_html}
      <form method="post" action="/setup">
        <input type="hidden" name="csrf_token" value="{csrf}">
        {return_field}
        <label for="setup_code">Setup code</label>
        <input id="setup_code" name="setup_code" autocomplete="one-time-code" spellcheck="false" required autofocus aria-describedby="setup_code_help">
        <p id="setup_code_help" class="muted">Printed in the IdP's log when it started, for example by <code>docker compose logs idp</code>.</p>
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" required>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="new-password" minlength="12" required {password_aria}>
        <p id="password_help" class="muted">12 to 72 characters (fewer if it has accents or emoji).</p>
        <label for="confirm">Confirm password</label>
        <input id="confirm" name="confirm" type="password" autocomplete="new-password" minlength="12" required>
        <button type="submit">Create admin</button>
      </form>
    "#,
        csrf = escape_html(csrf_token),
    );
    layout("Set up Keystone", &body)
}

/// 403 for `/setup` from another machine (#84): the refusal as the heading,
/// then Prism's next step (SSH tunnel to loopback, or `keystone-idp user
/// add`). Plain text in `<code>`, no link back to /setup.
pub fn setup_not_local_page(heading: &str) -> String {
    let tunnel = escape_html("ssh -L 8080:127.0.0.1:<port> <host>");
    layout(
        "Keystone setup",
        &format!(
            "<h1>{heading}</h1>\n      <p>To finish setup from another machine, open an SSH tunnel to \
this host's loopback port (for example <code>{tunnel}</code>) and visit \
<code>http://127.0.0.1:8080/setup</code>, or create the first admin on the host with \
<code>keystone-idp user add</code>.</p>",
            heading = escape_html(heading),
        ),
    )
}

/// Shown after setup when there is no sign-in to return to.
pub fn setup_done_page(username: &str) -> String {
    layout(
        "Keystone is ready",
        &format!(
            "<h1>Keystone is ready</h1><p>Created the admin account <strong>{}</strong>. \
Go back to your app and sign in.</p>",
            escape_html(username)
        ),
    )
}

/// Post-logout landing page when the client gave no redirect
/// (oidc-provider `postLogoutSuccessSource`).
pub fn logout_success_page(client_name: Option<&str>) -> String {
    let with = client_name
        .map(|n| format!(" with {}", escape_html(n)))
        .unwrap_or_default();
    layout(
        "Signed out",
        &format!("<h1>Signed out</h1><p>Your sign-out{with} was successful.</p>"),
    )
}

/// Progressive-enhancement client script served at `/assets/mfa.js` under
/// strict `script-src 'self'` CSP (no inline scripts). Everything works without JS.
pub const MFA_JS: &str = r#"(function () {
  "use strict";

  function b64urlToBuf(s) {
    var pad = "=".repeat((4 - (s.length % 4)) % 4);
    var b64 = (s + pad).replace(/-/g, "+").replace(/_/g, "/");
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function bufToB64url(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/+/g, "-").replace(///g, "_").replace(/=+$/, "");
  }

  function setStatus(id, msg) {
    var el = document.getElementById(id);
    if (!el) return;
    el.textContent = msg;
    el.hidden = !msg;
  }

  document.addEventListener("click", function (ev) {
    var copyBtn = ev.target && ev.target.closest && ev.target.closest("[data-copy-target]");
    if (copyBtn && navigator.clipboard) {
      var targetId = copyBtn.getAttribute("data-copy-target");
      var el = targetId && document.getElementById(targetId);
      if (!el) return;
      var text = (el.getAttribute("data-copy-value") || el.textContent || "").trim();
      if (!text) return;
      navigator.clipboard.writeText(text).then(function () {
        var orig = copyBtn.getAttribute("data-orig-label") || copyBtn.textContent;
        copyBtn.setAttribute("data-orig-label", orig);
        copyBtn.textContent = "Copied";
        setTimeout(function () { copyBtn.textContent = orig; }, 2000);
      }).catch(function () {});
      return;
    }

    var authBtn = ev.target && ev.target.closest && ev.target.closest("[data-webauthn-auth]");
    if (authBtn) {
      ev.preventDefault();
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus("webauthn-status", "Security keys are not supported in this browser. Use your authenticator app or recovery code below.");
        return;
      }
      var optUrl = authBtn.getAttribute("data-webauthn-options");
      var verUrl = authBtn.getAttribute("data-webauthn-verify");
      var csrf = authBtn.getAttribute("data-csrf") || "";
      setStatus("webauthn-status", "");
      fetch(optUrl, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ csrf_token: csrf })
      })
        .then(function (r) { if (!r.ok) throw new Error("Could not start security key verification."); return r.json(); })
        .then(function (opts) {
          var pubKey = {
            challenge: b64urlToBuf(opts.challenge),
            rpId: opts.rpId,
            timeout: opts.timeout || 60000,
            userVerification: opts.userVerification || "preferred",
            allowCredentials: (opts.allowCredentials || []).map(function (c) {
              return { type: "public-key", id: b64urlToBuf(c.id) };
            })
          };
          return navigator.credentials.get({ publicKey: pubKey }).then(function (cred) {
            return { challenge_id: opts.challenge_id, cred: cred };
          });
        })
        .then(function (res) {
          var cred = res.cred;
          return fetch(verUrl, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
            body: JSON.stringify({
              csrf_token: csrf,
              challenge_id: res.challenge_id,
              credential_id: bufToB64url(cred.rawId),
              client_data_json: bufToB64url(cred.response.clientDataJSON),
              authenticator_data: bufToB64url(cred.response.authenticatorData),
              signature: bufToB64url(cred.response.signature)
            })
          });
        })
        .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
        .then(function (out) {
          if (!out.ok) throw new Error((out.body && out.body.error) || "Security key verification failed.");
          if (out.body && out.body.redirect) window.location.assign(out.body.redirect);
        })
        .catch(function (err) {
          setStatus("webauthn-status", (err && err.message) || "Security key verification failed. Try again or use a code below.");
        });
      return;
    }

    var regBtn = ev.target && ev.target.closest && ev.target.closest("[data-webauthn-register]");
    if (regBtn) {
      ev.preventDefault();
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus("webauthn-reg-status", "Security keys and passkeys are not supported in this browser.");
        return;
      }
      var csrfReg = regBtn.getAttribute("data-csrf") || "";
      var labelInput = document.getElementById("key-label");
      var label = labelInput ? labelInput.value.trim() : "";
      setStatus("webauthn-reg-status", "");
      fetch("/account/mfa/webauthn/register/options", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfReg },
        body: JSON.stringify({ csrf_token: csrfReg })
      })
        .then(function (r) { if (!r.ok) throw new Error("Could not start security key registration."); return r.json(); })
        .then(function (opts) {
          var pubKey = {
            challenge: b64urlToBuf(opts.challenge),
            rp: opts.rp,
            user: {
              id: b64urlToBuf(opts.user.id),
              name: opts.user.name,
              displayName: opts.user.displayName
            },
            pubKeyCredParams: opts.pubKeyCredParams,
            timeout: opts.timeout || 60000,
            attestation: "none",
            authenticatorSelection: opts.authenticatorSelection,
            excludeCredentials: (opts.excludeCredentials || []).map(function (c) {
              return { type: "public-key", id: b64urlToBuf(c.id) };
            })
          };
          return navigator.credentials.create({ publicKey: pubKey }).then(function (cred) {
            return { challenge_id: opts.challenge_id, cred: cred };
          });
        })
        .then(function (res) {
          var cred = res.cred;
          return fetch("/account/mfa/webauthn/register/verify", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfReg },
            body: JSON.stringify({
              csrf_token: csrfReg,
              challenge_id: res.challenge_id,
              label: label,
              client_data_json: bufToB64url(cred.response.clientDataJSON),
              attestation_object: bufToB64url(cred.response.attestationObject)
            })
          });
        })
        .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
        .then(function (out) {
          if (!out.ok) throw new Error((out.body && out.body.error) || "Security key registration failed.");
          window.location.assign("/account/mfa");
        })
        .catch(function (err) {
          setStatus("webauthn-reg-status", (err && err.message) || "Security key registration failed.");
        });
    }
  });
})();
"#;

fn layout_with_mfa_script(title: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
{STYLE}
  </style>
  <script src="/assets/mfa.js" defer></script>
</head>
<body>
  <main>{body}</main>
</body>
</html>"#,
        title = escape_html(title),
    )
}

fn cancel_sign_out_form(action: &str, csrf_token: &str) -> String {
    format!(
        r#"<form class="cancel-form" method="post" action="{action}">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <button type="submit" class="secondary">Cancel and sign out</button>
      </form>"#,
        action = escape_html(action),
        csrf = escape_html(csrf_token),
    )
}

/// MFA challenge page (`/interaction/:uid/mfa` or `/account/login/mfa`),
/// following Prism's WCAG 2.2 AA design spec (#2).
pub fn mfa_challenge_page(
    action: &str,
    cancel_action: &str,
    switch_href: &str,
    csrf_token: &str,
    mode_recovery: bool,
    webauthn_urls: Option<(&str, &str)>,
    error: Option<&str>,
) -> String {
    let error_summary = error.map(error_html).unwrap_or_default();
    let inline_error = error
        .map(|msg| {
            format!(
                r#"<p id="code-error" class="field-error">{}</p>"#,
                escape_html(msg)
            )
        })
        .unwrap_or_default();
    let aria_attrs = if error.is_some() {
        r#" aria-invalid="true" aria-describedby="code-error""#
    } else if mode_recovery {
        r#" aria-describedby="code-hint""#
    } else {
        ""
    };

    let (context_line, field_block, mode_input, switch_label) = if mode_recovery {
        (
            "Enter one of your single-use recovery codes.",
            format!(
                r#"<label for="code">Recovery code</label>
        <p id="code-hint" class="muted">Format: xxxx-xxxx</p>
        <input id="code" name="code" autocomplete="off" maxlength="16" required autofocus{aria_attrs}>
        {inline_error}"#
            ),
            r#"<input type="hidden" name="mode" value="recovery">"#,
            "Use an authenticator app code instead",
        )
    } else {
        (
            "Enter the 6-digit code from your authenticator app.",
            format!(
                r#"<label for="code">Authentication code</label>
        <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" maxlength="8" required autofocus{aria_attrs}>
        {inline_error}"#
            ),
            r#"<input type="hidden" name="mode" value="totp">"#,
            "Use a recovery code instead",
        )
    };

    let webauthn_block = match webauthn_urls {
        Some((opt_url, ver_url)) => format!(
            r#"<div class="webauthn-box">
        <p id="webauthn-status" class="error" role="alert" hidden></p>
        <button id="webauthn-auth-btn" type="button" data-webauthn-auth="1" data-webauthn-options="{opt}" data-webauthn-verify="{ver}" data-csrf="{csrf}">Use security key or passkey</button>
        <p class="muted">Or verify with a code below:</p>
      </div>"#,
            opt = escape_html(opt_url),
            ver = escape_html(ver_url),
            csrf = escape_html(csrf_token),
        ),
        None => String::new(),
    };
    let body = format!(
        r#"
      <h1>Two-step verification</h1>
      <p>{context_line}</p>
      {error_summary}
      {webauthn_block}
      <form method="post" action="{action}">
        <input type="hidden" name="csrf_token" value="{csrf}">
        {mode_input}
        {field_block}
        <button type="submit">Verify</button>
      </form>
      <p class="muted"><a href="{switch_href}">{switch_label}</a></p>
      {cancel}
    "#,
        action = escape_html(action),
        csrf = escape_html(csrf_token),
        switch_href = escape_html(switch_href),
        cancel = cancel_sign_out_form(cancel_action, csrf_token),
    );
    layout_with_mfa_script("Two-step verification — Keystone", &body)
}

/// Direct sign-in page for `/account/login` so users can manage MFA without
/// going through an OIDC client app.
pub fn account_login_page(csrf_token: &str, error: Option<&str>) -> String {
    let error_html = error.map(error_html).unwrap_or_default();
    let body = format!(
        r#"
      <h1>Sign in to your account</h1>
      <p>Sign in with your Keystone credentials to manage two-step verification.</p>
      {error_html}
      <form method="post" action="/account/login">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" required autofocus>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form>
    "#,
        csrf = escape_html(csrf_token),
    );
    layout("Account sign-in — Keystone", &body)
}

/// Step 1 of 3 (or MFA status dashboard when already enabled) at `/account/mfa`.
pub fn mfa_account_page(
    username: &str,
    totp_enabled: bool,
    recovery_count: usize,
    webauthn_creds: &[crate::webauthn::WebAuthnCredential],
    csrf_token: &str,
    notice: Option<&str>,
) -> String {
    let notice_html = notice
        .map(|n| format!(r#"<p role="status">{}</p>"#, escape_html(n)))
        .unwrap_or_default();
    let main_section = if totp_enabled {
        format!(
            r#"
      <h1>Two-step verification</h1>
      <p>Signed in as <strong>{user}</strong>. Two-step verification is on.</p>
      {notice_html}
      <p class="muted">Remaining single-use recovery codes: <strong>{recovery_count}</strong>.</p>
      <a class="btn-link" href="/account/mfa/recovery/regenerate">Regenerate recovery codes</a>
      <a class="btn-link danger" href="/account/mfa/disable">Turn off two-step verification</a>
      {cancel}
    "#,
            user = escape_html(username),
            cancel = cancel_sign_out_form("/account/logout", csrf_token),
        )
    } else {
        format!(
            r#"
      <p class="step">Step 1 of 3</p>
      <h1>Two-step verification</h1>
      <p>Protect your account (<strong>{user}</strong>) by requiring a 6-digit code from an authenticator app after your password.</p>
      {notice_html}
      <form method="post" action="/account/mfa/totp/start">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <button type="submit">Set up authenticator app</button>
      </form>
      {cancel}
    "#,
            user = escape_html(username),
            csrf = escape_html(csrf_token),
            cancel = cancel_sign_out_form("/account/logout", csrf_token),
        )
    };
    let webauthn_list = if webauthn_creds.is_empty() {
        r#"<p class="muted">No security keys or passkeys registered yet.</p>"#.to_string()
    } else {
        let items: String = webauthn_creds
            .iter()
            .map(|c| {
                format!(
                    r#"<li>
            <strong>{label}</strong>
            <form method="post" action="/account/mfa/webauthn/delete">
              <input type="hidden" name="csrf_token" value="{csrf}">
              <input type="hidden" name="credential_id" value="{cid}">
              <button type="submit" class="secondary">Remove</button>
            </form>
          </li>"#,
                    label = escape_html(&c.label),
                    csrf = escape_html(csrf_token),
                    cid = escape_html(&c.credential_id),
                )
            })
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        format!(r#"<ul class="key-list">{items}</ul>"#)
    };
    let webauthn_section = format!(
        r#"
      <hr>
      <h2>Security keys &amp; passkeys</h2>
      <p class="muted">Use a hardware security key or platform passkey for phishing-resistant two-step verification.</p>
      <p id="webauthn-reg-status" class="error" role="alert" hidden></p>
      {webauthn_list}
      <label for="key-label">Security key or passkey name</label>
      <input id="key-label" name="label" maxlength="64" placeholder="e.g. YubiKey 5 or Laptop passkey">
      <button type="button" class="secondary" data-webauthn-register="1" data-csrf="{csrf}">Add security key or passkey</button>
    "#,
        csrf = escape_html(csrf_token),
    );
    let combined = format!("{main_section}{webauthn_section}");
    layout_with_mfa_script("Two-step verification — Keystone", &combined)
}

/// Step 2 of 3: scan QR code or enter manual secret, then verify first 6-digit code.
pub fn mfa_enroll_scan_page(
    csrf_token: &str,
    enrollment_id: &str,
    qr_data_uri: &str,
    formatted_secret: &str,
    raw_base32_secret: &str,
    otpauth_uri: &str,
    error: Option<&str>,
) -> String {
    let error_summary = error.map(error_html).unwrap_or_default();
    let inline_error = error
        .map(|msg| {
            format!(
                r#"<p id="code-error" class="field-error">{}</p>"#,
                escape_html(msg)
            )
        })
        .unwrap_or_default();
    let aria_attrs = if error.is_some() {
        r#" aria-invalid="true" aria-describedby="code-error""#
    } else {
        ""
    };
    let body = format!(
        r#"
      <p class="step">Step 2 of 3</p>
      <h1>Set up authenticator app</h1>
      <p>Scan this QR code with your authenticator app, or enter the setup key manually.</p>
      {error_summary}
      <div class="qr-wrap">
        <img src="{qr}" alt="QR code for your authenticator app" width="200" height="200">
      </div>
      <p class="muted">Manual setup key:</p>
      <code id="totp-secret" class="secret" data-copy-value="{raw_secret}">{formatted_secret}</code>
      <div class="actions">
        <button type="button" class="secondary" data-copy-target="totp-secret">Copy key</button>
        <a class="btn-link" href="{otpauth}">Open in authenticator app</a>
      </div>
      <form method="post" action="/account/mfa/totp/verify">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <input type="hidden" name="enrollment_id" value="{eid}">
        <label for="code">Authentication code</label>
        <p class="muted">Enter the 6-digit code your app shows to finish.</p>
        <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" maxlength="8" required autofocus{aria_attrs}>
        {inline_error}
        <button type="submit">Verify and continue</button>
      </form>
      {cancel}
    "#,
        qr = escape_html(qr_data_uri),
        raw_secret = escape_html(raw_base32_secret),
        formatted_secret = escape_html(formatted_secret),
        otpauth = escape_html(otpauth_uri),
        csrf = escape_html(csrf_token),
        eid = escape_html(enrollment_id),
        cancel = cancel_sign_out_form("/account/logout", csrf_token),
    );
    layout_with_mfa_script("Set up authenticator app — Keystone", &body)
}

/// Step 3 of 3: display single-use recovery codes once with download, copy, and
/// required confirmation checkbox.
pub fn mfa_recovery_codes_page(
    csrf_token: &str,
    view_id: &str,
    codes: &[String],
    is_regeneration: bool,
    error: Option<&str>,
) -> String {
    let error_summary = error.map(error_html).unwrap_or_default();
    let list_items: String = codes
        .iter()
        .map(|c| format!("<li>{}</li>", escape_html(c)))
        .collect::<Vec<_>>()
        .join(
            "
        ",
        );
    let plain_text = format!(
        "Keystone recovery codes (single-use — store safely):

{}
",
        codes.join(
            "
"
        )
    );
    let download_uri = format!(
        "data:text/plain;charset=utf-8,{}",
        percent_encode(&plain_text)
    );
    let heading = if is_regeneration {
        "Your new recovery codes"
    } else {
        "Save your recovery codes"
    };
    let intro = if is_regeneration {
        "Your previous recovery codes no longer work. Save these new single-use codes now — they will not be shown again."
    } else {
        "Save these single-use recovery codes in a safe place. Each code can be used once if you lose access to your authenticator app. They will not be shown again."
    };
    let body = format!(
        r#"
      <p class="step">Step 3 of 3</p>
      <h1>{heading}</h1>
      <p>{intro}</p>
      {error_summary}
      <ol id="recovery-codes-list" class="codes" data-copy-value="{plain_attr}">
        {list_items}
      </ol>
      <div class="actions">
        <a class="btn-link" href="{download_uri}" download="keystone-recovery-codes.txt">Download as .txt</a>
        <button type="button" class="secondary" data-copy-target="recovery-codes-list">Copy all</button>
      </div>
      <form method="post" action="/account/mfa/recovery/confirm">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <input type="hidden" name="view_id" value="{vid}">
        <div class="checkbox-row">
          <input type="checkbox" id="saved" name="saved" value="1" required>
          <label for="saved">I saved these codes</label>
        </div>
        <button type="submit">Continue</button>
      </form>
      {cancel}
    "#,
        plain_attr = escape_html(&plain_text),
        csrf = escape_html(csrf_token),
        vid = escape_html(view_id),
        cancel = cancel_sign_out_form("/account/logout", csrf_token),
    );
    layout_with_mfa_script("Save recovery codes — Keystone", &body)
}

/// Enrollment completion page.
pub fn mfa_enabled_success_page(csrf_token: &str) -> String {
    let body = format!(
        r#"
      <h1>Two-step verification is on.</h1>
      <p>Your authenticator app and recovery codes are active for future sign-ins.</p>
      <a class="btn-link" href="/account/mfa">Back to account security</a>
      {cancel}
    "#,
        cancel = cancel_sign_out_form("/account/logout", csrf_token),
    );
    layout("Two-step verification is on — Keystone", &body)
}

/// Confirm disabling MFA: states the consequence in words, requires password +
/// current authentication/recovery code, danger-styled button.
pub fn mfa_disable_page(csrf_token: &str, error: Option<&str>) -> String {
    let error_summary = error.map(error_html).unwrap_or_default();
    let body = format!(
        r#"
      <h1>Turn off two-step verification</h1>
      <p>Turning off two-step verification removes your authenticator app and deletes all remaining recovery codes. Your account will only be protected by your password.</p>
      {error_summary}
      <form method="post" action="/account/mfa/disable">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <label for="password">Current password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
        <label for="code">Current 6-digit code or recovery code</label>
        <input id="code" name="code" autocomplete="one-time-code" maxlength="16" required>
        <button type="submit" class="danger">Turn off two-step verification</button>
      </form>
      <p class="muted"><a href="/account/mfa">Back to account security</a></p>
      {cancel}
    "#,
        csrf = escape_html(csrf_token),
        cancel = cancel_sign_out_form("/account/logout", csrf_token),
    );
    layout("Turn off two-step verification — Keystone", &body)
}

/// Confirm regenerating recovery codes: requires password + current code.
pub fn mfa_regenerate_page(csrf_token: &str, error: Option<&str>) -> String {
    let error_summary = error.map(error_html).unwrap_or_default();
    let body = format!(
        r#"
      <h1>Regenerate recovery codes</h1>
      <p>Generating a new set of recovery codes immediately invalidates all of your existing recovery codes.</p>
      {error_summary}
      <form method="post" action="/account/mfa/recovery/regenerate">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <label for="password">Current password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
        <label for="code">Current 6-digit authenticator code</label>
        <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" maxlength="8" required>
        <button type="submit">Regenerate recovery codes</button>
      </form>
      <p class="muted"><a href="/account/mfa">Back to account security</a></p>
      {cancel}
    "#,
        csrf = escape_html(csrf_token),
        cancel = cancel_sign_out_form("/account/logout", csrf_token),
    );
    layout("Regenerate recovery codes — Keystone", &body)
}

/// Shown when the user clicks "Cancel and sign out" during MFA.
pub fn mfa_cancelled_page() -> String {
    layout(
        "Sign-in cancelled — Keystone",
        "<h1>Sign-in cancelled</h1><p>You have been signed out. You can close this window or return to your application to sign in again.</p>",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mirrors idp/src/ux-paths.test.js view checks.
    #[test]
    fn login_page_has_error_and_csrf_but_no_password_value() {
        let html = login_page("abc", "tok123", Some("Invalid username or password"));
        assert!(html.contains(r#"class="error""#));
        assert!(html.contains(r#"role="alert""#));
        assert!(html.contains("Invalid username or password"));
        assert!(html.contains(r#"name="password""#));
        assert!(html.contains(r#"name="csrf_token" value="tok123""#));
        assert!(!html.to_lowercase().contains(r#"value="changeme""#));
        // #7: the page stands on its own; no pointers to env vars or docs.
        assert!(!html.contains("KEYSTONE_DEMO_PASSWORD"));
        assert!(!html.to_lowercase().contains("readme"));
        assert!(!html.contains("local-demo-secret"));
        assert!(!html.contains(r#"action="/logout""#));
    }

    #[test]
    fn no_error_block_without_error() {
        assert!(!login_page("abc", "t", None).contains(r#"class="error""#));
    }

    #[test]
    fn uid_path_traversal_is_encoded_in_form_action() {
        let html = login_page("../etc/passwd", "", None);
        assert!(html.contains(r#"action="/interaction/..%2Fetc%2Fpasswd/login""#));
        assert!(!html.contains(r#"action="/interaction/../etc/passwd"#));
    }

    #[test]
    fn csrf_value_is_attribute_escaped() {
        let html = login_page("abc", r#""><script>"#, None);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn error_page_escapes_html() {
        let html = error_page("<script>alert(1)</script>");
        assert!(html.contains(r#"class="error""#));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn logout_pages_escape_and_carry_xsrf() {
        let html = logout_confirm_page("s3cret", "<host>");
        assert!(html.contains(r#"name="xsrf" value="s3cret""#));
        assert!(html.contains(r#"action="/session/end/confirm""#));
        assert!(html.contains(r#"name="logout" value="yes""#));
        assert!(html.contains("&lt;host&gt;"));
        let html = logout_success_page(Some("Keystone Demo App"));
        assert!(html.contains("Your sign-out with Keystone Demo App was successful."));
        assert!(logout_success_page(None).contains("Your sign-out was successful."));
    }

    #[test]
    fn setup_not_local_page_gives_the_next_step() {
        let html = setup_not_local_page("Only here.");
        assert!(html.contains("<h1>Only here.</h1>"));
        assert!(html.contains(
            "<p>To finish setup from another machine, open an SSH tunnel to this host's loopback \
port (for example <code>ssh -L 8080:127.0.0.1:&lt;port&gt; &lt;host&gt;</code>) and visit \
<code>http://127.0.0.1:8080/setup</code>, or create the first admin on the host with \
<code>keystone-idp user add</code>.</p>"
        ));
        assert!(!html.contains("<port>") && !html.contains("<host>"));
        assert!(!html.contains("href="), "no link back to /setup");
    }

    #[test]
    fn setup_page_escapes_and_never_prefills_secrets() {
        let html = setup_page("t0k", Some(r#"/interaction/x"><b>"#), Some("<bad>"));
        assert!(html.contains(r#"name="csrf_token" value="t0k""#));
        assert!(html.contains("&lt;bad&gt;"));
        assert!(!html.contains("<b>"));
        assert!(html.contains(r#"autocomplete="new-password""#));
        for field in ["setup_code", "password", "confirm"] {
            assert!(
                !html.contains(&format!(r#"name="{field}" value="#)),
                "{field} prefilled"
            );
        }
        assert!(setup_done_page("<ann>").contains("&lt;ann&gt;"));
    }

    #[test]
    fn percent_encode_leaves_only_unreserved() {
        assert_eq!(percent_encode("a b"), "a%20b");
        assert_eq!(percent_encode("x&y=z"), "x%26y%3Dz");
        assert_eq!(percent_encode("ok-._~"), "ok-._~");
    }

    // #10: WCAG 2.2 AA 1.4.11 non-text contrast and 2.4.7/2.4.11/2.4.13 focus.
    #[test]
    fn style_meets_contrast_and_focus_spec() {
        assert!(STYLE.matches("border: 1px solid #64748b;").count() >= 2);
        assert!(!STYLE.contains("#334155"));
        assert!(STYLE.contains(":focus-visible {"));
        assert!(STYLE.contains("outline: 2px solid #6ee7b7;"));
        assert!(STYLE.contains("outline-offset: 2px;"));
        // Rendered pages carry the same stylesheet.
        let html = login_page("abc", "t", None);
        assert!(html.contains("border: 1px solid #64748b;"));
        assert!(html.contains("outline: 2px solid #6ee7b7;"));
    }
}
