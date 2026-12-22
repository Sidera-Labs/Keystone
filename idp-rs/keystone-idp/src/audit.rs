//! Structured JSON audit events (#5).
//!
//! Every security-relevant action emits a single-line JSON object via
//! `tracing` under the `keystone_audit` target (and to stderr in CLI
//! subcommands where no tracing subscriber is installed).
//!
//! **No secrets, passwords, setup codes, authorization codes, PKCE verifiers,
//! client secrets, cookies, private keys, or tokens may ever be placed in an
//! `AuditEvent`.** The struct intentionally omits any free-form secret field.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Current audit event schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Target name used for `tracing` events so log shippers can route or alert on
/// audit records independently of operational logs.
pub const AUDIT_TARGET: &str = "keystone_audit";

/// Security-relevant event types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEventKind {
    #[serde(rename = "login.success")]
    LoginSuccess,
    #[serde(rename = "login.failure")]
    LoginFailure,
    #[serde(rename = "login.throttled")]
    LoginThrottled,
    #[serde(rename = "login.lockout")]
    LoginLockout,
    #[serde(rename = "setup.failed")]
    SetupFailed,
    #[serde(rename = "setup.throttled")]
    SetupThrottled,
    #[serde(rename = "setup.completed")]
    SetupCompleted,
    #[serde(rename = "user.created")]
    UserCreated,
    #[serde(rename = "user.password_changed")]
    UserPasswordChanged,
    #[serde(rename = "user.removed")]
    UserRemoved,
    #[serde(rename = "mfa.enrolled")]
    MfaEnrolled,
    #[serde(rename = "mfa.disabled")]
    MfaDisabled,
    #[serde(rename = "mfa.challenge")]
    MfaChallenge,
    #[serde(rename = "mfa.recovery_regenerated")]
    MfaRecoveryRegenerated,
    #[serde(rename = "key.rotated")]
    KeyRotated,
    #[serde(rename = "token.issued")]
    TokenIssued,
    #[serde(rename = "token.refused")]
    TokenRefused,
}

/// High-level outcome of an audited action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
}

/// Structured audit record serialized as a single JSON object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub schema_version: u32,
    /// UTC timestamp in RFC 3339 format (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
    pub ts: String,
    /// Wall-clock Unix timestamp in milliseconds.
    pub ts_ms: u64,
    /// Always `"audit"`.
    pub category: &'static str,
    pub event: AuditEventKind,
    pub outcome: AuditOutcome,
    /// Username / account identifier (never a password or token).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Client IP address (after trusted-proxy resolution).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// OAuth2 / OIDC client_id when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// OAuth2 scope string when issuing tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Signing key ID (`kid`) when issuing tokens or rotating keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Previous signing key ID during key rotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_kid: Option<String>,
    /// New signing key ID during key rotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_kid: Option<String>,
    /// Key rotation overlap window in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlap_secs: Option<u64>,
    /// MFA method (e.g. `"totp"`, `"webauthn"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Source of the change (e.g. `"setup"`, `"cli"`, `"http"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Machine-readable reason code (never raw secrets or user input values).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Throttle or lockout duration in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl AuditEvent {
    pub fn new(event: AuditEventKind, outcome: AuditOutcome) -> Self {
        let (ts, ts_ms) = now_utc();
        Self {
            schema_version: SCHEMA_VERSION,
            ts,
            ts_ms,
            category: "audit",
            event,
            outcome,
            actor: None,
            ip: None,
            client_id: None,
            scope: None,
            kid: None,
            old_kid: None,
            new_kid: None,
            overlap_secs: None,
            method: None,
            source: None,
            reason: None,
            retry_after_secs: None,
        }
    }

    pub fn actor(mut self, actor: impl Into<String>) -> Self {
        let v = actor.into();
        if !v.is_empty() {
            self.actor = Some(v);
        }
        self
    }

    pub fn ip(mut self, ip: impl Into<String>) -> Self {
        let v = ip.into();
        if !v.is_empty() {
            self.ip = Some(v);
        }
        self
    }

    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        let v = client_id.into();
        if !v.is_empty() {
            self.client_id = Some(v);
        }
        self
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        let v = scope.into();
        if !v.is_empty() {
            self.scope = Some(v);
        }
        self
    }

    pub fn kid(mut self, kid: impl Into<String>) -> Self {
        let v = kid.into();
        if !v.is_empty() {
            self.kid = Some(v);
        }
        self
    }

    pub fn old_kid(mut self, old_kid: impl Into<String>) -> Self {
        let v = old_kid.into();
        if !v.is_empty() {
            self.old_kid = Some(v);
        }
        self
    }

    pub fn new_kid(mut self, new_kid: impl Into<String>) -> Self {
        let v = new_kid.into();
        if !v.is_empty() {
            self.new_kid = Some(v);
        }
        self
    }

    pub fn overlap_secs(mut self, secs: u64) -> Self {
        self.overlap_secs = Some(secs);
        self
    }

    pub fn method(mut self, method: impl Into<String>) -> Self {
        let v = method.into();
        if !v.is_empty() {
            self.method = Some(v);
        }
        self
    }

    pub fn source(mut self, source: impl Into<String>) -> Self {
        let v = source.into();
        if !v.is_empty() {
            self.source = Some(v);
        }
        self
    }

    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        let v = reason.into();
        if !v.is_empty() {
            self.reason = Some(v);
        }
        self
    }

    pub fn retry_after_secs(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    /// Serialize this event to compact single-line JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("AuditEvent serialization is infallible")
    }
}

#[cfg(test)]
thread_local! {
    static CAPTURED: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}

/// Captures emitted JSON audit lines on the current thread during a test.
#[cfg(test)]
pub struct TestCapture;

#[cfg(test)]
impl TestCapture {
    pub fn start() -> Self {
        CAPTURED.with(|cell| {
            *cell.borrow_mut() = Some(Vec::new());
        });
        Self
    }

    pub fn take_raw(&self) -> Vec<String> {
        CAPTURED.with(|cell| {
            cell.borrow_mut()
                .as_mut()
                .map(std::mem::take)
                .unwrap_or_default()
        })
    }

    pub fn take_events(&self) -> Vec<serde_json::Value> {
        self.take_raw()
            .into_iter()
            .map(|line| serde_json::from_str(&line).expect("audit event must be valid JSON"))
            .collect()
    }
}

#[cfg(test)]
impl Drop for TestCapture {
    fn drop(&mut self) {
        CAPTURED.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

/// Emit a structured JSON audit event to `tracing` (target: `keystone_audit`).
/// High-signal security events (`login.lockout`, failures, refusals) log at
/// `WARN`; normal successes log at `INFO`.
pub fn emit(event: AuditEvent) {
    let json = event.to_json();
    #[cfg(test)]
    CAPTURED.with(|cell| {
        if let Some(buf) = cell.borrow_mut().as_mut() {
            buf.push(json.clone());
        }
    });

    match event.event {
        AuditEventKind::LoginLockout
        | AuditEventKind::LoginThrottled
        | AuditEventKind::LoginFailure
        | AuditEventKind::SetupFailed
        | AuditEventKind::SetupThrottled
        | AuditEventKind::TokenRefused => {
            tracing::warn!(target: AUDIT_TARGET, "{json}");
        }
        _ => {
            tracing::info!(target: AUDIT_TARGET, "{json}");
        }
    }
}

/// Emit a structured JSON audit event from a CLI subcommand (where the HTTP
/// server's `tracing` subscriber is not installed). Writes to `tracing` and,
/// when no subscriber is active, to `stderr` so stdout stays human-readable.
pub fn emit_cli(event: AuditEvent) {
    let json = event.to_json();
    #[cfg(test)]
    CAPTURED.with(|cell| {
        if let Some(buf) = cell.borrow_mut().as_mut() {
            buf.push(json.clone());
        }
    });

    if tracing::dispatcher::has_been_set() {
        tracing::info!(target: AUDIT_TARGET, "{json}");
    } else {
        eprintln!("{AUDIT_TARGET}: {json}");
    }
}

/// Convenience helper for MFA enrollment (#2).
pub fn emit_mfa_enrolled(actor: &str, method: &str, ip: Option<&str>) {
    let mut ev = AuditEvent::new(AuditEventKind::MfaEnrolled, AuditOutcome::Success)
        .actor(actor)
        .method(method);
    if let Some(addr) = ip {
        ev = ev.ip(addr);
    }
    emit(ev);
}

/// Convenience helper for MFA removal/disable (#2).
pub fn emit_mfa_disabled(actor: &str, method: &str, source: &str, ip: Option<&str>) {
    let mut ev = AuditEvent::new(AuditEventKind::MfaDisabled, AuditOutcome::Success)
        .actor(actor)
        .method(method)
        .source(source);
    if let Some(addr) = ip {
        ev = ev.ip(addr);
    }
    emit(ev);
}

/// Convenience helper for signing-key rotation (#3).
pub fn emit_key_rotated(old_kid: Option<&str>, new_kid: &str, overlap_secs: u64, source: &str) {
    let mut ev = AuditEvent::new(AuditEventKind::KeyRotated, AuditOutcome::Success)
        .new_kid(new_kid)
        .overlap_secs(overlap_secs)
        .source(source);
    if let Some(old) = old_kid {
        ev = ev.old_kid(old);
    }
    emit(ev);
}

fn now_utc() -> (String, u64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let ts_ms = secs.saturating_mul(1000).saturating_add(u64::from(millis));
    (format_utc_rfc3339(secs, millis), ts_ms)
}

/// Format Unix seconds + milliseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` using
/// Howard Hinnant's civil-from-days algorithm (no external date crate needed).
fn format_utc_rfc3339(secs: u64, millis: u32) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_epoch_and_known_date() {
        assert_eq!(format_utc_rfc3339(0, 0), "1970-01-01T00:00:00.000Z");
        // 2026-12-22T00:00:00.123Z
        assert_eq!(
            format_utc_rfc3339(1_797_897_600, 123),
            "2026-12-22T00:00:00.123Z"
        );
    }

    #[test]
    fn all_event_kinds_serialize_with_schema() {
        let cap = TestCapture::start();
        emit(
            AuditEvent::new(AuditEventKind::LoginSuccess, AuditOutcome::Success)
                .actor("alice")
                .ip("203.0.113.10")
                .client_id("keystone-demo"),
        );
        emit(
            AuditEvent::new(AuditEventKind::LoginLockout, AuditOutcome::Denied)
                .actor("alice")
                .ip("203.0.113.10")
                .reason("max_failures_exceeded")
                .retry_after_secs(900),
        );
        emit_mfa_enrolled("alice", "totp", Some("203.0.113.10"));
        emit_mfa_disabled("alice", "totp", "cli", None);
        emit_key_rotated(Some("keystone-v1"), "keystone-v2", 86_400, "cli");

        let events = cap.take_events();
        assert_eq!(events.len(), 5);
        for ev in &events {
            assert_eq!(ev["schema_version"], SCHEMA_VERSION);
            assert_eq!(ev["category"], "audit");
            assert!(ev["ts"].as_str().unwrap().ends_with('Z'));
            assert!(ev["ts_ms"].as_u64().unwrap() > 0);
        }
        assert_eq!(events[0]["event"], "login.success");
        assert_eq!(events[1]["event"], "login.lockout");
        assert_eq!(events[1]["retry_after_secs"], 900);
        assert_eq!(events[2]["event"], "mfa.enrolled");
        assert_eq!(events[2]["method"], "totp");
        assert_eq!(events[3]["event"], "mfa.disabled");
        assert_eq!(events[4]["event"], "key.rotated");
        assert_eq!(events[4]["old_kid"], "keystone-v1");
        assert_eq!(events[4]["new_kid"], "keystone-v2");
        assert_eq!(events[4]["overlap_secs"], 86_400);
    }
}
