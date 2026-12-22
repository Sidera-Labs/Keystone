# Multi-Factor Authentication (MFA)

Keystone supports per-user TOTP (RFC 6238) two-step verification with single-use hashed recovery codes.

## How It Works

- **TOTP parameters:** HMAC-SHA1, 6 digits, 30-second period, ±1 time-step skew window.
- **Replay protection:** The last accepted time step is recorded atomically in SQLite (`mfa_totp.last_used_step`). Reusing a code from the same or an earlier step is rejected.
- **At-rest protection:** TOTP seeds are encrypted with AES-256-GCM using a per-install 32-byte key (`DATA_DIR/mfa-key.txt`, mode `0600`) with AAD bound to the user's `account_id`. No plaintext seeds are stored in SQLite or written to logs.
- **Recovery codes:** 10 single-use codes (`xxxx-xxxx`) are generated on enrollment and shown once with download (`.txt`) and copy actions. Only keyed HMAC-SHA256 hashes are stored in SQLite (`mfa_recovery_codes`), and each code is deleted atomically on use.
- **Brute-force protection:** MFA verification shares the persistent login throttle (`login_throttle`) with password sign-in and emits `mfa.challenge`, `login.throttled`, and `login.lockout` JSON audit events without ever logging secrets or codes.

## User Routes

- `GET /account/login` — Direct account sign-in to manage MFA without an OIDC client app.
- `GET /account/mfa` — MFA status and enrollment start (Step 1 of 3).
- `GET /account/mfa/totp/setup` — QR code (inline SVG), selectable manual Base32 secret, `otpauth://` link, and verification form (Step 2 of 3).
- `GET /account/mfa/recovery` — One-time recovery code display with `.txt` download, copy, and confirmation checkbox (Step 3 of 3).
- `GET/POST /account/mfa/recovery/regenerate` — Re-authenticate with password and current TOTP code to replace all recovery codes.
- `GET/POST /account/mfa/disable` — Re-authenticate with password and current TOTP or recovery code to disable MFA.
- `GET/POST /interaction/:uid/mfa` — Login second-factor challenge (supports `?mode=recovery`).

## OIDC Claims

When a user signs in with MFA, Keystone includes standard OIDC authentication claims on the ID token and advertises them in `/.well-known/openid-configuration`:

- Password only: `amr: ["pwd"]`
- Password + TOTP: `amr: ["pwd", "otp", "mfa"]`, `acr: "urn:keystone:acr:mfa"`
- Password + recovery code: `amr: ["pwd", "mfa"]`, `acr: "urn:keystone:acr:mfa"`

## Backup and Restore

`keystone-idp backup` and `keystone-idp restore` automatically include `DATA_DIR/mfa-key.txt` (mode `0600`) alongside `keystone.db`, so enrolled TOTP secrets and recovery codes continue to work after a restore.
