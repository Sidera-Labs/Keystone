# Audit events and log monitoring

Keystone emits structured, single-line JSON audit events for security-relevant
actions under the `keystone_audit` log target.

- In server mode, events are emitted via `tracing` under `target = "keystone_audit"`:
  - `INFO` for normal successes (`login.success`, `token.issued`, `setup.completed`, `user.*`, `mfa.*`, `key.rotated`).
  - `WARN` for security-relevant failures and denials (`login.failure`, `login.throttled`, `login.lockout`, `setup.failed`, `setup.throttled`, `token.refused`).
- In CLI mode (`keystone-idp user add|passwd|remove`), events are written to `stderr` with the `keystone_audit: {...}` prefix so `stdout` stays human-readable.

## No-secrets guarantee

Audit events **never** include passwords, password hashes, setup codes,
authorization codes, PKCE `code_verifier` values, client secrets, session IDs,
cookies, CSRF tokens, access tokens, ID tokens, or private key material.
Automated tests assert this invariant across the full auth, lockout, setup, and
token lifecycle.

## Event schema (`schema_version: 1`)

Every audit line contains a single JSON object with the following fields (optional
fields are omitted when not applicable):

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | integer | yes | Always `1`. |
| `ts` | string | yes | UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`). |
| `ts_ms` | integer | yes | Wall-clock Unix timestamp in milliseconds. |
| `category` | string | yes | Always `"audit"`. |
| `event` | string | yes | Event type (see table below). |
| `outcome` | string | yes | `"success"`, `"failure"`, or `"denied"`. |
| `actor` | string | no | Username or account ID (`sub`). |
| `ip` | string | no | Client IP address after trusted-proxy resolution. |
| `client_id` | string | no | OAuth 2.0 / OIDC `client_id`. |
| `scope` | string | no | Granted OAuth 2.0 scope string. |
| `kid` | string | no | Active signing key ID (`kid`) used to sign an ID token. |
| `old_kid` | string | no | Previous signing key ID during key rotation. |
| `new_kid` | string | no | New signing key ID during key rotation. |
| `overlap_secs` | integer | no | Key-rotation overlap window in seconds. |
| `method` | string | no | MFA method (e.g. `"totp"`, `"webauthn"`). |
| `source` | string | no | Origin of the action (e.g. `"setup"`, `"cli"`, `"http"`). |
| `reason` | string | no | Machine-readable failure/denial code. |
| `retry_after_secs` | integer | no | Lockout or throttle cooldown in seconds. |

## Event types

| Event | Outcome | When emitted |
| --- | --- | --- |
| `login.success` | `success` | User authenticated at `/interaction/:uid/login`. |
| `login.failure` | `failure` | Invalid username or password submitted. |
| `login.lockout` | `denied` | A failed login or setup attempt triggered a lockout/backoff cooldown (`retry_after_secs` set). |
| `login.throttled` | `denied` | A login attempt was refused with HTTP 429 while already throttled/locked. |
| `setup.failed` | `failure` | Invalid first-run setup code submitted at `/setup`. |
| `setup.throttled` | `denied` | Setup attempt refused with HTTP 429 while throttled. |
| `setup.completed` | `success` | First-run setup created the initial admin and closed `/setup`. |
| `user.created` | `success` | User created via `/setup` or `keystone-idp user add`. |
| `user.password_changed` | `success` | User password updated via `keystone-idp user passwd`. |
| `user.removed` | `success` | User removed via `keystone-idp user remove`. |
| `mfa.enrolled` | `success` | User enrolled an MFA factor (`method`). |
| `mfa.disabled` | `success` | MFA factor removed or disabled (`method`, `source`). |
| `key.rotated` | `success` | Signing key rotated (`old_kid`, `new_kid`, `overlap_secs`). |
| `token.issued` | `success` | Authorization code exchanged for access + ID tokens (`kid`, `scope`). |
| `token.refused` | `denied` | Token endpoint rejected a request (`reason`). |

## Example event (`login.lockout`)

```json
{"schema_version":1,"ts":"2026-12-22T11:30:00.123Z","ts_ms":1797939000123,"category":"audit","event":"login.lockout","outcome":"denied","actor":"alice","ip":"203.0.113.10","client_id":"keystone-demo","reason":"max_failures_exceeded","retry_after_secs":900}
```

## Example alert rules

### Grafana Loki / LogQL (Prometheus-compatible alerting rule)

Alert immediately whenever any account or IP hits `login.lockout`:

```yaml
groups:
  - name: keystone-security
    rules:
      - alert: KeystoneLoginLockout
        expr: |
          sum by (actor, ip) (
            count_over_time(
              {service="keystone-idp"}
                |= "keystone_audit"
                | regexp "keystone_audit: (?P<audit_json>\\{.*\\})$"
                | line_format "{{ .audit_json }}"
                | json
                | category="audit", event="login.lockout"
              [5m]
            )
          ) > 0
        for: 0m
        labels:
          severity: warning
        annotations:
          summary: "Keystone login lockout triggered for {{ $labels.actor }} from {{ $labels.ip }}"
          description: "A user or client IP exceeded the failed-login threshold and triggered a lockout."
```

### Lightweight `docker compose logs` + `jq` check

For small single-host installs without a log stack:

```bash
docker compose logs --since 5m idp \
  | sed -n 's/.*keystone_audit: //p' \
  | jq -c 'select(.category == "audit" and .event == "login.lockout")'
```
