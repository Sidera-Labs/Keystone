# Signing-key rotation runbook

Keystone signs ID tokens with RS256 using the active key at index `0` of
`DATA_DIR/jwks.json` (mode `0600`). Every ID token carries a `kid` header and
every public JWK in `GET /jwks` carries the matching `kid`. Private RSA fields
(`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`) and internal retirement metadata are
never exposed on `/jwks` or logged.

## Overlap window

When you rotate the signing key:

1. A new 2048-bit RS256 key is generated with the next monotonic `kid` (e.g.
   `keystone-v1` -> `keystone-v2`) and placed at index `0` of `jwks.json`.
2. Keystone immediately signs all new ID tokens with the new key.
3. The previous key stays in `GET /jwks` for the overlap window
   (`KEYSTONE_KEY_OVERLAP_SECS`, default `86400` = 24 hours) so relying parties
   can continue verifying tokens signed just before the rotation.
4. Once the overlap window expires, `GET /jwks` immediately stops advertising
   the retired key and the periodic pruner (every 10 minutes, or
   `keystone-idp key prune`) removes it from `jwks.json` while preserving mode
   `0600`.

## Option 1: Live zero-downtime rotation (local-only HTTP)

From the host running Keystone (loopback only; requests from non-local peers,
trusted proxies, or carrying `X-Forwarded-For` / `Forwarded` / `X-Real-IP` are
refused with `403`):

```bash
# Default overlap (KEYSTONE_KEY_OVERLAP_SECS, 86400s / 24h)
curl -fsS -X POST http://127.0.0.1:3000/admin/keys/rotate

# Custom overlap window (e.g. 1 hour = 3600s)
curl -fsS -X POST 'http://127.0.0.1:3000/admin/keys/rotate?overlap_secs=3600'

# Emergency compromise rotation (retire old key immediately)
curl -fsS -X POST 'http://127.0.0.1:3000/admin/keys/rotate?overlap_secs=0'
```

Example response:

```json
{"old_kid":"keystone-v1","new_kid":"keystone-v2","overlap_secs":86400,"active_kids":["keystone-v2","keystone-v1"]}
```

## Option 2: CLI rotation (with container or restart)

```bash
# Inspect current keys and retirement timers
docker compose exec idp keystone-idp key list

# Rotate offline/on-disk (atomically rewrites /data/jwks.json at mode 0600)
docker compose exec idp keystone-idp key rotate --overlap-secs 86400
docker compose restart idp

# Manually prune any keys past their overlap window
docker compose exec idp keystone-idp key prune
```

## Verification & audit trail

1. Confirm `GET /jwks` lists both `new_kid` and `old_kid` during overlap:
   ```bash
   curl -fsS http://127.0.0.1:3000/jwks | jq '.keys[].kid'
   ```
2. Confirm a `key.rotated` audit event was emitted under `keystone_audit` with
   `old_kid`, `new_kid`, and `overlap_secs`.
3. After the overlap window expires, confirm `GET /jwks` lists only `new_kid`.
