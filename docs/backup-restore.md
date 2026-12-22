# Backup, restore, and upgrade rollback

> **Security warning:** Keystone backups contain **private RS256 signing keys
> (`jwks.json`)**, **cookie signing keys (`cookie-keys.txt`)**, **throttle HMAC
> secrets (`throttle-key.txt`, `mfa-key.txt`)**, and **user password hashes (`users.json`)**.
> Anyone with read access to a backup can forge ID tokens for any user and
> attempt offline password cracking.
>
> - Backup directories are created with mode `0700` and every backed-up file is
>   written with mode `0600`.
> - **Encrypt backups** (for example with `age` or GPG) before copying them off
>   the host or into object storage.
> - Never commit backups or `DATA_DIR` contents to version control.

## What is backed up

`keystone-idp backup <dest-dir>` creates a self-consistent point-in-time
snapshot of `DATA_DIR` (and `USERS_FILE`) while Keystone is running:

| File | Method | Mode | Contents |
| --- | --- | --- | --- |
| `keystone.db` | SQLite `VACUUM INTO` (online WAL-safe snapshot) | `0600` | Sessions, codes, access tokens, login-throttle tallies, schema version |
| `jwks.json` | Atomic copy | `0600` | Active + overlap RS256 signing keys (**private key material**) |
| `cookie-keys.txt` | Atomic copy | `0600` | Cookie signing keys |
| `throttle-key.txt` | Atomic copy | `0600` | Per-install HMAC key for login-throttle keys |
| `users.json` | Atomic copy | `0600` | User accounts and bcrypt **password hashes** |
| `manifest.json` | Generated JSON | `0600` | Format version, SQLite `schema_version`, timestamp, file list |

## Taking an online backup

You do **not** need to stop Keystone to take a consistent backup.

With Docker Compose (writing to a mounted host directory, e.g. `./backups`):

```bash
# Option 1: Built-in CLI inside the running container
docker compose exec idp keystone-idp backup /data/backups/keystone-$(date -u +%Y%m%dT%H%M%SZ)

# Option 2: Helper script (creates a timestamped backup and verifies permissions)
./scripts/backup-restore.sh backup ./backups/keystone-$(date -u +%Y%m%dT%H%M%SZ)
```

Without Docker:

```bash
DATA_DIR=./data USERS_FILE=./data/users.json \
  keystone-idp backup ./backups/keystone-$(date -u +%Y%m%dT%H%M%SZ)
```

## Restoring into a fresh container or host

1. Stop the target Keystone instance if it is running.
2. Restore the backup into `DATA_DIR` (pass `--force` only when overwriting an
   existing `DATA_DIR`):

```bash
# Fresh empty DATA_DIR
DATA_DIR=./data USERS_FILE=./data/users.json \
  keystone-idp restore ./backups/keystone-20261222T120000Z

# Or via the helper script
./scripts/backup-restore.sh restore ./backups/keystone-20261222T120000Z
```

3. `keystone-idp restore` removes any stale `keystone.db-wal` / `keystone.db-shm`
   sidecars, writes every file atomically with mode `0600`, verifies the
   recorded `schema_version` is supported by this binary, and runs SQLite
   `PRAGMA integrity_check`.
4. Start Keystone and verify:
   - Existing users can sign in.
   - Previously issued ID tokens verify against `GET /jwks`.

## Schema versions and upgrade rollback

Keystone records its SQLite schema version in `PRAGMA user_version` (currently
`1`) and in every backup's `manifest.json`. If a binary ever opens a database
whose `user_version` is newer than the binary supports, it refuses to boot with
an explicit error rather than corrupting state.

**Safe upgrade procedure:**

1. Take an online backup before upgrading:
   ```bash
   keystone-idp backup ./backups/pre-upgrade
   ```
2. Deploy the new Keystone version and verify `/healthz`, `/jwks`, and sign-in.
3. **To roll back** to the previous version:
   1. Stop the upgraded Keystone container/process.
   2. Restore the pre-upgrade backup with `--force`:
      ```bash
      keystone-idp restore ./backups/pre-upgrade --force
      ```
   3. Start the previous Keystone version.
