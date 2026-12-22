//! `keystone-idp backup <dest-dir>` and `keystone-idp restore <backup-dir> [--force]` (#4).
//!
//! Creates online-consistent backups of `DATA_DIR` (`keystone.db` via SQLite
//! `VACUUM INTO`, plus `jwks.json`, `cookie-keys.txt`, `throttle-key.txt`, `mfa-key.txt`,
//! and `users.json`) while preserving `0600` file permissions (`0700` on the
//! backup directory).
//!
//! **Security note:** Backups contain private RS256 signing keys, cookie and
//! throttle secrets, and user password hashes. Keep them restricted (`0600`)
//! and encrypt them before off-host storage.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};

use crate::keys::data_dir;
use crate::oidc::store::{now_ms, StateDb, SCHEMA_VERSION};
use crate::users::users_file_path;

pub const BACKUP_FORMAT_VERSION: u32 = 1;

/// Metadata stored in `<backup-dir>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub format_version: u32,
    pub schema_version: u32,
    pub created_at_ms: u64,
    pub files: Vec<String>,
}

pub fn run_backup(args: &[String]) -> ExitCode {
    let Some(dest) = args.first().filter(|a| !a.starts_with("--")) else {
        eprintln!("Usage: keystone-idp backup <dest-dir>");
        return ExitCode::from(2);
    };
    let data = data_dir();
    let users = users_file_path();
    match backup_data_dir(&data, &users, Path::new(dest)) {
        Ok(manifest) => {
            println!(
                "Backup complete: {} (schema v{}, {} file(s), mode 0600).",
                dest,
                manifest.schema_version,
                manifest.files.len()
            );
            eprintln!(
                "WARNING: Backup contains private signing keys and password hashes. Encrypt before off-host storage."
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

pub fn run_restore(args: &[String]) -> ExitCode {
    let mut source: Option<&str> = None;
    let mut force = false;
    for arg in args {
        if arg == "--force" {
            force = true;
        } else if !arg.starts_with("--") && source.is_none() {
            source = Some(arg.as_str());
        } else {
            eprintln!("Usage: keystone-idp restore <backup-dir> [--force]");
            return ExitCode::from(2);
        }
    }
    let Some(src_dir) = source else {
        eprintln!("Usage: keystone-idp restore <backup-dir> [--force]");
        return ExitCode::from(2);
    };
    let data = data_dir();
    let users = users_file_path();
    match restore_data_dir(Path::new(src_dir), &data, &users, force) {
        Ok(manifest) => {
            println!(
                "Restore complete into {} (schema v{}, {} file(s), mode 0600).",
                data.display(),
                manifest.schema_version,
                manifest.files.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

/// Take an online-consistent backup of `data_dir` (and `users_path`) into
/// `dest_dir`. Safe to call while Keystone is running with SQLite in WAL mode.
pub fn backup_data_dir(
    data_dir: &Path,
    users_path: &Path,
    dest_dir: &Path,
) -> Result<BackupManifest, String> {
    if dest_dir.exists() {
        let mut entries =
            fs::read_dir(dest_dir).map_err(|e| format!("{}: {e}", dest_dir.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "backup destination is not empty: {}",
                dest_dir.display()
            ));
        }
    } else {
        fs::create_dir_all(dest_dir).map_err(|e| format!("{}: {e}", dest_dir.display()))?;
    }
    set_dir_mode_700(dest_dir)?;

    let mut files = Vec::new();
    let db_src = data_dir.join("keystone.db");
    let schema_version = if db_src.exists() {
        let db = StateDb::open(&db_src)?;
        let version = db.schema_version()?;
        let db_dest = dest_dir.join("keystone.db");
        db.backup_to(&db_dest)?;
        set_file_mode_600(&db_dest)?;
        files.push("keystone.db".to_string());
        version
    } else {
        SCHEMA_VERSION
    };

    for name in [
        "jwks.json",
        "cookie-keys.txt",
        "throttle-key.txt",
        "mfa-key.txt",
    ] {
        let src = data_dir.join(name);
        if src.exists() {
            let dst = dest_dir.join(name);
            copy_private_file(&src, &dst)?;
            files.push(name.to_string());
        }
    }

    if users_path.exists() {
        let dst = dest_dir.join("users.json");
        copy_private_file(users_path, &dst)?;
        files.push("users.json".to_string());
    }

    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        schema_version,
        created_at_ms: now_ms(),
        files,
    };
    let manifest_json =
        serde_json::to_string_pretty(&manifest).map_err(|e| format!("manifest encode: {e}"))?;
    write_private_bytes(
        &dest_dir.join("manifest.json"),
        format!("{manifest_json}\n").as_bytes(),
    )?;

    Ok(manifest)
}

/// Restore a backup created by [`backup_data_dir`] into `data_dir` and
/// `users_path`. Verifies manifest schema compatibility and SQLite integrity,
/// and preserves `0600` permissions on all restored files.
pub fn restore_data_dir(
    backup_dir: &Path,
    data_dir: &Path,
    users_path: &Path,
    force: bool,
) -> Result<BackupManifest, String> {
    let manifest_path = backup_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("could not read {}: {e}", manifest_path.display()))?;
    let manifest: BackupManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid {}: {e}", manifest_path.display()))?;
    if manifest.format_version != BACKUP_FORMAT_VERSION {
        return Err(format!(
            "unsupported backup format version {}",
            manifest.format_version
        ));
    }
    if manifest.schema_version > SCHEMA_VERSION {
        return Err(format!(
            "backup schema version {} is newer than this binary supports ({SCHEMA_VERSION})",
            manifest.schema_version
        ));
    }

    for name in &manifest.files {
        let src = backup_dir.join(name);
        if !src.exists() {
            return Err(format!("backup is missing listed file: {}", src.display()));
        }
    }

    fs::create_dir_all(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
    if let Some(parent) = users_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }

    if !force {
        for name in &manifest.files {
            let dst = target_path(data_dir, users_path, name);
            if dst.exists() {
                return Err(format!(
                    "destination already exists (re-run with --force to overwrite): {}",
                    dst.display()
                ));
            }
        }
    }

    // Remove any stale WAL/SHM sidecars before replacing keystone.db so SQLite
    // never replays an old WAL over the restored snapshot.
    if manifest.files.iter().any(|f| f == "keystone.db") {
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = data_dir.join("keystone.db").into_os_string();
            sidecar.push(suffix);
            let _ = fs::remove_file(PathBuf::from(sidecar));
        }
    }

    for name in &manifest.files {
        let src = backup_dir.join(name);
        let dst = target_path(data_dir, users_path, name);
        copy_private_file(&src, &dst)?;
    }

    // Verify restored SQLite DB opens cleanly, matches schema version, and passes integrity_check.
    let db_dst = data_dir.join("keystone.db");
    if db_dst.exists() {
        let db = StateDb::open(&db_dst)?;
        db.integrity_check()?;
    }

    Ok(manifest)
}

fn target_path(data_dir: &Path, users_path: &Path, name: &str) -> PathBuf {
    if name == "users.json" {
        users_path.to_path_buf()
    } else {
        data_dir.join(name)
    }
}

fn copy_private_file(src: &Path, dst: &Path) -> Result<(), String> {
    let bytes = fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let mut temp = dst.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    write_private_bytes(&temp, &bytes)?;
    fs::rename(&temp, dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    set_file_mode_600(dst)?;
    Ok(())
}

#[cfg(unix)]
fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    set_file_mode_600(path)
}

#[cfg(not(unix))]
fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(unix)]
fn set_file_mode_600(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_file_mode_600(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn set_dir_mode_700(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .permissions();
    perms.set_mode(0o700);
    fs::set_permissions(path, perms).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_dir_mode_700(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn schema_version_upgrade_and_rollback_via_backup() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let users = data.join("users.json");
        let backup_v1 = dir.path().join("backup-v1");

        // 1. Initialize v1 state + keys + users.
        crate::keys::load_key_material(&data).unwrap();
        write_private_bytes(&users, b"[]\n").unwrap();
        {
            let db = StateDb::open(&data.join("keystone.db")).unwrap();
            assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
            db.integrity_check().unwrap();
        }

        // 2. Take a v1 backup before upgrading.
        let manifest = backup_data_dir(&data, &users, &backup_v1).unwrap();
        assert_eq!(manifest.schema_version, SCHEMA_VERSION);
        assert_eq!(
            fs::metadata(&backup_v1).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for name in &manifest.files {
            let mode = fs::metadata(backup_v1.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} mode={mode:#o}");
        }

        // 3. Simulate an upgrade to a future schema version (incompatible with this binary).
        let future_version = SCHEMA_VERSION + 1;
        {
            let conn = Connection::open(data.join("keystone.db")).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE upgraded_future_feature (id TEXT PRIMARY KEY); PRAGMA user_version = {future_version};"
            ))
            .unwrap();
        }
        let err = StateDb::open(&data.join("keystone.db")).unwrap_err();
        assert!(
            err.contains(&format!("schema version {future_version} is newer")),
            "unexpected error: {err}"
        );

        // 4. Rollback by restoring the pre-upgrade v1 backup with --force.
        let restored = restore_data_dir(&backup_v1, &data, &users, true).unwrap();
        assert_eq!(restored.schema_version, SCHEMA_VERSION);
        let db = StateDb::open(&data.join("keystone.db")).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        db.integrity_check().unwrap();
    }
}
