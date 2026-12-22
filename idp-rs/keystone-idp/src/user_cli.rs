//! `keystone-idp user …`: manage the users file (port of JS
//! `idp/bin/keystone-user.js` + `user-store.js`).
//!
//! ```text
//! keystone-idp user list
//! keystone-idp user add <username> [--email x] [--name "X Y"] [--email-verified]
//! keystone-idp user passwd <username>
//! keystone-idp user remove <username>
//! ```
//!
//! Passwords come from `KEYSTONE_NEW_PASSWORD` or a prompt with echo off,
//! never from argv (shell history, process list). Users stay a JSON file: it
//! is configuration, reviewable in a diff. Records are edited as JSON values
//! so unknown fields and field order survive.

use std::path::Path;
use std::process::ExitCode;

use serde_json::{json, Value};

use crate::audit::{self, AuditEvent, AuditEventKind, AuditOutcome};
use crate::security::is_denied_password;
use crate::users::users_file_path;

const BCRYPT_COST: u32 = 10;
const MIN_PASSWORD_CHARS: usize = 12;

type Users = Vec<Value>;

pub fn run(args: &[String]) -> ExitCode {
    let path = users_file_path();
    match dispatch(args, &path) {
        Ok(Some(message)) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(CliError::Usage) => {
            eprintln!("Usage: keystone-idp user <list|add|passwd|remove> [username] [flags]");
            ExitCode::from(2)
        }
        Err(CliError::Failed(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

#[derive(Debug, PartialEq)]
enum CliError {
    Usage,
    Failed(String),
}

impl From<String> for CliError {
    fn from(msg: String) -> Self {
        CliError::Failed(msg)
    }
}

fn dispatch(args: &[String], path: &Path) -> Result<Option<String>, CliError> {
    let command = args.first().map(String::as_str);
    let username = args.get(1).filter(|a| !a.starts_with("--")).cloned();
    let flags = Flags::parse(args.get(1..).unwrap_or(&[]));
    let need_name = || username.clone().ok_or(CliError::Usage);

    match command {
        Some("list") => {
            let users = read_users_file(path)?;
            if users.is_empty() {
                return Ok(Some("(no users)".into()));
            }
            Ok(Some(list(&users)))
        }
        Some("add") => {
            let name = need_name()?;
            let users = read_users_file(path)?;
            let password = read_password(&format!("Password for {name}"))?;
            let users = add_user(users, &name, &password, &flags)?;
            write_users_file(path, &users)?;
            audit::emit_cli(
                AuditEvent::new(AuditEventKind::UserCreated, AuditOutcome::Success)
                    .actor(&name)
                    .source("cli"),
            );
            Ok(Some(format!("Added {name}.")))
        }
        Some("passwd") => {
            let name = need_name()?;
            let users = read_users_file(path)?;
            find(&users, &name).ok_or_else(|| format!("No user named {name}."))?;
            let password = read_password(&format!("New password for {name}"))?;
            let users = set_password(users, &name, &password)?;
            write_users_file(path, &users)?;
            audit::emit_cli(
                AuditEvent::new(AuditEventKind::UserPasswordChanged, AuditOutcome::Success)
                    .actor(&name)
                    .source("cli"),
            );
            Ok(Some(format!("Updated the password for {name}.")))
        }
        Some("remove") => {
            let name = need_name()?;
            let users = remove_user(read_users_file(path)?, &name)?;
            write_users_file(path, &users)?;
            audit::emit_cli(
                AuditEvent::new(AuditEventKind::UserRemoved, AuditOutcome::Success)
                    .actor(&name)
                    .source("cli"),
            );
            Ok(Some(format!("Removed {name}.")))
        }
        _ => Err(CliError::Usage),
    }
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Flags {
    pub(crate) email: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) email_verified: bool,
}

impl Flags {
    /// `--key value` or a bare `--key` (true), like the JS parser.
    fn parse(args: &[String]) -> Self {
        let mut flags = Flags::default();
        let mut i = 0;
        while i < args.len() {
            let Some(key) = args[i].strip_prefix("--") else {
                i += 1;
                continue;
            };
            let value = args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
            if value.is_some() {
                i += 1;
            }
            match key {
                "email" => flags.email = value,
                "name" => flags.name = value,
                "email-verified" => flags.email_verified = true,
                _ => {}
            }
            i += 1;
        }
        flags
    }
}

fn list(users: &Users) -> String {
    users
        .iter()
        .map(|u| {
            let own = if has_hash(u) {
                "own hash"
            } else {
                "KEYSTONE_DEMO_PASSWORD"
            };
            format!(
                "{:<20} {:<30} {own}",
                str_field(u, "username"),
                str_field(u, "email")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn read_password(label: &str) -> Result<String, String> {
    if let Ok(pw) = std::env::var("KEYSTONE_NEW_PASSWORD") {
        if !pw.is_empty() {
            return Ok(pw);
        }
    }
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Err("Set KEYSTONE_NEW_PASSWORD when stdin is not a terminal.".into());
    }
    rpassword::prompt_password(format!("{label}: ")).map_err(|e| e.to_string())
}

pub fn read_users_file(path: &Path) -> Result<Users, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    match serde_json::from_str::<Value>(&raw).map_err(|e| format!("{}: {e}", path.display()))? {
        Value::Array(users) => Ok(users),
        _ => Err(format!("{} must contain a JSON array", path.display())),
    }
}

/// Temp file + rename so a crash cannot truncate the list; 0600 like JS.
pub fn write_users_file(path: &Path, users: &Users) -> Result<(), String> {
    let mut body = serde_json::to_string_pretty(users).map_err(|e| e.to_string())?;
    body.push('\n');
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = std::path::PathBuf::from(temp);
    write_private(&temp, body.as_bytes()).map_err(|e| format!("{}: {e}", temp.display()))?;
    std::fs::rename(&temp, path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

fn str_field<'a>(user: &'a Value, key: &str) -> &'a str {
    user.get(key).and_then(Value::as_str).unwrap_or("")
}

fn has_hash(user: &Value) -> bool {
    !str_field(user, "password_hash").is_empty()
}

fn find<'a>(users: &'a Users, username: &str) -> Option<&'a Value> {
    users.iter().find(|u| str_field(u, "username") == username)
}

fn assert_usable_password(password: &str) -> Result<(), String> {
    // Placeholder first: "that is a placeholder" beats "too short".
    if is_denied_password(password) {
        return Err("That password is a shipped placeholder; the IdP refuses it at boot.".into());
    }
    if crate::security::password_too_long(password) {
        return Err(crate::security::PASSWORD_TOO_LONG.into());
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "Password must be at least {MIN_PASSWORD_CHARS} characters."
        ));
    }
    Ok(())
}

/// 1-64 of letters, digits, `.`, `_`, `-`; starts and ends with a letter or digit.
fn assert_usable_username(username: &str) -> Result<(), String> {
    let bytes = username.as_bytes();
    let ok = (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err(
            "Username must be 1-64 characters of letters, digits, dot, underscore or hyphen, \
and start and end with a letter or digit."
                .into(),
        )
    }
}

fn hash_password(password: &str) -> Result<String, String> {
    assert_usable_password(password)?;
    bcrypt::hash(password, BCRYPT_COST).map_err(|e| e.to_string())
}

/// `usr_` + lowercased username with every run of other characters as `_`.
fn user_id(username: &str) -> String {
    let mut id = String::from("usr_");
    let mut in_run = false;
    for c in username.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            id.push(c);
            in_run = false;
        } else if !in_run {
            id.push('_');
            in_run = true;
        }
    }
    id
}

pub(crate) fn add_user(
    mut users: Users,
    username: &str,
    password: &str,
    flags: &Flags,
) -> Result<Users, String> {
    assert_usable_username(username)?;
    if find(&users, username).is_some() {
        return Err(format!("User {username} already exists."));
    }
    let id = user_id(username);
    if users.iter().any(|u| str_field(u, "id") == id) {
        return Err(format!("A user with id {id} already exists."));
    }
    let hash = hash_password(password)?;
    users.push(json!({
        "id": id,
        "username": username,
        "email": flags.email.clone().unwrap_or_else(|| format!("{username}@keystone.local")),
        "name": flags.name.clone().unwrap_or_else(|| username.to_string()),
        "email_verified": flags.email_verified,
        "password_hash": hash,
    }));
    Ok(users)
}

fn set_password(mut users: Users, username: &str, password: &str) -> Result<Users, String> {
    let hash = hash_password(password)?;
    let user = users
        .iter_mut()
        .filter_map(Value::as_object_mut)
        .find(|u| u.get("username").and_then(Value::as_str) == Some(username))
        .ok_or_else(|| format!("No user named {username}."))?;
    user.insert("password_hash".into(), Value::String(hash));
    Ok(users)
}

fn remove_user(users: Users, username: &str) -> Result<Users, String> {
    if find(&users, username).is_none() {
        return Err(format!("No user named {username}."));
    }
    let remaining: Users = users
        .into_iter()
        .filter(|u| str_field(u, "username") != username)
        .collect();
    if remaining.is_empty() {
        return Err(
            "Refusing to remove the last user; the IdP will not boot with an empty list.".into(),
        );
    }
    Ok(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "a-long-enough-pass";

    fn base() -> Users {
        serde_json::from_str(
            r#"[{"id":"usr_alice","username":"alice","email":"m@x","name":"Alice","email_verified":true,"extra":1}]"#,
        )
        .unwrap()
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn add_hashes_and_fills_defaults() {
        let users = add_user(base(), "Ann.B", GOOD, &Flags::default()).unwrap();
        let ann = &users[1];
        assert_eq!(ann["id"], "usr_ann_b");
        assert_eq!(ann["email"], "Ann.B@keystone.local");
        assert_eq!(ann["name"], "Ann.B");
        assert_eq!(ann["email_verified"], false);
        assert!(bcrypt::verify(GOOD, ann["password_hash"].as_str().unwrap()).unwrap());
        assert_eq!(users[0]["extra"], 1, "other records untouched");
    }

    #[test]
    fn add_refuses_bad_names_duplicates_and_weak_passwords() {
        let f = Flags::default();
        for bad in ["", "-ann", "ann-", "a b", &"x".repeat(65)] {
            assert!(add_user(base(), bad, GOOD, &f).is_err(), "{bad:?}");
        }
        assert!(add_user(base(), "alice", GOOD, &f)
            .unwrap_err()
            .contains("already exists"));
        assert!(add_user(base(), "ann", "short-pass", &f)
            .unwrap_err()
            .contains("12"));
        assert!(add_user(base(), "ann", "changeme", &f)
            .unwrap_err()
            .contains("placeholder"));
        assert!(add_user(base(), "ann", "CHANGEME", &f)
            .unwrap_err()
            .contains("placeholder"));
    }

    #[test]
    fn add_and_passwd_refuse_passwords_over_72_bytes() {
        let f = Flags::default();
        let copy = crate::security::PASSWORD_TOO_LONG;
        let multibyte = "\u{e9}".repeat(40); // 40 chars, 80 bytes
        for long in ["a".repeat(73), multibyte] {
            assert_eq!(add_user(base(), "ann", &long, &f).unwrap_err(), copy);
            assert_eq!(set_password(base(), "alice", &long).unwrap_err(), copy);
        }
        // Exactly 72 bytes is fine for both.
        let ok = "a".repeat(72);
        assert!(add_user(base(), "ann", &ok, &f).is_ok());
        assert!(set_password(base(), "alice", &ok).is_ok());
    }

    #[test]
    fn passwd_and_remove() {
        let users = set_password(base(), "alice", GOOD).unwrap();
        assert!(bcrypt::verify(GOOD, users[0]["password_hash"].as_str().unwrap()).unwrap());
        assert!(set_password(base(), "nobody", GOOD)
            .unwrap_err()
            .contains("No user"));

        let two = add_user(base(), "ann", GOOD, &Flags::default()).unwrap();
        assert_eq!(remove_user(two, "ann").unwrap().len(), 1);
        assert!(remove_user(base(), "alice")
            .unwrap_err()
            .contains("last user"));
        assert!(remove_user(base(), "nobody")
            .unwrap_err()
            .contains("No user"));
    }

    #[test]
    fn flags_parse_like_js() {
        let f = Flags::parse(&args(&[
            "ann",
            "--email",
            "a@x",
            "--email-verified",
            "--name",
            "Ann B",
        ]));
        assert_eq!(
            f,
            Flags {
                email: Some("a@x".into()),
                name: Some("Ann B".into()),
                email_verified: true
            }
        );
    }

    #[test]
    fn file_round_trip_keeps_field_order_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.json");
        write_users_file(&path, &base()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        let (id, extra) = (
            text.find("\"id\"").unwrap(),
            text.find("\"extra\"").unwrap(),
        );
        assert!(id < extra, "field order preserved:\n{text}");
        assert_eq!(read_users_file(&path).unwrap(), base());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        std::fs::write(&path, r#"{"not":"an array"}"#).unwrap();
        assert!(read_users_file(&path).unwrap_err().contains("JSON array"));
    }

    #[test]
    fn usage_errors() {
        let path = Path::new("unused.json");
        assert_eq!(dispatch(&args(&[]), path), Err(CliError::Usage));
        assert_eq!(dispatch(&args(&["frobnicate"]), path), Err(CliError::Usage));
        assert_eq!(dispatch(&args(&["add"]), path), Err(CliError::Usage));
        assert_eq!(
            dispatch(&args(&["remove", "--email", "x"]), path),
            Err(CliError::Usage)
        );
    }

    #[test]
    fn list_shows_who_uses_the_demo_password() {
        let users = add_user(base(), "ann", GOOD, &Flags::default()).unwrap();
        let out = list(&users);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("alice ") && lines[0].ends_with("KEYSTONE_DEMO_PASSWORD"));
        assert!(lines[1].starts_with("ann ") && lines[1].ends_with("own hash"));
    }
}
