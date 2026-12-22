//! `keystone-idp key …`: local-only signing-key management (#3).
//!
//! ```text
//! keystone-idp key list
//! keystone-idp key rotate [--overlap-secs <seconds>]
//! keystone-idp key prune
//! ```

use std::path::Path;
use std::process::ExitCode;

use crate::audit;
use crate::keys::{
    data_dir, load_or_create_signing_jwks, now_unix_secs, prune_signing_jwks, rotate_signing_jwks,
    DEFAULT_OVERLAP_SECS, RETIRE_AT_FIELD,
};

pub fn run(args: &[String]) -> ExitCode {
    let jwks_path = data_dir().join("jwks.json");
    match dispatch(args, &jwks_path, now_unix_secs()) {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(CliError::Usage) => {
            eprintln!("Usage: keystone-idp key <list|rotate|prune> [--overlap-secs <seconds>]");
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

fn dispatch(args: &[String], jwks_path: &Path, now_secs: u64) -> Result<String, CliError> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let jwks = load_or_create_signing_jwks(jwks_path)
                .map_err(|e| CliError::Failed(e.to_string()))?;
            let lines: Vec<String> = jwks
                .keys
                .iter()
                .enumerate()
                .map(|(idx, k)| {
                    let kid = k.get("kid").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let alg = k.get("alg").and_then(|v| v.as_str()).unwrap_or("RS256");
                    let status = if idx == 0 {
                        "active".to_string()
                    } else if let Some(ts) = k.get(RETIRE_AT_FIELD).and_then(|v| v.as_u64()) {
                        if ts > now_secs {
                            format!("overlap (retires in {}s)", ts - now_secs)
                        } else {
                            "retired (pending prune)".to_string()
                        }
                    } else {
                        "overlap".to_string()
                    };
                    format!("{kid:<16} {alg:<8} {status}")
                })
                .collect();
            Ok(lines.join("\n"))
        }
        Some("rotate") => {
            let overlap_secs = parse_overlap_secs(&args[1..])?;
            let (_, outcome) = rotate_signing_jwks(jwks_path, overlap_secs, now_secs)
                .map_err(|e| CliError::Failed(e.to_string()))?;
            audit::emit_cli(
                audit::AuditEvent::new(
                    audit::AuditEventKind::KeyRotated,
                    audit::AuditOutcome::Success,
                )
                .old_kid(outcome.old_kid.as_deref().unwrap_or(""))
                .new_kid(&outcome.new_kid)
                .overlap_secs(outcome.overlap_secs)
                .source("cli"),
            );
            Ok(format!(
                "Rotated signing key: {} -> {} (overlap {}s; active JWKS kids: {})",
                outcome.old_kid.as_deref().unwrap_or("none"),
                outcome.new_kid,
                outcome.overlap_secs,
                outcome.active_kids.join(", ")
            ))
        }
        Some("prune") => {
            let (_, removed) = prune_signing_jwks(jwks_path, now_secs)
                .map_err(|e| CliError::Failed(e.to_string()))?;
            if removed.is_empty() {
                Ok("No retired keys to prune.".into())
            } else {
                Ok(format!("Pruned retired key(s): {}", removed.join(", ")))
            }
        }
        _ => Err(CliError::Usage),
    }
}

fn parse_overlap_secs(args: &[String]) -> Result<u64, CliError> {
    if args.is_empty() {
        return Ok(std::env::var("KEYSTONE_KEY_OVERLAP_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_OVERLAP_SECS));
    }
    if args.len() == 2 && args[0] == "--overlap-secs" {
        return args[1].parse::<u64>().map_err(|_| {
            CliError::Failed(format!(
                "--overlap-secs must be a whole number of seconds, got `{}`",
                args[1]
            ))
        });
    }
    Err(CliError::Usage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::TestCapture;

    #[test]
    fn cli_list_rotate_and_prune() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jwks.json");
        let t0 = 1_700_000_000;

        let list1 = dispatch(&["list".into()], &path, t0).unwrap();
        assert!(list1.contains("keystone-v1"));
        assert!(list1.contains("active"));

        let cap = TestCapture::start();
        let rot = dispatch(
            &["rotate".into(), "--overlap-secs".into(), "600".into()],
            &path,
            t0,
        )
        .unwrap();
        assert!(rot.contains("keystone-v1 -> keystone-v2"));
        assert!(!rot.contains("\"d\""));
        let events = cap.take_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "key.rotated");
        assert_eq!(events[0]["old_kid"], "keystone-v1");
        assert_eq!(events[0]["new_kid"], "keystone-v2");
        assert_eq!(events[0]["overlap_secs"], 600);

        let list2 = dispatch(&["list".into()], &path, t0 + 100).unwrap();
        assert!(list2.contains("keystone-v2"));
        assert!(list2.contains("overlap (retires in 500s)"));

        let prune_early = dispatch(&["prune".into()], &path, t0 + 100).unwrap();
        assert!(prune_early.contains("No retired keys"));

        let prune_done = dispatch(&["prune".into()], &path, t0 + 600).unwrap();
        assert!(prune_done.contains("keystone-v1"));
    }
}
