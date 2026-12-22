use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use keystone_idp::keys::{data_dir, load_key_material};
use keystone_idp::oidc::{ClientConfig, OidcRuntime, StateDb};
use keystone_idp::users::{load_users, users_file_path};
use keystone_idp::{app, Config};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    // `keystone-idp healthcheck`: container HEALTHCHECK without curl or a shell.
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck();
    }
    // `keystone-idp user …`: manage users.json; needs none of the server's secrets.
    if std::env::args().nth(1).as_deref() == Some("user") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return keystone_idp::user_cli::run(&args);
    }
    // `keystone-idp key …`: local-only signing-key management (#3).
    if std::env::args().nth(1).as_deref() == Some("key") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return keystone_idp::key_cli::run(&args);
    }
    // `keystone-idp backup|restore …`: online-consistent DATA_DIR backup/restore (#4).
    if std::env::args().nth(1).as_deref() == Some("backup") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return keystone_idp::backup_cli::run_backup(&args);
    }
    if std::env::args().nth(1).as_deref() == Some("restore") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return keystone_idp::backup_cli::run_restore(&args);
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("keystone-idp boot refused: {err}");
            return ExitCode::from(1);
        }
    };

    let keys = match load_key_material(&data_dir()) {
        Ok(keys) => keys,
        Err(err) => {
            eprintln!("keystone-idp key load failed: {err}");
            return ExitCode::from(1);
        }
    };
    tracing::info!(
        kid = keys.jwks.signing_kid().unwrap_or("unknown"),
        jwks_path = %keys.jwks_path.display(),
        "signing JWKS ready (key material kept off HTTP Config Debug)"
    );

    let demo_password = std::env::var("KEYSTONE_DEMO_PASSWORD").unwrap_or_default();
    let users_path = users_file_path();
    let users = match load_users(&users_path, &demo_password) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("keystone-idp boot refused: users: {err}");
            return ExitCode::from(1);
        }
    };
    drop(demo_password);
    tracing::info!(
        path = %users.source_path.display(),
        "local users loaded (hashes only; off HTTP Config Debug)"
    );

    // Sessions, codes and tokens live beside the keys, so a restart does not
    // sign everyone out.
    let state_path = data_dir().join("keystone.db");
    let store = match StateDb::open(&state_path) {
        Ok(db) => db,
        Err(err) => {
            eprintln!("keystone-idp state store failed: {err}");
            return ExitCode::from(1);
        }
    };
    tracing::info!(path = %state_path.display(), "provider state store ready");

    let client = ClientConfig::from_env();
    let runtime = match OidcRuntime::new(config, keys, users, client, store) {
        Ok(rt) => Arc::new(rt),
        Err(err) => {
            eprintln!("keystone-idp oidc init failed: {err}");
            return ExitCode::from(1);
        }
    };

    // #105: prune expired rows at startup, so pending sign-ins left by a
    // previous run (up to an hour old before this change) are gone before
    // the first request.
    let removed = runtime.prune_expired();
    tracing::debug!(removed, "pruned expired provider state at startup");

    if let Some(code) = runtime.setup_code() {
        // Plain stderr as well as the log, so `docker compose logs idp` shows
        // it regardless of RUST_LOG.
        tracing::warn!("no users yet: first-run setup is open");
        let issuer = runtime.config.issuer.trim_end_matches('/');
        eprintln!();
        eprintln!("  Keystone has no users yet.");
        eprintln!("  Open {issuer}/setup from this machine and enter setup code: {code}");
        eprintln!("  (The code changes on every restart until the first admin exists.)");
        eprintln!();
    }

    if let Err(err) = run(runtime) {
        eprintln!("keystone-idp error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[tokio::main]
async fn run(state: Arc<OidcRuntime>) -> Result<(), Box<dyn std::error::Error>> {
    let addr = SocketAddr::from(([0, 0, 0, 0], state.config.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;

    tracing::info!(
        issuer = %state.config.issuer,
        port = state.config.port,
        dev = state.config.dev,
        "keystone-idp listening"
    );

    // Expired rows are already misses on read; this keeps the file small.
    let pruner = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(10 * 60));
        loop {
            tick.tick().await;
            let removed = pruner.prune_expired();
            tracing::debug!(removed, "pruned expired provider state");
        }
    });

    // Peer address feeds the login throttle's per-IP key.
    let service = app(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Ctrl-C, or SIGTERM from `docker stop` / an orchestrator.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// GET /healthz on this container's own port; exit 0 only on HTTP 200.
fn healthcheck() -> ExitCode {
    use std::io::{Read, Write};
    use std::time::Duration;

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let probe = || -> std::io::Result<bool> {
        let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(b"GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")?;
        let mut head = [0u8; 12];
        stream.read_exact(&mut head)?;
        Ok(head.starts_with(b"HTTP/1.") && &head[9..12] == b"200")
    };
    match probe() {
        Ok(true) => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}
