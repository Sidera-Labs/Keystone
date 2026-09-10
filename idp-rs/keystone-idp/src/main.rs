use std::net::SocketAddr;
use std::process::ExitCode;

use keystone_idp::keys::{data_dir, load_key_material};
use keystone_idp::{app, Config};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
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
        "signing JWKS ready (key material kept off HTTP state)"
    );

    if let Err(err) = run(config, keys) {
        eprintln!("keystone-idp error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[tokio::main]
async fn run(
    config: Config,
    // Held for process lifetime; not passed into axum State.
    _keys: keystone_idp::keys::KeyMaterial,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;

    tracing::info!(
        issuer = %config.issuer,
        port = config.port,
        dev = config.dev,
        "keystone-idp (rust) listening; JS idp/ remains compose default"
    );

    axum::serve(listener, app(config))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
