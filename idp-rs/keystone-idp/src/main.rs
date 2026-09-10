use std::net::SocketAddr;
use std::process::ExitCode;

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

    if let Err(err) = run(config) {
        eprintln!("keystone-idp error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[tokio::main]
async fn run(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    // Bind only after boot gates pass — no listening socket on bad secrets.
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
