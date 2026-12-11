//! User service: manages users, passwords, and PDPA consents over HTTP.

mod config;
mod domain;
mod error;
mod password;
mod repo;
mod routes;

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use axum::http::StatusCode;
use secrecy::ExposeSecret;
use sqlx::postgres::PgPoolOptions;
use tower_http::{compression::CompressionLayer, timeout::TimeoutLayer, trace::TraceLayer};
use tracing_subscriber::EnvFilter;

use crate::{
    config::Config, password::PasswordService, repo::postgres::PgUserRepository, routes::AppState,
};

/// Maximum time a request may take before the server answers 408.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum number of pooled Postgres connections.
const MAX_DB_CONNECTIONS: u32 = 10;

/// `#[tokio::main]` wraps `main` in a multi-threaded async runtime, much like
/// `asyncio.run(main())` in Python.
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // A missing .env is fine: production sets real environment variables.
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;
    let pool = PgPoolOptions::new()
        .max_connections(MAX_DB_CONNECTIONS)
        .connect(config.database_url.expose_secret())
        .await
        .context("failed to connect to Postgres")?;
    // `migrate!` embeds ./migrations into the binary at compile time.
    sqlx::migrate!()
        .run(&pool)
        .await
        .context("failed to run database migrations")?;

    let passwords = PasswordService::new(argon2::Params::default())?;
    let state = AppState::new(Arc::new(PgUserRepository::new(pool)), passwords);
    let app = routes::router(state).layer((
        TraceLayer::new_for_http(),
        TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT),
        CompressionLayer::new(),
    ));

    let listener = tokio::net::TcpListener::bind(config.bind_addr)
        .await
        .with_context(|| format!("failed to bind {}", config.bind_addr))?;
    tracing::info!(addr = %config.bind_addr, "user-service listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")
}

/// Resolve on Ctrl+C (SIGINT) or SIGTERM so in-flight requests can finish before exit.
///
/// SIGTERM is what `docker stop` and Kubernetes send. Without handling it, the
/// process (PID 1 in a container) ignores it and is SIGKILLed after the grace period.
/// If a handler cannot be installed, that branch waits forever instead of
/// triggering a shutdown.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    let terminate = async {
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    // `select!` is like `asyncio.wait(..., return_when=FIRST_COMPLETED)`.
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received, draining connections");
}
