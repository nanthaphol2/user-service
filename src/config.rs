//! Runtime configuration read from environment variables (and `.env` in development).

use std::net::{Ipv4Addr, SocketAddr};

use anyhow::Context;
use secrecy::SecretString;

/// Port used when `PORT` is not set.
const DEFAULT_PORT: u16 = 8080;

/// Service configuration.
#[derive(Debug)]
pub struct Config {
    /// Postgres connection string. Wrapped in `SecretString` because it contains
    /// the database password, so `Debug` output is redacted.
    pub database_url: SecretString,
    /// Socket address the HTTP server listens on: all interfaces, on `PORT`.
    pub bind_addr: SocketAddr,
}

impl Config {
    /// Read the configuration from the environment.
    ///
    /// `PORT` holds only a port number (e.g. `8080`). The server always listens
    /// on all interfaces (`0.0.0.0`).
    ///
    /// # Errors
    ///
    /// Returns an error if `DATABASE_URL` is missing or `PORT` is not a valid port.
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = std::env::var("DATABASE_URL")
            .context("DATABASE_URL must be set")?
            .into();
        let port = parse_port(std::env::var("PORT").ok().as_deref())?;
        Ok(Self {
            database_url,
            bind_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        })
    }
}

/// Parse the `PORT` value, falling back to `DEFAULT_PORT` when unset.
///
/// # Errors
///
/// Returns an error if the value is not a number in 0-65535 (so `127.0.0.1:8080`
/// is rejected: only the port belongs here).
fn parse_port(value: Option<&str>) -> anyhow::Result<u16> {
    value.map_or(Ok(DEFAULT_PORT), |raw| {
        raw.trim()
            .parse()
            .with_context(|| format!("PORT must be a port number such as 8080, got {raw:?}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_port_uses_default_when_unset() {
        assert_eq!(parse_port(None).expect("default"), DEFAULT_PORT);
    }

    #[test]
    fn parse_port_accepts_plain_port() {
        assert_eq!(parse_port(Some("18080")).expect("valid"), 18080);
    }

    #[test]
    fn parse_port_rejects_host_and_invalid_values() {
        for raw in ["127.0.0.1:8080", "0.0.0.0:8080", "abc", "70000", ""] {
            assert!(parse_port(Some(raw)).is_err(), "{raw}");
        }
    }
}
