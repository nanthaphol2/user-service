//! Argon2id password hashing, run off the async reactor.
//!
//! Hashing is deliberately slow and CPU-bound, so every call goes through
//! `tokio::task::spawn_blocking` to avoid stalling other requests.

use std::sync::Arc;

use anyhow::{Context, anyhow};
use argon2::{
    Argon2, Params,
    password_hash::{self, PasswordHasher, PasswordVerifier},
};
use secrecy::{ExposeSecret, SecretString};

use crate::domain::Password;

/// Fixed input for the dummy hash. Its value is irrelevant; it only has to exist.
const DUMMY_PASSWORD: &[u8] = b"dummy-password-for-timing-equalisation";

/// Hashes and verifies passwords with a fixed set of Argon2 parameters.
///
/// Cheap to clone: `Params` is small and the dummy hash is behind an `Arc`
/// (a reference-counted pointer, so clones share one allocation).
#[derive(Debug, Clone)]
pub struct PasswordService {
    params: Params,
    /// Verified against when a login names an unknown user, so the response
    /// takes as long as a real check and does not reveal which usernames exist.
    dummy_hash: Arc<str>,
}

impl PasswordService {
    /// Create the service and pre-compute the dummy hash.
    ///
    /// This runs one hash synchronously, so call it at startup, not per request.
    ///
    /// # Arguments
    ///
    /// * `params` - Argon2 cost parameters. Use `Params::default()` in production.
    ///
    /// # Errors
    ///
    /// Returns an error if the parameters cannot produce a hash.
    pub fn new(params: Params) -> anyhow::Result<Self> {
        let dummy_hash = hash_blocking(&params, DUMMY_PASSWORD)?.into();
        Ok(Self { params, dummy_hash })
    }

    /// Hash a new password into an Argon2id PHC string with a random salt.
    ///
    /// # Errors
    ///
    /// Returns an error if hashing fails or the blocking task panics.
    pub async fn hash(&self, password: Password) -> anyhow::Result<String> {
        let params = self.params.clone();
        // `move` transfers ownership of `params` and `password` into the closure,
        // which runs on a separate thread pool reserved for blocking work.
        tokio::task::spawn_blocking(move || {
            hash_blocking(&params, password.into_secret().expose_secret().as_bytes())
        })
        .await
        .context("password hashing task failed")?
    }

    /// Check a password against a stored hash.
    ///
    /// When `stored_hash` is `None` (unknown user), the password is checked
    /// against the dummy hash and the result is always `false`. That keeps the
    /// timing the same as a real check.
    ///
    /// # Arguments
    ///
    /// * `password` - The candidate password.
    /// * `stored_hash` - The user's PHC string, or `None` if the user was not found.
    ///
    /// # Returns
    ///
    /// `true` only if a real hash was given and the password matches it.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored hash is malformed or the task panics.
    pub async fn verify(
        &self,
        password: SecretString,
        stored_hash: Option<String>,
    ) -> anyhow::Result<bool> {
        let dummy_hash = Arc::clone(&self.dummy_hash);
        tokio::task::spawn_blocking(move || {
            let (hash, is_real) = match stored_hash.as_deref() {
                Some(hash) => (hash, true),
                None => (&*dummy_hash, false),
            };
            Ok(verify_blocking(password.expose_secret().as_bytes(), hash)? && is_real)
        })
        .await
        .context("password verification task failed")?
    }
}

/// Hash `password` with `params` and a fresh random salt.
fn hash_blocking(params: &Params, password: &[u8]) -> anyhow::Result<String> {
    Argon2::from(params)
        .hash_password(password)
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow!("failed to hash password: {error}"))
}

/// Compare `password` with a PHC string. The cost parameters are read from the
/// hash itself, so hashes made with older parameters still verify.
fn verify_blocking(password: &[u8], hash: &str) -> anyhow::Result<bool> {
    match Argon2::default().verify_password(password, hash) {
        Ok(()) => Ok(true),
        Err(password_hash::Error::PasswordInvalid) => Ok(false),
        Err(error) => Err(anyhow!("failed to verify password: {error}")),
    }
}

/// Minimum-cost parameters so tests stay fast in debug builds. Never use in production.
#[cfg(test)]
pub fn test_params() -> Params {
    Params::new(
        Params::MIN_M_COST,
        Params::MIN_T_COST,
        Params::MIN_P_COST,
        None,
    )
    .expect("minimum Argon2 params are valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> PasswordService {
        PasswordService::new(test_params()).expect("service builds")
    }

    fn secret(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    #[tokio::test]
    async fn hash_then_verify_round_trip() {
        let service = service();
        let password = Password::try_from("correct horse".to_owned()).expect("valid");
        let hash = service.hash(password).await.expect("hashes");

        assert!(hash.starts_with("$argon2id$"));
        assert!(
            service
                .verify(secret("correct horse"), Some(hash.clone()))
                .await
                .expect("ok")
        );
        assert!(
            !service
                .verify(secret("wrong horse"), Some(hash))
                .await
                .expect("ok")
        );
    }

    #[tokio::test]
    async fn same_password_gets_different_salts() {
        let service = service();
        let first = service.hash(Password::try_from("password1".to_owned()).expect("valid"));
        let second = service.hash(Password::try_from("password1".to_owned()).expect("valid"));
        assert_ne!(first.await.expect("hashes"), second.await.expect("hashes"));
    }

    #[tokio::test]
    async fn missing_hash_never_verifies_even_with_dummy_password() {
        let service = service();
        let dummy = std::str::from_utf8(DUMMY_PASSWORD).expect("ascii");
        assert!(!service.verify(secret(dummy), None).await.expect("ok"));
    }

    #[tokio::test]
    async fn malformed_hash_is_an_error() {
        assert!(
            service()
                .verify(secret("anything"), Some("not-a-hash".to_owned()))
                .await
                .is_err()
        );
    }
}
