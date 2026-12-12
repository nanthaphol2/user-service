//! Storage abstraction for users and consents.
//!
//! Handlers depend on the `UserRepository` trait rather than on Postgres
//! directly, so tests can swap in the in-memory implementation.

use std::{collections::HashMap, future::Future};

use uuid::Uuid;

use crate::domain::{
    Consent, ConsentDefinition, ConsentId, ConsentInput, ConsentPurpose, NewConsent, User,
    UserCredentials, Username,
};

#[cfg(test)]
pub mod memory;
pub mod postgres;

/// Failures a repository can report.
#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    /// An active user already has this username (case-insensitive).
    #[error("username already taken")]
    UsernameTaken,
    /// A consent definition with this purpose and policy version already exists.
    #[error("consent already exists")]
    ConsentExists,
    /// A referenced `consent_id` does not exist.
    #[error("unknown consent_id")]
    UnknownConsent,
    /// Any other storage failure.
    #[error(transparent)]
    Backend(#[from] anyhow::Error),
}

/// Shorthand for repository results.
pub type RepoResult<T> = Result<T, RepoError>;

/// Persistence operations for users and their PDPA consents.
///
/// Every method ignores soft-deleted users: to callers they do not exist.
///
/// Methods return `impl Future<...> + Send` instead of being written as
/// `async fn`. That form lets the trait require the futures to be `Send`, which
/// axum needs to run handlers across threads. Implementations can still be
/// written with `async fn`.
pub trait UserRepository: Send + Sync + 'static {
    /// Insert a consent definition.
    ///
    /// # Errors
    ///
    /// Returns `RepoError::ConsentExists` if the purpose and policy version are taken.
    fn create_consent(
        &self,
        consent: &NewConsent,
    ) -> impl Future<Output = RepoResult<ConsentDefinition>> + Send;

    /// Every consent definition, ordered by purpose and then newest first.
    fn list_consents(&self) -> impl Future<Output = RepoResult<Vec<ConsentDefinition>>> + Send;

    /// Purposes of the given consent definitions. Unknown ids are absent from the map.
    fn consent_purposes(
        &self,
        ids: &[ConsentId],
    ) -> impl Future<Output = RepoResult<HashMap<ConsentId, ConsentPurpose>>> + Send;

    /// Insert a user and their initial consents atomically.
    ///
    /// # Errors
    ///
    /// Returns `RepoError::UsernameTaken` if an active user has the username.
    /// Returns `RepoError::UnknownConsent` if a `consent_id` does not exist.
    fn create_user(
        &self,
        username: &Username,
        password_hash: &str,
        consents: &[ConsentInput],
    ) -> impl Future<Output = RepoResult<User>> + Send;

    /// List active users ordered by id, starting after `after` (keyset pagination).
    ///
    /// # Arguments
    ///
    /// * `after` - Return only users with an id greater than this.
    /// * `limit` - Maximum number of users to return.
    fn list_users(
        &self,
        after: Option<Uuid>,
        limit: u32,
    ) -> impl Future<Output = RepoResult<Vec<User>>> + Send;

    /// Find an active user by id.
    fn find_user(&self, id: Uuid) -> impl Future<Output = RepoResult<Option<User>>> + Send;

    /// Find an active user and their password hash by username (case-insensitive).
    fn find_credentials(
        &self,
        username: &str,
    ) -> impl Future<Output = RepoResult<Option<UserCredentials>>> + Send;

    /// Find the password hash of an active user by id.
    fn find_password_hash(
        &self,
        id: Uuid,
    ) -> impl Future<Output = RepoResult<Option<String>>> + Send;

    /// Change an active user's username and refresh `updated_at`.
    ///
    /// Returns `Ok(None)` if the user does not exist.
    ///
    /// # Errors
    ///
    /// Returns `RepoError::UsernameTaken` if another active user has the username.
    fn update_username(
        &self,
        id: Uuid,
        username: &Username,
    ) -> impl Future<Output = RepoResult<Option<User>>> + Send;

    /// Replace an active user's password hash. Returns `false` if the user does not exist.
    fn update_password_hash(
        &self,
        id: Uuid,
        password_hash: &str,
    ) -> impl Future<Output = RepoResult<bool>> + Send;

    /// Soft-delete an active user. Returns `false` if the user does not exist.
    fn soft_delete(&self, id: Uuid) -> impl Future<Output = RepoResult<bool>> + Send;

    /// Latest consent for each purpose. Returns `None` if the user does not exist.
    fn current_consents(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = RepoResult<Option<Vec<Consent>>>> + Send;

    /// Every consent action, newest first. Returns `None` if the user does not exist.
    fn consent_history(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = RepoResult<Option<Vec<Consent>>>> + Send;

    /// Append a consent action. Returns `None` if the user does not exist.
    ///
    /// # Errors
    ///
    /// Returns `RepoError::UnknownConsent` if the `consent_id` does not exist.
    fn add_consent(
        &self,
        user_id: Uuid,
        consent: &ConsentInput,
    ) -> impl Future<Output = RepoResult<Option<Consent>>> + Send;
}
