//! In-memory `UserRepository` used as a test double for handler tests.
//!
//! It mirrors the Postgres semantics that the API relies on: case-insensitive
//! uniqueness among active users only, soft delete, and newest-first consents.

use std::{
    collections::HashMap,
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{RepoError, RepoResult, UserRepository};
use crate::domain::{Consent, ConsentInput, User, UserCredentials, Username};

/// A stored user row, including the fields hidden from the API.
#[derive(Debug, Clone)]
pub struct StoredUser {
    /// Public fields.
    pub user: User,
    /// Argon2 PHC string.
    pub password_hash: String,
    /// Soft-delete marker.
    pub deleted_at: Option<DateTime<Utc>>,
}

/// A stored consent row.
#[derive(Debug, Clone)]
struct StoredConsent {
    user_id: Uuid,
    consent: Consent,
}

#[derive(Debug, Default)]
struct State {
    users: HashMap<Uuid, StoredUser>,
    /// Append-only, so insertion order is chronological order.
    consents: Vec<StoredConsent>,
}

impl State {
    fn active(&self, id: Uuid) -> Option<&StoredUser> {
        self.users.get(&id).filter(|row| row.deleted_at.is_none())
    }

    fn active_mut(&mut self, id: Uuid) -> Option<&mut StoredUser> {
        self.users
            .get_mut(&id)
            .filter(|row| row.deleted_at.is_none())
    }

    /// Whether an active user other than `except` already has `username`.
    fn username_taken(&self, username: &str, except: Option<Uuid>) -> bool {
        self.users.values().any(|row| {
            row.deleted_at.is_none()
                && Some(row.user.id) != except
                && row.user.username.eq_ignore_ascii_case(username)
        })
    }

    /// Newest-first consents for one user.
    fn history(&self, user_id: Uuid) -> impl Iterator<Item = &Consent> {
        self.consents
            .iter()
            .rev()
            .filter(move |row| row.user_id == user_id)
            .map(|row| &row.consent)
    }

    fn push_consent(&mut self, user_id: Uuid, input: &ConsentInput) -> Consent {
        let consent = Consent {
            purpose: input.purpose,
            policy_version: input.policy_version.as_str().to_owned(),
            granted: input.granted,
            created_at: Utc::now(),
        };
        self.consents.push(StoredConsent {
            user_id,
            consent: consent.clone(),
        });
        consent
    }
}

/// Thread-safe in-memory repository. A single `RwLock` around all state makes
/// every operation atomic, like a database transaction.
#[derive(Debug, Default)]
pub struct InMemoryRepo {
    state: RwLock<State>,
}

impl InMemoryRepo {
    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state
            .read()
            .expect("test repo lock poisoned by a panicking test")
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state
            .write()
            .expect("test repo lock poisoned by a panicking test")
    }

    /// Raw row lookup that includes soft-deleted users, for test assertions.
    pub fn stored_user(&self, id: Uuid) -> Option<StoredUser> {
        self.read().users.get(&id).cloned()
    }
}

impl UserRepository for InMemoryRepo {
    async fn create_user(
        &self,
        username: &Username,
        password_hash: &str,
        consents: &[ConsentInput],
    ) -> RepoResult<User> {
        let mut state = self.write();
        if state.username_taken(username.as_str(), None) {
            return Err(RepoError::UsernameTaken);
        }
        let now = Utc::now();
        let user = User {
            id: Uuid::now_v7(),
            username: username.as_str().to_owned(),
            created_at: now,
            updated_at: now,
        };
        state.users.insert(
            user.id,
            StoredUser {
                user: user.clone(),
                password_hash: password_hash.to_owned(),
                deleted_at: None,
            },
        );
        for consent in consents {
            state.push_consent(user.id, consent);
        }
        Ok(user)
    }

    async fn list_users(&self, after: Option<Uuid>, limit: u32) -> RepoResult<Vec<User>> {
        let state = self.read();
        let mut users: Vec<User> = state
            .users
            .values()
            .filter(|row| {
                row.deleted_at.is_none() && after.is_none_or(|cursor| row.user.id > cursor)
            })
            .map(|row| row.user.clone())
            .collect();
        users.sort_unstable_by_key(|user| user.id);
        users.truncate(limit as usize);
        Ok(users)
    }

    async fn find_user(&self, id: Uuid) -> RepoResult<Option<User>> {
        Ok(self.read().active(id).map(|row| row.user.clone()))
    }

    async fn find_credentials(&self, username: &str) -> RepoResult<Option<UserCredentials>> {
        Ok(self
            .read()
            .users
            .values()
            .find(|row| {
                row.deleted_at.is_none() && row.user.username.eq_ignore_ascii_case(username)
            })
            .map(|row| UserCredentials {
                user: row.user.clone(),
                password_hash: row.password_hash.clone(),
            }))
    }

    async fn find_password_hash(&self, id: Uuid) -> RepoResult<Option<String>> {
        Ok(self.read().active(id).map(|row| row.password_hash.clone()))
    }

    async fn update_username(&self, id: Uuid, username: &Username) -> RepoResult<Option<User>> {
        let mut state = self.write();
        if state.active(id).is_none() {
            return Ok(None);
        }
        if state.username_taken(username.as_str(), Some(id)) {
            return Err(RepoError::UsernameTaken);
        }
        Ok(state.active_mut(id).map(|row| {
            row.user.username = username.as_str().to_owned();
            row.user.updated_at = Utc::now();
            row.user.clone()
        }))
    }

    async fn update_password_hash(&self, id: Uuid, password_hash: &str) -> RepoResult<bool> {
        Ok(self
            .write()
            .active_mut(id)
            .map(|row| {
                row.password_hash = password_hash.to_owned();
                row.user.updated_at = Utc::now();
            })
            .is_some())
    }

    async fn soft_delete(&self, id: Uuid) -> RepoResult<bool> {
        Ok(self
            .write()
            .active_mut(id)
            .map(|row| {
                let now = Utc::now();
                row.deleted_at = Some(now);
                row.user.updated_at = now;
            })
            .is_some())
    }

    async fn current_consents(&self, user_id: Uuid) -> RepoResult<Option<Vec<Consent>>> {
        let state = self.read();
        if state.active(user_id).is_none() {
            return Ok(None);
        }
        // Walking newest-first, keep the first consent seen for each purpose.
        let mut latest: Vec<Consent> = Vec::new();
        for consent in state.history(user_id) {
            if latest.iter().all(|seen| seen.purpose != consent.purpose) {
                latest.push(consent.clone());
            }
        }
        latest.sort_unstable_by_key(|consent| consent.purpose.as_str());
        Ok(Some(latest))
    }

    async fn consent_history(&self, user_id: Uuid) -> RepoResult<Option<Vec<Consent>>> {
        let state = self.read();
        Ok(state
            .active(user_id)
            .map(|_| state.history(user_id).cloned().collect()))
    }

    async fn add_consent(
        &self,
        user_id: Uuid,
        consent: &ConsentInput,
    ) -> RepoResult<Option<Consent>> {
        let mut state = self.write();
        if state.active(user_id).is_none() {
            return Ok(None);
        }
        Ok(Some(state.push_consent(user_id, consent)))
    }
}
