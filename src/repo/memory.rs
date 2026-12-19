//! In-memory `UserRepository` used as a test double for handler tests.
//!
//! It mirrors the Postgres semantics that the API relies on: case-insensitive
//! uniqueness among active users of the same tenant only, soft delete, newest-first consents, and
//! the consent catalog's unique `(purpose, policy_version)` and foreign key,
//! and the role catalog seeded by `migrations/0002_roles.sql`.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{RepoError, RepoResult, UserRepository, role_target_outcome};
use crate::domain::{
    Consent, ConsentDefinition, ConsentId, ConsentInput, ConsentPurpose, DEFAULT_ROLE, NewConsent,
    RoleName, TenantId, User, UserCredentials, Username,
};

/// Role catalog, matching the seed rows in `migrations/0002_roles.sql`.
const ROLE_CATALOG: [&str; 3] = ["buyer", "seller", "admin"];

/// Apply `role_target_outcome` to a looked-up user (shared or mutable borrow).
///
/// # Errors
///
/// Returns `RepoError::UnknownRole` if the user exists but the role is not in the catalog.
fn role_target<T>(user: Option<T>, role: &RoleName) -> RepoResult<Option<T>> {
    let role_exists = ROLE_CATALOG.contains(&role.as_ref());
    Ok(role_target_outcome(user.is_some(), role_exists)?.and(user))
}

/// A stored user row, including the fields hidden from the API.
#[derive(Debug, Clone)]
pub struct StoredUser {
    /// Public fields.
    pub user: User,
    /// Argon2 PHC string.
    pub password_hash: String,
    /// Soft-delete marker.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Held roles. A `BTreeSet` keeps them sorted and unique, like the
    /// `(user_id, role_id)` primary key plus `ORDER BY name` in Postgres.
    pub roles: BTreeSet<RoleName>,
}

/// A stored `user_consents` row.
#[derive(Debug, Clone)]
struct StoredConsent {
    user_id: Uuid,
    input: ConsentInput,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct State {
    users: HashMap<Uuid, StoredUser>,
    /// Consent catalog. A definition's id is its index + 1, like a Postgres identity.
    definitions: Vec<ConsentDefinition>,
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

    /// Whether an active user of `tenant_id`, other than `except`, already has `username`.
    fn username_taken(&self, tenant_id: TenantId, username: &str, except: Option<Uuid>) -> bool {
        self.users.values().any(|row| {
            row.deleted_at.is_none()
                && row.user.tenant_id == tenant_id
                && Some(row.user.id) != except
                && row.user.username.eq_ignore_ascii_case(username)
        })
    }

    fn definition(&self, id: ConsentId) -> Option<&ConsentDefinition> {
        let index = usize::try_from(id.0).ok()?.checked_sub(1)?;
        self.definitions.get(index)
    }

    /// Join a stored row with its definition, like `consent_columns!` in Postgres.
    fn joined(&self, row: &StoredConsent) -> Consent {
        let definition = self
            .definition(row.input.consent_id)
            .expect("stored consents only reference existing definitions");
        Consent {
            consent_id: definition.id,
            purpose: definition.purpose,
            policy_version: definition.policy_version.clone(),
            consent_txt: definition.consent_txt.clone(),
            granted: row.input.granted,
            created_at: row.created_at,
        }
    }

    /// Newest-first consents for one user.
    fn history(&self, user_id: Uuid) -> impl Iterator<Item = Consent> {
        self.consents
            .iter()
            .rev()
            .filter(move |row| row.user_id == user_id)
            .map(|row| self.joined(row))
    }

    /// Fail like the Postgres foreign key if any consent id is unknown.
    fn check_definitions(&self, inputs: &[ConsentInput]) -> RepoResult<()> {
        if inputs
            .iter()
            .all(|input| self.definition(input.consent_id).is_some())
        {
            Ok(())
        } else {
            Err(RepoError::UnknownConsent)
        }
    }

    /// Append a row whose consent id has already been checked.
    fn push_consent(&mut self, user_id: Uuid, input: ConsentInput) -> Consent {
        let row = StoredConsent {
            user_id,
            input,
            created_at: Utc::now(),
        };
        let consent = self.joined(&row);
        self.consents.push(row);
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

    /// Insert a consent definition synchronously, so tests can seed the catalog
    /// without an async runtime.
    ///
    /// # Errors
    ///
    /// Returns `RepoError::ConsentExists` if the purpose and policy version are taken.
    pub fn insert_consent(&self, consent: &NewConsent) -> RepoResult<ConsentDefinition> {
        let mut state = self.write();
        let policy_version = consent.policy_version.as_str();
        if state
            .definitions
            .iter()
            .any(|row| row.purpose == consent.purpose && row.policy_version == policy_version)
        {
            return Err(RepoError::ConsentExists);
        }
        let id = i64::try_from(state.definitions.len() + 1).expect("test catalog fits in i64");
        let now = Utc::now();
        let definition = ConsentDefinition {
            id: ConsentId(id),
            purpose: consent.purpose,
            policy_version: policy_version.to_owned(),
            consent_txt: consent.consent_txt.as_str().to_owned(),
            created_at: now,
            updated_at: now,
        };
        state.definitions.push(definition.clone());
        Ok(definition)
    }

    /// Raw row lookup that includes soft-deleted users, for test assertions.
    pub fn stored_user(&self, id: Uuid) -> Option<StoredUser> {
        self.read().users.get(&id).cloned()
    }
}

impl UserRepository for InMemoryRepo {
    async fn create_consent(&self, consent: &NewConsent) -> RepoResult<ConsentDefinition> {
        self.insert_consent(consent)
    }

    async fn list_consents(&self) -> RepoResult<Vec<ConsentDefinition>> {
        let mut definitions = self.read().definitions.clone();
        // Same order as Postgres: purpose text ascending, then newest (highest id) first.
        definitions.sort_unstable_by(|left, right| {
            (left.purpose.as_str(), right.id.0).cmp(&(right.purpose.as_str(), left.id.0))
        });
        Ok(definitions)
    }

    async fn consent_purposes(
        &self,
        ids: &[ConsentId],
    ) -> RepoResult<HashMap<ConsentId, ConsentPurpose>> {
        let state = self.read();
        Ok(ids
            .iter()
            .filter_map(|&id| state.definition(id).map(|row| (id, row.purpose)))
            .collect())
    }

    async fn create_user(
        &self,
        tenant_id: TenantId,
        username: &Username,
        password_hash: &str,
        consents: &[ConsentInput],
    ) -> RepoResult<User> {
        let mut state = self.write();
        if state.username_taken(tenant_id, username.as_str(), None) {
            return Err(RepoError::UsernameTaken);
        }
        state.check_definitions(consents)?;
        let now = Utc::now();
        let user = User {
            id: Uuid::now_v7(),
            tenant_id,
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
                roles: BTreeSet::from([RoleName::from(DEFAULT_ROLE)]),
            },
        );
        for &consent in consents {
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

    async fn find_credentials(
        &self,
        tenant_id: TenantId,
        username: &str,
    ) -> RepoResult<Option<UserCredentials>> {
        Ok(self
            .read()
            .users
            .values()
            .find(|row| {
                row.deleted_at.is_none()
                    && row.user.tenant_id == tenant_id
                    && row.user.username.eq_ignore_ascii_case(username)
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
        // `let ... else` binds on a match and must leave the function otherwise.
        let Some(tenant_id) = state.active(id).map(|row| row.user.tenant_id) else {
            return Ok(None);
        };
        // Uniqueness is per tenant, so only the user's own tenant can conflict.
        if state.username_taken(tenant_id, username.as_str(), Some(id)) {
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
                latest.push(consent);
            }
        }
        latest.sort_unstable_by_key(|consent| consent.purpose.as_str());
        Ok(Some(latest))
    }

    async fn consent_history(&self, user_id: Uuid) -> RepoResult<Option<Vec<Consent>>> {
        let state = self.read();
        Ok(state
            .active(user_id)
            .map(|_| state.history(user_id).collect()))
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
        state.check_definitions(std::slice::from_ref(consent))?;
        Ok(Some(state.push_consent(user_id, *consent)))
    }

    async fn user_roles(&self, id: Uuid) -> RepoResult<Option<Vec<RoleName>>> {
        Ok(self
            .read()
            .active(id)
            .map(|row| row.roles.iter().cloned().collect()))
    }

    async fn assign_role(&self, id: Uuid, role: &RoleName) -> RepoResult<Option<()>> {
        Ok(role_target(self.write().active_mut(id), role)?.map(|row| {
            row.roles.insert(role.clone());
        }))
    }

    async fn revoke_role(&self, id: Uuid, role: &RoleName) -> RepoResult<Option<()>> {
        Ok(role_target(self.write().active_mut(id), role)?.map(|row| {
            row.roles.remove(role);
        }))
    }

    async fn has_role(&self, id: Uuid, role: &RoleName) -> RepoResult<Option<bool>> {
        Ok(role_target(self.read().active(id), role)?.map(|row| row.roles.contains(role)))
    }
}
