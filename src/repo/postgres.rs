//! Postgres implementation of `UserRepository` using runtime-checked sqlx queries.

use std::collections::HashMap;

use anyhow::Context;
use sqlx::PgPool;
use uuid::Uuid;

use super::{RepoError, RepoResult, UserRepository};
use crate::domain::{
    Consent, ConsentDefinition, ConsentId, ConsentInput, ConsentPurpose, NewConsent, User,
    UserCredentials, Username,
};

/// Unique index on active usernames (see `migrations/0001_init.sql`).
const USERNAME_UNIQUE: &str = "users_username_active_uq";
/// Unique constraint on consent `(purpose, policy_version)`.
const CONSENT_UNIQUE: &str = "consents_purpose_version_uq";
/// Foreign key from `user_consents.consent_id` (Postgres' default `<table>_<column>_fkey` name).
const CONSENT_FOREIGN_KEY: &str = "user_consents_consent_id_fkey";

/// Columns that make up a `User`. A macro (not a `const`) because `concat!`
/// only accepts literals, and that lets every query be a `&'static str`.
macro_rules! user_columns {
    () => {
        "id, username, created_at, updated_at"
    };
}

/// Columns that make up a `ConsentDefinition`.
macro_rules! definition_columns {
    () => {
        "id, purpose, policy_version, consent_txt, created_at, updated_at"
    };
}

/// Columns that make up a `Consent`: a `user_consents` row aliased `uc` joined
/// with its definition aliased `c`.
macro_rules! consent_columns {
    () => {
        "uc.consent_id, c.purpose, c.policy_version, c.consent_txt, uc.granted, uc.created_at"
    };
}

/// Join that supplies the definition columns for `consent_columns!`.
macro_rules! consent_join {
    () => {
        " JOIN consents c ON c.id = uc.consent_id"
    };
}

impl From<sqlx::Error> for RepoError {
    fn from(error: sqlx::Error) -> Self {
        // Constraint names tell apart violations that share an SQLSTATE code.
        if let sqlx::Error::Database(db_error) = &error {
            match db_error.constraint() {
                Some(USERNAME_UNIQUE) if db_error.is_unique_violation() => {
                    return Self::UsernameTaken;
                }
                Some(CONSENT_UNIQUE) if db_error.is_unique_violation() => {
                    return Self::ConsentExists;
                }
                Some(CONSENT_FOREIGN_KEY) if db_error.is_foreign_key_violation() => {
                    return Self::UnknownConsent;
                }
                _ => {}
            }
        }
        Self::Backend(error.into())
    }
}

/// Repository backed by a Postgres connection pool.
#[derive(Debug, Clone)]
pub struct PgUserRepository {
    pool: PgPool,
}

impl PgUserRepository {
    /// Wrap an existing pool. `PgPool` is internally reference-counted, so this is cheap.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Whether an active user with this id exists.
    async fn is_active(&self, id: Uuid) -> RepoResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Run a consent query for an active user, or return `None` if the user is missing.
    async fn consents_if_active(
        &self,
        id: Uuid,
        sql: &'static str,
    ) -> RepoResult<Option<Vec<Consent>>> {
        if !self.is_active(id).await? {
            return Ok(None);
        }
        let consents = sqlx::query_as(sql).bind(id).fetch_all(&self.pool).await?;
        Ok(Some(consents))
    }
}

impl UserRepository for PgUserRepository {
    async fn create_consent(&self, consent: &NewConsent) -> RepoResult<ConsentDefinition> {
        Ok(sqlx::query_as(concat!(
            "INSERT INTO consents (purpose, policy_version, consent_txt) VALUES ($1, $2, $3) \
             RETURNING ",
            definition_columns!()
        ))
        .bind(consent.purpose.as_str())
        .bind(consent.policy_version.as_str())
        .bind(consent.consent_txt.as_str())
        .fetch_one(&self.pool)
        .await?)
    }

    async fn list_consents(&self) -> RepoResult<Vec<ConsentDefinition>> {
        Ok(sqlx::query_as(concat!(
            "SELECT ",
            definition_columns!(),
            " FROM consents ORDER BY purpose, created_at DESC, id DESC"
        ))
        .fetch_all(&self.pool)
        .await?)
    }

    async fn consent_purposes(
        &self,
        ids: &[ConsentId],
    ) -> RepoResult<HashMap<ConsentId, ConsentPurpose>> {
        let rows: Vec<(ConsentId, String)> =
            sqlx::query_as("SELECT id, purpose FROM consents WHERE id = ANY($1)")
                .bind(ids)
                .fetch_all(&self.pool)
                .await?;
        // `collect` into `Result<HashMap, _>` stops at the first unparsable purpose.
        rows.into_iter()
            .map(|(id, purpose)| {
                let purpose = ConsentPurpose::try_from(purpose)
                    .with_context(|| format!("consent {} has an invalid purpose", id.0))?;
                Ok((id, purpose))
            })
            .collect()
    }

    async fn create_user(
        &self,
        username: &Username,
        password_hash: &str,
        consents: &[ConsentInput],
    ) -> RepoResult<User> {
        // A transaction rolls back automatically if it is dropped without `commit`,
        // so an early `?` return leaves no half-created user behind.
        let mut tx = self.pool.begin().await?;
        let user: User = sqlx::query_as(concat!(
            "INSERT INTO users (id, username, password_hash) VALUES ($1, $2, $3) RETURNING ",
            user_columns!()
        ))
        .bind(Uuid::now_v7())
        .bind(username.as_str())
        .bind(password_hash)
        .fetch_one(&mut *tx)
        .await?;

        // Insert all consents in one round trip by passing parallel arrays to UNNEST.
        let (consent_ids, granted): (Vec<ConsentId>, Vec<bool>) = consents
            .iter()
            .map(|consent| (consent.consent_id, consent.granted))
            .unzip();
        sqlx::query(
            "INSERT INTO user_consents (user_id, consent_id, granted) \
             SELECT $1, * FROM UNNEST($2::bigint[], $3::bool[])",
        )
        .bind(user.id)
        .bind(&consent_ids)
        .bind(&granted)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(user)
    }

    async fn list_users(&self, after: Option<Uuid>, limit: u32) -> RepoResult<Vec<User>> {
        Ok(sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users WHERE deleted_at IS NULL AND ($1::uuid IS NULL OR id > $1) \
             ORDER BY id LIMIT $2"
        ))
        .bind(after)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?)
    }

    async fn find_user(&self, id: Uuid) -> RepoResult<Option<User>> {
        Ok(sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM users WHERE id = $1 AND deleted_at IS NULL"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn find_credentials(&self, username: &str) -> RepoResult<Option<UserCredentials>> {
        // `lower(username) = lower($1)` matches the expression in the partial unique
        // index, so Postgres can use that index for this lookup.
        Ok(sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            ", password_hash FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL"
        ))
        .bind(username)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn find_password_hash(&self, id: Uuid) -> RepoResult<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT password_hash FROM users WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn update_username(&self, id: Uuid, username: &Username) -> RepoResult<Option<User>> {
        Ok(sqlx::query_as(concat!(
            "UPDATE users SET username = $2, updated_at = now() \
             WHERE id = $1 AND deleted_at IS NULL RETURNING ",
            user_columns!()
        ))
        .bind(id)
        .bind(username.as_str())
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn update_password_hash(&self, id: Uuid, password_hash: &str) -> RepoResult<bool> {
        let result = sqlx::query(
            "UPDATE users SET password_hash = $2, updated_at = now() \
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(password_hash)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn soft_delete(&self, id: Uuid) -> RepoResult<bool> {
        let result = sqlx::query(
            "UPDATE users SET deleted_at = now(), updated_at = now() \
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn current_consents(&self, user_id: Uuid) -> RepoResult<Option<Vec<Consent>>> {
        // DISTINCT ON keeps the first row per purpose under the ORDER BY, i.e. the latest.
        self.consents_if_active(
            user_id,
            concat!(
                "SELECT DISTINCT ON (c.purpose) ",
                consent_columns!(),
                " FROM user_consents uc",
                consent_join!(),
                " WHERE uc.user_id = $1 ORDER BY c.purpose, uc.created_at DESC, uc.id DESC"
            ),
        )
        .await
    }

    async fn consent_history(&self, user_id: Uuid) -> RepoResult<Option<Vec<Consent>>> {
        self.consents_if_active(
            user_id,
            concat!(
                "SELECT ",
                consent_columns!(),
                " FROM user_consents uc",
                consent_join!(),
                " WHERE uc.user_id = $1 ORDER BY uc.created_at DESC, uc.id DESC"
            ),
        )
        .await
    }

    async fn add_consent(
        &self,
        user_id: Uuid,
        consent: &ConsentInput,
    ) -> RepoResult<Option<Consent>> {
        // INSERT ... SELECT from users inserts nothing (and returns no row) when the
        // user is missing or deleted, so existence is checked in the same statement.
        // The CTE then joins the new row with its definition in the same round trip.
        Ok(sqlx::query_as(concat!(
            "WITH uc AS (INSERT INTO user_consents (user_id, consent_id, granted) \
             SELECT id, $2, $3 FROM users WHERE id = $1 AND deleted_at IS NULL \
             RETURNING consent_id, granted, created_at) SELECT ",
            consent_columns!(),
            " FROM uc",
            consent_join!()
        ))
        .bind(user_id)
        .bind(consent.consent_id)
        .bind(consent.granted)
        .fetch_optional(&self.pool)
        .await?)
    }
}
