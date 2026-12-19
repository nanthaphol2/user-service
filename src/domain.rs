//! Validated domain types shared by the HTTP layer and the repositories.
//!
//! Request fields are parsed into these newtypes during JSON deserialization
//! (`#[serde(try_from = "String")]`), so a handler can never receive an invalid
//! username, password, policy version, or consent text.

use std::ops::RangeInclusive;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Allowed username length in bytes (usernames are ASCII-only, so bytes == chars).
const USERNAME_LEN: RangeInclusive<usize> = 3..=32;
/// Allowed password length in Unicode characters.
const PASSWORD_LEN: RangeInclusive<usize> = 8..=128;
/// Maximum length of a policy version label, e.g. `"2026-01"` or `"v3.1"`.
const POLICY_VERSION_MAX_LEN: usize = 32;
/// Maximum length of a consent text in Unicode characters.
const CONSENT_TEXT_MAX_LEN: usize = 10_000;

/// Reasons a raw value fails domain validation.
///
/// The `Display` text becomes the client-facing error message, so it must never
/// echo the rejected value (it could be a password).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    /// Username has the wrong length or contains disallowed characters.
    #[error("username must be 3-32 characters of a-z, A-Z, 0-9, '_' or '.'")]
    InvalidUsername,
    /// Password length is outside the allowed range.
    #[error("password must be 8-128 characters")]
    InvalidPassword,
    /// Policy version is blank or too long.
    #[error("policy_version must be 1-32 non-blank characters")]
    InvalidPolicyVersion,
    /// Consent text is blank or too long.
    #[error("consent_txt must be 1-10000 non-blank characters")]
    InvalidConsentText,
    /// A stored consent purpose is not one of the known variants.
    #[error("unknown consent purpose")]
    UnknownConsentPurpose,
}

/// A validated username: 3-32 ASCII characters of `[a-zA-Z0-9_.]`.
///
/// Uniqueness is case-insensitive (enforced by the database), but the original
/// casing is preserved for display.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Username(String);

impl Username {
    /// Borrow the username as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Username {
    type Error = DomainError;

    /// Validate length and character set.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::InvalidUsername` if the value is out of range or has
    /// a character other than ASCII alphanumerics, `_`, or `.`.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let valid_chars = value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.');
        if USERNAME_LEN.contains(&value.len()) && valid_chars {
            Ok(Self(value))
        } else {
            Err(DomainError::InvalidUsername)
        }
    }
}

/// A new password that satisfies the password policy.
///
/// The value is wrapped in `SecretString`, so `Debug` output is redacted and
/// the memory is zeroed on drop. Only use this for passwords being *set*;
/// passwords being *checked* use a plain `SecretString` so the policy is not
/// revealed to someone guessing credentials.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Password(SecretString);

impl Password {
    /// Consume the wrapper and return the inner secret.
    pub fn into_secret(self) -> SecretString {
        self.0
    }
}

impl TryFrom<String> for Password {
    type Error = DomainError;

    /// Validate the password length in characters (not bytes, so Thai and other
    /// multibyte scripts are measured fairly).
    ///
    /// # Errors
    ///
    /// Returns `DomainError::InvalidPassword` if the length is outside 8-128.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if PASSWORD_LEN.contains(&value.chars().count()) {
            Ok(Self(SecretString::from(value)))
        } else {
            Err(DomainError::InvalidPassword)
        }
    }
}

/// Version label of the policy document a consent refers to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct PolicyVersion(String);

impl PolicyVersion {
    /// Borrow the version label as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PolicyVersion {
    type Error = DomainError;

    /// Validate that the label is non-blank and at most 32 characters.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::InvalidPolicyVersion` if blank or too long.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if non_blank_within(&value, POLICY_VERSION_MAX_LEN) {
            Ok(Self(value))
        } else {
            Err(DomainError::InvalidPolicyVersion)
        }
    }
}

/// Validate that `value` is non-blank and at most `max_len` characters.
fn non_blank_within(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty() && value.chars().count() <= max_len
}

/// Full text of a consent definition, shown to the user when they decide.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ConsentText(String);

impl ConsentText {
    /// Borrow the text as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ConsentText {
    type Error = DomainError;

    /// Validate that the text is non-blank and at most 10 000 characters.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::InvalidConsentText` if blank or too long.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if non_blank_within(&value, CONSENT_TEXT_MAX_LEN) {
            Ok(Self(value))
        } else {
            Err(DomainError::InvalidConsentText)
        }
    }
}

/// Primary key of a consent definition (the `consents.id` column).
///
/// `transparent` makes serde and sqlx treat it exactly like the inner `i64`, so
/// it is a plain number in JSON and a `BIGINT` in Postgres. The newtype only
/// stops a consent id from being mixed up with any other integer at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type)]
#[serde(transparent)]
#[sqlx(transparent)]
pub struct ConsentId(pub i64);

/// Tenant a user belongs to (the `users.tenant_id` column).
///
/// Like `ConsentId`, `transparent` makes it a plain UUID string in JSON and a
/// `UUID` in Postgres; the newtype only stops it being mixed up with a user id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type)]
#[serde(transparent)]
#[sqlx(transparent)]
pub struct TenantId(pub Uuid);

/// The purpose a PDPA consent is given for.
///
/// Serialized as `snake_case` in JSON and stored as the same text in Postgres.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentPurpose {
    /// Acceptance of the privacy policy. Required at registration.
    PrivacyPolicy,
    /// Acceptance of the terms of service.
    Terms,
    /// Permission to send marketing communication.
    Marketing,
    /// Permission to use personal data for analytics.
    Analytics,
}

impl ConsentPurpose {
    /// The text stored in the `consents.purpose` column.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivacyPolicy => "privacy_policy",
            Self::Terms => "terms",
            Self::Marketing => "marketing",
            Self::Analytics => "analytics",
        }
    }
}

impl TryFrom<String> for ConsentPurpose {
    type Error = DomainError;

    /// Parse the stored column text back into a purpose.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::UnknownConsentPurpose` for unrecognised text.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "privacy_policy" => Ok(Self::PrivacyPolicy),
            "terms" => Ok(Self::Terms),
            "marketing" => Ok(Self::Marketing),
            "analytics" => Ok(Self::Analytics),
            _ => Err(DomainError::UnknownConsentPurpose),
        }
    }
}

/// Body of `POST /consents`: a new consent definition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NewConsent {
    /// What the consent is for.
    pub purpose: ConsentPurpose,
    /// Version label of the policy document.
    pub policy_version: PolicyVersion,
    /// The text the user is shown.
    pub consent_txt: ConsentText,
}

/// A stored consent definition (one row of `consents`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct ConsentDefinition {
    /// Primary key; clients send it back when granting or withdrawing.
    pub id: ConsentId,
    /// What the consent is for. Stored as text and parsed via `TryFrom<String>`.
    #[sqlx(try_from = "String")]
    pub purpose: ConsentPurpose,
    /// Version label of the policy document.
    pub policy_version: String,
    /// The text the user is shown.
    pub consent_txt: String,
    /// When the definition was created.
    pub created_at: DateTime<Utc>,
    /// When the definition was last modified.
    pub updated_at: DateTime<Utc>,
}

/// A consent action submitted by a client (grant or withdrawal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ConsentInput {
    /// Which consent definition the action refers to.
    pub consent_id: ConsentId,
    /// `true` to grant, `false` to withdraw.
    pub granted: bool,
}

/// Public view of a user. Never contains the password hash.
///
/// `sqlx::FromRow` lets the Postgres repository map a result row straight into
/// this struct by column name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct User {
    /// Time-ordered UUID v7.
    pub id: Uuid,
    /// Tenant the user belongs to. Usernames are unique within a tenant.
    pub tenant_id: TenantId,
    /// Username with its original casing.
    pub username: String,
    /// When the user registered.
    pub created_at: DateTime<Utc>,
    /// When the user was last modified.
    pub updated_at: DateTime<Utc>,
}

/// A user together with their stored password hash, used only for verification.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserCredentials {
    /// The public user fields. `flatten` reads them from the same row.
    #[sqlx(flatten)]
    pub user: User,
    /// Argon2id PHC string.
    pub password_hash: String,
}

/// One recorded consent action, joined with its definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct Consent {
    /// Which consent definition the action refers to.
    pub consent_id: ConsentId,
    /// What the consent is for. Stored as text and parsed via `TryFrom<String>`.
    #[sqlx(try_from = "String")]
    pub purpose: ConsentPurpose,
    /// Which version of the policy the user saw.
    pub policy_version: String,
    /// The text the user was shown.
    pub consent_txt: String,
    /// `true` for a grant, `false` for a withdrawal.
    pub granted: bool,
    /// When the action was recorded.
    pub created_at: DateTime<Utc>,
}

/// Role every new user receives at registration.
pub const DEFAULT_ROLE: &str = "buyer";

/// Name of a role in the `roles` catalog, e.g. `"buyer"`.
///
/// Not validated here: validity depends on the catalog, so repositories report
/// names that are not in it as `RepoError::UnknownRole`. `transparent` makes it a
/// plain string in JSON and `TEXT` in Postgres.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, sqlx::Type,
)]
#[serde(transparent)]
#[sqlx(transparent)]
pub struct RoleName(String);

// `AsRef<str>` lets callers borrow the name as `&str` (like `str(name)` without a copy).
impl AsRef<str> for RoleName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for RoleName {
    fn from(name: &str) -> Self {
        Self(name.to_owned())
    }
}

/// Response of `GET /users/{id}/roles/{role}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RoleCheck {
    /// Whether the user currently holds the role.
    pub has_role: bool,
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn username_accepts_valid_and_boundary_lengths() {
        for name in ["abc", "john.doe_99", &"a".repeat(32)] {
            assert!(Username::try_from(name.to_owned()).is_ok(), "{name}");
        }
    }

    #[test]
    fn username_rejects_bad_length_and_characters() {
        for name in ["ab", &"a".repeat(33), "john doe", "john-doe", "สมชาย", ""] {
            assert_eq!(
                Username::try_from(name.to_owned()),
                Err(DomainError::InvalidUsername),
                "{name}"
            );
        }
    }

    #[test]
    fn password_length_counts_characters_not_bytes() {
        // 8 Thai characters are 24 bytes in UTF-8 but must count as 8.
        let thai = Password::try_from("รหัสผ่านดี".chars().take(8).collect::<String>())
            .expect("8 chars is valid");
        assert_eq!(thai.into_secret().expose_secret().chars().count(), 8);
        assert!(Password::try_from("a".repeat(128)).is_ok());
    }

    #[test]
    fn password_rejects_out_of_range_lengths() {
        for value in ["short", &"a".repeat(129)] {
            assert!(matches!(
                Password::try_from(value.to_owned()),
                Err(DomainError::InvalidPassword)
            ));
        }
    }

    #[test]
    fn password_debug_is_redacted() {
        let password = Password::try_from("supersecret".to_owned()).expect("valid");
        assert!(!format!("{password:?}").contains("supersecret"));
    }

    #[test]
    fn policy_version_validation() {
        assert!(PolicyVersion::try_from("2026-01".to_owned()).is_ok());
        for value in ["", "   ", &"v".repeat(33)] {
            assert_eq!(
                PolicyVersion::try_from(value.to_owned()),
                Err(DomainError::InvalidPolicyVersion)
            );
        }
    }

    #[test]
    fn consent_text_validation() {
        assert!(ConsentText::try_from("ยินยอมให้ใช้ข้อมูล".to_owned()).is_ok());
        assert!(ConsentText::try_from("ก".repeat(10_000)).is_ok());
        for value in ["", " \n\t ", &"a".repeat(10_001)] {
            assert_eq!(
                ConsentText::try_from(value.to_owned()),
                Err(DomainError::InvalidConsentText)
            );
        }
    }

    #[test]
    fn consent_id_is_a_plain_json_number() {
        assert_eq!(
            serde_json::to_string(&ConsentId(7)).expect("serializable"),
            "7"
        );
        let parsed: ConsentInput =
            serde_json::from_str(r#"{"consent_id": 7, "granted": true}"#).expect("valid");
        assert_eq!(parsed.consent_id, ConsentId(7));
    }

    #[test]
    fn tenant_id_is_a_plain_json_string() {
        let raw = "0193b3a4-7c00-7000-8000-000000000001";
        let tenant: TenantId = serde_json::from_str(&format!("\"{raw}\"")).expect("valid");
        assert_eq!(tenant.0.to_string(), raw);
        assert_eq!(
            serde_json::to_string(&tenant).expect("serializable"),
            format!("\"{raw}\"")
        );
    }

    #[test]
    fn consent_purpose_round_trips_through_text_and_json() {
        for purpose in [
            ConsentPurpose::PrivacyPolicy,
            ConsentPurpose::Terms,
            ConsentPurpose::Marketing,
            ConsentPurpose::Analytics,
        ] {
            let text = purpose.as_str();
            assert_eq!(ConsentPurpose::try_from(text.to_owned()), Ok(purpose));
            let json = serde_json::to_string(&purpose).expect("serializable");
            assert_eq!(json, format!("\"{text}\""));
        }
        assert_eq!(
            ConsentPurpose::try_from("unknown".to_owned()),
            Err(DomainError::UnknownConsentPurpose)
        );
    }

    #[test]
    fn role_name_is_a_plain_json_string() {
        let role: RoleName = serde_json::from_str(r#""seller""#).expect("valid");
        assert_eq!(role, RoleName::from("seller"));
        assert_eq!(role.as_ref(), "seller");
        assert_eq!(
            serde_json::to_string(&role).expect("serializable"),
            r#""seller""#
        );
    }

    #[test]
    fn role_check_serializes_as_has_role_object() {
        let json = serde_json::to_value(RoleCheck { has_role: true }).expect("serializable");
        assert_eq!(json, serde_json::json!({ "has_role": true }));
    }
}
