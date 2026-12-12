CREATE TABLE users (
    id            UUID PRIMARY KEY,               -- uuid v7, generated in Rust
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at    TIMESTAMPTZ
);

-- Uniqueness covers active users only, so a soft-deleted user's username can be reused.
CREATE UNIQUE INDEX users_username_active_uq ON users (lower(username)) WHERE deleted_at IS NULL;

-- Catalog of PDPA consent definitions: one row per (purpose, policy_version) with the
-- text the user is shown. Named constraint so the app can tell it apart from the
-- username index when mapping unique violations.
CREATE TABLE consents (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    purpose        TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    consent_txt    TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT consents_purpose_version_uq UNIQUE (purpose, policy_version)
);

-- Append-only consent log: one row per grant or withdrawal of a consent definition.
CREATE TABLE user_consents (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id),
    consent_id BIGINT NOT NULL REFERENCES consents(id),
    granted    BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Serves both history and "latest per purpose" (which joins consents for the purpose).
CREATE INDEX user_consents_user_idx ON user_consents (user_id, created_at DESC, id DESC);
