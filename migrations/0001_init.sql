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

-- Append-only PDPA consent log: one row per grant or withdrawal.
CREATE TABLE user_consents (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id        UUID NOT NULL REFERENCES users(id),
    purpose        TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    granted        BOOLEAN NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Serves "latest per purpose" (DISTINCT ON) directly; history uses its user_id prefix.
CREATE INDEX user_consents_latest_idx
    ON user_consents (user_id, purpose, created_at DESC, id DESC);
