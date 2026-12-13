-- Role catalog. Role names are data: adding a role is an INSERT, not a code change.
CREATE TABLE roles (
    id         SMALLINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       TEXT NOT NULL CONSTRAINT roles_name_uq UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO roles (name) VALUES ('buyer'), ('seller'), ('admin');

-- Many-to-many link: one user can hold several roles.
CREATE TABLE user_roles (
    user_id    UUID     NOT NULL REFERENCES users(id),
    role_id    SMALLINT NOT NULL REFERENCES roles(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)   -- doubles as the index for the check and list queries
);

-- Backfill: existing users get the default role.
INSERT INTO user_roles (user_id, role_id)
SELECT u.id, r.id FROM users u CROSS JOIN roles r WHERE r.name = 'buyer';
