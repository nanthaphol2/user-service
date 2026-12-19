# User Service API: users, passwords, PDPA consent, soft delete

## Context
`user-service` is a fresh crate: `src/main.rs` is still hello-world, and axum 0.8, sqlx 0.9 (postgres) and tokio are already in `Cargo.toml`. The goal is an HTTP API that manages basic user data (username, password), records PDPA consent, and soft-deletes users.

Decisions confirmed with the user:
- **PDPA:** consent definitions live in a `consents` catalog table (`purpose`, `policy_version`, `consent_txt`). The append-only `user_consents` history table records each grant or withdrawal by `consent_id`.
- **Consent requests:** clients send `consent_id` (not purpose and policy version). New definitions are created through `POST /consents`, and `GET /consents` lists them.
- **Migration:** `0001_init.sql` is edited in place because nothing is deployed yet. Dev databases must be reset.
- **Auth scope:** CRUD plus `POST /auth/login`, which verifies credentials and returns the user. The service does not issue JWTs; a gateway or auth service handles that.
- **Soft delete:** sets `deleted_at`. A partial unique index frees the username for reuse, and the deleted row stays as it is.
- **Roles:** a `roles` catalog table with the default roles `buyer`, `seller` and `admin`, plus a `user_roles` link table, so one user can hold several roles. Role names are data, not a Rust enum.
- **Role management:** assign, revoke and list APIs, plus a check API that answers "does this user have this role?".
- **Default role:** every new user gets `buyer`, inserted in the same transaction as `POST /users`.
- **Role check response:** `200 {"has_role": true|false}`. A missing or soft-deleted user returns 404, and a role name that is not in the catalog returns 422.
- **Roles migration:** a new `0002_roles.sql` (not an edit of `0001`), because `0001` is already committed and has run on dev databases, and sqlx rejects a changed checksum.
- **Tenant:** `users.tenant_id` is a `UUID NOT NULL` column with no foreign key, because there is no tenant management and nobody asked for a `tenants` table. `POST /users` takes it as a required body field (the gateway protects the service, as with the other unauthenticated endpoints).
- **Tenant uniqueness:** usernames are unique per tenant, so the same username can exist in two tenants. `POST /auth/login` therefore also takes `tenant_id`.
- **Tenant scope:** `tenant_id` appears in the `User` response only. Other endpoints still look users up by `id` (UUID v7 is globally unique), and `GET /users` is not filtered by tenant.
- **Tenant migration:** a new `0003_tenant_id.sql` (same reason as `0002`). Existing rows are backfilled with the nil UUID, so dev databases need no reset.

## Dependencies (`cargo add`)
- `argon2`: Argon2id password hashing. Hashing runs in `spawn_blocking` because it is CPU-bound.
- `serde` (derive) and `serde_json`
- `uuid` (`v7`, `serde`): v7 IDs sort by time, which makes keyset pagination cheap.
- `chrono` (`serde`)
- `thiserror` and `anyhow`
- `tracing` and `tracing-subscriber` (`env-filter`)
- `tower-http` (`trace`, `timeout`, `compression-gzip`)
- `dotenvy` and `secrecy`

## Database: `migrations/0001_init.sql`
```sql
CREATE TABLE users (
    id            UUID PRIMARY KEY,               -- uuid v7, generated in Rust
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at    TIMESTAMPTZ
);
-- Uniqueness covers active users only, so a deleted user's username can be registered again.
CREATE UNIQUE INDEX users_username_active_uq ON users (lower(username)) WHERE deleted_at IS NULL;

-- Catalog of consent definitions: one row per (purpose, policy_version) with its legal text.
CREATE TABLE consents (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    purpose        TEXT NOT NULL,      -- 'privacy_policy' | 'terms' | 'marketing' | 'analytics'
    policy_version TEXT NOT NULL,
    consent_txt    TEXT NOT NULL,      -- the text the user agreed to
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT consents_purpose_version_uq UNIQUE (purpose, policy_version)
);

CREATE TABLE user_consents (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id),
    consent_id BIGINT NOT NULL REFERENCES consents(id),
    granted    BOOLEAN NOT NULL,       -- false = withdrawal
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX user_consents_user_idx ON user_consents (user_id, created_at DESC, id DESC);
```
- The column is named `consent_txt`, as requested.
- `UNIQUE (purpose, policy_version)` is a named constraint, so the error mapper can tell it apart from the username index (both raise `23505`).
- `purpose` now lives in `consents`, so the old `(user_id, purpose, ...)` index can no longer serve `DISTINCT ON`. The current state for each purpose comes from `SELECT DISTINCT ON (c.purpose) ... FROM user_consents uc JOIN consents c ON c.id = uc.consent_id WHERE uc.user_id = $1 ORDER BY c.purpose, uc.created_at DESC, uc.id DESC`. History reads use `user_consents_user_idx`.
- `user_consents.consent_id` has no index of its own. Definitions are never deleted, so the FK never needs a reverse lookup.
- `consents.updated_at` is set on insert. No endpoint updates a definition, so there is no trigger.

## Database: `migrations/0002_roles.sql`
```sql
CREATE TABLE roles (
    id         SMALLINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       TEXT NOT NULL CONSTRAINT roles_name_uq UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO roles (name) VALUES ('buyer'), ('seller'), ('admin');

CREATE TABLE user_roles (
    user_id    UUID     NOT NULL REFERENCES users(id),
    role_id    SMALLINT NOT NULL REFERENCES roles(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)   -- doubles as the index for the check and list queries
);

-- Backfill: existing users get the default role.
INSERT INTO user_roles (user_id, role_id)
SELECT u.id, r.id FROM users u CROSS JOIN roles r WHERE r.name = 'buyer';
```
- The composite primary key stops duplicate assignments, and `ON CONFLICT DO NOTHING` makes assign idempotent. It also makes the check an index-only lookup.
- Role names are data, not a Rust enum. A new role is just an `INSERT` with no code change. There is no `/roles` CRUD endpoint, because nobody asked for one.
- Soft delete leaves `user_roles` alone, the same way consents are kept. Every role query filters the user on `deleted_at IS NULL`.

## Database: `migrations/0003_tenant_id.sql`
```sql
ALTER TABLE users ADD COLUMN tenant_id UUID;
UPDATE users SET tenant_id = '00000000-0000-0000-0000-000000000000' WHERE tenant_id IS NULL;
ALTER TABLE users ALTER COLUMN tenant_id SET NOT NULL;

DROP INDEX users_username_active_uq;
CREATE UNIQUE INDEX users_username_active_uq
    ON users (tenant_id, lower(username)) WHERE deleted_at IS NULL;
```
- The column is added nullable, backfilled, then made `NOT NULL`, so the migration works on a database that already has users.
- There is no column default, so an insert that forgets the tenant fails loudly.
- The index keeps its name, so the `USERNAME_UNIQUE` constant in `repo/postgres.rs` and the `23505` mapping stay valid.
- `PATCH /users/{id}` needs no SQL change: the index is per tenant, so a rename only conflicts inside the user's own tenant.

## API
| Method | Path | Body | Result |
|---|---|---|---|
| POST | `/consents` | `{purpose, policy_version, consent_txt}` | 201 `ConsentDefinition` / 409 if `(purpose, policy_version)` exists / 422 on blank text. Has no auth in this service, so the gateway must protect it. |
| GET | `/consents` | none | 200 list of definitions, ordered by `purpose, created_at DESC` |
| POST | `/users` | `{tenant_id, username, password, consents:[{consent_id, granted}]}` | 201 `User`. 409 if the username is taken in that tenant. 422 if `tenant_id` is missing or not a UUID, or if a `consent_id` does not exist. Rejected unless a `privacy_policy` consent is granted. The user and consent rows are inserted in one transaction. |
| GET | `/users?limit=&after=` | none | 200 `{items, next_cursor}`. Keyset pagination on `id`, active users only. |
| GET | `/users/{id}` | none | 200 `User` / 404 |
| PATCH | `/users/{id}` | `{username}` | 200 `User` / 409 if the username is taken |
| PUT | `/users/{id}/password` | `{current_password, new_password}` | 204 / 401 |
| DELETE | `/users/{id}` | none | 204. `UPDATE ... SET deleted_at = now() WHERE id=$1 AND deleted_at IS NULL`; 404 if no row matched. |
| GET | `/users/{id}/consents` | none | 200 current state for each purpose |
| GET | `/users/{id}/consents/history` | none | 200 full log, newest first |
| POST | `/users/{id}/consents` | `{consent_id, granted}` | 201. Appends a row (grant or withdraw). 422 if `consent_id` is unknown. |

A `Consent` in the two GET responses holds `consent_id`, `purpose`, `policy_version`, `consent_txt`, `granted` and `created_at`, joined from `consents`.
| POST | `/auth/login` | `{tenant_id, username, password}` | 200 `User` / 401 (also for a wrong tenant) / 422 on a missing `tenant_id` |

- A `User` response holds `id`, `tenant_id`, `username`, `created_at` and `updated_at`.
- Every user query filters on `deleted_at IS NULL`, so a soft-deleted user looks like a 404 everywhere.
- `User` responses never include `password_hash`.
- When the username is unknown, login still verifies against a dummy hash, so response timing does not reveal which usernames exist.

### Roles
| Method | Path | Body | Result |
|---|---|---|---|
| GET | `/users/{id}/roles` | none | 200 `["buyer", ...]` sorted by name / 404 |
| POST | `/users/{id}/roles` | `{role}` | 204 (idempotent) / 404 user / 422 unknown role |
| DELETE | `/users/{id}/roles/{role}` | none | 204 (idempotent, even if the user did not hold the role) / 404 / 422 |
| GET | `/users/{id}/roles/{role}` | none | 200 `{"has_role": bool}` / 404 / 422 |

- `POST /users` also inserts the `buyer` row. Response bodies are unchanged.
- Assign and revoke have no auth in this service (the same as `POST /consents`), so the gateway must protect them. This matters most for granting `admin`.

## Module layout (`src/`)
- `main.rs`: loads `.env`, initializes tracing, builds the `PgPool`, runs `sqlx::migrate!()`, builds the router with `TraceLayer`, `TimeoutLayer` and `CompressionLayer`, then serves.
- `config.rs`: `Config { database_url: SecretString, bind_addr }` read from env. `PORT` holds only the port number (default 8080), and the server binds `0.0.0.0:PORT`.
- `error.rs`: `AppError` (thiserror) with variants `NotFound`, `Conflict(&'static str)`, `Unauthorized`, `Validation(String)`, `Internal(anyhow::Error)`, and `impl IntoResponse` that returns a JSON `{error}` body. Unique violation `23505` maps to `Conflict`. Internal errors are logged with `tracing::error!` and never echoed to the client.
- `domain.rs`: validated newtypes.
  - `Username`: 3–32 chars `[a-zA-Z0-9_.]`.
  - `Password`: wraps `SecretString`, 8–128 chars.
  - `ConsentPurpose` enum (serde and sqlx `snake_case` text).
  - `ConsentText`: non-blank, at most 10,000 chars (`DomainError::InvalidConsentText`).
  - `ConsentId(i64)`: newtype for `consents.id`, `transparent` for serde and sqlx (a plain JSON number and `BIGINT`).
  - Request DTOs `NewConsent {purpose, policy_version, consent_txt}` and `ConsentInput {consent_id, granted}`.
  - Response DTOs `User`, `ConsentDefinition` (`id, purpose, policy_version, consent_txt, created_at, updated_at`) and `Consent` (the joined history row).
- `password.rs`: `hash(Password)` and `verify(Password, &str)`, both run inside `spawn_blocking`.
- `repo/`: `UserRepository` trait (native async fn in trait) in `mod.rs`, with `PgUserRepository` in `postgres.rs` and the test-only `InMemoryRepo` in `memory.rs`. The Postgres queries are runtime-checked `sqlx::query_as` calls, so the build does not need a live database or a `.sqlx` cache. The handlers are generic over `R: UserRepository`, which lets tests swap in an in-memory mock without `dyn`.
  - New trait methods: `create_consent(&NewConsent)`, `list_consents()` and `consent_purposes(&[ConsentId]) -> HashMap<ConsentId, ConsentPurpose>`. The last one lets `POST /users` check that every id exists and that a `privacy_policy` consent is granted, before paying for Argon2.
  - New `RepoError` variants `ConsentExists` and `UnknownConsent`. The `sqlx::Error` mapping matches on the constraint name: `users_username_active_uq` to `UsernameTaken`, `consents_purpose_version_uq` to `ConsentExists`, and the FK violation (`23503`) to `UnknownConsent`.
  - `create_user` inserts consents with `UNNEST($2::bigint[], $3::bool[])`. `add_consent` is a CTE that inserts from `users` and returns the joined row, so a missing user returns `None`.
  - `InMemoryRepo` also holds the consent catalog and enforces `(purpose, policy_version)` uniqueness.
- `error.rs` maps `UsernameTaken` to `Conflict("username already taken")`, `ConsentExists` to `Conflict("consent already exists")` (both 409), and `UnknownConsent` to `Validation` (422, "unknown consent_id").
- Roles changes:
  - `domain.rs`: `RoleName(String)` newtype (`transparent` for serde and sqlx). It implements `AsRef<str>` instead of an `as_str()` method, because only the test-only in-memory repo needs the `&str` (Postgres binds `RoleName` directly), and an unused inherent method fails `clippy -D warnings` as dead code. It also has `From<&str>`. It has no format validation of its own, because the catalog lookup decides validity (unknown means 422). Add `DEFAULT_ROLE: &str = "buyer"` and the response DTO `RoleCheck { has_role: bool }`. The request DTO `AssignRoleRequest { role: RoleName }` lives in `routes.rs` with the other request structs.
  - `repo/mod.rs`: new `RepoError::UnknownRole` and four trait methods. All return `Ok(None)` when the user is missing or soft-deleted, and `Err(UnknownRole)` when the role is not in the catalog: `user_roles(id) -> Option<Vec<RoleName>>`, `assign_role(id, &RoleName) -> Option<()>`, `revoke_role(id, &RoleName) -> Option<()>` and `has_role(id, &RoleName) -> Option<bool>`. The `create_user` doc mentions the default role. A private `role_target_outcome(user_exists, role_exists) -> RepoResult<Option<()>>` maps the two flags to `None`, `UnknownRole` or `Some(())`. A missing user is checked first, so it wins over an unknown role. Both repositories reuse it, so the rule lives in one place.
  - `repo/postgres.rs`: a shared `role_target!()` CTE prefix (`WITH u AS (SELECT id FROM users WHERE id=$1 AND deleted_at IS NULL), r AS (SELECT id FROM roles WHERE name=$2)`). A `role_target_flags!()` suffix selects `EXISTS (SELECT 1 FROM u), EXISTS (SELECT 1 FROM r)`. Assign and revoke are each one round trip: a data-modifying CTE (`ins` / `del`) followed by the flags, run through a private `modify_role(sql, id, role)` helper that passes the flags to `role_target_outcome`. Check adds a third flag, `EXISTS (SELECT 1 FROM user_roles WHERE user_id = $1 AND role_id IN (SELECT id FROM r))`, which is an index-only lookup on the primary key. `user_roles` is also a single query rather than `is_active` plus a select: `SELECT ARRAY(SELECT r.name ... ORDER BY r.name) FROM users u WHERE u.id = $1 AND u.deleted_at IS NULL`. No row means the user is missing, and a user with no roles gets an empty array. `create_user` adds `INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = $2` inside its transaction. If `rows_affected() != 1` it returns a `Backend` error, so a missing seed fails loudly instead of creating a user with no role.
  - `repo/memory.rs`: The role catalog is a `ROLE_CATALOG: [&str; 3]` const that matches the migration's seed rows, so `InMemoryRepo::default()` needs no seeding. `StoredUser.roles: BTreeSet<RoleName>` keeps roles sorted and deduplicated. `create_user` inserts `buyer`. A generic helper `role_target(user: Option<T>, role) -> RepoResult<Option<T>>` applies `role_target_outcome` to either `active(id)` or `active_mut(id)`, so the four methods share it.
  - `error.rs`: `RepoError::UnknownRole` maps to `AppError::Validation("unknown role")` (422).
  - `routes.rs`: routes `/users/{id}/roles` (get, post) and `/users/{id}/roles/{role}` (get, delete). The handlers are generic over `R: UserRepository`, use `AppPath<(Uuid, RoleName)>`, and use `.ok_or(AppError::NotFound)` like the existing handlers. Assign and revoke share `role_change_response(Option<()>)`, which returns 204 or 404. The module doc notes that role assignment and revocation, like `POST /consents`, must be restricted by the gateway.
- Tenant changes:
  - `domain.rs`: `TenantId(Uuid)` newtype (`transparent` for serde and sqlx, `Copy`), following the `ConsentId` pattern, so a tenant id cannot be mixed up with a user id. `User` gains `pub tenant_id: TenantId`.
  - `repo/mod.rs`: `create_user(tenant_id, username, password_hash, consents)` and `find_credentials(tenant_id, username)`. The doc comments say usernames are unique per tenant.
  - `repo/postgres.rs`: `user_columns!()` adds `tenant_id`. The insert becomes `INSERT INTO users (id, tenant_id, username, password_hash)`, and the credentials lookup adds `AND tenant_id = $1`.
  - `repo/memory.rs`: `username_taken` also compares `tenant_id` (for a rename it uses the target user's own tenant), and `find_credentials` filters on it.
  - `routes.rs`: `CreateUserRequest` and `LoginRequest` gain `tenant_id: TenantId`. A missing or non-UUID value gives 422 through the existing `AppJson` rejection. The login timing protection (dummy hash) is unchanged.
- `routes.rs`: `router<R>(AppState<R>)` and the handlers. Each handler returns `Result<impl IntoResponse, AppError>`. `POST /consents` and `GET /consents` are new. `create_user` resolves the submitted ids with `consent_purposes`, rejects unknown ids, then checks the privacy-policy rule against the resolved purposes.

## Tests (`#[cfg(test)]`)
- Unit tests for the `domain.rs` validators and for a `password.rs` hash and verify round trip.
- Roles unit tests:
  - `RoleName` is a plain JSON string.
  - `RoleCheck` serializes as `{"has_role": bool}`.
  - `role_target_outcome` (in `repo/mod.rs`) covers all four flag combinations, so a missing user wins over an unknown role.
### API unit tests (`routes.rs` → `mod tests`), one test per row
Setup:
- The router runs against an `InMemoryRepo` mock (one `RwLock` over a `HashMap` of users, a `Vec` consent catalog and a `Vec` consent log) that implements `UserRepository`. Tests send requests with `tower::ServiceExt::oneshot`, so no DB or network is involved.
- Helpers (DRY):
  - `app()` builds the router on a fresh mock.
  - `send(app, method, uri, json)` returns `(StatusCode, serde_json::Value)`.
  - `app()` seeds the catalog through `InMemoryRepo::insert_consent` with `privacy_policy v1`, `marketing v2` and `analytics v2` (ids 1, 2, 3).
  - `create_user(app, name)` registers a user who grants the seeded privacy consent and returns the user id.
- Argon2 params live in `AppState`. Tests use the minimum cost (`m=8, t=1, p=1`) so the suite stays fast in debug builds.
- Every test follows Arrange-Act-Assert. For each test, assert the status code, the body shape, and that `password_hash` never appears in the response.

| # | Endpoint | Test case | Expect |
|---|---|---|---|
| 1 | POST `/users` | valid body + `privacy_policy` granted | 201, body has `id`, `username`, `created_at` |
| 2 | POST `/users` | no `privacy_policy` consent / it is `granted:false` | 422 |
| 3 | POST `/users` | invalid username (too short, bad chars) | 422 |
| 4 | POST `/users` | password too short / too long | 422 |
| 5 | POST `/users` | duplicate username (case-insensitive) | 409 |
| 6 | POST `/users` | username of a soft-deleted user | 201 |
| 7 | POST `/users` | malformed JSON / missing field | 400 / 422 (axum `Json` rejection) |
| 8 | GET `/users` | 3 users, `limit=2` | 2 items + `next_cursor`; following `after=cursor` returns the remaining 1 with `next_cursor: null` |
| 9 | GET `/users` | soft-deleted user exists | not in the list |
| 10 | GET `/users` | `limit=0` or `limit` > max (100) | 422 |
| 11 | GET `/users/{id}` | existing user | 200 |
| 12 | GET `/users/{id}` | unknown uuid / soft-deleted | 404 |
| 13 | GET `/users/{id}` | non-uuid id | 400 |
| 14 | PATCH `/users/{id}` | new valid username | 200, `updated_at` changed |
| 15 | PATCH `/users/{id}` | username taken by another active user | 409 |
| 16 | PATCH `/users/{id}` | invalid username | 422 |
| 17 | PATCH `/users/{id}` | unknown / soft-deleted user | 404 |
| 18 | PUT `/users/{id}/password` | correct current password | 204; login with the new password succeeds and the old one fails |
| 19 | PUT `/users/{id}/password` | wrong current password | 401 |
| 20 | PUT `/users/{id}/password` | new password invalid | 422 |
| 21 | PUT `/users/{id}/password` | unknown / soft-deleted user | 404 |
| 22 | DELETE `/users/{id}` | active user | 204; afterwards GET returns 404 and the mock row still exists with `deleted_at` set |
| 23 | DELETE `/users/{id}` | already deleted / unknown | 404 |
| 24 | GET `/users/{id}/consents` | after a grant then a withdraw of `marketing` | returns only the latest per purpose (`marketing.granted == false`) |
| 25 | GET `/users/{id}/consents` | unknown / soft-deleted user | 404 |
| 26 | GET `/users/{id}/consents/history` | after the 2 actions above | all rows, newest first, including the registration consent |
| 27 | GET `/users/{id}/consents/history` | unknown / soft-deleted user | 404 |
| 28 | POST `/users/{id}/consents` | valid grant / withdraw | 201, history grows by 1, response has `consent_id` and `consent_txt` |
| 29 | POST `/users/{id}/consents` | unknown `consent_id` / missing field | 422 |
| 30 | POST `/users/{id}/consents` | unknown / soft-deleted user | 404 |
| 31 | POST `/auth/login` | correct credentials (username case-insensitive) | 200 `User` |
| 32 | POST `/auth/login` | wrong password | 401 |
| 33 | POST `/auth/login` | unknown username | 401 with the same body as #32 |
| 34 | POST `/auth/login` | soft-deleted user | 401 |
| 35 | POST `/consents` | valid definition | 201, body has `id`, `purpose`, `policy_version`, `consent_txt`, `created_at`, `updated_at` |
| 36 | POST `/consents` | duplicate `(purpose, policy_version)` | 409 |
| 37 | POST `/consents` | blank `consent_txt` / unknown purpose / blank `policy_version` | 422 |
| 38 | GET `/consents` | two definitions seeded | 200 list with both |
| 39 | POST `/users` | unknown `consent_id` | 422 |
| 40 | GET `/users/{id}/roles` | freshly registered user | 200 `["buyer"]` |
| 41 | POST `/users/{id}/roles` | assign `seller`, then assign it again | 204 both times; list is `["buyer","seller"]` (no duplicate) |
| 42 | POST `/users/{id}/roles` | unknown role / missing `role` field | 422 |
| 43 | GET, POST, DELETE `/users/{id}/roles[...]` | unknown / soft-deleted user | 404 |
| 44 | GET `/users/{id}/roles/{role}` | `buyer` / `admin` | `{"has_role":true}` / `{"has_role":false}` |
| 45 | GET `/users/{id}/roles/{role}` | unknown role | 422 |
| 46 | DELETE `/users/{id}/roles/{role}` | revoke `buyer`, then revoke again | 204 both times; check returns `false` |
| 47 | DELETE `/users/{id}/roles/{role}` | unknown role | 422 |
| 48 | POST `/users` | missing or non-UUID `tenant_id` | 422 |
| 49 | POST `/users` | same username in two different tenants | 201 both times |
| 50 | POST `/auth/login` | right password, wrong tenant | 401, same body as #32 |
| 51 | POST `/auth/login` | missing `tenant_id` | 422 |
| 52 | PATCH `/users/{id}` | username already used in another tenant | 200 |
| 53 | GET `/users/{id}` | existing user | body contains the `tenant_id` it registered with |

- The test helpers (`register_body`, `login`) send a fixed `TENANT` const, so the existing tests (#1-#47) keep their meaning. #5 (duplicate username) covers the same-tenant 409.
- A `TenantId` serde test checks that it is a plain JSON string.

### Error-mapping unit tests (`error.rs`)
- Each `AppError` variant maps to the right status code and returns a JSON `{error}` body.
- `Internal` returns 500 with a generic message, and the inner error text is not leaked.
- `RepoError::UnknownRole` maps to `Validation` (422), added to the existing mapping test.
- `RepoError::UsernameTaken` maps to `Conflict`. The sqlx unique violation (`23505`) to `UsernameTaken` mapping in `repo/postgres.rs` is covered by the Postgres smoke test.

## Verification
1. Start Postgres with `docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=dev postgres:17`, then put `DATABASE_URL` in `.env` (and add `.env` to `.gitignore`). If a dev database already ran the old `0001_init.sql`, drop and recreate it.
2. Run `cargo build`, `cargo clippy -- -D warnings`, `cargo fmt --check` and `cargo test`.
3. Smoke-test with `cargo run` plus curl: create the `privacy_policy` and `marketing` definitions with `POST /consents` (repeat one for 409), register with their ids (an unknown id gives 422), then login, list, add a consent and withdraw it, check history, delete (expect 204), GET (expect 404), and register the same username again (expect 201).
4. Roles smoke test (confirm `0002_roles` applies on an existing dev database and that existing users were backfilled with `buyer`):
   - Register a user, then `GET /users/{id}/roles` returns `["buyer"]`.
   - Assign `seller`, then check `seller` returns `{"has_role":true}` and check `admin` returns `{"has_role":false}`.
   - Assigning `superuser` returns 422.
   - Revoke `seller`, then check it again and expect `false`.
   - Delete the user, then the check returns 404.
5. Tenant smoke test (confirm `0003_tenant_id` applies on a dev database that already has users):
   - `psql -c "\d users"` shows `tenant_id` as `not null`, and existing users have the nil UUID.
   - Register `alice` in tenant A and in tenant B (both 201), then register `alice` in A again (409).
   - Log in with each tenant (200), then with the wrong tenant (401). Responses show `tenant_id`.
