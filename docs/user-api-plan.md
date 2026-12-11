# User Service API: users, passwords, PDPA consent, soft delete

## Context
`user-service` is a fresh crate: `src/main.rs` is still hello-world, and axum 0.8, sqlx 0.9 (postgres) and tokio are already in `Cargo.toml`. The goal is an HTTP API that manages basic user data (username, password), records PDPA consent, and soft-deletes users.

Decisions confirmed with the user:
- **PDPA:** stored in a separate append-only `user_consents` history table. Each row is one consent action, recorded per purpose and policy version.
- **Auth scope:** CRUD plus `POST /auth/login`, which verifies credentials and returns the user. The service does not issue JWTs; a gateway or auth service handles that.
- **Soft delete:** sets `deleted_at`. A partial unique index frees the username for reuse, and the deleted row stays as it is.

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

CREATE TABLE user_consents (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id        UUID NOT NULL REFERENCES users(id),
    purpose        TEXT NOT NULL,      -- 'privacy_policy' | 'terms' | 'marketing' | 'analytics'
    policy_version TEXT NOT NULL,
    granted        BOOLEAN NOT NULL,   -- false = withdrawal
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX user_consents_latest_idx ON user_consents (user_id, purpose, created_at DESC);
```
The current consent state for each purpose comes from `SELECT DISTINCT ON (purpose) ... ORDER BY purpose, created_at DESC`, which `user_consents_latest_idx` serves as an index scan.

## API
| Method | Path | Body | Result |
|---|---|---|---|
| POST | `/users` | `{username, password, consents:[{purpose, policy_version, granted}]}` | 201 `User`. Rejected unless `privacy_policy` is granted. The user and consent rows are inserted in one transaction. |
| GET | `/users?limit=&after=` | none | 200 `{items, next_cursor}`. Keyset pagination on `id`, active users only. |
| GET | `/users/{id}` | none | 200 `User` / 404 |
| PATCH | `/users/{id}` | `{username}` | 200 `User` / 409 if the username is taken |
| PUT | `/users/{id}/password` | `{current_password, new_password}` | 204 / 401 |
| DELETE | `/users/{id}` | none | 204. `UPDATE ... SET deleted_at = now() WHERE id=$1 AND deleted_at IS NULL`; 404 if no row matched. |
| GET | `/users/{id}/consents` | none | 200 current state for each purpose |
| GET | `/users/{id}/consents/history` | none | 200 full log, newest first |
| POST | `/users/{id}/consents` | `{purpose, policy_version, granted}` | 201. Appends a row (grant or withdraw). |
| POST | `/auth/login` | `{username, password}` | 200 `User` / 401 |

- Every user query filters on `deleted_at IS NULL`, so a soft-deleted user looks like a 404 everywhere.
- `User` responses never include `password_hash`.
- When the username is unknown, login still verifies against a dummy hash, so response timing does not reveal which usernames exist.

## Module layout (`src/`)
- `main.rs`: loads `.env`, initializes tracing, builds the `PgPool`, runs `sqlx::migrate!()`, builds the router with `TraceLayer`, `TimeoutLayer` and `CompressionLayer`, then serves.
- `config.rs`: `Config { database_url: SecretString, bind_addr }` read from env. `PORT` holds only the port number (default 8080), and the server binds `0.0.0.0:PORT`.
- `error.rs`: `AppError` (thiserror) with variants `NotFound`, `Conflict`, `Unauthorized`, `Validation(String)`, `Internal(anyhow::Error)`, and `impl IntoResponse` that returns a JSON `{error}` body. Unique violation `23505` maps to `Conflict`. Internal errors are logged with `tracing::error!` and never echoed to the client.
- `domain.rs`: validated newtypes.
  - `Username`: 3–32 chars `[a-zA-Z0-9_.]`.
  - `Password`: wraps `SecretString`, 8–128 chars.
  - `ConsentPurpose` enum (serde and sqlx `snake_case` text).
  - DTOs `User` and `Consent`.
- `password.rs`: `hash(Password)` and `verify(Password, &str)`, both run inside `spawn_blocking`.
- `repo/`: `UserRepository` trait (native async fn in trait) in `mod.rs`, with `PgUserRepository` in `postgres.rs` and the test-only `InMemoryRepo` in `memory.rs`. The Postgres queries are runtime-checked `sqlx::query_as` calls, so the build does not need a live database or a `.sqlx` cache. The handlers are generic over `R: UserRepository`, which lets tests swap in an in-memory mock without `dyn`.
- `routes.rs`: `router<R>(AppState<R>)` and the handlers. Each handler returns `Result<impl IntoResponse, AppError>`.

## Tests (`#[cfg(test)]`)
- Unit tests for the `domain.rs` validators and for a `password.rs` hash and verify round trip.
### API unit tests (`routes.rs` → `mod tests`), one test per row
Setup:
- The router runs against an `InMemoryRepo` mock (`RwLock<HashMap>` for users, `RwLock<Vec>` for consents) that implements `UserRepository`. Tests send requests with `tower::ServiceExt::oneshot`, so no DB or network is involved.
- Helpers (DRY):
  - `app()` builds the router on a fresh mock.
  - `send(app, method, uri, json)` returns `(StatusCode, serde_json::Value)`.
  - `create_user(app, name)` registers a user with valid consent and returns its id.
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
| 28 | POST `/users/{id}/consents` | valid grant / withdraw | 201, history grows by 1 |
| 29 | POST `/users/{id}/consents` | unknown purpose / empty `policy_version` | 422 |
| 30 | POST `/users/{id}/consents` | unknown / soft-deleted user | 404 |
| 31 | POST `/auth/login` | correct credentials (username case-insensitive) | 200 `User` |
| 32 | POST `/auth/login` | wrong password | 401 |
| 33 | POST `/auth/login` | unknown username | 401 with the same body as #32 |
| 34 | POST `/auth/login` | soft-deleted user | 401 |

### Error-mapping unit tests (`error.rs`)
- Each `AppError` variant maps to the right status code and returns a JSON `{error}` body.
- `Internal` returns 500 with a generic message, and the inner error text is not leaked.
- `RepoError::UsernameTaken` maps to `Conflict`. The sqlx unique violation (`23505`) to `UsernameTaken` mapping in `repo/postgres.rs` is covered by the Postgres smoke test.

## Verification
1. Start Postgres with `docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=dev postgres:17`, then put `DATABASE_URL` in `.env` (and add `.env` to `.gitignore`).
2. Run `cargo build`, `cargo clippy -- -D warnings`, `cargo fmt --check` and `cargo test`.
3. Smoke-test with `cargo run` plus curl: register, then login, list, add a consent and withdraw it, check history, delete (expect 204), GET (expect 404), and register the same username again (expect 201).
