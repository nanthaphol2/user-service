# user-service

HTTP API (Rust, axum, sqlx, Postgres) that manages users: registration, login, passwords, PDPA consents, roles and soft delete. Users belong to a tenant, and usernames are unique per tenant.

The service has no authentication of its own and does not issue tokens. A gateway in front of it must protect the endpoints, especially `POST /consents` and role assignment.

## Quick start

```bash
cp .env.example .env            # then fill in DATABASE_URL and PORT
docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=users postgres:17
cargo run                       # applies the migrations on startup
```

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Postgres connection string (required, never logged) |
| `PORT` | Port number only, for example `8080` (default 8080). The server always binds `0.0.0.0`. |

Docker (multi-stage build, distroless runtime, runs as non-root):

```bash
docker build -t user-service .
docker run --rm -e PORT=8080 -e DATABASE_URL=postgres://... -p 8080:8080 user-service
```

The server shuts down gracefully on both SIGINT and SIGTERM, so `docker stop` exits with code 0.

## Project layout

```
.
├── Cargo.toml / Cargo.lock
├── Dockerfile              multi-stage: rust:slim build, distroless/cc runtime
├── .env.example            variables the service reads
├── docs/
│   └── user-api-plan.md    design decisions, schema, API table and test list
├── migrations/             sqlx migrations, embedded into the binary at compile time
│   ├── 0001_init.sql       users, consents catalog, user_consents log
│   ├── 0002_roles.sql      roles catalog, user_roles link table, buyer backfill
│   └── 0003_tenant_id.sql  users.tenant_id, per-tenant username index
└── src/
    ├── main.rs             startup: config, pool, migrations, router, graceful shutdown
    ├── config.rs           reads DATABASE_URL and PORT
    ├── domain.rs           validated newtypes (Username, Password, TenantId, ...) and DTOs
    ├── error.rs            AppError and its mapping to status codes and JSON bodies
    ├── password.rs         Argon2id hash and verify, run in spawn_blocking
    ├── routes.rs           router, request types, handlers and the API tests
    └── repo/
        ├── mod.rs          UserRepository trait and RepoError
        ├── postgres.rs     production implementation (runtime-checked sqlx queries)
        └── memory.rs       in-memory implementation, compiled for tests only
```

## How the pieces fit

- **Handlers are generic over `UserRepository`.** `routes.rs` never touches Postgres directly. `main.rs` plugs in `PgUserRepository`, and the tests plug in `InMemoryRepo`, so the whole API is tested with no database.
- **Validation lives in types.** `domain.rs` has newtypes such as `Username`, `Password` and `TenantId`. Once a value has that type, it has already been validated, so handlers do not re-check it.
- **Errors are centralized.** Repositories return `RepoError`, handlers return `AppError`, and `error.rs` turns each into a status code and a `{"error": ...}` body. Internal errors are logged and never sent to the client.
- **Passwords never leave the service.** `User` responses have no hash. Login runs a dummy hash check for unknown users so response time does not reveal which usernames exist.
- **Soft delete.** `DELETE /users/{id}` sets `deleted_at`. Every query filters on `deleted_at IS NULL`, so a deleted user looks like a 404, and the username can be registered again.
- **PDPA consents.** Definitions live in the `consents` catalog (`POST /consents`). `user_consents` is an append-only log of grants and withdrawals, and registration requires a granted `privacy_policy` consent.
- **Roles are data.** `buyer`, `seller` and `admin` are rows in `roles`. A new role is an `INSERT`, not a code change. Every new user gets `buyer`.
- **Tenants.** `tenant_id` is required on `POST /users` and `POST /auth/login`. It appears in `User` responses. Other endpoints address users by `id`.

## API summary

| Method | Path | Purpose |
|---|---|---|
| POST, GET | `/consents` | create or list consent definitions |
| POST | `/users` | register (`tenant_id`, `username`, `password`, `consents`) |
| GET | `/users?limit=&after=` | list active users, keyset pagination |
| GET, PATCH, DELETE | `/users/{id}` | read, rename, soft delete |
| PUT | `/users/{id}/password` | change password |
| GET, POST | `/users/{id}/consents` | current consent per purpose, grant or withdraw |
| GET | `/users/{id}/consents/history` | full consent log |
| GET, POST | `/users/{id}/roles` | list or assign roles |
| GET, DELETE | `/users/{id}/roles/{role}` | check or revoke a role |
| POST | `/auth/login` | verify `tenant_id`, `username` and `password` |

Request and response details, status codes and the full test table are in [`docs/user-api-plan.md`](docs/user-api-plan.md).

## Development

```bash
cargo test                         # no database needed
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Migrations are never edited once committed (sqlx rejects a changed checksum). Add a new `000N_*.sql` file instead.
