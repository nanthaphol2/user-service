## Project layout

Use this layout as the default for every project, and create a file only when the project needs it. A small project does not need `repo/`, and a project with no database does not need `migrations/`.

- **MUST** keep all documentation in `docs/`. The only exception is `README.md` at the project root, which explains the layout, setup and how to run the project.
- **MUST** keep all Rust source in `src/`. Keep `main.rs` thin: it wires the pieces together and does no business logic.
- **MUST** (when the project has storage) put it behind a trait, with its implementations in `src/repo/`, so handlers can be tested without a database.
- **MUST** keep SQL migrations in `migrations/` as numbered files (`0001_*.sql`). Never edit a migration that is already committed (sqlx rejects a changed checksum). Add a new one instead.
- **MUST** put a new module in its own `src/<name>.rs` file when it has a single clear responsibility that does not fit the files below (for example `password.rs` for hashing). Do not grow `routes.rs` or `domain.rs` into a catch-all.
- **MUST** update the layout section of `README.md` when files are added, moved or removed.
- Keep unit tests next to the code in a `#[cfg(test)] mod tests`. Only add a top-level `tests/` directory for integration tests that need a real database or process.

Standard files and what belongs in each:

| File | Responsibility |
|---|---|
| `main.rs` | startup: config, pool, migrations, router, graceful shutdown |
| `config.rs` | reads environment variables (`DATABASE_URL`, `PORT`) |
| `domain.rs` | validated newtypes and request/response DTOs |
| `error.rs` | `AppError` and its mapping to status codes and JSON bodies |
| `routes.rs` | router, request types, handlers and the API tests |
| `repo/mod.rs` | repository trait and `RepoError` |
| `repo/postgres.rs` | production implementation (runtime-checked sqlx queries) |
| `repo/memory.rs` | in-memory implementation, compiled for tests only |

Example (a project that also needs password hashing):

```
.
├── Cargo.toml / Cargo.lock
├── README.md               layout, setup and how to run
├── Dockerfile              multi-stage: rust:slim build, distroless/cc runtime
├── .env.example            variables the service reads (names only, no secrets)
├── docs/
│   └── <name>-plan.md      design decisions, schema, API table and test list
├── migrations/             sqlx migrations, embedded into the binary at compile time
│   └── 0001_init.sql
└── src/
    ├── main.rs
    ├── config.rs
    ├── domain.rs
    ├── error.rs
    ├── password.rs         an extra module with one responsibility
    ├── routes.rs
    └── repo/
        ├── mod.rs
        ├── postgres.rs
        └── memory.rs
```
