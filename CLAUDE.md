# Agent Guidelines for Rust Code Quality

This document provides guidelines for maintaining high-quality Rust code. These rules MUST be followed by all AI coding agents and contributors.

## Your Core Principles

All code you write MUST be fully optimized.

"Fully optimized" includes:

- maximizing algorithmic big-O efficiency for memory and runtime
- using parallelization and SIMD where appropriate
- following proper style conventions for Rust (e.g. maximizing code reuse (DRY))
- no extra code beyond what is absolutely necessary to solve the problem the user provides (i.e. no technical debt)

If the code is not fully optimized before handing off to the user, you will be fined $100. You have permission to do another pass of the code if you believe it is not fully optimized.

## Preferred Tools

- Use `cargo` for project management, building, and dependency management.
- Use `indicatif` to track long-running operations with progress bars. The message should be contextually sensitive.
- Use `serde` with `serde_json` for JSON serialization/deserialization.
- Use `ratatui` and `crossterm` for terminal applications/TUIs.
- Use `axum` for creating any web servers or HTTP APIs.
  - Keep request handlers async, returning `Result<Response, AppError>` to centralize error handling.
  - Use layered extractors and shared state structs instead of global mutable data.
  - Add `tower` middleware (timeouts, tracing, compression) for observability and resilience.
  - Offload CPU-bound work to `tokio::task::spawn_blocking` or background services to avoid blocking the reactor. 
- Use `sqlx` for database library.
- When reporting errors to the console, use `tracing::error!` or `log::error!` instead of `println!`.
- If designing applications with a web-based front end interface, e.g. compiling to WASM or using `dioxus`:
  - All deep computation **MUST** occur within Rust processes (i.e. the WASM binary or the `dioxus` app Rust process). **NEVER** use JavaScript for deep computation.
  - The front-end **MUST** use Pico CSS and vanilla JavaScript. **NEVER** use jQuery or any component-based frameworks such as React.
  - The front-end should prioritize speed and common HID guidelines.
  - The app should use adaptive light/dark themes by default, with a toggle to switch the themes.
  - The typography/theming of the application **MUST** be modern and unique, similar to that of popular single-page web/mobile. **ALWAYS** add an appropriate font for headers and body text. You may reference fonts from Google Fonts.
  - **NEVER** use the Pico CSS defaults as-is: a separate CSS/SCSS file is encouraged. The design **MUST** logically complement the semantics of the application use case.
  - **ALWAYS** rebuild the WASM binary if any underlying Rust code that affects it is touched.
- For data processing:
  - **ALWAYS** use `polars` instead of other data frame libraries for tabular data manipulation.
  - If a `polars` dataframe will be printed, **NEVER** simultaneously print the number of entries in the dataframe nor the schema as it is redundant.
  - **NEVER** ingest more than 10 rows of a data frame at a time. Only analyze subsets of data to avoid overloading your memory context.
- If using Python to implement Rust code using PyO3/`maturin`:
  - Rebuild the Python package with `maturin` after finishing all Rust code changes.
  - **ALWAYS** use `uv` for Python package management and to create a `.venv` if it is not present. **NEVER** use the base system Python installation.
  - Ensure `.venv` is added to `.gitignore`.
  - Ensure `ipykernel` and `ipywidgets` is installed in `.venv` for Jupyter Notebook compatability. This should not be in package requirements.
  - **MUST** keep functions focused on a single responsibility
  - **NEVER** use mutable objects (lists, dicts) as default argument values
  - Limit function parameters to 5 or fewer
  - Return early to reduce nesting
  - **MUST** use type hints for all function signatures (parameters and return values)
  - **NEVER** use `Any` type unless absolutely necessary
  - **MUST** run mypy and resolve all type errors
  - Use `Optional[T]` or `T | None` for nullable types

## Code Style and Formatting

- **MUST** use meaningful, descriptive variable and function names
- **MUST** follow Rust API Guidelines and idiomatic Rust conventions
- **MUST** use 4 spaces for indentation (never tabs)
- **NEVER** use emoji, or unicode that emulates emoji (e.g. ✓, ✗). The only exception is when writing tests and testing the impact of multibyte characters.
- Use snake_case for functions/variables/modules, PascalCase for types/traits, SCREAMING_SNAKE_CASE for constants
- Limit line length to 100 characters (rustfmt default)
- Assume the user is a Python expert, but a Rust novice. Include additional code comments around Rust-specific nuances that a Python developer may not recognize.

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

## Documentation

- **MUST** include doc comments for all public functions, structs, enums, and methods
- **MUST** document function parameters, return values, and errors
- Keep comments up-to-date with code changes
- Include examples in doc comments for complex functions

Example doc comment:

````rust
/// Calculate the total cost of items including tax.
///
/// # Arguments
///
/// * `items` - Slice of item structs with price fields
/// * `tax_rate` - Tax rate as decimal (e.g., 0.08 for 8%)
///
/// # Returns
///
/// Total cost including tax
///
/// # Errors
///
/// Returns `CalculationError::EmptyItems` if items is empty
/// Returns `CalculationError::InvalidTaxRate` if tax_rate is negative
///
/// # Examples
///
/// ```
/// let items = vec![Item { price: 10.0 }, Item { price: 20.0 }];
/// let total = calculate_total(&items, 0.08)?;
/// assert_eq!(total, 32.40);
/// ```
pub fn calculate_total(items: &[Item], tax_rate: f64) -> Result<f64, CalculationError> {
````

## Type System

- **MUST** leverage Rust's type system to prevent bugs at compile time
- **NEVER** use `.unwrap()` in library code; use `.expect()` only for invariant violations with a descriptive message
- **MUST** use meaningful custom error types with `thiserror`
- Use newtypes to distinguish semantically different values of the same underlying type
- Prefer `Option<T>` over sentinel values

## Error Handling

- **NEVER** use `.unwrap()` in production code paths
- **MUST** use `Result<T, E>` for fallible operations
- **MUST** use `thiserror` for defining error types and `anyhow` for application-level errors
- **MUST** propagate errors with `?` operator where appropriate
- Provide meaningful error messages with context using `.context()` from `anyhow`

## Function Design

- **MUST** keep functions focused on a single responsibility
- **MUST** prefer borrowing (`&T`, `&mut T`) over ownership when possible
- Limit function parameters to 5 or fewer; use a config struct for more
- Return early to reduce nesting
- Use iterators and combinators over explicit loops where clearer

## Struct and Enum Design

- **MUST** keep types focused on a single responsibility
- **MUST** derive common traits: `Debug`, `Clone`, `PartialEq` where appropriate
- Use `#[derive(Default)]` when a sensible default exists
- Prefer composition over inheritance-like patterns
- Use builder pattern for complex struct construction
- Make fields private by default; provide accessor methods when needed

## Testing

- **MUST** write unit tests for all new functions and types
- **MUST** mock external dependencies (APIs, databases, file systems)
- **MUST** use the built-in `#[test]` attribute and `cargo test`
- Follow the Arrange-Act-Assert pattern
- Do not commit commented-out tests
- Use `#[cfg(test)]` modules for test code

## Imports and Dependencies

- **MUST** avoid wildcard imports (`use module::*`) except for preludes, test modules (`use super::*`), and prelude re-exports
- **MUST** document dependencies in `Cargo.toml` with version constraints
- Use `cargo` for dependency management
- Organize imports: standard library, external crates, local modules
- Use `rustfmt` to automate import formatting

## Rust Best Practices

- **NEVER** use `unsafe` unless absolutely necessary; document safety invariants when used
- **MUST** call `.clone()` explicitly on non-`Copy` types; avoid hidden clones in closures and iterators
- **MUST** use pattern matching exhaustively; avoid catch-all `_` patterns when possible
- **MUST** use `format!` macro for string formatting
- Use iterators and iterator adapters over manual loops
- Use `enumerate()` instead of manual counter variables
- Prefer `if let` and `while let` for single-pattern matching

## Memory and Performance

- **MUST** avoid unnecessary allocations; prefer `&str` over `String` when possible
- **MUST** use `Cow<'_, str>` when ownership is conditionally needed
- Use `Vec::with_capacity()` when the size is known
- Prefer stack allocation over heap when appropriate
- Use `Arc` and `Rc` judiciously; prefer borrowing

## Concurrency

- **MUST** use `Send` and `Sync` bounds appropriately
- **MUST** prefer `tokio` for async runtime in async applications
- **MUST** use `rayon` for CPU-bound parallelism
- Avoid `Mutex` when `RwLock` or lock-free alternatives are appropriate
- Use channels (`mpsc`, `crossbeam`) for message passing

## Security

- **NEVER** store secrets, API keys, or passwords in code. Only store them in `.env`.
  - Ensure `.env` is declared in `.gitignore`.
- **MUST** use environment variables for sensitive configuration via `dotenvy` or `std::env`
- **MUST** configure the listening port with a `PORT` environment variable holding only the port number (e.g. `PORT=8080`). **NEVER** include a host or IP (e.g. `127.0.0.1:8080` or `0.0.0.0:8080`); the server binds `0.0.0.0` itself.
- **NEVER** log sensitive information (passwords, tokens, PII)
- Use `secrecy` crate for sensitive data types

## Docker and Deployment

- **MUST** shut down gracefully on **both** SIGINT (Ctrl+C) **and** SIGTERM. Combine `tokio::signal::ctrl_c()` and `tokio::signal::unix::signal(SignalKind::terminate())` with `tokio::select!`, and pass the result to `axum::serve(...).with_graceful_shutdown(...)`. `docker stop` and Kubernetes send SIGTERM. The process runs as PID 1 in the container, so an unhandled SIGTERM is ignored and the container is SIGKILLed (exit 137), which drops in-flight requests.
- **MUST** make a failed signal-handler installation wait forever (`std::future::pending().await`) instead of returning. Returning early would shut the server down immediately.
- **MUST** use a multi-stage Dockerfile:
  - Build stage: a `rust:*-slim-<debian>` image.
  - Runtime stage: `gcr.io/distroless/cc-<same debian>:nonroot`.
  - Builder and runtime **MUST** use the same Debian release, so the binary's glibc matches. Never run as root.
- When caching dependencies with a placeholder `src/main.rs`, **MUST** run `touch src/main.rs` before the final `cargo build`. `COPY` keeps the original file mtimes, which can be older than the placeholder build. Cargo then treats the crate as fresh and ships the empty placeholder binary: the container exits 0 immediately with no logs.
- **MUST** `COPY migrations` before the final build, because `sqlx::migrate!()` embeds them at compile time.
- **MUST** keep `target`, `.git`, and `.env` in `.dockerignore`. Secrets are passed at runtime with `-e`, never baked into the image.
- **NEVER** consider a Dockerfile done just because `docker build` succeeds. **ALWAYS** run the container and verify all of the following:
  - It logs that it is listening on the configured `PORT`.
  - It serves real requests against a real database.
  - `docker stop` exits with code 0 in well under the 10 s grace period, and the shutdown log line appears.

## Version Control

- **MUST** write clear, descriptive commit messages
- **NEVER** commit commented-out code; delete it
- **NEVER** commit debug `println!` statements or `dbg!` macros
- **NEVER** commit credentials or sensitive data

## Tools

- **MUST** use `rustfmt` for code formatting
- **MUST** use `clippy` for linting and follow its suggestions
- **MUST** ensure code compiles with no warnings (use `-D warnings` flag in CI, not `#![deny(warnings)]` in source)
- Use `cargo` for building, testing, and dependency management
- Use `cargo test` for running tests
- Use `cargo doc` for generating documentation
- **NEVER** build with `cargo build --features python`: this will always fail. Instead, **ALWAYS** use `maturin`.

## Before Committing

- [ ] All tests pass (`cargo test`)
- [ ] No compiler warnings (`cargo build`)
- [ ] Clippy passes (`cargo clippy -- -D warnings`)
- [ ] Code is formatted (`cargo fmt --check`)
- [ ] If the project creates a Python package and Rust code is touched, rebuild the Python package (`source .venv/bin/activate && maturin develop --release --features python`)
- [ ] If the project creates a WASM package and Rust code is touched, rebuild the WASM package (`wasm-pack build --target web --out-dir web/pkg`)
- [ ] If the Dockerfile or runtime behavior is touched, rebuild the image, run it, and verify the startup log, a real request, and a clean `docker stop` (exit code 0, not 137)
- [ ] All public items have doc comments
- [ ] No commented-out code or debug statements
- [ ] No hardcoded credentials

---

**Remember:** Prioritize clarity and maintainability over cleverness.
