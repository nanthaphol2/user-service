---
paths:
  - "**/Dockerfile*"
  - "**/.dockerignore"
  - "src/main.rs"
---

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
