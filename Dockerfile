# syntax=docker/dockerfile:1

# ---- Build stage ----
# Builder and runtime share Debian 13 (trixie), so the binary links against the same glibc.
FROM rust:1-slim-trixie AS builder
WORKDIR /app

# Build dependencies first with a placeholder main.rs. This layer stays cached
# until Cargo.toml or Cargo.lock changes, so code edits rebuild only our crate.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

# `sqlx::migrate!()` embeds ./migrations at compile time, so it must be present for the build.
COPY migrations ./migrations
COPY src ./src
# COPY keeps the files' original mtimes, which can be older than the placeholder
# build, so cargo would reuse the empty binary. Touching main.rs forces a rebuild.
RUN touch src/main.rs && cargo build --release --locked

# ---- Runtime stage ----
# distroless/cc has glibc and libgcc but no shell or package manager, and the
# `nonroot` tag runs as an unprivileged user. TLS uses rustls, so OpenSSL is not needed.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=builder /app/target/release/user-service /usr/local/bin/user-service

# Override at runtime with -e PORT=<port>. DATABASE_URL must be provided at runtime.
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/user-service"]
