set shell := ["bash", "-euo", "pipefail", "-c"]

default: check

# Format all Rust sources.
fmt:
    cargo fmt --all

# Verify formatting without modifying files.
fmt-check:
    cargo fmt --all -- --check

# Run Clippy with warnings denied.
clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run the workspace test suite.
test:
    cargo test --workspace --all-targets

# Verify dependency licenses, advisories, bans, and sources.
deny:
    cargo deny check

# Full local CI gate.
check: fmt-check clippy test

ci: fmt-check clippy test deny

# Build all workspace crates.
build:
    cargo build --workspace

# Start local PostgreSQL (requires Docker Compose).
db-up:
    docker compose up -d postgres

# Stop local PostgreSQL.
db-down:
    docker compose down

# Destroy local PostgreSQL data volume (destructive).
db-reset:
    docker compose down -v

# Run workspace tests against the Compose PostgreSQL database.
test-db:
    if [ -f .env ]; then set -a; . ./.env; set +a; fi; \
    : "$${ARGUS_TEST_DATABASE_URL:?set ARGUS_TEST_DATABASE_URL or create .env from .env.example}"; \
    cargo test --workspace --all-targets
