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
