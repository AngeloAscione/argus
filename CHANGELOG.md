# Changelog

All notable changes to ARGUS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-24

### Added

- Initial Rust workspace bootstrap (`argus_rust`) with twelve crates.
- Pinned Rust toolchain (`rust-toolchain.toml`), workspace lints, `rustfmt`, and
  `cargo-deny` policy.
- `argus-domain` core identifiers, SHA-256 digest validation, and analysis state
  machine with unit tests.
- `argus-config` typed TOML configuration with validation and example file.
- `argus-report` versioned report schema with validation and JSON round-trip
  tests.
- `argusctl` CLI with version output.
- Dual license `MIT OR Apache-2.0` with `LICENSE-MIT` and `LICENSE-APACHE`.
- Documentation set: README, architecture, threat model, guest image, operations,
  versioning, and initial ADRs.
- GitHub Actions CI workflow and Dependabot configuration.

### Changed

- Legacy Python prototype moved to `../legacy/` as read-only historical
  reference; it is no longer part of the new repository.
- Replaced `chrono` with `time` after `cargo-deny` flagged the advisory
  `RUSTSEC-2026-0543` (unmaintained crate).
