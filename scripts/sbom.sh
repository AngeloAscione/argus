#!/usr/bin/env bash
# Generates CycloneDX JSON SBOMs for every crate in the Rust workspace.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if ! command -v cargo-cyclonedx >/dev/null 2>&1; then
  echo "cargo-cyclonedx is required: cargo install cargo-cyclonedx --locked" >&2
  exit 1
fi
OUT_DIR="${1:-target/sbom}"
mkdir -p "$OUT_DIR"
cleanup() { rm -f crates/*/bom.json; }
trap cleanup EXIT
rm -f crates/*/bom.json
cargo cyclonedx --format json --manifest-path Cargo.toml --all --override-filename bom >/dev/null
count=0
for file in crates/*/bom.json; do
  crate="$(basename "$(dirname "$file")")"
  cp "$file" "$OUT_DIR/$crate.cdx.json"
  count=$((count + 1))
done
if [ "$count" -eq 0 ]; then
  echo "no SBOM files generated" >&2
  exit 1
fi
echo "wrote $count CycloneDX SBOM files to $OUT_DIR"
