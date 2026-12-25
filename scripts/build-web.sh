#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/web"
VERSION="$(awk '/^name = "wasm-bindgen"$/{found=1} found && /^version = /{gsub(/"/,"",$3); print $3; exit}' Cargo.lock)"
cargo build --release --target wasm32-unknown-unknown
if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "wasm-bindgen-cli $VERSION is required: cargo install wasm-bindgen-cli --version $VERSION --locked" >&2
  exit 1
fi
rm -rf dist/pkg
wasm-bindgen --target web --out-dir dist/pkg \
  target/wasm32-unknown-unknown/release/argus_web.wasm
echo "built web/dist/pkg"
