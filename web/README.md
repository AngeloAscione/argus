# ARGUS Web UI

Rust/WASM single-page UI built with Leptos CSR and served by `argus-api` at `/ui/`.
It stores the API key in browser `localStorage` and calls the same-origin `/api/v1`
endpoints with `Authorization: Bearer`.

## Build

```bash
# once
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version <matching wasm-bindgen in Cargo.lock>

# build JS/WASM into web/dist/pkg (usa wasm-bindgen-cli della versione in Cargo.lock)
scripts/build-web.sh
```

Serve `web/dist` (index.html, app.js e pkg/) via `ARGUS_WEB_DIR`; `argus-api` sets CSP and
security headers for static UI assets. The UI never uses `innerHTML`; Leptos escapes
all rendered values.

Il bootstrap del WASM è in `web/dist/app.js`: uno script inline verrebbe bloccato dalla CSP `script-src 'self'`. `web/dist/index.html` e `web/dist/app.js` sono versionati; `web/dist/pkg/` e `web/target/` sono ignorati e rigenerati da `scripts/build-web.sh`.
