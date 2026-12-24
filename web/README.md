# Web UI

The frontend is implemented in milestone M7. The default direction is a Rust/WASM
application (Leptos or Dioxus) served as static assets by `argus-api` with a strict
CSP. No Node runtime is used in production. See
[`../docs/adr/0003-frontend.md`](../docs/adr/0003-frontend.md).
