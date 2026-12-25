# ADR-0003: Frontend toolchain

- Status: Accepted (2026-12-25)
- Date: 2026-12-24

## Context

The legacy UI was a small vanilla HTML/CSS/JS application served by FastAPI. It
had no build pipeline, no state handling, and an XSS issue in the report page.
The project goal is a Rust-first host software stack.

## Decision

Use **Leptos 0.8 CSR** for the first release web UI (`web/`), compiled to
`wasm32-unknown-unknown` with Cargo and `wasm-bindgen`, and served as static
assets by `argus-api` at `/ui/` with a strict CSP (`script-src 'self'
'wasm-unsafe-eval'`, `frame-ancestors 'none'`, `object-src 'none'`). The UI
stores the API key in browser `localStorage` and uses same-origin `/api/v1`
fetch calls with `Authorization: Bearer`. Leptos escapes all rendered values;
no `innerHTML` is used. TypeScript is not introduced; there is no Node backend
in production.

## Consequences

- Rust-only production stack and shared language/tooling.
- Smaller browser ecosystem for complex visualizations; team must verify component
  maturity and WASM bundle size.
- UI must never use untrusted `innerHTML`; all sample/domain/process strings are
  rendered through framework escaping.

## Alternatives

- **TypeScript SPA (Vite):** larger ecosystem and faster UI iteration, but adds a
  second toolchain/runtime to the project.
- **Server-rendered HTML only:** simple, but weaker interactive timeline/process
  tree experience.
