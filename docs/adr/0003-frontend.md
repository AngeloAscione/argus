# ADR-0003: Frontend toolchain

- Status: Proposed
- Date: 2026-12-24

## Context

The legacy UI was a small vanilla HTML/CSS/JS application served by FastAPI. It
had no build pipeline, no state handling, and an XSS issue in the report page.
The project goal is a Rust-first host software stack.

## Decision

Default to a Rust/WASM frontend (Leptos or Dioxus, final choice in a follow-up
ADR) built with Cargo and served as static assets by `argus-api` with a strict CSP.
TypeScript is allowed only if a new ADR justifies it for a specific component;
there will be no Node backend in production.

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
