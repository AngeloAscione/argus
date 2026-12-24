# Contributing to ARGUS

## Prima di iniziare

1. Leggi [`AGENTS.md`](AGENTS.md) e [`docs/threat-model.md`](docs/threat-model.md).
2. Usa il toolchain pinned: `rustup show` deve selezionare Rust 1.100.1.
3. Non eseguire campioni malevoli su workstation o CI. Per l'E2E usa solo un host
   di laboratorio con KVM e campioni benigni.
4. Non aggiungere codice Python: il prototipo legacy in `../legacy/` è solo un
   riferimento storico.

## Flusso di lavoro

- Un cambiamento alla volta, con test mirati e documentazione aggiornata se cambia
  un contratto o una decisione architetturale.
- Prima di proporre un cambiamento, esegui:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo deny check
```

- Le modifiche a hypervisor, rete, guest, cleanup o autenticazione richiedono un
  test negativo e, quando possibile, un test E2E benigno su host dedicato.

## Commit

- I commit vengono creati **solo su richiesta esplicita** dell'utente manutentore.
- Ogni commit usa **Conventional Commits** con oggetto chiaro e, se utile, un corpo
  che spieghi *cosa* cambia e *perché*:

```text
feat(domain): add analysis state machine

Introduce validated lifecycle transitions for analyses and UUIDv7 identifiers.
The state machine is pure and covered by unit tests.
```

- Tipi ammessi: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`,
  `chore`, `revert`.
- Un cambiamento incompatibile usa `!` dopo il tipo/scope oppure una footer
  `BREAKING CHANGE:`.
- Evita commit che mescolano refactor, feature e formattazione non correlata.

## Versioning

- Il progetto segue **Semantic Versioning 2.0.0**; la versione è quella del
  workspace in `Cargo.toml`.
- `feat` → `MINOR`; `fix`/`perf` → `PATCH`; `BREAKING CHANGE` → `MAJOR` (oppure
  `MINOR` mentre la versione è `0.x`, secondo [`docs/versioning.md`](docs/versioning.md)).
- Ogni release aggiorna `CHANGELOG.md`, crea il tag `vX.Y.Z` e non cambia la
  versione degli schema (`REPORT_SCHEMA_VERSION`) senza una decisione esplicita.

## Stile

- Rust edition 2024, codice e commenti in inglese.
- Niente `unsafe` fuori dai crate FFI dedicati; niente `unwrap`/`expect` in
  librerie, handler o job; errori tipizzati e timeout su ogni I/O.
- Nessun `sleep` fisso al posto di readiness check; nessuna shell interpolation.
- Non committare ISO, immagini VM, campioni, PCAP/EVTX grandi, risultati reali o
  segreti. Aggiorna `.gitignore` se necessario.

## Sicurezza

Non aprire issue pubbliche con dettagli sfruttabili, campioni reali o credenziali.
Segui [`SECURITY.md`](SECURITY.md).
