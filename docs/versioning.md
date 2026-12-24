# Versioning

ARGUS segue **Semantic Versioning 2.0.0** per il software e versiona in modo
indipendente i contratti esterni (schema report, API HTTP).

## Versione del software

- La fonte di verità è `[workspace.package] version` in `Cargo.toml`.
- Tutti i crate ereditano la versione con `version.workspace = true`; non esistono
  versioni per-crate divergenti.
- Il numero è `MAJOR.MINOR.PATCH`:
  - `MAJOR`: cambi incompatibili con API/CLI/comportamento pubblico dopo `1.0.0`.
  - `MINOR`: nuove funzionalità retrocompatibili; prima di `1.0.0` anche i cambi
    incompatibili incrementano `MINOR`.
  - `PATCH`: correzioni retrocompatibili e ottimizzazioni senza cambi di contratto.
- Pre-release e build metadata seguono SemVer (`0.2.0-rc.1`, `1.0.0+ci.42`).
- La versione corrente è `0.1.0` (sviluppo iniziale, M0).

## Conventional Commits → release

| Commit | Effetto sulla versione |
|---|---|
| `feat(...)` | `MINOR` |
| `fix(...)`, `perf(...)` | `PATCH` |
| `BREAKING CHANGE:` o `!` | `MAJOR` se `>= 1.0.0`; `MINOR` se `0.x` |
| `docs`, `test`, `refactor`, `build`, `ci`, `chore` | nessun bump da soli |

Regole operative:

1. I commit sono creati **solo su richiesta esplicita** dell'utente.
2. Ogni commit usa Conventional Commits con oggetto esplicativo; il corpo spiega
   cosa cambia e perché quando il contesto non è ovvio.
3. Una release:
   - aggiorna `CHANGELOG.md` spostando le voci da `[Unreleased]` a `[X.Y.Z]` con data;
   - aggiorna `version` nel workspace;
   - crea un commit `chore(release): vX.Y.Z` e un tag annotato `vX.Y.Z`.
4. Non si modifica manualmente la versione di un singolo crate.
5. Prima di `1.0.0` la stabilità non è garantita; comunque ogni breaking change
   va esplicitamente segnalata nel commit e nel changelog.

## Contratti versionati separatamente

- **Report schema:** `argus_report::REPORT_SCHEMA_VERSION` (`1.0`). Una modifica
  incompatibile richiede una nuova major e un piano di migrazione dei lettori.
- **API HTTP:** prefisso `/api/v1`. Un cambiamento incompatibile richiede `/api/v2`
  o un periodo di deprecazione documentato.
- **Configurazione:** campi sconosciuti rifiutati (`deny_unknown_fields`); ogni
  cambiamento di schema va documentato e testato.
- **STIX:** versione dello standard (2.1) e test di validazione schema; non segue
  il SemVer del software.

## Riproducibilità

- `Cargo.lock` è versionato.
- `rust-toolchain.toml` fissa Rust `1.100.1`.
- Le release devono essere costruite con `--locked` e registrare SBOM e hash degli
  artefatti.
- Il versioning degli artefatti di analisi è descritto in
  [`README.md`](../README.md#riproducibilità) e [`architecture.md`](architecture.md).
