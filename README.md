# ARGUS

**Dynamic Malware Behavior Analysis Sandbox** — riscrittura Rust del progetto di tesi.

[![Status](https://img.shields.io/badge/status-release%20candidate%20M7-orange.svg)](#stato-del-progetto)
[![Version](https://img.shields.io/badge/version-0.2.0-blue.svg)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-1.100.1-orange.svg)](rust-toolchain.toml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#licenza)

---

## Cos'è

ARGUS è una sandbox self-hosted per l'**analisi dinamica del comportamento di malware**. Un analista o un sistema automatizzato invia un campione sospetto; ARGUS lo esegue in una macchina virtuale KVM/QEMU isolata e monouso, raccoglie telemetria da più livelli e produce artefatti pronti per la threat intelligence.

Il profilo **Linux Debian 12** (`linux-debian-minimal`) è il profilo primario ed è verificato end-to-end su KVM: boot della VM, esecuzione del campione, raccolta auditd/Frida/PCAP, analisi, report e STIX. La pipeline **Windows 10/11** (`windows-10-default`) è presente come profilo secondario, ma richiede ancora la Golden Image e il parser EVTX (vedi [Limiti noti](#limiti-noti-e-prossimi-passi)).

Il progetto nasce come tesi triennale in Informatica (Università degli Studi di Salerno, A.A. 2024/2025), *"ARGUS: A Dynamic Malware Behavior Analysis Sandbox"*. Il prototipo Python originale è conservato in `../legacy/` come riferimento storico e **non** fa parte del nuovo repository. Questa riscrittura trasforma il prototipo universitario in un progetto Rust sicuro, riproducibile e distribuibile.

Il software host è scritto in **Rust** (API, worker, hypervisor, collector, analisi, report, CLI e UI WebAssembly). Il guest Linux usa una Debian 12 minimale con QEMU Guest Agent, auditd, Frida server e un launcher Rust dedicato; il guest Windows usa QEMU Guest Agent, Sysmon, Frida e un launcher Rust.

## Obiettivi

1. **Isolamento reale:** ogni campione gira in una VM KVM/QEMU monouso creata da un overlay qcow2 con backing file read-only; utente guest non privilegiato; nessun egress verso Internet; nessuna condivisione host-guest.
2. **Pipeline affidabile:** submission → coda persistente → provisioning → boot → trasferimento → esecuzione → raccolta → analisi → report → cleanup, con stati persistiti, timeout, cancellazione e crash recovery.
3. **Telemetria multi-livello:** auditd, chiamate API Frida (frequenze e argomenti con limiti espliciti), traffico di rete PCAP; su Windows raccolta Sysmon EVTX e Frida.
4. **Correlazione:** eventi normalizzati e correlati tramite `ProcessGuid`/`ParentProcessGuid`, non per substring del nome file; albero dei processi completo, inclusi i figli generati dal campione.
5. **Threat intelligence:** report JSON versionato e limitato, eventi completi in NDJSON, manifest con SHA-256, IOC deduplicati, finding con evidenze e mapping MITRE ATT&CK, bundle STIX 2.1 valido.
6. **Operabilità:** PostgreSQL come fonte di verità, coda in DB, worker con lease, API autenticata con scope e audit, rate limit, metriche Prometheus, log strutturati, retention e riconciliazione degli orfani.
7. **Riproducibilità:** Golden Image Linux costruita in modo dichiarativo, versionata e verificata con manifest/hash; provenienza completa per ogni analisi; SBOM CycloneDX.
8. **Qualità:** test unitari, integrazione PostgreSQL, golden test, E2E Linux su KVM, CI, `cargo fmt`, `cargo clippy -D warnings`, `cargo deny`, documentazione architetturale e threat model.

## Ambito

### In scope

- Analisi dinamica di campioni Linux (profilo primario) e predisposizione per Windows (profilo secondario).
- Host software e servizi in Rust: API, worker, orchestrazione, hypervisor, collector, analisi, report, CLI (`argusctl`) e UI (`web/`).
- Golden Image riproducibili: Debian 12 minimal con auditd/QGA/launcher/Frida; pipeline Windows 10/11 con Sysmon.
- Rete per-run isolata e modalità di egress simulato (DNS/HTTP/HTTPS finti) con cattura completa; nessun NAT o accesso a Internet.
- Report JSON versionato, NDJSON, PCAP, manifest e bundle STIX 2.1.
- API REST autenticata e versionata, admin images, UI web, CLI operativa, retention e metriche interne.
- Deployment con Docker Compose full-stack (PostgreSQL + API/UI + worker) e unit systemd.

### Fuori scope o follow-up dichiarati

- Sandbox kernel-level, bare-metal, hypervisor diversi da KVM/QEMU.
- Guest macOS/Android; altri sistemi richiedono un nuovo `GuestAdapter`.
- Classificazione ML dei campioni, decompilazione, analisi statica avanzata.
- Multi-tenancy SaaS, orchestrazione multi-cluster, rate limiter distribuito per più repliche API.
- Egress reale verso Internet per campioni non fidati (vietato).
- Bypass garantito di ogni tecnica anti-VM/anti-sandbox.
- OIDC/OAuth2 PKCE e login SSO: l'autenticazione attuale è basata su API key (ADR-0009).

## Stato del progetto

Versione corrente: **0.2.0** (release candidate M7).

| Milestone | Contenuto | Stato |
|---|---|---|
| M0 | Workspace Rust, toolchain, CI, docs, ADR, versioning | Completato |
| M1 | Dominio, persistenza PostgreSQL, coda DB, object store, API submit/status/cancel, worker core | Completato e testato |
| M2 | Hypervisor QEMU/KVM con `GuestAdapter` estensibile (Linux/Windows), overlay, QMP/QGA, rete isolata, cleanup, reconciler | Completato e verificato su KVM/QEMU locale |
| M3 | Golden Image: Linux Debian 12 minimal (primaria) + pipeline Windows (secondaria) | Linux: pipeline, build, smoke test ed E2E verificati su host KVM. Windows: pipeline pronta, build su host laboratorio |
| M4 | Analisi E2E benigna con artefatti e report; worker reale | Operativo: worker QEMU, collector auditd, process tree, report/artifact API; E2E Linux verificato |
| M5 | Cattura rete e trace Frida dettagliate | Operativo: `network_mode=simulated` loopback, parser PCAP bounded, Frida trace con limiti; E2E Linux verificato |
| M6 | Correlazione, regole, IOC, ATT&CK, STIX | Operativo su eventi Linux: correlazione PID/ProcessGuid sintetico, regole TOML versionate, IOC bounded, finding ATT&CK, bundle STIX 2.1 validato contro schema OASIS, API `/events`, `/api-calls`, `/network`, `/stix`; E2E Linux verificato |
| M7 | Auth, UI, metriche, packaging, security review, release | Operativo: auth `dev`/`api_key` con scope e audit, rate limit, request ID, admin images, UI Leptos/WASM con CSP, CLI `argusctl`, metriche API/worker, retention `--dry-run`, Compose full-stack, systemd, SBOM, docs/threat model; OIDC PKCE e TLS esterno restano follow-up |

La roadmap completa e le invarianti di sicurezza sono in [`AGENTS.md`](AGENTS.md). Le decisioni architetturali sono in [`docs/adr/`](docs/adr/).

## Architettura in breve

```mermaid
flowchart LR
  U[Client / Web UI / argusctl] -->|upload e API| API[argus-api]
  API -->|autenticazione, scope, audit| DB[(PostgreSQL)]
  API -->|CAS atomico| CAS[(Object store)]
  API -->|analysis QUEUED| DB
  W[argus-worker] -->|claim con lease| DB
  W --> H[argus-hypervisor]
  H --> Q[QEMU/KVM + overlay qcow2]
  Q --> G[Golden Image read-only: Linux primario / Windows secondario]
  W --> C[argus-collectors: auditd, Frida, PCAP]
  C --> A[argus-analysis: eventi, process tree, IOC, regole]
  A --> R[argus-report: report JSON, manifest, STIX 2.1]
  R --> CAS
  R --> DB
  API --> UI[UI WASM servita su /ui/]
```

- **Control plane:** `argus-api` valida, salva il campione, accoda, autentica le richieste, applica rate limit e audit, e serve stato/report/UI.
- **Data plane:** `argus-worker` possiede VM, rete per-run, collector, analisi, persistenza artefatti e cleanup.
- **Store:** PostgreSQL è la fonte di verità per analisi, coda, API key, immagini e audit; i blob stanno in un object store content-addressed locale.
- **Confini:** QEMU/KVM e virtio separano guest e host; QMP/QGA/launcher sono canali controllati; ogni run ha rete (`restrict=on`) e overlay dedicati.
- **Artefatti:** `events`, `process_tree`, `network`, `pcap`, `frida_trace`, `frida_summary`, `audit_log`, `report`, `stix`; il profilo Windows esporta anche `sysmon_evtx` come artefatto.

Dettagli in [`docs/architecture.md`](docs/architecture.md).

## Requisiti

### Deployment con Docker Compose (consigliato)

- Linux x86_64 con virtualizzazione hardware **KVM**; se l'host è una VM serve nested virtualization.
- **Docker** e **Docker Compose** con daemon attivo.
- `/dev/kvm` accessibile; `KVM_GID=$(stat -c '%g' /dev/kvm)` da impostare in `deploy/.env`.
- **Golden Image Linux** `.qcow2` fornita dall'operatore (non è nel repository).
- Rete disponibile durante il primo build delle immagini (crate Rust, `wasm-bindgen-cli`, devkit Frida).
- Almeno 8 GB di RAM (16 GB consigliati) e spazio disco per golden image, overlay e artefatti.
- La UI viene compilata dentro l'immagine API; non serve Node né toolchain WASM sull'host.

### Sviluppo

- **Rust 1.100.1** — installato automaticamente da `rust-toolchain.toml` tramite `rustup`.
- `cargo`, `rustfmt`, `clippy` (componenti del toolchain).
- `git`.
- **PostgreSQL 16+** per API/store; in sviluppo si usa il servizio pinned in `compose.yaml` (Docker Compose). I test di integrazione usano `ARGUS_TEST_DATABASE_URL`; in alternativa, solo per sviluppo senza Docker, `ARGUS_TEST_EMBEDDED=1` avvia un PostgreSQL temporaneo scaricato da `postgresql_embedded`.
- Per costruire la UI fuori Docker: target `wasm32-unknown-unknown` e `wasm-bindgen-cli` `0.2.131` (versione in `web/Cargo.lock`), poi `scripts/build-web.sh`.
- `just` opzionale per i task (`just check`, `just ci`).
- `cargo-deny` opzionale in locale; eseguito in CI.

### Laboratorio per l'analisi reale

- CPU x86_64 con **KVM**; kernel Linux con QEMU/KVM (`qemu-system-x86_64`, `qemu-img`).
- QEMU usa `-machine q35,accel=kvm`, QMP/QGA e `filter-dump` per il PCAP; non serve `tcpdump` di sistema.
- Per costruire la Golden Image Linux: Debian 12 genericcloud qcow2, Frida server Linux 17.32.3, launcher Rust statico (`x86_64-unknown-linux-musl`), `argus-pause.so`, `xorriso`/`genisoimage`/`mkisofs`, `jq`, `sha256sum`, `socat`; il guest usa cloud-init + bash (nessun Packer/PowerShell).
- Per la Golden Image Windows: Packer >= 1.10 con plugin QEMU >= 1.1.3, Windows ISO, `virtio-win` ISO, Sysmon, Frida e launcher Windows.
- **Debian 12 genericcloud x86_64**, **Frida server Linux**, launcher, lock e **Windows ISO**, `virtio-win`, Sysmon, Frida Windows sono **input operatore non ridistribuiti** nel repository.
- PostgreSQL 16+; isolamento QEMU user-mode con `restrict=on` (nessun NAT/bridge verso Internet).
- Host dedicato: il malware va eseguito **solo** su una macchina di laboratorio isolata, mai su workstation o runner CI.

### Vincoli

- Nessun nuovo codice Python di produzione.
- Nessun campione malevolo, ISO, immagine VM, PCAP/EVTX grande o segreto in Git.
- Nessuna VM di analisi collegata a NAT/bridge con accesso a Internet.
- Il team/operatore è responsabile della conformità legale e delle licenze dei campioni e dei software guest.

## Quick start

### 1. Stack completo con Docker Compose (deployment rapido)

Il percorso consigliato per un host Linux con KVM è il Compose di produzione:

```bash
cd argus_rust

# Configurazione locale (deploy/.env è ignorato da Git)
cp deploy/.env.example deploy/.env
# Modificare almeno:
#   POSTGRES_PASSWORD=...
#   KVM_GID=$(stat -c '%g' /dev/kvm)
#   ARGUS_LINUX_IMAGE=/percorso/argus-linux-golden.qcow2

./scripts/compose.sh up -d --build
./scripts/compose.sh ps
```

La prima build compila Rust, UI WASM e immagine worker con QEMU; può richiedere alcuni minuti. L'immagine API include `argus-api` e `argusctl`. Poi creare la prima API key:

```bash
./scripts/compose.sh exec -T api \
  argusctl admin key-create --name admin --scopes submit,read,admin
```

Il comando stampa `api_key` una sola volta: usarla in UI o in `argusctl`. La UI è servita su `http://127.0.0.1:8080/ui/`; API e UI sono esposte solo su loopback.

Comandi operativi:

```bash
./scripts/compose.sh logs -f api worker
./scripts/compose.sh down          # ferma mantenendo i volumi
./scripts/compose.sh down -v       # distruttivo: cancella DB e dati
```

Il worker richiede `/dev/kvm` (passato come device e `group_add` con `KVM_GID`) e monta la golden image read-only in `/var/lib/argus/images/linux-debian-minimal.qcow2`. API e worker condividono il volume `argus_data`. Dettagli in [`docs/operations.md`](docs/operations.md) e [`deploy/README.md`](deploy/README.md).

### 2. Sviluppo e test

```bash
cd argus_rust

rustup show                 # verifica la toolchain 1.100.1
cargo test --workspace
cargo run -p argus-cli -- version
cargo run -p argus-cli -- --version

# Opzionale, se just è installato
just check
```

Output atteso di `argusctl version`:

```text
argusctl 0.2.0
```

#### PostgreSQL locale per sviluppo

```bash
cp .env.example .env
docker compose up -d postgres
docker compose ps

set -a; . ./.env; set +a
cargo test --workspace
```

Il servizio ascolta solo su `127.0.0.1:5432`, crea i database `argus` e `argus_test` al primo avvio e usa il volume `argus_postgres_data`. `docker compose down -v` azzera i dati (distruttivo). La CI GitHub Actions usa un servizio PostgreSQL pinned equivalente e imposta `ARGUS_TEST_DATABASE_URL`.

Senza Docker, impostare `ARGUS_TEST_EMBEDDED=1` fa avviare un PostgreSQL temporaneo solo ai test di integrazione tramite `postgresql_embedded` (richiede rete al primo setup).

#### Sviluppo locale di API e worker

```bash
set -a; . ./.env; set +a
export ARGUS_GOLDEN_IMAGE=/percorso/argus-linux-golden.qcow2
cargo run -p argus-api
# in un altro terminale:
cargo run -p argus-worker
```

In `auth.mode=dev` l'API accetta `ARGUS_API_KEY` (default `.env.example`: `change-me`) solo con bind loopback. Per la UI in sviluppo: `scripts/build-web.sh` e `ARGUS_WEB_DIR=web/dist`.

## API, autenticazione e UI

### Endpoint principali

- `POST /api/v1/analyses` — multipart con campo `file` (e opzionali `profile`, `network_mode`); salva nel CAS, calcola SHA-256, crea analisi `queued`, risponde `202` con `Location`.
- `GET /api/v1/analyses?limit=&cursor=&status=` — lista paginata a cursore.
- `GET /api/v1/analyses/{id}` — stato dell'analisi.
- `POST /api/v1/analyses/{id}/cancel` — richiesta di cancellazione.
- `GET /api/v1/analyses/{id}/report` — report JSON versionato.
- `GET /api/v1/analyses/{id}/events?limit=&cursor=` — eventi normalizzati paginati.
- `GET /api/v1/analyses/{id}/api-calls` — chiamate Frida paginate.
- `GET /api/v1/analyses/{id}/network` — riepilogo rete.
- `GET /api/v1/analyses/{id}/stix` — bundle STIX 2.1.
- `GET /api/v1/analyses/{id}/artifacts` — manifest artefatti.
- `GET /api/v1/analyses/{id}/artifacts/{kind}` — download artefatto (il kind `sample` è disabilitato di default).
- `GET/POST /api/v1/admin/images` — registro immagini (scope `admin`).
- `GET /api/v1/openapi.json` — specifica OpenAPI 3.1 generata (pubblica).
- `GET /healthz`, `GET /readyz` — health/readiness non autenticati (`readyz` verifica repository e blob store).
- `GET /ui/` — UI Leptos/WASM servita da `argus-api` con CSP e header di sicurezza.
- `GET /metrics` — metriche Prometheus sui listener interni (API `127.0.0.1:9090`, worker `127.0.0.1:9091`; non esposti dal Compose).

Tutte le route protette `/api/v1/*` richiedono `Authorization: Bearer <API key>`. I file di esempio, i secret locali e i database non sono esposti dall'API.

### Autenticazione e autorizzazione

- `auth.mode = "dev"`: una singola API key via `ARGUS_API_KEY`, consentita solo con `api_bind_addr` loopback; pensata per sviluppo e test.
- `auth.mode = "api_key"`: chiavi ad alta entropia salvate come hash SHA-256 in PostgreSQL, con scope `submit`, `read`, `admin`, scadenza e revoca. La chiave in chiaro è mostrata una sola volta da `argusctl admin key-create`.
- Rate limit per chiave (`auth.rate_limit_per_minute`, finestra di 60 secondi), header `X-Request-Id` accettato/generato, audit log per submit/cancel/download/admin.
- Download del campione grezzo disabilitato di default (`allow_sample_download=false`).
- OIDC/OAuth2 PKCE non è ancora implementato; ADR-0009 documenta il gap e l'API scope/audit è pronta per l'integrazione con un provider reale.

### UI Web

- Frontend **Leptos 0.8 CSR** compilato in WASM in `web/`; bootstrap in `web/dist/app.js` (esterno per rispettare la CSP `script-src 'self'`).
- Servita da `argus-api` su `/ui/` con CSP, `nosniff`, `no-referrer` e `X-Frame-Options: DENY`.
- Visualizza lista analisi, submit, polling dello stato, finding/IOC/process tree/network/timeline, download report/STIX e cancellazione.
- La API key è salvata in `localStorage` del browser: usare HTTPS/ reverse proxy in produzione.
- Build locale: `scripts/build-web.sh`; dettagli in [`web/README.md`](web/README.md).

### CLI `argusctl`

```bash
argusctl --api-url http://127.0.0.1:8080 --api-key "$ARGUS_API_KEY" submit sample.bin \
  --profile linux-debian-minimal --network-mode isolated
argusctl --api-url http://127.0.0.1:8080 --api-key "$ARGUS_API_KEY" status <analysis-id>
argusctl --api-url http://127.0.0.1:8080 --api-key "$ARGUS_API_KEY" report <analysis-id> > report.json
argusctl --api-url http://127.0.0.1:8080 --api-key "$ARGUS_API_KEY" cancel <analysis-id>
argusctl --api-url http://127.0.0.1:8080 --api-key "$ARGUS_API_KEY" export-stix <analysis-id> > stix.json
argusctl doctor
argusctl admin key-create --name admin --scopes submit,read,admin
argusctl admin key-list
argusctl admin key-revoke <key-id>
argusctl admin image-add --help
argusctl admin image-list
argusctl retention cleanup --dry-run
```

`--api-url` e `--api-key` possono essere omessi usando `ARGUS_API_URL` e `ARGUS_API_KEY`. I comandi `admin` e `retention` accedono direttamente a PostgreSQL tramite la configurazione (`ARGUS_CONFIG` / `ARGUS_DATABASE_URL`).

## Pipeline di analisi e Golden Image

### Linux Debian — profilo primario (`linux-debian-minimal`)

La pipeline è in [`guest/linux/`](guest/linux/README.md). È bash/cloud-init lato host/guest, senza Packer o PowerShell. Il flusso operativo è:

1. Creazione dell'overlay qcow2 con backing file read-only.
2. Boot QEMU con `q35,accel=kvm`, QMP, QGA e virtio.
3. Trasferimento del campione, esecuzione come utente `argus` non privilegiato, attach Frida spawn-before-resume.
4. Raccolta auditd, trace Frida, PCAP (`filter-dump`), eventi normalizzati, albero processi, IOC, finding e STIX.
5. Cleanup della VM/overlay e persistenza artefatti/report nel CAS e in PostgreSQL.

La build della Golden Image richiede gli input operatore elencati in [`guest/linux/README.md`](guest/linux/README.md) (Debian 12 genericcloud, Frida server 17.32.3, launcher musl statico, `argus-pause.so`, lock compilato). Output: `argus-linux-golden.qcow2` (0444), `image-manifest.json`, `.sha256` e `guest-marker.json`.

### Windows — profilo secondario (`windows-10-default`)

La pipeline Packer/autounattend/PowerShell è in [`guest/windows/`](guest/windows/README.md). Gli script `.ps1` sono eseguiti **dentro la VM Windows**; sull'host Linux si usano solo `guest/windows/scripts/*.sh`. Richiede host laboratorio con Packer, Windows ISO, virtio-win, Sysmon, Frida server e launcher Windows pinned.

Stato attuale: la pipeline è pronta e documentata, ma la Golden Image Windows non è stata costruita in questo ambiente. Il guest adapter esporta `sysmon_evtx` come artefatto; il parsing EVTX/normalizzazione in eventi, finding e report è un follow-up (vedi [Limiti noti](#limiti-noti-e-prossimi-passi)). Per questo il profilo Windows non è ancora end-to-end come Linux.

## Deployment

### Compose full-stack

`deploy/compose.prod.yaml` definisce PostgreSQL, API/UI e worker QEMU/KVM. I Dockerfile in `deploy/docker/` sono self-contained:

- `argus-api.Dockerfile`: compila UI WASM in una stage `web-builder`, compila `argus-api` e `argusctl`, espone `/healthz` per l'healthcheck.
- `argus-worker.Dockerfile`: include QEMU, `argus-worker` e `argusctl`; usa UID/GID `10001` condiviso con l'API per il volume `argus_data`.

`scripts/compose.sh` carica sempre `deploy/.env` e `deploy/compose.prod.yaml`, evitando conflitti con il `.env` di sviluppo. Variabili principali in `deploy/.env.example`: `POSTGRES_PASSWORD`, `KVM_GID`, `ARGUS_LINUX_IMAGE`, `ARGUS_API_PORT`, `ARGUS_CONFIG_FILE`.

### systemd (bare-metal)

Le unit in `deploy/systemd/` installano `argus-api`, `argus-worker` e il timer giornaliero `argus-retention` come servizi non privilegiati:

- `argus-api.service`: utente `argus`, config `/etc/argus/argus.toml`, web in `/usr/share/argus/web`, hardening `ProtectSystem=strict`, `PrivateTmp`, `MemoryDenyWriteExecute`.
- `argus-worker.service`: gruppo supplementare `kvm`, `DeviceAllow=/dev/kvm` e `/dev/net/tun`, nessun `MemoryDenyWriteExecute` (QEMU richiede mapping eseguibili).
- `argus-retention.service` + `.timer`: esegue `argusctl retention cleanup` ogni giorno.

Variabili in `deploy/systemd/argus.env.example`; setup completo in [`docs/operations.md`](docs/operations.md). In un'installazione systemd i dati stanno in `/var/lib/argus`, la web UI in `/usr/share/argus/web` e i binari in `/usr/local/bin`.

### Retention

`argusctl retention cleanup [--dry-run]` elimina solo analisi terminali e relativi dati scaduti; default 30 giorni per artefatti grandi (PCAP/NDJSON/trace), 90 giorni per analisi/report/STIX. Le kind `report` e `stix` sono protette durante l'artifact pruning e i blob CAS vengono cancellati solo se non referenziati. In Compose la retention non è ancora schedulata automaticamente: usare cron/systemd timer sul host oppure `./scripts/compose.sh exec -T worker argusctl retention cleanup`.

### SBOM e verifica

```bash
scripts/sbom.sh target/sbom   # un file CycloneDX JSON per crate
cargo deny check
```

## Struttura del repository

```text
argus_rust/
├── AGENTS.md                 # contratto operativo per agenti e sviluppatori
├── Cargo.toml                # workspace, versione SemVer unica, lints
├── Cargo.lock
├── rust-toolchain.toml       # toolchain pinned
├── rustfmt.toml
├── deny.toml                 # policy cargo-deny
├── justfile                  # task locali
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── compose.yaml              # PostgreSQL di sviluppo/test
├── config/                   # configurazione di esempio
├── crates/
│   ├── argus-domain/         # tipi puri, stato, ID, errori, porte
│   ├── argus-config/         # configurazione tipizzata e validazione
│   ├── argus-hypervisor/     # QEMU/KVM, QMP, QGA, GuestAdapter, overlay, rete, simulatore
│   ├── argus-collectors/     # parser auditd, Frida, PCAP
│   ├── argus-frida/          # binding/collector Frida e script embedded
│   ├── argus-analysis/       # normalizzazione, correlazione, regole, IOC
│   ├── argus-report/         # report versionato, manifest, STIX
│   ├── argus-store/          # PostgreSQL, migrazioni, object store, retention
│   ├── argus-orchestrator/   # workflow, lease, timeout, cleanup
│   ├── argus-api/            # API HTTP/OpenAPI, auth, audit, UI statica
│   ├── argus-worker/         # worker di analisi e metriche
│   ├── argus-cli/            # binario argusctl
│   └── argus-testkit/        # fake, repository in memoria e fixture
├── docs/
│   ├── architecture.md
│   ├── threat-model.md
│   ├── guest-image.md
│   ├── operations.md
│   ├── versioning.md
│   └── adr/
├── guest/linux/              # pipeline Golden Image Debian 12: cloud-init, launcher, scripts
├── guest/windows/            # pipeline Golden Image Windows: Packer, provisioning, launcher, scripts
├── web/                      # UI Leptos/WASM (Cargo workspace separato)
├── fixtures/                 # fixture sintetiche/benigne sanificate
├── deploy/
│   ├── compose.prod.yaml     # stack full: PostgreSQL + API/UI + worker
│   ├── docker/               # Dockerfile API/worker
│   ├── systemd/              # unit e timer
│   └── .env.example          # variabili per Compose
└── scripts/                  # build-web.sh, compose.sh, sbom.sh
```

Il prototipo Python legacy vive in `../legacy/` e non viene compilato né eseguito dal nuovo progetto. File locali come `.env`, `deploy/.env`, `secrets/`, `target/` e `web/dist/pkg/` sono ignorati da Git.

## Sicurezza

- I campioni sono **codice ostile**: non vanno mai eseguiti sull'host, su un runner CI o su una macchina personale.
- La VM di analisi non deve avere egress reale verso Internet; il default è `isolated`, con modalità `simulated` per il traffico finto e catturato. QEMU usa `restrict=on`.
- L'API richiede autenticazione/autorizzazione in produzione; upload, path e input guest sono sempre validati e limitati.
- Le API key sono hashate a riposo, hanno scope e possono essere revocate; il download del campione è disabilitato di default.
- La UI usa CSP e non usa `innerHTML` con dati non fidati; in produzione va esposta dietro HTTPS (reverse proxy non incluso nel repository).
- Il modello di minaccia e le invarianti MUST/NEVER sono in [`docs/threat-model.md`](docs/threat-model.md) e [`AGENTS.md`](AGENTS.md).
- Per segnalazioni di sicurezza vedere [`SECURITY.md`](SECURITY.md).

## Sviluppo, commit e versioning

- **Commit:** solo su richiesta esplicita dell'utente; ogni commit usa **Conventional Commits** con messaggio esplicativo (oggetto + corpo quando serve). Esempi: `feat(domain): add analysis state machine`, `fix(hypervisor): terminate capture on failure`, `docs: document golden image pipeline`.
- **Branch:** `main` stabile; cambiamenti tramite branch/PR in un flusso collaborativo.
- **Semantic Versioning 2.0.0:** `MAJOR.MINOR.PATCH`; prima di `1.0.0` le modifiche incompatibili incrementano `MINOR`, funzionalità `MINOR`, correzioni `PATCH`. Le release sono taggate `vX.Y.Z` e accompagnate da aggiornamento di `CHANGELOG.md`.
- **Schema report/API:** versionati separatamente dal versionamento del software; vedi [`docs/versioning.md`](docs/versioning.md).
- Dettagli su stile, test e dipendenze in [`CONTRIBUTING.md`](CONTRIBUTING.md) e [`AGENTS.md`](AGENTS.md).

## Limiti noti e prossimi passi

- **Windows non ancora end-to-end:** Golden Image Windows da costruire su host Packer/KVM; parser EVTX/Sysmon e normalizzazione in eventi/finding/report non implementati (l'artefatto `sysmon_evtx` viene raccolto).
- **OIDC/OAuth2 PKCE:** non implementato; autenticazione solo API key (ADR-0009).
- **TLS/reverse proxy:** non incluso; l'API parla HTTP ed è esposta solo su loopback nel Compose. Per accesso esterno servono Caddy/nginx con HTTPS.
- **Retention in Compose:** il servizio/CLI esiste, ma non c'è ancora un job schedulato nel Compose.
- **Amministrazione chiavi via UI/API:** creazione/revoca solo via `argusctl admin` e DB diretto; le immagini hanno API admin.
- **Osservabilità:** `/metrics` esiste su API e worker ma non è pubblicato né collegato a Prometheus/Grafana/alerting.
- **Backup/restore:** procedure documentate, automazione non inclusa.
- **Scalabilità multi-istanza:** rate limit in memoria per processo API; per più repliche serve un limiter condiviso.
- **CI:** test Rust, Clippy, deny, check WASM e SBOM; build Docker/Compose smoke test non ancora in CI.
- **systemd:** unit presenti e validate sintatticamente; installazione runtime testata solo su host con Compose.

## Documentazione

- [`AGENTS.md`](AGENTS.md) — contesto, obiettivo, architettura target, invarianti, roadmap e regole per agenti.
- [`docs/architecture.md`](docs/architecture.md) — architettura, componenti, flusso, contratti.
- [`docs/threat-model.md`](docs/threat-model.md) — asset, avversari, confini, minacce e mitigazioni.
- [`docs/guest-image.md`](docs/guest-image.md) — requisiti e pipeline della Golden Image.
- [`docs/operations.md`](docs/operations.md) — deployment, configurazione, storage, retention, osservabilità.
- [`docs/versioning.md`](docs/versioning.md) — Semantic Versioning, Conventional Commits, release.
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (inclusi ADR-0003 frontend Leptos/WASM e ADR-0009 auth/retention).
- [`web/README.md`](web/README.md) — build e architettura della UI WASM.
- [`deploy/README.md`](deploy/README.md) — risorse di deployment.

## Licenza

Il progetto è distribuito sotto doppia licenza **MIT OR Apache-2.0**, come i più comuni progetti Rust.

- [`LICENSE-MIT`](LICENSE-MIT)
- [`LICENSE-APACHE`](LICENSE-APACHE)

Puoi scegliere una delle due licenze. La scelta è provvisoria e può essere modificata dall'autore prima della pubblicazione; eventuali contributi esterni richiederanno un CLA/DCO da definire.
