# ARGUS

**Dynamic Malware Behavior Analysis Sandbox** — riscrittura Rust del progetto di tesi.

[![Status](https://img.shields.io/badge/status-release%20candidate%20M7-orange.svg)](#stato-del-progetto)
[![Version](https://img.shields.io/badge/version-0.2.0-blue.svg)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-1.100.1-orange.svg)](rust-toolchain.toml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#licenza)

---

## Cos'è

ARGUS è una sandbox self-hosted per l'**analisi dinamica del comportamento di malware Windows**. Un analista o un sistema automatizzato invia un campione sospetto; ARGUS lo esegue in una macchina virtuale Windows isolata e monouso, raccoglie telemetria da più livelli e produce artefatti pronti per la threat intelligence.

Il progetto nasce come tesi triennale in Informatica (Università degli Studi di Salerno, A.A. 2024/2025), *"ARGUS: A Dynamic Malware Behavior Analysis Sandbox"*. Il prototipo Python originale è conservato in `../legacy/` come riferimento storico e **non** fa parte del nuovo repository. Questa riscrittura punta a trasformare il prototipo universitario in un progetto reale, sicuro, riproducibile e pubblicabile.

Il software host è scritto in **Rust**. Il guest Windows utilizza componenti di instrumentazione maturi e confinati (Sysmon, Frida, QEMU Guest Agent) insieme a un launcher/agente Rust dedicato.

## Obiettivi

1. **Isolamento reale:** ogni campione gira in una VM KVM/QEMU monouso creata da un overlay qcow2 con backing file read-only; utente guest non privilegiato; nessun egress verso Internet; nessuna condivisione host-guest.
2. **Pipeline affidabile:** submission → coda persistente → provisioning → boot → trasferimento → esecuzione → raccolta → analisi → report → cleanup, con stati persistiti, timeout, cancellazione e crash recovery.
3. **Telemetria multi-livello:** Sysmon EVTX, chiamate API Frida (frequenze e argomenti con limiti espliciti), traffico di rete PCAP.
4. **Correlazione:** eventi normalizzati e correlati tramite `ProcessGuid`/`ParentProcessGuid`, non per substring del nome file; albero dei processi completo, inclusi i figli generati dal campione.
5. **Threat intelligence:** report JSON versionato e limitato, eventi completi in NDJSON, manifest con SHA-256, IOC deduplicati, finding con evidenze e mapping MITRE ATT&CK, bundle STIX 2.1 valido.
6. **Operabilità:** PostgreSQL come fonte di verità, coda in DB, worker multipli, metriche Prometheus, tracing strutturato, retention e riconciliazione degli orfani.
7. **Riproducibilità:** Golden Image Windows costruita in modo dichiarativo, versionata e verificata; provenienza completa per ogni analisi.
8. **Qualità:** test unitari, integrazione, golden test, CI, `cargo fmt`, `cargo clippy -D warnings`, `cargo deny`, documentazione architetturale e threat model.

## Ambito

### In scope

- Analisi dinamica di campioni Linux (profilo primario) e Windows (secondario) in VM KVM/QEMU.
- Host software e servizi in Rust (API, worker, orchestrazione, collector, analisi, report, CLI).
- Golden Image riproducibili: Debian 12 minimal con auditd/QGA/launcher/Frida (primaria) e Windows 10/11 x64 con Sysmon (secondaria).
- Rete per-run isolata e modalità di egress simulato (DNS/HTTP/HTTPS finti) con cattura completa.
- Report JSON versionato, NDJSON, PCAP, manifest e STIX 2.1.
- API REST autenticata, UI web e CLI operativa.

### Fuori scope (prima release)

- Sandbox kernel-level, bare-metal, hypervisor diversi da KVM/QEMU.
- Guest macOS/Android (Linux Debian e Windows sono supportati; l'architettura `GuestAdapter` è pronta per altri sistemi).
- Classificazione ML dei campioni, decompilazione, analisi statica avanzata.
- Multi-tenancy SaaS, orchestrazione multi-cluster.
- Egress reale verso Internet per campioni non fidati (vietato).
- Bypass garantito di ogni tecnica anti-VM/anti-sandbox.

## Stato del progetto

Versione corrente: **0.2.0** (release candidate M7: hypervisor, Golden Image, worker reale, rete/Frida, analisi/STIX, prodotto).

| Milestone | Contenuto | Stato |
|---|---|---|
| M0 | Workspace Rust, toolchain, CI, docs, ADR, versioning | Base pronta |
| M1 | Dominio, persistenza PostgreSQL, coda DB, object store, API submit/status/cancel, worker core | Base pronta |
| M2 | Hypervisor QEMU/KVM con `GuestAdapter` estensibile (Linux/Windows), overlay, QMP/QGA, rete isolata, cleanup, reconciler | Base pronta e verificata su KVM/QEMU locale |
| M3 | Golden Image: Linux Debian 12 minimal (primaria) + Windows pipeline (secondaria) | Linux: pipeline, build, smoke test ed E2E verificati su host KVM; Windows: pipeline pronta, build su host laboratorio |
| M4 | Analisi E2E benigna con artefatti e report; worker reale | Operativo: worker QEMU, collector auditd, process tree, report/artifact API; E2E Linux verificato |
| M5 | Cattura rete e trace Frida dettagliate | Operativo: `network_mode=simulated` loopback, parser PCAP bounded, Frida trace dettagliata con limiti; E2E Linux verificato |
| M6 | Correlazione, regole, IOC, ATT&CK, STIX | Operativo su eventi Linux normalizzati: correlazione PID/ProcessGuid sintetico, regole TOML versionate, IOC bounded, finding ATT&CK, bundle STIX 2.1 validato contro schema OASIS e API `/events`, `/api-calls`, `/network`, `/stix` paginata; E2E Linux verificato |
| M7 | Auth, UI, metriche, packaging, security review, release | Operativo: API key hashate/scope/`dev` loopback, rate limit, request-id/audit, admin images, UI Leptos/WASM con CSP, CLI `argusctl`, `/metrics` interni, retention job, systemd/container, SBOM, docs/threat model aggiornati; OIDC PKCE resta integrazione con provider reale |

La roadmap completa e le invarianti di sicurezza sono in [`AGENTS.md`](AGENTS.md). Le decisioni architetturali sono in [`docs/adr/`](docs/adr/).

## Architettura in breve

```mermaid
flowchart LR
  U[Client / Web UI] -->|upload campione| API[argus-api]
  API -->|CAS atomico| CAS[(Object store)]
  API -->|analysis QUEUED| DB[(PostgreSQL)]
  W[argus-worker] -->|claim con lease| DB
  W --> H[argus-hypervisor]
  H --> Q[QEMU/KVM + overlay qcow2]
  Q --> G[Guest Golden Image read-only: Linux primary / Windows secondary]
  W --> C[argus-collectors]
  C --> A[argus-analysis]
  A --> R[argus-report]
  R --> CAS
  R --> DB
```

- **Control plane:** `argus-api` valida, salva il campione, accoda e serve stato/report.
- **Data plane:** `argus-worker` possiede VM, rete, collector e cleanup.
- **Report e trace:** l'API espone `GET /api/v1/analyses/{id}/report`, `/artifacts` e `/artifacts/{kind}` dopo la finalizzazione (`events`, `network`, `frida_trace`, `frida_summary`, `pcap`, `audit_log`, `report`).
- **Fonte di verità:** PostgreSQL; i blob stanno in un object store content-addressed.
- **Confini:** QEMU/KVM e virtio separano guest e host; QMP/QGA/launcher sono canali controllati; ogni run ha rete e overlay dedicati.

Dettagli in [`docs/architecture.md`](docs/architecture.md).

## Requisiti

### Sviluppo (M0–M3)

- Linux x86_64 (o macOS per lo sviluppo del solo codice host; l'E2E richiede Linux/KVM).
- **Rust 1.100.1** — installato automaticamente da `rust-toolchain.toml` tramite `rustup`.
- `cargo`, `rustfmt`, `clippy` (componenti del toolchain).
- `git`.
- **PostgreSQL 16+** per API/store; in sviluppo si usa il servizio PostgreSQL pinned in `compose.yaml` (richiede Docker Compose). I test di integrazione usano `ARGUS_TEST_DATABASE_URL`; in alternativa, solo per sviluppo senza Docker, `ARGUS_TEST_EMBEDDED=1` avvia un PostgreSQL temporaneo scaricato da `postgresql_embedded`.
- `just` opzionale per i task (`just check`, `just ci`).
- `cargo-deny` opzionale in locale; eseguito in CI.

### Laboratorio per l'analisi reale (M2+)

- CPU x86_64 con virtualizzazione hardware (**KVM**) e, se il laboratorio è esso stesso una VM, nested virtualization abilitata.
- Kernel Linux con KVM, **QEMU/KVM**, `qemu-img`; M2 usa `-machine q35,accel=kvm`, QMP/QGA e `filter-dump` di QEMU per il PCAP, senza `tcpdump` di sistema.
- Per costruire la Golden Image Linux (M3 primaria): Debian 12 genericcloud qcow2, Frida server Linux 17.x, launcher Rust statico (`x86_64-unknown-linux-musl`), `xorriso`/`genisoimage`/`mkisofs`, `jq`, `sha256sum`, `socat`; il guest usa cloud-init + bash (nessun PowerShell/Packer).
- Per la Golden Image Windows (M3 secondaria): Packer >= 1.10 con plugin QEMU >= 1.1.3, Windows ISO, `virtio-win` ISO e artefatti pinned (Sysmon, Frida, launcher).
- Almeno 8 GB di RAM (16 GB consigliati) e disco SSD con spazio per Golden Image, overlay e artefatti; ogni run deve avere quota esplicita.
- **Debian 12 genericcloud x86_64** qcow2, **Frida server Linux**, launcher Rust statico e version lock forniti dall'operatore per il profilo Linux; **Windows ISO**, `virtio-win`, Sysmon e Frida Windows per il profilo secondario: **non sono ridistribuiti** nel repository.
- Tool versionati e documentati nella Golden Image: QEMU Guest Agent, Frida server, launcher Rust, auditd (Linux) / Sysmon (Windows), configurazione di rete.
- PostgreSQL 16+ e ambiente Linux con `nftables`/namespace/bridge per l'isolamento di rete.
- Host dedicato: il malware va eseguito **solo** su una macchina di laboratorio isolata, mai su workstation o runner CI.

### Vincoli

- Nessun nuovo codice Python.
- Nessun campione malevolo, ISO, immagine VM, PCAP/EVTX grande o segreto in Git.
- Nessuna VM di analisi collegata a NAT/bridge con accesso a Internet.
- Il team/operatore è responsabile della conformità legale e delle licenze dei campioni e dei software guest.

## Riproducibilità

ARGUS tratta la riproducibilità come requisito di progetto, non come dettaglio operativo:

1. **Toolchain bloccata:** `rust-toolchain.toml` fissa Rust 1.100.1; `Cargo.lock` è versionato; le dependency policy sono verificate con `cargo-deny`.
2. **Versione semantica unica:** tutti i crate ereditano la versione workspace (`[workspace.package] version`); le release seguono **Semantic Versioning 2.0.0** e il changelog è in [`CHANGELOG.md`](CHANGELOG.md). Vedi [`docs/versioning.md`](docs/versioning.md).
3. **Golden Image riproducibile (M3):** Linux: base Debian 12 genericcloud pinned by SHA-256 + cloud-init/provisioning bash + manifest con hash di base image, QEMU, Frida, launcher e configurazioni; Windows: Packer/autounattend/PowerShell da ISO + virtio-win con manifest dedicato. Le immagini non sono nel repository.
4. **Provenienza per ogni analisi:** il report registra `analysis_id`, hash del campione, hash/ID immagine, hash della configurazione redatta, versioni dei tool/worker, timestamp UTC, modalità di rete, flag di troncamento e SHA-256 di ogni artefatto.
5. **Artefatti immutabili:** object store content-addressed; manifest atomico; nessuna modifica dopo la finalizzazione; nessun path filesystem esposto dall'API.
6. **Ambiente di test deterministico:** test unitari e di integrazione con fake hypervisor/collector; golden test su fixture sanificate; E2E solo su host KVM con campione benigno e immagine verificata.
7. **Build riproducibili:** build CI con toolchain pinned e `Cargo.lock`; SBOM CycloneDX per crate (`scripts/sbom.sh`), immagini container e unit systemd versionate in `deploy/`.
8. **Limiti dichiarati:** Windows Update/telemetria possono cambiare l'immagine se non congelata; il comportamento del malware non è deterministico; la modalità di rete simulata non riproduce Internet reale. Questi limiti vengono registrati nel report e nella documentazione.

## Quick start

```bash
# Dal checkout del nuovo repository
cd argus_rust

# Verifica toolchain (rustup legge rust-toolchain.toml)
rustup show

# Build e test
cargo test --workspace
cargo run -p argus-cli -- version
cargo run -p argus-cli -- --version

# Gate completo (se `just` è installato)
just check
```

Output atteso di `argusctl version`:

```text
argusctl 0.2.0
```

### PostgreSQL locale con Docker Compose

Per portabilità e riproducibilità, PostgreSQL è definito in `compose.yaml` con immagine pinned by digest, healthcheck, volume e init script:

```bash
cp .env.example .env
docker compose up -d postgres
docker compose ps

# Test completi (unitari + integrazione PostgreSQL)
set -a; . ./.env; set +a
cargo test --workspace
```

Il servizio ascolta solo su `127.0.0.1:5432`, crea i database `argus` e `argus_test` al primo avvio e usa il volume `argus_postgres_data`. `docker compose down -v` azzera i dati (distruttivo). La CI GitHub Actions usa un servizio PostgreSQL pinned equivalente e imposta `ARGUS_TEST_DATABASE_URL`.

Senza Docker, per sviluppo locale è possibile impostare `ARGUS_TEST_EMBEDDED=1` e lasciare che il solo test di integrazione avvii un PostgreSQL temporaneo tramite `postgresql_embedded` (richiede rete al primo setup). Questa modalità non è il default e non sostituisce il servizio Docker/CI.

### Avvio API (M7)

`argus-api` richiede PostgreSQL e una API key via ambiente in `auth.mode=dev` (solo loopback); in produzione usare `ARGUS_AUTH_MODE=api_key` e creare chiavi hashate con `argusctl admin key-create`. Per servire la UI, eseguire `scripts/build-web.sh` e impostare `ARGUS_WEB_DIR=web/dist`.

```bash
set -a; . ./.env; set +a
export ARGUS_DATA_DIR="./.argus"
cargo run -p argus-api
```

All'avvio il servizio applica le migrazioni SQL e ascolta su `127.0.0.1:8080` (configurabile con `ARGUS_API_BIND_ADDR`).

Endpoint M1:

- `POST /api/v1/analyses` — multipart con campo `file`; salva nel CAS, calcola SHA-256, crea analisi `queued`, risponde `202` con `Location`.
- `GET /api/v1/analyses?limit=&cursor=&status=` — lista paginata a cursore.
- `GET /api/v1/analyses/{id}` — stato dell'analisi.
- `POST /api/v1/analyses/{id}/cancel` — richiesta di cancellazione.
- `GET /api/v1/analyses/{id}/report` — report JSON limitato.
- `GET /api/v1/analyses/{id}/events?limit=&cursor=` — eventi normalizzati paginati.
- `GET /api/v1/analyses/{id}/api-calls` — chiamate Frida paginate.
- `GET /api/v1/analyses/{id}/network` — riepilogo rete.
- `GET /api/v1/analyses/{id}/stix` — bundle STIX 2.1.
- `GET /api/v1/analyses/{id}/artifacts` — manifest artefatti.
- `GET /api/v1/analyses/{id}/artifacts/{kind}` — download artefatto (campione disabilitato di default).
- `GET/POST /api/v1/admin/images` — registro immagini (scope `admin`).
- `GET /ui/` — web UI Leptos/WASM statica servita da `argus-api`.
- `GET /metrics` — endpoint Prometheus su listener interno (API `127.0.0.1:9090`, worker `127.0.0.1:9091`).
- `GET /api/v1/openapi.json` — specifica OpenAPI 3.1 generata (pubblica).
- `GET /healthz`, `GET /readyz` — health/readiness non autenticati.
- Tutte le route protette `/api/v1/*` richiedono `Authorization: Bearer <API key>` (in `dev` è `ARGUS_API_KEY`; in `api_key` una chiave emessa da `argusctl admin key-create`) e applicano rate limit per chiave. `/api/v1/openapi.json`, `/healthz`, `/readyz`, `/ui/` e `/metrics` (listener interno) sono separati.

- `argusctl` fornisce `submit`, `status`, `report`, `cancel`, `export-stix`, `doctor`, `admin key/image` e `retention cleanup`.
- `argus-worker` include il binario reale e `SandboxJobHandler` (QEMU/KVM, Frida spawn-before-resume, raccolta artefatti, cleanup); `argus-hypervisor` implementa il backend QEMU/KVM con adapter Linux/Windows; `argus-collectors` copre auditd, PCAP e Frida; `argus-analysis` produce eventi normalizzati, process tree, IOC e finding da regole versionate; `argus-report` genera report e bundle STIX 2.1; `web/` è la UI Leptos/WASM servita dall'API.

### Golden Image (M3)

#### Linux Debian — profilo primario (`linux-debian-minimal`)

La pipeline è in [`guest/linux/`](guest/linux/README.md). Tutto è bash/cloud-init lato host/guest; nessun Packer o PowerShell.

```bash
cd guest/linux

# 1. Compilare il launcher statico
( cd argus-launcher && rustup target add x86_64-unknown-linux-musl && cargo build --release --target x86_64-unknown-linux-musl )
cp argus-launcher/target/x86_64-unknown-linux-musl/release/argus-launcher /srv/argus/inputs/linux/artifacts/argus-launcher

# 2. Preparare il lock (copia template, imposta base_image.version e qemu.host_version)
cp versions.lock.json /srv/argus/inputs/linux/artifacts/versions.lock.json
$EDITOR /srv/argus/inputs/linux/artifacts/versions.lock.json

scripts/prepare-artifacts.sh --fill \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
  --qemu-binary   /usr/bin/qemu-system-x86_64

scripts/prepare-artifacts.sh \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2

# 3. Build + smoke test + manifest
scripts/build.sh \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
  --output-dir    /srv/argus/golden/linux \
  --qemu-binary   /usr/bin/qemu-system-x86_64
```

Output: `argus-linux-golden.qcow2` (0444), `image-manifest.json`, `.sha256`, `guest-marker.json`. Il profilo Linux usa QGA, Frida 17.x, `argus` non privilegiato, `auditd` e launcher Rust statico.

#### Windows — profilo secondario (`windows-10-default`)

La pipeline Packer/autounattend/PowerShell è in [`guest/windows/`](guest/windows/README.md). Gli script `.ps1` sono eseguiti **dentro la VM Windows**; sull'host Linux si usano solo `guest/windows/scripts/*.sh`. Richiede host laboratorio con Packer, Windows ISO, virtio-win, Sysmon, Frida e launcher Windows pinned; la build Windows non è stata eseguita in questo ambiente.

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
├── config/                   # configurazione di esempio
├── crates/
│   ├── argus-domain/         # tipi puri, stato, ID, errori
│   ├── argus-config/         # configurazione tipizzata e validazione
│   ├── argus-hypervisor/     # QEMU/KVM, QMP, QGA, GuestAdapter Linux/Windows, overlay, rete
│   ├── argus-collectors/     # Sysmon EVTX, Frida, PCAP
│   ├── argus-analysis/       # normalizzazione, correlazione, regole, IOC
│   ├── argus-report/         # report versionato, manifest, STIX
│   ├── argus-store/          # PostgreSQL, migrazioni, object store
│   ├── argus-orchestrator/   # workflow, lease, timeout, cleanup
│   ├── argus-api/            # API HTTP/OpenAPI
│   ├── argus-worker/         # worker di analisi
│   ├── argus-cli/            # binario argusctl
│   └── argus-testkit/        # fake e fixture
├── docs/
│   ├── architecture.md
│   ├── threat-model.md
│   ├── guest-image.md
│   ├── operations.md
│   ├── versioning.md
│   └── adr/
├── guest/linux/              # pipeline Golden Image Debian 12 (primaria): cloud-init, launcher, scripts
├── guest/windows/            # pipeline Golden Image Windows (secondaria): packer, provisioning, launcher, scripts
├── web/                      # frontend Rust/WASM (M7)
├── fixtures/                 # sole fixture sintetiche/benigne sanificate
├── deploy/                   # systemd, nftables, container
└── scripts/
```

Il prototipo Python legacy vive in `../legacy/` e non viene compilato né eseguito dal nuovo progetto.

## Sicurezza

- I campioni sono **codice ostile**: non vanno mai eseguiti sull'host, su un runner CI o su una macchina personale.
- La VM di analisi non deve avere egress reale verso Internet; il default è `isolated`, con modalità `simulated` per il traffico finto e catturato.
- L'API richiede autenticazione/autorizzazione in produzione; upload, path e input guest sono sempre validati e limitati.
- Il modello di minaccia e le invarianti MUST/NEVER sono in [`docs/threat-model.md`](docs/threat-model.md) e [`AGENTS.md`](AGENTS.md).
- Per segnalazioni di sicurezza vedere [`SECURITY.md`](SECURITY.md).

## Sviluppo, commit e versioning

- **Commit:** solo su richiesta esplicita dell'utente; ogni commit usa **Conventional Commits** con messaggio esplicativo (oggetto + corpo quando serve). Esempi: `feat(domain): add analysis state machine`, `fix(hypervisor): terminate capture on failure`, `docs: document golden image pipeline`.
- **Branch:** `main` stabile; cambiamenti tramite branch/PR in un flusso collaborativo.
- **Semantic Versioning 2.0.0:** `MAJOR.MINOR.PATCH`; prima di `1.0.0` le modifiche incompatibili incrementano `MINOR`, funzionalità `MINOR`, correzioni `PATCH`. Le release sono taggate `vX.Y.Z` e accompagnate da aggiornamento di `CHANGELOG.md`.
- **Schema report/API:** versionati separatamente dal versionamento del software; vedi [`docs/versioning.md`](docs/versioning.md).
- Dettagli su stile, test e dipendenze in [`CONTRIBUTING.md`](CONTRIBUTING.md) e [`AGENTS.md`](AGENTS.md).

## Documentazione

- [`AGENTS.md`](AGENTS.md) — contesto, obiettivo, architettura target, invarianti, roadmap e regole per agenti.
- [`docs/architecture.md`](docs/architecture.md) — architettura, componenti, flusso, contratti.
- [`docs/threat-model.md`](docs/threat-model.md) — asset, avversari, confini, minacce e mitigazioni.
- [`docs/guest-image.md`](docs/guest-image.md) — requisiti e pipeline della Golden Image.
- [`docs/operations.md`](docs/operations.md) — deployment, configurazione, storage, retention, osservabilità.
- [`docs/versioning.md`](docs/versioning.md) — Semantic Versioning, Conventional Commits, release.
- [`docs/adr/`](docs/adr/) — Architecture Decision Records.

## Deployment e UI (M7)

- **Auth**: `auth.mode = "dev"` accetta `ARGUS_API_KEY` solo con bind loopback; `auth.mode = "api_key"` usa chiavi hashate in PostgreSQL con scope `submit`, `read`, `admin`.
- **UI**: build con `scripts/build-web.sh` (Leptos CSR → `web/dist`) e servita da `argus-api` su `/ui/` con CSP; `ARGUS_WEB_DIR` seleziona la directory.
- **CLI**: `argusctl submit FILE --api-url ... --api-key ...`, `status`, `report`, `cancel`, `export-stix`, `doctor`, `admin`, `retention`.
- **Compose (deployment rapido)**: stack completa PostgreSQL + API/UI + worker QEMU/KVM in `deploy/compose.prod.yaml`, con immagini self-contained in `deploy/docker/` (UI WASM e binari Rust compilati nel build). Usare `scripts/compose.sh` (carica sempre `deploy/.env` e `deploy/compose.prod.yaml`):
  ```bash
  cp deploy/.env.example deploy/.env   # impostare POSTGRES_PASSWORD, KVM_GID, ARGUS_LINUX_IMAGE
  ./scripts/compose.sh up -d --build
  ./scripts/compose.sh exec -T api argusctl admin key-create --name admin --scopes submit,read,admin
  ```
  UI su `http://127.0.0.1:8080/ui/`; il worker monta `/dev/kvm` e la golden image Linux. Dettagli in `docs/operations.md`.
- **Packaging**: unit systemd in `deploy/systemd/` (`argus-api`, `argus-worker`, `argus-retention.timer`), immagini/Compose in `deploy/docker/` e `deploy/compose.prod.yaml`.
- **Retention**: job separato `argusctl retention cleanup` (default 30 giorni artefatti PCAP/NDJSON, 90 giorni analisi/report/STIX) con modalità `--dry-run`.
- **SBOM**: `scripts/sbom.sh` con `cargo-cyclonedx`.

## Licenza

Il progetto è distribuito sotto doppia licenza **MIT OR Apache-2.0**, come i più comuni progetti Rust.

- [`LICENSE-MIT`](LICENSE-MIT)
- [`LICENSE-APACHE`](LICENSE-APACHE)

Puoi scegliere una delle due licenze. La scelta è provvisoria e può essere modificata dall'autore prima della pubblicazione; eventuali contributi esterni richiederanno un CLA/DCO da definire.
