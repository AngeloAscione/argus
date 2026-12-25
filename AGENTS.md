# AGENTS.md — ARGUS

> Contratto operativo per agenti di coding e sviluppatori.
> Leggere questo file prima di qualsiasi modifica. In caso di conflitto tra questo documento e il codice legacy, vince questo documento.
>
> **Stato:** repository Rust `argus_rust/` con M0–M7 implementate (release candidate SemVer `0.2.0`): store PostgreSQL, object store, API prodotto scoped/audit/rate-limit/admin/metrics, worker QEMU/KVM con lease, hypervisor con **GuestAdapter estensibile** (Linux Debian profilo primario, Windows profilo secondario), pipeline Golden Image in `guest/linux/` e `guest/windows/`, analisi/STIX, UI Leptos/WASM, CLI `argusctl`, deployment systemd/container e SBOM. Il prototipo Python legacy è in `../legacy/` e va trattato come **riferimento in sola lettura**, non come base da estendere.

---

## 1. Contesto

**ARGUS** è una sandbox self-hosted per l'**analisi dinamica del comportamento di malware** in VM isolate e monouso. Il primo profilo supportato è **Linux Debian minimal**; **Windows** è il secondo profilo; l'architettura `GuestAdapter` è pensata per aggiungere altri sistemi (per esempio Android) senza modificare il core hypervisor. Riceve un campione, lo esegue in una VM isolata, raccoglie telemetria multi-livello e produce artefatti di threat intelligence (report JSON, timeline, traffico PCAP, bundle STIX 2.1).

Nasce come tesi triennale in Informatica (Università degli Studi di Salerno, A.A. 2024/2025): *"ARGUS: A Dynamic Malware Behavior Analysis Sandbox"*. Il prototipo ha validato l'idea — KVM/QEMU, cloni qcow2 da Golden Image, Sysmon, Frida, tcpdump, QEMU Guest Agent, FastAPI, STIX — ma è un progetto universitario monolitico, non un sistema pubblicabile o operabile in produzione.

**Obiettivo di questa fase:** ricostruire ARGUS da zero in **Rust**, mantenendo le idee valide e correggendo i limiti architetturali, di sicurezza e di affidabilità del prototipo, fino a ottenere un progetto reale, documentato, testato e distribuibile.

### 1.1 Stato del repository

- Il nuovo progetto vive in `argus_rust/`, repository Git inizializzato sul branch `main`.
- Workspace Cargo con crate `crates/argus-*` e UI separata `web/` (Leptos/WASM), versione unica `0.2.0`.
- Toolchain fissata da `rust-toolchain.toml` (Rust `1.100.1`), `Cargo.lock` versionato, lints condivisi e policy `cargo-deny`.
- Documentazione: `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/architecture.md`, `docs/threat-model.md`, `docs/guest-image.md`, `docs/operations.md`, `docs/versioning.md`, ADR `0001`–`0009`.
- CI GitHub Actions per formato, Clippy, test, `cargo-deny`, check WASM e SBOM; Dependabot configurato.
- M1 implementato: `Analysis`/`SampleRecord`/`ArtifactRecord` e porte repository/blob in `argus-domain`; migrazioni PostgreSQL, repository, coda con lease e riconciliazione in `argus-store`; object store content-addressed locale; API `axum` con upload streaming, API key, errori RFC 9457, paginazione a cursore e OpenAPI 3.1 in `/api/v1/openapi.json`; worker core con heartbeat/cancel/failure e `FakeJobHandler` in `argus-testkit`; test di integrazione API/worker/PostgreSQL.
- PostgreSQL di sviluppo e test è dockerizzato in `compose.yaml` (immagine pinned by digest, healthcheck, volume, init script); `ARGUS_TEST_DATABASE_URL` è la via primaria per i test, con fallback dev opzionale `ARGUS_TEST_EMBEDDED=1`.
- M2 implementato con **GuestAdapter estensibile** (ADR-0008): `QemuHypervisor` è OS-agnostico (overlay, QMP, QGA, rete `restrict=on`, `filter-dump`, cleanup, reconciler); `argus_hypervisor::guest::{GuestAdapter, GuestSession}` isola path/comandi/handshake/raccolta per OS; adattatori built-in `linux` e `windows`; registrazione per profilo da `qemu.profiles`; adapter esterni iniettabili con `QemuHypervisor::with_adapters`; `VmHandle` porta il profilo; API accetta campo multipart `profile` (default da config); test QMP/QGA mock, boot reale VM dummy su KVM e test E2E Linux golden image.
- M3 Windows in `guest/windows/`: Packer QEMU, Autounattend Windows 10/11, provisioning PowerShell guest-side, Sysmon XML, Frida 17 trace script/API list, launcher Rust standalone, version lock, script host-side bash e manifest/schema.
- M3 Linux in `guest/linux/`: pipeline Debian 12 genericcloud con cloud-init, QGA, Frida server Linux, utente `argus`, launcher Rust, auditd, scripts bash, smoke test e manifest; profilo primario `linux-debian-minimal`; `build.sh`, `smoke-test.sh` e `linux_e2e` verificati su host KVM locale (immagine, manifest e guest marker restano fuori Git sotto `argus_build/linux/`).
- M4: `argus-worker` include il binario eseguibile e `SandboxJobHandler` (QEMU/KVM, cleanup, cancellazione, riconciliazione lease/orfani); `argus-collectors` implementa il parser auditd bounded, `argus-analysis` normalizza eventi e process tree, `argus-report` produce report/manifest e l'API espone report/artefatti. E2E benigno API→worker→VM Linux verificato.
- M5: `network_mode=simulated` usa `guestfwd` solo verso simulatori loopback HTTP/TLS (nessun NAT/Internet), QEMU `filter-dump` ha snaplen/cap con flag di troncamento, `argus-collectors::pcap` estrae flow/DNS/HTTP/TLS SNI, `argus-frida` (crate FFI) + `argus-collectors::frida` eseguono attach spawn-before-resume con trace dettagliata/summary bounded; l'API accetta `network_mode` (`isolated` default, `simulated`).
- M6: `argus-analysis` correla i PID Linux in ProcessGuid sintetici, normalizza `frida_trace`, estrae IOC bounded e valuta regole TOML versionate (`crates/argus-analysis/rules/linux-default.toml`); `argus-report` genera finding con tecniche ATT&CK e bundle STIX 2.1 tipizzato validato contro gli schemi OASIS vendored; l'API espone `/events` e `/api-calls` paginati, `/network` e `/stix`; test golden/schema ed E2E Linux verificati.
- M7: auth `dev`/`api_key` con chiavi hashate, scope, exp/revoca, rate limit, `X-Request-Id`, audit; admin images; UI Leptos CSR in `web/` servita con CSP; `argusctl` completo; metriche Prometheus interne API/worker; retention cleanup `--dry-run`; systemd/container/SBOM/ADR-0009/threat model aggiornato; OIDC PKCE resta integrazione con provider esterno. EVTX Windows resta follow-up.
- Il prototipo Python originale è stato spostato integralmente in `../legacy/` (fuori dal nuovo repo): `vm-manager/`, ISO, video, `results/`, `malware_samples/`, `binary_test/`, `prova.xml`, `evtxtract`, `test_qemu_agent/`, `win10-net.xml`, `venv/`.
- La Golden Image Windows è ricostruibile dalla pipeline dichiarativa in `guest/windows/` solo con input operatore (Windows ISO, virtio-win, Sysmon, Frida, launcher) e resta profilo secondario; gli ISO/campioni restano fuori dal repository.
- La Golden Image Linux è costruita e verificata dalla pipeline in `guest/linux/` con base Debian 12 genericcloud, cloud-init, QGA, Frida Linux, launcher statico e pause shim (`argus-pause.so`, costruttore LD_PRELOAD con handshake socketpair prima di `main`); build, smoke test (clone `restrict=on`) ed E2E sono passati su KVM locale; gli artefatti restano fuori dal repository.

### 1.2 Mappa legacy → rewrite

| Legacy | Destinazione Rust | Idea da mantenere | Da non ereditare |
|---|---|---|---|
| `../legacy/vm-manager/vm_utils.py` | `argus-hypervisor` + guest agent | Overlay qcow2 con backing file; trasferimento file a chunk; verifica SHA-256; QGA | `sudo qemu-img`; `virsh qemu-agent-command` con JSON/base64 in argv (visibile in `ps`); `time.sleep(2/10/30)`; nomi clone basati su timestamp a secondi; cleanup fragile; nessun controllo esplicito dell'utente con cui gira il campione |
| `../legacy/vm-manager/main.py` | `argus-api`, `argus-orchestrator`, `argus-worker` | Upload asincrono, API REST, report e export | `BackgroundTasks` in-process; stato solo in memoria; nessun `analysis_id`; directory piatta; CORS `*` + credentials; upload su path derivato dal filename client; nessuna auth; `tcpdump` non terminato se l'analisi fallisce prima della fase 5; nessun limite di risorse |
| `frida_analyzer.py`, `frequency_trace.js` | `argus-collectors::frida` + script JS guest versionato | Conteggio frequenze API; attesa basata su eventi (`summary`/`detached`) | Attach dopo l'avvio del campione (perde le prime chiamate); solo frequenze, nessun argomento; `Module.findExportByName` deprecato/rimosso nelle versioni recenti di Frida; fallback RPC senza timeout né controllo di sessione detached; nessun limite a memoria/messaggi; frida-server in contesto privilegiato (da verificare) |
| `log_analyzer.py`, `analyze_logs.py` | `argus-collectors::sysmon` + `argus-analysis` | Parsing EVTX e dispatch table per Event ID | Filtro `target.lower() in basename(Image).lower()`: niente ProcessGuid, niente process tree, niente processi figli; due copie duplicate dello stesso parser; eventi non supportati scartati; export dell'intero log (~14 MB) senza filtro temporale; `_parse_event_5` non registrata nella dispatch table |
| `stix_converter.py` | `argus-report::stix` | Obiettivo STIX 2.1 | Solo eventi 3 e 22; nessuna deduplica; nessun hash del campione; nessun ATT&CK pattern; nessuna `Identity`; UUID casuali; nessuna validazione contro lo schema STIX 2.1 (la tesi descrive funzionalità non implementate) |
| `static/*` | `web/` (Rust/WASM o ADR) | Dashboard, timeline Sysmon, tabella Frida, export | XSS in `report.html` (`innerHTML` con `clone_name` da query string); nessuno stato analisi né polling; nessuna CSP; nessuna paginazione; errori di rete ignorati |
| `win10-net.xml` | rete isolata per-run | Concetto di rete virtuale dedicata | `forward mode='nat'`: egress reale verso Internet; bridge condiviso tra analisi; traffico misto tra VM |
| ISO Windows/virtio, Golden Image | `guest/windows/` pipeline riproducibile | Windows 10 come guest target | File giganti nel repo; nessuna build dichiarativa; nessuna verifica di integrità dell'immagine |
| `../legacy/vm-manager/results/` | object store + fixture sanificate | Esempi reali per capire il formato | 2,2 GB non versionati; dati host/utente; nessuna retention; nessun manifest; file parziali |
| `../legacy/vm-manager/malware_samples/`, ZIP, `../legacy/binary_test/` | quarantena esterna; fixture benigni | Campioni per test manuali | Mai in Git; mai eseguiti su host o agente; mai inviati a servizi esterni |
| `evtxtract`, `prova.xml`, `test_qemu_agent/`, `venv/`, `__pycache__/` | eliminare | — | Residui temporanei |

### 1.3 Problemi trasversali del prototipo

- Nessuna separazione tra control plane e data plane; l'API esegue direttamente il workflow.
- Nessuna persistenza: un riavvio del server perde analisi in corso e lascia VM, overlay, processi `tcpdump` e file orfani.
- Nessuna coda, nessun lease, nessun retry, nessun timeout per fase, nessuna cancellazione.
- Nessuna autenticazione/autorizzazione, nessun rate limit, nessun limite di upload.
- Nessuna osservabilità strutturata (`print` al posto di log/metriche/trace).
- Nessuna riproducibilità: versione immagine, configurazione, versioni tool e hash degli artefatti non vengono registrati.
- Nessuna gestione delle risorse: PCAP da centinaia di MB, EVTX completi duplicati, nessun cap su disco/memoria/CPU.
- Nessun test, nessuna CI, nessun threat model.

---

## 2. Obiettivo

Costruire una piattaforma di analisi dinamica malware **production-grade**, self-hosted, sicura, riproducibile, osservabile ed estensibile, con host software interamente in Rust.

### 2.1 Goal

1. **Isolamento verificabile:** ogni campione gira in una VM KVM/QEMU monouso, con overlay creato da Golden Image read-only, utente guest non privilegiato, nessun egress reale, nessuna condivisione host-guest.
2. **Pipeline affidabile:** submission → accodamento persistente → provisioning → boot → trasferimento → esecuzione → raccolta → analisi → report → cleanup, con stati persistiti, timeout, cancellazione e crash recovery.
3. **Telemetria completa e correlata:** Sysmon EVTX, chiamate API Frida (frequenze + argomenti, con limiti), traffico di rete; eventi normalizzati e correlati tramite `ProcessGuid` e albero dei processi, non per substring del nome file.
4. **Artefatti di threat intelligence:** report JSON versionato e limitato, eventi completi in NDJSON, manifest con SHA-256, bundle STIX 2.1 valido, IOC deduplicati, finding con evidenze e mapping MITRE ATT&CK.
5. **API e UI:** API REST versionata, autenticata, paginata, con OpenAPI; UI che mostra stato, timeline, process tree, API, rete, finding e download artefatti senza XSS.
6. **Operabilità:** PostgreSQL come fonte di verità, coda in DB, worker multipli, metriche Prometheus, log JSON/tracing, retention, riconciliazione degli orfani, deploy systemd/container.
7. **Riproducibilità della Golden Image:** build dichiarativa e versionata dell'immagine Windows (Sysmon, Frida, QGA/agente, hardening, bait files), con manifest e hash.
8. **Qualità:** test unitari/integrazione/golden, CI, `cargo clippy -D warnings`, `cargo fmt --check`, `cargo deny`, documentazione architetturale e threat model.

### 2.2 Non-goal iniziali

- Sandbox kernel-level, bare-metal o hypervisor diverso da KVM/QEMU.
- Guest Linux/macOS/Android (solo Windows nella prima release; l'architettura deve lasciare spazio a profili guest futuri).
- Classificazione ML dei campioni, analisi statica avanzata, decompilazione.
- Multi-tenancy SaaS, fatturazione, orchestrazione multi-cluster.
- Egress reale verso Internet per campioni non fidati (vietato; vedere §5).
- Emulazione completa di Internet, bypass garantito di ogni tecnica anti-VM/anti-sandbox.

### 2.3 Criteri di successo della prima release

- Un test E2E su host KVM dedicato analizza un campione benigno e produce report completo, eventi, PCAP, STIX valido e cleanup senza risorse orfane.
- Un'analisi può essere inviata, interrogata, cancellata e recuperata dopo un riavvio del worker senza perdita di stato.
- Un test negativo dimostra che la VM non raggiunge Internet né servizi dell'host oltre al canale di management.
- `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, test workspace e `cargo deny check` passano in CI.
- Architettura, threat model, build della Golden Image, operazioni e API sono documentati.

---

## 3. Architettura target

### 3.1 Principi

- **Control plane ≠ data plane.** L'API valida, salva e accoda; solo i worker toccano QEMU, rete e guest.
- **Il database è la fonte di verità.** Nessuno stato critico in memoria o in file sparsi.
- **Ogni run è isolata e monouso.** ID univoco, directory dedicata, overlay dedicato, rete dedicata, cleanup idempotente.
- **Untrusted by default.** Campione, filename, EVTX, PCAP, messaggi Frida, output guest e richieste API sono input non fidati.
- **Fallire in modo pulito.** Timeout, cancellation, lease, reaper e reconciliazione all'avvio.
- **Osservare senza trattenere.** Stream su disco, limiti espliciti, backpressure, flag di troncamento.
- **Rust end-to-end lato host.** Nessun nuovo codice Python. Engine esterni maturi (Frida, Sysmon, tcpdump/tshark) sono confinati dietro adapter.

### 3.2 Vista logica

```mermaid
flowchart LR
  U[Client / Web UI] -->|upload campione| API[argus-api]
  API -->|CAS atomico| CAS[(Object store / filesystem)]
  API -->|INSERT analysis QUEUED| DB[(PostgreSQL)]
  API -->|legge stato e report| DB
  API -->|stream artefatti| CAS
  W[argus-worker] -->|claim con FOR UPDATE SKIP LOCKED| DB
  W --> H[argus-hypervisor]
  H --> Q[QEMU/KVM + overlay qcow2]
  Q --> G[Windows Golden Image read-only]
  W --> C[argus-collectors: Sysmon / Frida / PCAP]
  C --> A[argus-analysis: normalizza + correla + IOC + ATT&CK]
  A --> R[argus-report: JSON + manifest + STIX 2.1]
  R --> CAS
  R --> DB
  W -->|heartbeat / lease| DB
```

### 3.3 Workspace Rust

Crate con responsabilità e dipendenze unidirezionali. `argus-domain` non dipende da infrastruttura.

| Crate | Responsabilità | Dipendenze consentite |
|---|---|---|
| `argus-domain` | Tipi puri: ID, stati, eventi normalizzati, finding, errori di dominio, trait/port | solo std + serde/chrono/uuid/thiserror |
| `argus-config` | Config tipizzata, validazione, profili immagine/rete, redazione segreti | domain |
| `argus-hypervisor` | `Hypervisor` trait + backend QEMU/KVM: overlay, QMP, QGA/agente, rete isolata, cleanup | domain, config |
| `argus-collectors` | auditd/PCAP parsing, Frida trace bounded writer + collector traits, futuro EVTX | domain, config |
| `argus-frida` | crate FFI isolato per il client Frida C (`frida-sys`, auto-download devkit); unico crate autorizzato a `unsafe` | collectors |
| `argus-analysis` | Normalizzazione, process tree, correlazione, regole, IOC, ATT&CK | domain |
| `argus-report` | Report JSON versionato, manifest, NDJSON, STIX 2.1 | domain, analysis |
| `argus-store` | PostgreSQL (`sqlx`), migrazioni, repository, object store CAS | domain, config |
| `argus-orchestrator` | Workflow, macchina a stati, lease, timeout, cancel, cleanup, reconciliazione | domain + trait |
| `argus-api` | HTTP `axum`, OpenAPI, auth, validazione, paginazione, SSE | orchestrator, store, report |
| `argus-worker` | Binario worker: claim job ed esegue workflow | orchestrator + adapter concreti |
| `argus-web` (`web/`) | UI Leptos 0.8 CSR WASM, build `scripts/build-web.sh`, + CSP | `argus-api` |
| `argus-cli` (`argusctl`) | CLI operatore: submit, status, report, admin immagini, dottore sistema | store, api client |
| `argus-testkit` | Fake hypervisor/collector, fixture builder, DB temporaneo | domain |

Regole:
- I trait/port stanno in `argus-domain` o in un modulo `ports` del crate applicativo; gli adapter concreti non entrano mai in `argus-domain`.
- `argus-api` non importa `argus-hypervisor` né `argus-collectors`.
- I binari (`argus-api`, `argus-worker`, `argusctl`) fanno solo wiring, config e lifecycle.
- Non creare crate nuovi senza una responsabilità distinta e un ADR se cambia i confini.

### 3.4 Flusso di analisi

1. **Submit:** `POST /api/v1/analyses` streamma l'upload su file temporaneo con limite di dimensione, calcola SHA-256, sposta atomicamente nel CAS, inserisce `samples` e `analyses` (`QUEUED`) in transazione, risponde `202` con `analysis_id` e `Location`.
2. **Claim:** un worker esegue `UPDATE ... WHERE status='queued' ... FOR UPDATE SKIP LOCKED` e imposta `worker_id`, `lease_expires_at`, stato `PROVISIONING`.
3. **Provisioning:** crea directory run (`/var/lib/argus/runs/<analysis_id>`), overlay qcow2 con backing file read-only, rete isolata per-run, avvia QEMU non privilegiato con limiti cgroup.
4. **Boot/ready:** attende con backoff e deadline QGA (`guest-ping`), servizi Sysmon/Frida, clock sync e marker identità immagine. Nessun `sleep` fisso.
5. **Trasferimento:** invia il campione nella directory utente dedicata con chunking, verifica SHA-256 guest-side, usa un nome file sicuro e conserva l'originale solo come metadato.
6. **Esecuzione:** avvia il campione come utente Windows non privilegiato, in stato sospeso, aggancia Frida, poi riprende. Registra timestamp UTC e PID esatti. Durata massima configurabile; se il processo root termina, attende un grace period per i figli poi termina la fase.
7. **Raccolta:** avvia/ferma tcpdump o dumpcap nel namespace di rete dedicato (snaplen e cap); esporta EVTX Sysmon; raccoglie trace Frida; ognuno con timeout, exit status verificato e flag di troncamento.
8. **Analisi:** normalizza e correla gli eventi, ricostruisce il process tree tramite `ProcessGuid`/`ParentProcessGuid`, estrae IOC, applica regole di detection versionate, mappa ATT&CK.
9. **Report:** scrive `report.json` limitato, `events.ndjson`, `api_calls.ndjson`, `network.ndjson`, `stix.json`, manifest con SHA-256, provenienza (immagine, config hash, versioni tool).
10. **Cleanup:** in un guard RAII/idempotente: ferma tcpdump, termina QEMU, distrugge rete e overlay, chiude socket, cancella directory temporanea. Lo stato finale è persistito prima o dopo il cleanup secondo il contratto.

### 3.5 Hypervisor e guest

**Decisione di default:** QEMU/KVM diretto, senza libvirt. QEMU è già il processo che esegue la VM; evitare `libvirtd` riduce dipendenze e privilegi. Se in futuro servisse libvirt, va dietro il trait senza cambiare il dominio.

- **Controllo VM:** QMP su socket Unix (JSON, timeout, richieste idempotenti); `qemu-img` invocato con `Command` e argomenti separati, **mai** shell e **mai** `sudo`.
- **Guest I/O:** QEMU Guest Agent via virtio-serial per operazioni di servizio; mai passare payload JSON o base64 come argomenti di processo (`virsh`).
- **Esecuzione campione:** non tramite `guest-exec` del servizio QGA. Serve un launcher guest (`argus-launcher`, Rust, Windows) o un agente guest dedicato che:
  - crei il processo con token di utente standard, senza privilegi amministrativi;
  - lo avvii sospeso e lo riprenda solo dopo l'aggancio Frida;
  - esponga PID, timestamp di creazione e exit code;
  - non consenta comandi arbitrari dall'host.
  - Target a medio termine: `argus-guest-agent` Rust che sostituisce QGA sul data plane. QGA può restare per `guest-ping`/clock/file di servizio.
- **Frida server:** stessa utenza non privilegiata del campione; porta raggiungibile solo dalla rete di management host-only, mai dalla rete di egress; non essere esposto su tutte le interfacce.
- **Golden Image:** backing file read-only, lock contro modifiche concorrenti, verifica SHA-256 e marker identità prima dell'uso. Lo snapshot "clean" è creato dalla pipeline, non a mano.
- **Risorse:** CPU/RAM/disk quota per VM, cap su overlay e su artifact; se il disco è pieno, l'analisi fallisce con errore tipizzato e cleanup.

### 3.6 Rete e isolamento

Ogni run ha una rete dedicata (namespace/bridge/veth o rete libvirt isolata, decisa in ADR ma sempre per-run).

- **Default:** `EgressMode::Isolated` — nessuna rotta verso Internet, DNS sinkhole, solo management host→guest per Frida/agente.
- **Modalità simulata:** `EgressMode::Simulated` — DNS/HTTP/HTTPS finti (simulatore Rust o INetSim) e cattura completa; tutto il traffico resta locale.
- **NAT/bridge con accesso a Internet:** **vietato** per campioni non fidati. Non riutilizzare `win10-net.xml`. Se la ricerca richiede egress reale, serve un ambiente separato, approvazione esplicita e un proxy con allowlist; non è il default.
- **Regole firewall:** default drop guest→host e guest→Internet; consentire solo host→guest sulla porta di management; bloccare link-local, metadata cloud, RFC1918 non autorizzate.
- **Cattura:** parte prima dell'esecuzione, solo sull'interfaccia della run, BPF per escludere management; snaplen configurabile (default 256), rotazione e cap (default 64 MB per file, 5 file); terminazione con segnale e `wait`; se il cap viene raggiunto, flag `truncated=true`.
- **Gestione processi esterni:** un `Drop`/guard deve terminare tcpdump, QEMU e la rete anche in caso di errore, panico del task o cancellazione.

### 3.7 Collector

**Sysmon**
- Configurazione XML versionata nel repo, con hash registrato nei metadati.
- Export EVTX dopo la run, verificando exit status e integrità; nessun `sleep` arbitrario, polling con deadline.
- Parser Rust (crate `evtx` + parser XML tipizzato) che preserva eventi sconosciuti e conta i record malformati senza abortire l'intera analisi.
- Correlazione: trovare il processo root (path/PID/timestamp), costruire l'insieme dei discendenti con `ProcessGuid`/`ParentProcessGuid`; includere gli eventi dei figli (cmd.exe, powershell.exe, ecc.) entro la finestra della run. Non filtrare per substring del nome file.
- Supportare almeno: 1 ProcessCreate, 2 FileCreateTime, 3 NetworkConnect, 5 ProcessTerminate, 7 ImageLoad, 8 CreateRemoteThread, 10 ProcessAccess, 11 FileCreate, 12–14 Registry, 17–18 Pipe, 19–21 WMI, 22 DNS, 25 ProcessTampering, 26 FileDelete. Eventi fuori dalla tabella vanno preservati come raw tipizzato.

**Frida**
- Script JS guest versionato e generato da una lista API in configurazione (TTL/JSON), non lista hardcoded nel JS.
- Aggancio prima della resume del processo; supporto a moduli caricati dopo l'avvio (module observer o hooking di `LdrLoadDll`).
- Modalità `summary` (frequenze) e `detailed` (chiamate con argomenti decodificati, stringhe troncate, timestamp, thread, return value, durata). Cap per chiamata, per processo e per run; contatori di drop.
- Messaggi validati lato host; nessuna allocazione illimitata; batching e backpressure.
- Gestione deterministica di `detached`, exit del processo, errore script, timeout e fallback RPC con timeout. Chiudere sempre sessione e device.
- Non usare API Frida deprecate; la versione di frida-core/server e il protocollo sono documentati e verificati a build time.

**PCAP**
- Cattura come sopra; parsing in Rust (`pcap-file`/`etherparse` o equivalente) per flow, DNS query/response, HTTP Host/URI/User-Agent, TLS SNI.
- Correlazione temporale e per IP/dominio con Sysmon; nessuna decifratura TLS.
- Se la cattura fallisce, l'analisi continua solo se la configurazione lo consente; errore e flag espliciti nel report.

### 3.8 Analisi, finding e report

- **Normalizzazione:** tutti i sorgenti producono lo stesso `BehaviorEvent` con timestamp UTC, sorgente, categoria, processo, PID, `ProcessGuid` quando disponibile, target e dettagli tipizzati.
- **Osservazioni ≠ conclusioni:** il report separa eventi grezzi, indicatori e finding. Un dominio contattato non è "malevolo" senza una regola/IOC motivato; ogni finding ha `rule_id`, `version`, `severity`, `confidence`, `attack_techniques`, `evidence` (riferimenti a eventi).
- **Regole:** file di regole versionati e testabili (non `if` sparsi nell'API); una regola deve essere pura e deterministica. Le regole ATT&CK mappano TTP con `external_id` MITRE.
- **IOC:** hash SHA-256 del campione e dei file creati, domini, IP, URL, chiavi di registro, path, mutex; deduplica per tipo+valore normalizzato; fonte e confidenza.
- **Report JSON:** schema versionato (semver), validato in test. Il report principale è **limitato** (riepilogo + finding + conteggi + riferimenti); gli eventi completi stanno in NDJSON e artefatti, non in un unico JSON da centinaia di MB.
- **Manifest:** ogni artefatto ha tipo, SHA-256, dimensione, content-type, data; nessun path filesystem esposto dall'API.
- **Provenienza:** `analysis_id`, hash e ID immagine, profilo, hash configurazione (senza segreti), versioni di QEMU, Sysmon config, Frida, collector, worker, timestamp UTC, modalità di rete, flag di troncamento.
- **Record parziali:** se una fase fallisce, gli artefatti già prodotti restano marcati `incomplete` e il report espone l'errore strutturato; non fingere un'analisi riuscita.

### 3.9 STIX 2.1

- Bundle STIX 2.1 valido contro lo schema ufficiale, generato una volta e persistito come artefatto.
- Oggetti minimi: `identity` (produttore), `malware` (campione, `is_family=false` se non famiglia), `indicator` per hash/domini/IP/URL con `pattern_type: "stix"` e `valid_from`, `attack-pattern` con `external_references` MITRE, `relationship` (`indicates`, `communicates-with`, `uses`).
- Deduplica per pattern; nessun indicatore duplicato. SCO con ID deterministici dove previsto; SDO/SRO secondo specifica.
- Gli IOC provengono dal report con evidenza; un dominio di baseline benigno non diventa automaticamente indicatore malevolo. Il bundle include solo ciò che è motivato dalle regole/IOC.
- Test di validazione schema e golden test sul bundle; niente JSON STIX costruito a mano senza modello tipizzato.

### 3.10 Persistenza e coda

- **PostgreSQL** + `sqlx` + migrazioni versionate. Nessun DDL a runtime.
- Tabelle minime: `samples`, `analyses`, `analysis_events` (o artifact refs), `artifacts`, `audit_log`; eventuale `images`/`workers`.
- **Coda in DB:** claim con `FOR UPDATE SKIP LOCKED`, lease + heartbeat, `attempts`, `run_after`; reaper per lease scaduti.
- **Object store:** interfaccia `BlobStore`; implementazione iniziale su filesystem con path content-addressed `objects/sha256/<aa>/<bb>/<hash>`, scrittura temp + fsync + rename atomico, permessi 0600. S3-compatibile è un adapter futuro.
- **Stato macchina:** transizioni validate e persistite; timestamp per ogni fase; `analysis_id` UUIDv7; `cancel_requested_at`; `lease_expires_at`.
- **Crash recovery:** all'avvio il worker riconcilia run orfane (QEMU, overlay, netns, tcpdump, directory) e marca le analisi non recuperabili come `FAILED`/`ABORTED`; non rieseguire un campione già avviato senza decisione esplicita.
- **Retention:** policy configurabile per campioni, PCAP, report; default conservativo; job di pulizia separato.

### 3.11 API, UI, CLI

- API versionata sotto `/api/v1`; OpenAPI generata (`utoipa` o equivalente); errori RFC 9457 `application/problem+json`; `X-Request-Id`; paginazione a cursore.
- Endpoint pubblici minimi:
  - `POST /api/v1/analyses` (multipart, streaming, size limit, idempotency key opzionale)
  - `GET /api/v1/analyses`, `GET /api/v1/analyses/{id}`
  - `GET /api/v1/analyses/{id}/report`, `/events`, `/api-calls`, `/network`, `/stix`
  - `GET /api/v1/analyses/{id}/artifacts/{kind}` (tipo enumerato, mai path)
  - `POST /api/v1/analyses/{id}/cancel`
  - `GET/POST /api/v1/admin/images` solo con scope admin (o solo CLI in prima fase)
- Health: `/healthz` (liveness), `/readyz` (DB, storage, hypervisor), `/metrics` (Prometheus, bind interno).
- **Auth:** API key con hash in DB per automazione; OIDC/OAuth2 PKCE per UI; scope `submit`, `read`, `admin`; rate limit e quota. `ARGUS_AUTH_MODE=dev` solo su `127.0.0.1`.
- **Upload:** nessun filename client usato come path; nome sicuro generato; max size configurabile; rifiutare vuoti/oversize; niente estrazione automatica di archivi in prima fase.
- **UI:** stato analisi con polling/SSE, timeline filtrabile/paginata, process tree, tabella API, rete, finding, download artefatti. Nessun `innerHTML` con dati non fidati; CSP; escaping del framework; nessun segreto nel bundle.
- **CLI:** submit, status, report, cancel, export STIX, `doctor` (verifica KVM, QEMU, Postgres, storage, immagine, permessi, rete), comandi admin.
- **Web frontend:** default Rust/WASM (Leptos o Dioxus, decisione in ADR); TypeScript ammesso solo con ADR e mai con backend Node in produzione. In ogni caso build statica servita da `argus-api` con CSP.

### 3.12 Osservabilità

- `tracing` + subscriber JSON; span con `analysis_id`, `worker_id`, `phase`, `attempt`.
- Metriche Prometheus: profondità coda, durata per fase, VM attive, errori per codice, troncamenti, disco, lease scaduti, orfani puliti, chiamate Frida perse.
- Log: solo metadati; mai contenuto del campione, payload di rete completo, segreti o argomenti API sensibili.
- Audit log per submit/cancel/admin/download di campioni (se abilitato).
- `argusctl doctor` e `/readyz` devono fallire in modo diagnostico, non silenzioso.

---

## 4. Contratti dati

### 4.1 Stato di un'analisi

```
queued → provisioning → booting → transferring → running → collecting → analyzing → reporting → completed
   │           │            │            │            │            │           │           │
   └───────────┴────────────┴────────────┴────────────┴────────────┴───────────┴───────────┴→ failed
queued / qualsiasi stato attivo → cancelling → cancelled
```

- Ogni transizione è validata; non si salta una fase.
- Ogni fase ha un timeout configurabile e un errore tipizzato (`BootTimeout`, `GuestAgentUnavailable`, `SampleTransferChecksumMismatch`, `ExecutionFailed`, `CollectionTruncated`, `CleanupFailed`, ...).
- `CleanupFailed` non deve mai lasciare processi orfani: il reconciler ritenta e allerta.
- `Cancelled` è terminale; nessun retry automatico dopo l'esecuzione del campione.

### 4.2 Entità minime

- `samples`: `sha256` PK, `size_bytes`, `original_filename` (solo display), `content_type`, `storage_key`, `created_at`.
- `analyses`: `id` UUIDv7 PK, `sample_sha256` FK, `status`, `phase`, `profile`, `image_id`, `image_sha256`, `config_hash`, `priority`, `attempts`, `worker_id`, `lease_expires_at`, `cancel_requested_at`, `created_at`, `started_at`, `finished_at`, `error_code`, `error_message`, `report_version`.
- `artifacts`: `analysis_id`, `kind`, `sha256`, `size_bytes`, `content_type`, `storage_key`, `truncated`, `created_at`; PK `(analysis_id, kind)` o `(analysis_id, sha256, kind)`.
- `audit_log`: attore, azione, risorsa, timestamp, request id; nessun dato sensibile.

### 4.3 Evento normalizzato

```rust
struct BehaviorEvent {
    id: EventId,
    ts: DateTime<Utc>,
    source: EventSource,          // Sysmon | Frida | Network | Agent
    category: EventCategory,
    process: Option<ProcessRef>,  // guid, pid, image, cmdline, user
    parent: Option<ProcessRef>,
    target: Option<String>,
    details: EventDetails,        // enum tipizzato per categoria
    raw_ref: Option<ArtifactRef>,
    truncated: bool,
}
```

- `ProcessGuid` è la chiave di correlazione; PID e nome file sono attributi, non identificatori.
- Gli eventi raw non interpretati restano accessibili come JSON/NDJSON con riferimento all'artefatto.
- Tempi UTC RFC3339 con millisecondi; l'offset tra clock guest e host viene misurato e registrato.

### 4.4 Report

```json
{
  "schema_version": "1.0",
  "analysis": {
    "id": "019...",
    "status": "completed",
    "sample": { "sha256": "...", "size_bytes": 12345, "filename": "sample.exe" },
    "image": { "id": "windows-10-x64", "sha256": "..." },
    "profile": "windows-10-default",
    "network_mode": "isolated",
    "started_at": "2026-...Z",
    "ended_at": "2026-...Z"
  },
  "summary": {
    "event_count": 0,
    "api_call_count": 0,
    "process_count": 0,
    "ioc_count": 0,
    "findings": []
  },
  "iocs": [],
  "findings": [],
  "process_tree": [],
  "artifacts": [
    { "kind": "events", "sha256": "...", "size_bytes": 0, "truncated": false }
  ],
  "provenance": { "versions": {}, "config_hash": "..." }
}
```

- Il report principale non contiene l'intera timeline: l'API espone `/events` paginato e `/artifacts/events` in streaming.
- Ogni artefatto è immutabile dopo la finalizzazione; il manifest viene scritto atomicamente.
- Lo schema è versionato; cambi incompatibili richiedono nuova major e migrazione dei lettori.

### 4.5 Configurazione

- `config/default.toml` non segreto + override da env `ARGUS__SECTION__KEY` (o equivalente documentato); segreti solo da env/file con permessi ristretti.
- Validazione all'avvio con errori aggregati; fail-fast su config invalida.
- Profili guest dichiarativi: immagine, vCPU, RAM, disco, rete, durata massima, timeout per fase, collector abilitati, limiti.
- La configurazione effettiva (redatta) e il suo hash vengono salvati nell'analisi per riproducibilità.

---

## 5. Sicurezza e invarianti

Queste regole non sono negoziabili. Un cambiamento che le indebolisce richiede un ADR esplicito, aggiornamento del threat model e test dedicati.

### MUST

- **MUST** eseguire ogni campione solo in una VM KVM/QEMU isolata, creata da un overlay monouso con backing file read-only.
- **MUST** eseguire il campione con un utente Windows non privilegiato e senza token amministrativo.
- **MUST** mantenere default-deny sull'egress del guest; la modalità `nat` verso Internet è vietata per campioni non fidati.
- **MUST** terminare e pulire in modo idempotente QEMU, overlay, rete, tcpdump e file temporanei su successo, errore, cancellazione e crash recovery.
- **MUST** validare e limitare ogni input non fidato: upload, filename, EVTX, PCAP, messaggi Frida, risposte guest, config, query API.
- **MUST** usare ID e path generati dal server (UUIDv7, SHA-256, kind enum); **mai** path derivati da input client.
- **MUST** autenticare e autorizzare tutte le API non-health in produzione; `dev` solo su loopback.
- **MUST** applicare limiti a upload, dimensioni eventi, batch Frida, PCAP, durata analisi, memoria/CPU VM e disco per run.
- **MUST** registrare la provenienza (immagine, config, versioni, hash artefatti) e non modificare gli artefatti dopo la finalizzazione.
- **MUST** usare errori tipizzati e timeout su ogni operazione I/O/QMP/QGA/guest/rete.
- **MUST** usare `unsafe` solo in crate FFI dedicati, con Safety comment, wrapper sicuro e test; preferire `forbid(unsafe_code)` altrove.

### NEVER

- **NEVER** eseguire campioni, archiviarli in Git o inviarli a servizi esterni (VirusTotal, sandbox online, ecc.) senza richiesta esplicita.
- **NEVER** esporre PostgreSQL su `0.0.0.0` o pubblicare porte del servizio Docker oltre `127.0.0.1` in sviluppo.
- **NEVER** usare `sudo`/`virsh qemu-agent-command`/shell interpolation in codice di servizio.
- **NEVER** attaccare la VM a una rete NAT/bridge con accesso a Internet o riutilizzare `win10-net.xml`.
- **NEVER** esporre `frida-server` o QGA sulla rete di egress o su tutte le interfacce.
- **NEVER** usare `BackgroundTasks`/thread non gestiti per workflow lunghi, `sleep` al posto di readiness check, o stato critico solo in memoria.
- **NEVER** servire file da un path costruito con input client o restituire errori che espongono path/stack/segreti.
- **NEVER** usare `innerHTML` con dati non fidati; nessun CORS wildcard con credenziali.
- **NEVER** aggiungere nuovo codice Python o dipendere da `venv` legacy.
- **NEVER** committare ISO, immagini VM, campioni, PCAP/EVTX grandi, risultati reali, segreti o `target/`.

### Threat model sintetico

Asset: host hypervisor, altri job/VM, campioni, credenziali/API, immagini golden, evidenze. Avversari: campione malevolo (codice arbitrario nel guest), client API malevolo, input malformato, dipendenza compromessa, operatore distratto. Confini: guest↔host (QEMU/KVM, virtio, QGA/Frida), API↔Internet, worker↔DB/storage, host↔Internet. Ogni confine va testato con casi negativi. Documento completo in `docs/threat-model.md`.

---

## 6. Struttura repository target

```
.
├── AGENTS.md
├── Cargo.toml
├── rust-toolchain.toml
├── justfile
├── compose.yaml
├── .env.example
├── .gitignore
├── README.md
├── LICENSE-MIT
├── LICENSE-APACHE
├── docs/
│   ├── architecture.md
│   ├── threat-model.md
│   ├── guest-image.md
│   ├── operations.md
│   ├── versioning.md
│   └── adr/
│       ├── 0001-qemu-direct.md
│       ├── 0002-postgres-queue.md
│       ├── 0003-frontend.md
│       ├── 0004-network-modes.md
│       ├── 0005-guest-agent.md
│       ├── 0006-bounded-report.md
│       ├── 0007-stix.md
│       └── 0008-guest-adapters.md
├── crates/
│   ├── argus-domain/
│   ├── argus-config/
│   ├── argus-hypervisor/
│   ├── argus-collectors/
│   ├── argus-analysis/
│   ├── argus-report/
│   ├── argus-store/
│   ├── argus-orchestrator/
│   ├── argus-api/
│   ├── argus-worker/
│   ├── argus-cli/
│   └── argus-testkit/
├── guest/
│   ├── linux/                    # pipeline Debian 12 primaria (M3-Linux/M5)
│   │   ├── argus-launcher/       # launcher Rust Linux statico
│   │   ├── argus-pause/          # LD_PRELOAD constructor handshake shim (socketpair prima di main)
│   │   ├── frida/                # script JS versionato + API list Linux
│   │   ├── cloud-init/provision.sh
│   │   ├── scripts/
│   │   └── versions.lock.json
│   └── windows/                  # profilo Windows secondario (M3-Windows)
│       ├── packer/
│       ├── autounattend/
│       ├── provisioning/
│       ├── sysmon/
│       ├── frida/
│       └── argus-launcher/       # crate Rust Windows separato
├── web/
│   └── ...                       # frontend Rust/WASM
├── fixtures/
│   ├── evtx/
│   ├── pcap/
│   ├── frida/
│   └── benign/
├── deploy/
│   ├── docker/
│   ├── systemd/
│   ├── nftables/
│   └── ...
└── scripts/
```

- Il prototipo legacy non è più dentro il nuovo repo: vive in `../legacy/` e non viene compilato.
- `guest/windows/argus-launcher` può essere un workspace Cargo separato per non introdurre target Windows nel build host.
- `fixtures/` contiene solo dati sintetici o benigni sanificati; niente malware reale.
- I risultati reali delle analisi stanno fuori dal repo (`/var/lib/argus` o object store).

---

## 7. Convenzioni di codice

### Rust

- Edition 2024; toolchain stabile pinned in `rust-toolchain.toml`; MSRV documentata.
- `Cargo.toml` workspace con lints condivisi: `unsafe_code = "forbid"` (salvo crate FFI), warning come errori in CI, clippy `correctness/suspicious/complexity/perf` a deny.
- Preferire tipi newtype (`AnalysisId`, `SampleSha256`, `ImageId`, `ProcessGuid`) a `String`/`Uuid` nudi nelle API interne.
- `serde` con `rename_all = "snake_case"` per JSON; enum taggati per eventi; `deny_unknown_fields` su config e input esterni dove compatibile.
- Nessun `unwrap()`/`expect()` in librerie, handler API o task di job; usarli solo in test o con invariante dimostrata e commento. Nessun panic su input utente.
- `tracing` per log strutturati; `println!` consentito solo nella CLI per output utente.
- Commenti e documentazione API in inglese; identificatori inglesi. `AGENTS.md` e documenti di progetto in italiano.

### Errori

- Librerie: `thiserror` con enum di dominio/porta; nessun `anyhow` nei tipi pubblici.
- Binari/wiring: `anyhow` ammesso solo al bordo, con contesto.
- API: `AppError` → RFC 9457; codice macchina stabile (`analysis_not_found`, `sample_too_large`, `invalid_state_transition`), messaggio non sensibile, request id.
- Cleanup: raccogliere errori multipli senza nascondere il primo; loggare e riprovare tramite reconciler.

### Async e concorrenza

- `tokio` runtime; nessuna I/O bloccante in handler/task async (EVTX/PCAP/hash grossi in `spawn_blocking` o stream dedicati).
- Ogni attesa esterna ha timeout (`tokio::time::timeout` o deadline esplicita); ogni loop di polling ha backoff e limite.
- Task long-running devono essere cancellabili e joinati; niente `tokio::spawn` "fire-and-forget" senza ownership/cleanup.
- Canali bounded e semafori per risorse (VM concorrenti, connessioni DB, parser); backpressure, non unbounded memory.
- `sqlx` pool configurato; query parametrizzate; transazioni per transizioni di stato; nessuna query dinamica non parametrizzata.

### Test

- Unit test accanto al modulo; integrazione in `tests/`; fixture piccole in `fixtures/`; niente test che dipendono da rete o malware.
- Use cases critici da coprire sempre:
  - upload oversized/vuoto/duplicato/path traversal;
  - transizioni di stato invalide e cancellazione in ogni fase;
  - worker crash/lease scaduta/reconciliazione orfani;
  - boot timeout, QGA assente, checksum mismatch, disco pieno;
  - EVTX malformato/evento sconosciuto/processo figlio; PCAP troncato; messaggio Frida malformato;
  - STIX validato contro schema; report validato contro JSON Schema;
  - assenza di egress e cleanup completo.
- Fake hypervisor/collector in `argus-testkit` per test veloci e deterministici; nessun `sleep` nei test (usare tempo virtuale o attese con deadline).
- E2E reale solo su host laboratorio con KVM e Golden Image, usando **solo campioni benigni**; non in CI di default.
- Snapshot/golden test per report e STIX; aggiornare gli snapshot solo quando il cambiamento è intenzionale e documentato.

### Dipendenze

- Prima di aggiungere un crate: verificare manutenzione, licenza, advisory, peso, necessità reale. Registrare in PR/ADR se introduce FFI, runtime o componente di sistema.
- `cargo deny` per licenze/advisory/duplicati; `cargo audit` in CI; SBOM in release.
- Preferire `rustls` a OpenSSL quando serve TLS; evitare framework pesanti non necessari.
- Per QMP/QGA: client JSON tipizzato e testato; per STIX: modelli `serde` + validazione schema, non crate abbandonati.
- Versioni pinned (lockfile) e aggiornamenti periodici; nessun `git` dependency non pinnata.

### Git, versioning e commit

- **Commit solo su richiesta esplicita dell'utente** ("previa richiesta"): non creare commit automaticamente durante il lavoro ordinario. Quando richiesto, committare tutti i cambiamenti pertinenti con un messaggio esplicativo.
- **Conventional Commits**: `feat(...)`, `fix(...)`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `revert`; `!` o footer `BREAKING CHANGE:` per cambi incompatibili. Oggetto chiaro, corpo che spieghi cosa cambia e perché.
- **Licenza:** doppia licenza `MIT OR Apache-2.0` (file `LICENSE-MIT`, `LICENSE-APACHE`), ereditata da tutti i crate.
- **Semantic Versioning 2.0.0**: fonte di verità `[workspace.package] version` in `Cargo.toml`; tutti i crate ereditano `version.workspace = true`. `feat` → MINOR, `fix`/`perf` → PATCH, breaking → MAJOR (`>= 1.0.0`) o MINOR (`0.x`). Dettagli in `docs/versioning.md`.
- Le release aggiornano `CHANGELOG.md`, creano commit `chore(release): vX.Y.Z` e tag `vX.Y.Z`.
- `.gitignore` deve escludere `target/`, `../legacy/` (fuori repo), `__pycache__/`, `*.iso`, `*.qcow2`, `*.evtx`, `*.pcap*`, `malware_samples/`, `results/`, `*.mov`, segreti e file temporanei. Nessun Git LFS per malware.
- Ogni decisione architetturale nuova o modifica ai confini va in `docs/adr/NNNN-titolo.md` (contesto, decisione, conseguenze, alternative).
- Aggiornare README/API/operations quando cambia il comportamento osservabile. Non scrivere changelog o diari di sessione in AGENTS.md.

### Anti-pattern vietati

- Portare il Python riga per riga; mantenere doppioni (`log_analyzer.py`/`analyze_logs.py`) o script monolitici.
- `sleep` fissi, polling infinito, retry senza backoff, errori ingoiati.
- Nomi file/cartelle derivati da timestamp o filename client; risultati in directory piatta.
- Stato globale mutabile, singleton, `lazy_static` per connessioni/VM.
- Eseguire il campione come SYSTEM o con privilegi superiori a quelli necessari.
- Catturare traffico di tutte le VM su un bridge condiviso o con NAT.
- Loggare contenuti di campioni, payload completi o segreti.

---

## 8. Comandi e verifica

> Stato M2/M3: workspace, store PostgreSQL, API, worker core, `QemuHypervisor` con `GuestAdapter` Linux/Windows e pipeline Golden Image Linux/Windows sono operativi. Il binario worker con `SandboxJobHandler` arriva in M4. Non eseguire i comandi legacy Python come verifica del rewrite.

Comandi operativi:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo test -p argus-hypervisor -- --nocapture
cargo run -p argus-cli -- version

# PostgreSQL locale e test di integrazione (Docker Compose)
just db-up
set -a; . ./.env; set +a
cargo test --workspace --all-targets
just test-db
just db-down

# Golden Image M3 Linux (primaria; host Linux, Debian genericcloud qcow2 + Frida + launcher statico)
cd guest/linux
scripts/prepare-artifacts.sh --help
scripts/build.sh --help
scripts/smoke-test.sh --help
cd argus-launcher && cargo test --offline && cargo build --release --target x86_64-unknown-linux-musl

# E2E Linux (dopo la build; solo campione benigno, host KVM)
ARGUS_TEST_LINUX_IMAGE=/srv/argus/golden/linux/argus-linux-golden.qcow2 cargo test -p argus-hypervisor --test linux_e2e -- --nocapture

# Golden Image M3 Windows (secondaria; richiede Packer + ISO/artefatti operatore)
cd guest/windows
scripts/prepare-artifacts.sh --help
scripts/build.sh --help
scripts/smoke-test.sh --help
```

I test `argus-hypervisor` reali richiedono `/usr/bin/qemu-system-x86_64`, `/usr/bin/qemu-img` e `/dev/kvm`; se assenti vengono saltati con messaggio esplicito. Il test di boot dummy usa una VM senza guest OS per verificare QMP, overlay, PCAP, pidfile e cleanup; `ARGUS_TEST_LINUX_IMAGE` abilita l'E2E sulla Golden Image Debian.

Alternativa senza Docker per il solo test PostgreSQL: `ARGUS_TEST_EMBEDDED=1 cargo test -p argus-store --test postgres`.

Comandi previsti per le milestone successive:

```bash
# Qualità
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace        # oppure: cargo test --workspace
cargo deny check
cargo audit

# Sviluppo
just bootstrap        # toolchain, DB locale, git hooks
just db-up            # PostgreSQL di sviluppo
just migrate          # sqlx migrate run
just run-api          # argus-api
just run-worker       # argus-worker
just run-web          # build/serve frontend

# E2E (solo host laboratorio con KVM + Golden Image; solo campione benigno)
just e2e-benign
just doctor
```

### Matrice di verifica

| Modifica | Verifica minima obbligatoria |
|---|---|
| Dominio, analysis, report, STIX | `cargo test` sui crate coinvolti + golden test; validazione schema |
| API/store | test unitari + integrazione con PostgreSQL temporaneo; test errori/auth/paginazione |
| Hypervisor/orchestrator | test con fake backend + test cleanup/crash; E2E reale su host laboratorio per modifiche a QEMU/rete/QGA |
| Collector EVTX/Frida/PCAP | fixture malformate + golden test; nessun campione reale in CI |
| Frontend | build WASM/statica + test componente + verifica browser (CSP/XSS) |
| Confine di sicurezza | threat-model note + test negativi + verifica isolamento/cleanup |
| Ogni cambiamento | `cargo fmt --check` + `cargo clippy ... -D warnings` + test mirati; CI esegue il workspace |

Regole di esecuzione:
- Non eseguire malware su workstation o runner CI; l'E2E usa solo benigni e host dedicato.
- Non lanciare l'intera suite E2E per una modifica di parsing o UI: usare test/fixture mirati.
- Dopo l'ultima modifica, eseguire i check più economici che coprono il cambiamento e ogni edge case richiesto; nessuna modifica va consegnata senza verde.
- Se un check fallisce per causa preesistente, segnalarlo; non correggere silenziosamente codice non correlato.

---

## 9. Roadmap

| Milestone | Deliverable | Exit criteria |
|---|---|---|
| **M0 — Fondazioni** | Git init, workspace Cargo, lints, config, `.gitignore`, CI, README, `docs/architecture.md`, `docs/threat-model.md`, ADR iniziali | `cargo test` verde; nessun file gigante/campione tracciato; CI attiva; comandi base funzionanti |
| **M1 — Dominio e persistenza** | `argus-domain`, `argus-config`, `argus-store`, migrazioni, coda DB, object store, API submit/status/cancel con fake worker | Test di stato, lease, cancel, crash recovery; integrazione PostgreSQL; OpenAPI base |
| **M2 — Hypervisor** | Backend QEMU/KVM: overlay, QMP, QGA/launcher, rete isolata, readiness, cleanup RAII, reconciler | Boot di immagine di test, timeout QGA, cleanup senza orfani, test negativo egress |
| **M3 — Golden Image** | Pipeline Linux Debian 12 primaria (cloud-init/bash) + Windows Packer/provisioning secondaria, auditd/Sysmon, Frida server, launcher, hardening, manifest/hash | Immagine ricostruibile da base/ISO + script; hash verificato; smoke test guest; E2E Linux (`linux_e2e`) |
| **M4 — E2E benigno** | Trasferimento + verifica, esecuzione utente non privilegiato, export EVTX/audit log, report JSON e manifest | Analisi benigna completa via API; process tree; cleanup; nessun passo manuale |
| **M5 — Rete e Frida** | Cattura per-run con cap, parser DNS/HTTP/SNI, Frida spawn-before-resume, trace dettagliate con limiti, streaming | Traffico simulato catturato senza Internet; trace API; flag di troncamento |
| **M6 — Analisi e STIX** | Correlazione ProcessGuid, regole versionate, IOC, ATT&CK, STIX validato, API paginata per eventi | Golden test; bundle STIX valido; UI legge report/eventi |
| **M7 — Prodotto** | Auth/scope, UI completa, metriche/tracing, retention, systemd/container, SBOM, docs operative, security review | Release candidate distribuibile; E2E verde; threat model aggiornato |

Fuori dalla prima release: classificazione ML, guest macOS/Android e altri OS non Linux/Windows, WMI/ETW nativi, estrazione archivi, worker distribuiti multi-host, object store S3, report condivisibili pubblicamente.

---

## 10. Definition of Done

Una modifica è finita solo se:

- [ ] Rispetta le invarianti di sicurezza di §5 e non introduce egress/NAT, privilegi inutili o path derivati da input.
- [ ] Ha test mirati per il comportamento nuovo e per gli edge case negativi; i test esistenti restano verdi.
- [ ] `cargo fmt --check`, `cargo clippy ... -D warnings` e i test del workspace (o mirati, con CI completa) passano.
- [ ] Non introduce `unwrap`/`expect`/panic in percorsi di richiesta/job; errori tipizzati e timeout presenti.
- [ ] Aggiorna documentazione/ADR/OpenAPI se cambia un contratto o una decisione architetturale.
- [ ] Non committa campioni, ISO, PCAP/EVTX grandi, segreti, `target/` o risultati reali.
- [ ] Per modifiche a hypervisor, rete, guest o cleanup: è stato eseguito il test E2E benigno su host laboratorio e non restano processi/VM/overlay/rete orfani.

---

## 11. Decisioni aperte / ADR da ratificare

| ID | Decisione proposta | Alternative | Note |
|---|---|---|---|
| ADR-0001 | QEMU/KVM diretto con QMP + QGA/launcher; niente libvirt | libvirt | Riduce dipendenze/privilegi; il trait `Hypervisor` permette swap |
| ADR-0002 | Coda in PostgreSQL (`FOR UPDATE SKIP LOCKED`) | Redis/outbox, apalis | Una sola fonte di verità; Redis solo se misurato necessario |
| ADR-0003 | Frontend Rust/WASM (Leptos o Dioxus) | TypeScript SPA | Scelta framework e build in ADR; niente Node in produzione |
| ADR-0004 | Rete per-run isolata + simulatore egress; NAT vietato | INetSim, proxy allowlist | Simulatore Rust minimale in M5; INetSim opzionale |
| ADR-0005 | Launcher/agente guest Rust per esecuzione non privilegiata e sospesa | Solo QGA | QGA non deve eseguire il campione come SYSTEM |
| ADR-0006 | Report limitato + NDJSON/artefatti separati | JSON unico | Evita file da centinaia di MB e UI bloccate |
| ADR-0007 | Modelli STIX tipizzati + validazione schema | crate STIX esterno | Verificare mantenimento/licenza prima di scegliere |

Ogni ADR deve essere breve: contesto, decisione, conseguenze, alternative scartate, data, stato.

---

## 12. Regole per agenti

1. **Leggi prima** `AGENTS.md`, `docs/architecture.md`, `docs/threat-model.md` e gli ADR rilevanti. Parti dal milestone corrente.
2. **Non toccare il legacy** `../legacy/` se non per consultazione; non aggiungere Python e non usare `venv`. Committa solo su richiesta esplicita, usando Conventional Commits e rispettando il Semantic Versioning.
3. **Non eseguire campioni** né comandi che possano avviare VM/rete reale senza autorizzazione esplicita e host dedicato. Per test usare fake backend e fixture benigni.
4. **Prima di cambiare un confine** (hypervisor, rete, QGA, API auth, storage, schema report) scrivi/aggiorna un ADR e un test negativo.
5. **Preferisci la soluzione più semplice che rispetta le invarianti**; niente astrazioni speculative, niente microservizi in più, niente nuove dipendenze senza motivo.
6. **Mantieni i cambi piccoli e verificabili**; aggiorna i test insieme al codice; non fare refactor ampio non richiesti.
7. **Se un requisito è ambiguo**, scegli l'opzione conservativa per sicurezza e riproducibilità, implementala e dichiara la scelta; non fermarti per conferme superflue.
8. **Se scopri un rischio di sicurezza**, segnalalo con evidenza e proponi la correzione; non nasconderlo con un workaround.
9. **Non inventare verifiche**: riporta solo comandi/test realmente eseguiti e il loro esito.
10. **Aggiorna questo documento** solo quando cambiano comandi, struttura o regole operative; non usarlo come changelog.
