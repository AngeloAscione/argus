# Security Policy

## Scope

ARGUS esegue intenzionalmente codice ostile in ambienti isolati. I confini di
sicurezza critici sono:

- guest Windows ↔ host hypervisor (QEMU/KVM, virtio, QGA, Frida, launcher);
- API e UI ↔ client non fidati;
- worker ↔ database, object store e rete di management;
- host ↔ Internet (egress dei campioni e delle dipendenze).

## Reporting a vulnerability

Non pubblicare segnalazioni che includano campioni malevoli, credenziali, dati
personali o dettagli sfruttabili in issue pubbliche.

Contatta il manutentore privatamente (canale da definire prima della pubblicazione)
con:

- descrizione del problema e impatto;
- passi di riproduzione su un ambiente di laboratorio, se possibile;
- versione (`argusctl version`) e commit;
- mitigazione proposta, se disponibile.

## Security invariants

Le invarianti MUST/NEVER sono definite in [`AGENTS.md`](AGENTS.md) §5 e
[`docs/threat-model.md`](docs/threat-model.md). In sintesi:

- nessun campione eseguito fuori da una VM KVM/QEMU monouso e isolata;
- nessun egress reale verso Internet per campioni non fidati;
- nessuna esecuzione del campione come utente privilegiato;
- nessun `sudo`, shell interpolation o payload in argv nei servizi;
- nessun path derivato da input client;
- nessun campione, ISO, immagine VM, PCAP/EVTX grande o segreto in Git.

## Supported versions

Durante la fase pre-release `0.x` non esiste una politica di backport: le
correzioni di sicurezza vengono applicate all'ultima versione `0.x` e documentate
nel changelog.
