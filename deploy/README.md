# Deployment assets

Risorse per installare ARGUS su un host Linux con KVM.

## Compose full-stack (consigliato per il deployment rapido)

`deploy/compose.prod.yaml` avvia:

- `postgres`: PostgreSQL 17 pinned by digest, senza porta pubblicata sull'host;
- `api`: API HTTP, UI WASM e `argusctl`, esposta su `127.0.0.1:8080`;
- `worker`: worker QEMU/KVM con `/dev/kvm` e golden image Linux montata read-only.

I Dockerfile in `deploy/docker/` sono self-contained: la UI viene compilata in
una stage `web-builder`, mentre `argus-api`, `argusctl` e `argus-worker` sono
compilati con toolchain Rust pinned. API e worker condividono il volume
`argus_data` e usano lo stesso UID/GID `10001`.

### Avvio

```bash
# dalla root del repository
cp deploy/.env.example deploy/.env
# Modificare almeno:
#   POSTGRES_PASSWORD=...
#   KVM_GID=$(stat -c '%g' /dev/kvm)
#   ARGUS_LINUX_IMAGE=/percorso/argus-linux-golden.qcow2

./scripts/compose.sh up -d --build
./scripts/compose.sh ps

# Prima API key: viene stampata una sola volta
./scripts/compose.sh exec -T api \
  argusctl admin key-create --name admin --scopes submit,read,admin
```

UI: `http://127.0.0.1:8080/ui/`.

`scripts/compose.sh` usa sempre `deploy/.env` e `deploy/compose.prod.yaml`, così
il `.env` di sviluppo nella root non interferisce con il deployment.

Variabili principali in `deploy/.env.example`:

- `POSTGRES_PASSWORD`: password del database (da cambiare in produzione; se
  contiene caratteri speciali: evitare valori non URL-safe oppure adattare
  esplicitamente la connection string nel Compose;
- `KVM_GID`: GID host di `/dev/kvm` (`stat -c '%g' /dev/kvm`);
- `ARGUS_LINUX_IMAGE`: path dell'immagine qcow2 Linux; i path relativi sono
  risolti dalla directory `deploy/`;
- `ARGUS_API_PORT`: porta loopback dell'API (default `8080`);
- `ARGUS_CONFIG_FILE`: configurazione TOML opzionale (default
  `../config/argus.toml.example`).

### Operazioni

```bash
./scripts/compose.sh logs -f api worker
./scripts/compose.sh down       # ferma mantenendo i volumi
./scripts/compose.sh down -v    # distruttivo: elimina DB e dati
```

La retention non è ancora schedulata nel Compose: eseguire manualmente
`./scripts/compose.sh exec -T worker argusctl retention cleanup` oppure usare un
timer/cron dell'host.

## systemd (bare-metal)

Le unit in `deploy/systemd/` installano `argus-api`, `argus-worker` e il timer
giornaliero `argus-retention`. Configurazione in `/etc/argus/argus.toml` e
`/etc/argus/argus.env` (permessi `0600`), dati in `/var/lib/argus`, web in
`/usr/share/argus/web`, binari in `/usr/local/bin`. Il worker richiede il gruppo
`kvm` e `/dev/kvm`. Dettagli in [`../docs/operations.md`](../docs/operations.md).

## PostgreSQL per sviluppo e test

Il `compose.yaml` nella root avvia un PostgreSQL pinned per sviluppo e test,
pubblicato solo su `127.0.0.1:5432`, con i database `argus` e `argus_test` creati
al primo avvio e volume `argus_postgres_data`:

```bash
cp .env.example .env
docker compose up -d postgres
docker compose ps
```

`deploy/docker/postgres/init/001-create-test-db.sql` viene montato read-only
come init script. `docker compose down -v` azzera il volume (distruttivo).
