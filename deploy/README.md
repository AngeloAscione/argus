# Deployment assets

Systemd units, nftables rules, and container definitions are added as the
corresponding services are implemented. Operational requirements are described in
[`../docs/operations.md`](../docs/operations.md).

## Local PostgreSQL

The root `compose.yaml` runs a pinned PostgreSQL image for local development and
tests:

```bash
cp .env.example .env
docker compose up -d postgres
docker compose ps
```

The service binds only to `127.0.0.1`, stores data in the `argus_postgres_data`
volume, and creates `argus` and `argus_test` databases on first initialization.
Use `docker compose down -v` to reset the volume (destructive).

`deploy/docker/postgres/init/001-create-test-db.sql` is mounted read-only as an
init script.
