#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [ ! -f deploy/.env ]; then
  cp deploy/.env.example deploy/.env
  echo "created deploy/.env from deploy/.env.example; set POSTGRES_PASSWORD, KVM_GID and ARGUS_LINUX_IMAGE" >&2
fi
exec docker compose --env-file deploy/.env -f deploy/compose.prod.yaml "$@"
