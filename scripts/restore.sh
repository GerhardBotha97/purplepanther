#!/usr/bin/env bash
set -euo pipefail

# Restore a PurplePanther PostgreSQL backup into the Compose stack.
# Usage: scripts/restore.sh path/to/purplepanther-YYYYMMDDTHHMMSSZ.dump[.enc]
# Stop server/worker first: docker compose stop server worker

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INPUT="${1:-}"
if [[ -z "$INPUT" || ! -f "$INPUT" ]]; then
  echo "Usage: scripts/restore.sh <backup-file>" >&2
  exit 1
fi

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

PGUSER="${POSTGRES_USER:-purplepanther}"
PGDB="${POSTGRES_DB:-purplepanther}"

WORK="$INPUT"
if [[ "$INPUT" == *.enc ]]; then
  if [[ -z "${PURPLEPANTHER_BACKUP_ENCRYPTION_KEY:-}" ]]; then
    echo "PURPLEPANTHER_BACKUP_ENCRYPTION_KEY is required to decrypt $INPUT" >&2
    exit 1
  fi
  WORK="$(mktemp)"
  trap 'rm -f "$WORK"' EXIT
  openssl enc -d -aes-256-cbc -pbkdf2 -in "$INPUT" -out "$WORK" -pass env:PURPLEPANTHER_BACKUP_ENCRYPTION_KEY
fi

docker compose -f "$ROOT/compose.yaml" exec -T postgres \
  pg_restore -U "$PGUSER" -d "$PGDB" --clean --if-exists --no-owner --no-privileges < "$WORK"
echo "Restore complete. Start services with: docker compose up -d server worker"
