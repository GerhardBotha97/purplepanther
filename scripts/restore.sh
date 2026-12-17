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

read_dotenv() {
  local key="$1" line value
  [[ -f "$ROOT/.env" ]] || return 0
  line="$(grep -E "^[[:space:]]*${key}=" "$ROOT/.env" 2>/dev/null | tail -n 1 || true)"
  [[ -n "$line" ]] || return 0
  value="${line#*=}"
  value="${value%$'\r'}"
  if [[ ${#value} -ge 2 && "${value:0:1}" == '"' && "${value: -1}" == '"' ]]; then
    value="${value:1:${#value}-2}"
  elif [[ ${#value} -ge 2 && "${value:0:1}" == "'" && "${value: -1}" == "'" ]]; then
    value="${value:1:${#value}-2}"
  fi
  printf '%s' "$value"
}

PGUSER="${POSTGRES_USER:-$(read_dotenv POSTGRES_USER)}"
PGUSER="${PGUSER:-purplepanther}"
PGDB="${POSTGRES_DB:-$(read_dotenv POSTGRES_DB)}"
PGDB="${PGDB:-purplepanther}"
if [[ -z "${PURPLEPANTHER_BACKUP_ENCRYPTION_KEY:-}" ]]; then
  PURPLEPANTHER_BACKUP_ENCRYPTION_KEY="$(read_dotenv PURPLEPANTHER_BACKUP_ENCRYPTION_KEY)"
  export PURPLEPANTHER_BACKUP_ENCRYPTION_KEY
fi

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
