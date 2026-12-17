#!/usr/bin/env bash
set -euo pipefail
umask 077

# Back up the PurplePanther PostgreSQL database from the Compose stack.
# Usage: scripts/backup.sh [output-directory]

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT/backups}"
mkdir -p "$OUT_DIR"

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
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILE="$OUT_DIR/purplepanther-$STAMP.dump"

docker compose -f "$ROOT/compose.yaml" exec -T postgres \
  pg_dump -U "$PGUSER" -d "$PGDB" --format=custom --no-owner --no-privileges > "$FILE"
sha256sum "$FILE" > "$FILE.sha256" 2>/dev/null || shasum -a 256 "$FILE" > "$FILE.sha256"
echo "Backup written: $FILE"
echo "Checksum: $(cat "$FILE.sha256")"

if [[ -n "${PURPLEPANTHER_BACKUP_ENCRYPTION_KEY:-}" ]]; then
  openssl enc -aes-256-cbc -pbkdf2 -salt -in "$FILE" -out "$FILE.enc" -pass env:PURPLEPANTHER_BACKUP_ENCRYPTION_KEY
  rm -f "$FILE"
  echo "Encrypted backup written: $FILE.enc"
fi
