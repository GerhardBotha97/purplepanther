#!/usr/bin/env bash
set -euo pipefail

# Back up the PurplePanther PostgreSQL database from the Compose stack.
# Usage: scripts/backup.sh [output-directory]

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT/backups}"
mkdir -p "$OUT_DIR"

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

PGUSER="${POSTGRES_USER:-purplepanther}"
PGDB="${POSTGRES_DB:-purplepanther}"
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
