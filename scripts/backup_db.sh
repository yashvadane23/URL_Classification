#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${1:-./backups}"
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%d_%H%M%S)"

if [[ "${DATABASE_URL:-}" == postgresql* ]]; then
  pg_dump "$DATABASE_URL" > "$BACKUP_DIR/aegis_pg_$STAMP.sql"
  echo "PostgreSQL backup created: $BACKUP_DIR/aegis_pg_$STAMP.sql"
else
  cp ./backend/data/aegis_url.db "$BACKUP_DIR/aegis_sqlite_$STAMP.db"
  echo "SQLite backup created: $BACKUP_DIR/aegis_sqlite_$STAMP.db"
fi
