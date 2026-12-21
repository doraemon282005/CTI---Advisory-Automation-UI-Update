#!/usr/bin/env bash
# Verify checksum and restore a compressed PostgreSQL backup.
set -euo pipefail

ARCHIVE="${1:?Usage: restore_postgres.sh <backup.sql.gz>}"
if [[ ! -f "${ARCHIVE}" ]]; then
  echo "Backup file not found: ${ARCHIVE}" >&2
  exit 1
fi

if [[ -f "${ARCHIVE}.sha256" ]]; then
  sha256sum -c "${ARCHIVE}.sha256"
fi

if [[ -n "${PG_CONTAINER:-}" ]]; then
  gunzip -c "${ARCHIVE}" | docker exec -i "${PG_CONTAINER}" psql -U "${POSTGRES_USER:-cti_user}" -d "${POSTGRES_DB:-cti_advisory}"
else
  gunzip -c "${ARCHIVE}" | psql "${CTI_DATABASE_URL:?Set CTI_DATABASE_URL or PG_CONTAINER}"
fi

echo "Restore complete from: ${ARCHIVE}"
