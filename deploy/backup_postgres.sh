#!/usr/bin/env bash
# Automated compressed PostgreSQL backup with checksum and retention pruning.
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/var/backups/cti_advisory}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
PG_CONTAINER="${PG_CONTAINER:-}"
POSTGRES_DB="${POSTGRES_DB:-cti_advisory}"
POSTGRES_USER="${POSTGRES_USER:-cti_user}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${BACKUP_DIR}/${POSTGRES_DB}_${STAMP}.sql.gz"

mkdir -p "${BACKUP_DIR}"
umask 077

if [[ -n "${PG_CONTAINER}" ]]; then
  docker exec "${PG_CONTAINER}" pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" | gzip -9 > "${OUT}"
else
  pg_dump "${CTI_DATABASE_URL:?Set CTI_DATABASE_URL or PG_CONTAINER}" | gzip -9 > "${OUT}"
fi

sha256sum "${OUT}" > "${OUT}.sha256"
find "${BACKUP_DIR}" -name "${POSTGRES_DB}_*.sql.gz*" -mtime +"${RETENTION_DAYS}" -delete
echo "Backup complete: ${OUT}"
