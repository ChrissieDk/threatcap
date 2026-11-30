#!/usr/bin/env bash
# Nightly encrypted Postgres backup. Cron: 0 3 * * * /home/opc/threatcap/deploy/backup.sh >> /home/opc/backups/backup.log 2>&1
# Needs: BACKUP_PASSPHRASE in ./.env, and `rclone` configured with a remote named "backup".
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="${BACKUP_DIR:-$HOME/backups}/threatwatch-$stamp.sql.gz.enc"
mkdir -p "$(dirname "$out")"
docker compose -f docker-compose.prod.yml exec -T postgres pg_dump -U threatwatch threatwatch \
  | gzip \
  | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:BACKUP_PASSPHRASE -out "$out"
# Prove the dump is usable before anything else happens: it must decrypt and look like a Postgres dump.
# A failure exits here (set -e), so older backups are never pruned in favour of a bad one.
[ "$(stat -c%s "$out" 2>/dev/null || stat -f%z "$out")" -gt 1024 ] || { echo "backup $out is empty" >&2; exit 1; }
# (head closes the pipe early, so the pipeline's own status is ignored and the content is what gets checked.)
header=$(openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASSPHRASE -in "$out" 2>/dev/null | gunzip 2>/dev/null | head -c 4096 || true)
case "$header" in
  *"PostgreSQL database dump"*) ;;
  *) echo "backup $out failed verification" >&2; rm -f "$out"; exit 1 ;;
esac
# Also back up the Data Protection keys: without them alert channels and sessions cannot be decrypted.
# The volume name is prefixed with the compose project (the folder name), so look it up.
dpkeys=$(docker volume ls -q --filter name=_dpkeys$ | head -n1)
[ -n "$dpkeys" ] || { echo "dpkeys volume not found" >&2; exit 1; }
docker run --rm -v "$dpkeys":/keys:ro -v "$(dirname "$out")":/out alpine \
  tar czf "/out/dpkeys-$stamp.tgz" -C /keys .
if command -v rclone >/dev/null; then rclone copy "$(dirname "$out")" backup:threatwatch --max-age 2d; fi
find "$(dirname "$out")" -type f -mtime +14 -delete
