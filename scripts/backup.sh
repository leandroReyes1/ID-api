#!/usr/bin/env bash
# Respaldo de la base de datos de Auth Central: mysqldump + gzip + verificación + rotación.
#
# Uso:          ./scripts/backup.sh
# Cron diario:  0 3 * * *  cd /ruta/AUTH-CENTRAL && ./scripts/backup.sh >> ~/backups/auth-central/backup.log 2>&1
#
# Variables opcionales:
#   BACKUP_DIR   carpeta de destino          (por defecto ~/backups/auth-central)
#   KEEP_DAYS    días que se conservan       (por defecto 14)
#   DATABASE_URL conexión; si no está, se lee de .env
#   USE_DOCKER_COMPOSE=1  ejecuta mysqldump dentro del servicio "db" de docker compose
#
# IMPORTANTE: copia también los respaldos FUERA del servidor (rclone, scp, almacenamiento del proveedor).
# Un respaldo en el mismo disco no te protege si el servidor se pierde.
set -euo pipefail
umask 077

cd "$(dirname "$0")/.."

BACKUP_DIR="${BACKUP_DIR:-$HOME/backups/auth-central}"
KEEP_DAYS="${KEEP_DAYS:-14}"

if [ -z "${DATABASE_URL:-}" ] && [ -f .env ]; then
  DATABASE_URL="$(grep -E '^DATABASE_URL=' .env | head -n1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//')"
fi
if [ -z "${DATABASE_URL:-}" ]; then
  echo "[$(date -Is)] ERROR: no se encontró DATABASE_URL (ni en el entorno ni en .env)" >&2
  exit 1
fi

if [[ ! "$DATABASE_URL" =~ ^mysql://([^:]+):([^@]*)@([^:/]+):?([0-9]*)/([^?]+) ]]; then
  echo "[$(date -Is)] ERROR: DATABASE_URL con formato no reconocido" >&2
  exit 1
fi
urldecode() { printf '%b' "${1//%/\\x}"; }
DB_USER="$(urldecode "${BASH_REMATCH[1]}")"
DB_PASS="$(urldecode "${BASH_REMATCH[2]}")"
DB_HOST="${BASH_REMATCH[3]}"
DB_PORT="${BASH_REMATCH[4]:-3306}"
DB_NAME="${BASH_REMATCH[5]}"

mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d_%H%M%S)"
FILE="$BACKUP_DIR/auth_central_${DB_NAME}_${STAMP}.sql.gz"
TMP="$FILE.partial"

DUMP_ARGS=(--single-transaction --routines --triggers --no-tablespaces "$DB_NAME")

if [ "${USE_DOCKER_COMPOSE:-0}" = "1" ]; then
  docker compose exec -T -e MYSQL_PWD="$DB_PASS" db mysqldump -u"$DB_USER" "${DUMP_ARGS[@]}" | gzip -9 > "$TMP"
else
  # La contraseña va por variable de entorno (MYSQL_PWD) para que no aparezca en `ps`
  MYSQL_PWD="$DB_PASS" mysqldump -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USER" "${DUMP_ARGS[@]}" | gzip -9 > "$TMP"
fi

# Verifica que el archivo comprimido no esté corrupto y que realmente contenga tablas
gzip -t "$TMP"
if ! gunzip -c "$TMP" | grep -q 'CREATE TABLE'; then
  rm -f "$TMP"
  echo "[$(date -Is)] ERROR: el respaldo no contiene tablas; se descartó" >&2
  exit 1
fi
mv "$TMP" "$FILE"
chmod 600 "$FILE"

# Rotación: borra respaldos más antiguos que KEEP_DAYS
find "$BACKUP_DIR" -name 'auth_central_*.sql.gz' -type f -mtime +"$KEEP_DAYS" -delete

echo "[$(date -Is)] OK $FILE ($(du -h "$FILE" | cut -f1))"
