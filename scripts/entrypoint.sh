#!/usr/bin/env bash
set -euo pipefail

# Modo execução única (útil para rodar via CLI: docker compose run --rm morphe-builder --once)
if [[ "${1:-}" == "--once" ]]; then
  shift
  exec python3 /app/scripts/run_pipeline.py --trigger manual "$@"
fi

CRON_SCHEDULE="${CRON_SCHEDULE:-0 3 * * *}"
CRONTAB_FILE="/tmp/morphe.crontab"

echo "${CRON_SCHEDULE} python3 /app/scripts/run_pipeline.py --trigger scheduled" > "${CRONTAB_FILE}"

echo "[morphe-builder] Agendamento configurado: '${CRON_SCHEDULE}' (TZ=${TZ:-UTC})"
echo "[morphe-builder] Iniciando Interface Web/API na porta ${WEB_PORT:-8090}..."

python3 /app/scripts/web_server.py &
WEB_PID=$!

cleanup() {
  echo "[morphe-builder] Encerrando serviços..."
  kill "${WEB_PID}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

/usr/local/bin/supercronic "${CRONTAB_FILE}" &
CRON_PID=$!

# Encerra o container caso qualquer um dos processos principais caia
wait -n "${WEB_PID}" "${CRON_PID}"
