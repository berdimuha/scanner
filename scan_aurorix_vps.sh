#!/usr/bin/env bash
set -euo pipefail

# Запуск mcfinder.py для Aurorix на Linux-сервере (VPS) чанками.
# Все результаты копятся в одной SQLite-базе ($DB).
#
# Использование:
#   chmod +x scan_aurorix_vps.sh
#   ./scan_aurorix_vps.sh
#
# Переопределение параметров через переменные окружения:
#   START=20000 END=25999 CHUNK=1000 CONCURRENCY=150 PER_IP=5 TIMEOUT=0.75 ./scan_aurorix_vps.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MCFINDER="${MCFINDER:-$SCRIPT_DIR/mcfinder.py}"
DB="${DB:-$SCRIPT_DIR/mcfinder.db}"
START="${START:-20000}"
END="${END:-25999}"
CHUNK="${CHUNK:-1000}"
CONCURRENCY="${CONCURRENCY:-150}"
PER_IP="${PER_IP:-5}"
TIMEOUT="${TIMEOUT:-0.75}"
OUT_JSON="${OUT_JSON:-}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 не найден" >&2
  exit 1
fi

if [[ ! -f "$MCFINDER" ]]; then
  echo "[!] не найден $MCFINDER" >&2
  exit 1
fi

echo "[*] mcfinder: $MCFINDER"
echo "[*] db:       $DB"
echo "[*] range:    ${START}-${END} (chunk=${CHUNK})"
echo "[*] tune:     concurrency=${CONCURRENCY} per_ip=${PER_IP} timeout=${TIMEOUT}s"

# Идём сверху вниз (25000-25999 обычно самые плотные)
cur_end="$END"
while (( cur_end >= START )); do
  cur_start=$(( cur_end - CHUNK + 1 ))
  if (( cur_start < START )); then
    cur_start="$START"
  fi

  echo
  echo "=== [$(date '+%H:%M:%S')] Скан ${cur_start}-${cur_end} ==="
  python3 "$MCFINDER" scan \
    --mode aurorix \
    --aurorix-ports "${cur_start}-${cur_end}" \
    --db "$DB" \
    --concurrency "$CONCURRENCY" \
    --per-ip "$PER_IP" \
    --timeout "$TIMEOUT" \
    --limit-results 20

  cur_end=$(( cur_start - 1 ))
done

echo
echo "=== [$(date '+%H:%M:%S')] Готово. База: $DB ==="

if [[ -n "$OUT_JSON" ]]; then
  python3 "$MCFINDER" query --db "$DB" --source aurorix --out "$OUT_JSON" --limit-results 50000
  echo "[+] JSON экспортирован в $OUT_JSON"
fi
