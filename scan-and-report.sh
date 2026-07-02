#!/usr/bin/env bash
# Один вызов = скан kubescape + (опционально) скан образов grype + отчёты PDF/XLSX.
#
# Использование:
#   ./scan-and-report.sh [-n NAME] [-o OUT_DIR] [-f FRAMEWORK] [--with-cve]
#                        [--scanner grype|trivy] [--bdu vulxml.zip] [--config ksreport.yaml]
#                        [--html] [--compare BASELINE]
#
# Конфиг ksreport.yaml можно задать (--config) или положить рядом — он подхватится
# автоматически. Из него берутся и параметры скана (секция scan: framework/with_cve/
# scanner), и параметры отчёта (name/bdu/brand/exceptions/пороги/formats).
# Приоритет: явный флаг CLI > конфиг > дефолт. Пример «всё из конфига»:
#   docker … ./scan-and-report.sh --config /work/ksreport.yaml
#
# Секция scan в ksreport.yaml:
#   scan:
#     framework: all        # all | nsa | mitre | cis-...
#     with_cve: true
#     scanner: trivy        # grype | trivy
#
# Переменные окружения:
#   KUBECONFIG   — путь к kubeconfig (как обычно для kubectl/kubescape)
#   KUBESCAPE    — путь к бинарю kubescape (по умолчанию ищется в PATH, затем ~/.kubescape/bin)
#   PYTHON       — интерпретатор с установленным ksreport (по умолчанию .venv/bin/python или python3)
#   SCANNER      — сканер образов для --with-cve: grype (по умолчанию) или trivy
#
# Примеры:
#   KUBECONFIG=./kubeconfig ./scan-and-report.sh -n prod --with-cve
#   KUBECONFIG=./kubeconfig ./scan-and-report.sh -n prod -f nsa --compare prev/ks-results.json
set -euo pipefail

# Пустые сентинелы: отличаем «задано флагом» от «взять из конфига/дефолта».
NAME=""; OUT_DIR=""; FRAMEWORK=""; WITH_CVE=""; SCANNER_CLI=""
COMPARE=""; HTML=0; BDU=""; CONFIG=""

while [ $# -gt 0 ]; do
  case "$1" in
    -n|--name)      NAME="$2"; shift 2 ;;
    -o|--out)       OUT_DIR="$2"; shift 2 ;;
    -f|--framework) FRAMEWORK="$2"; shift 2 ;;
    --with-cve)     WITH_CVE=1; shift ;;
    --scanner)      SCANNER_CLI="$2"; shift 2 ;;
    --bdu)          BDU="$2"; shift 2 ;;
    --config)       CONFIG="$2"; shift 2 ;;
    --html)         HTML=1; shift ;;
    --compare)      COMPARE="$2"; shift 2 ;;
    -h|--help)      grep '^#' "$0" | sed 's/^# \?//'; exit 0 ;;
    *) echo "Неизвестный аргумент: $1" >&2; exit 1 ;;
  esac
done

# --- находим инструменты ---
KS="${KUBESCAPE:-}"
if [ -z "$KS" ]; then
  if command -v kubescape >/dev/null; then KS=kubescape
  elif [ -x "$HOME/.kubescape/bin/kubescape" ]; then KS="$HOME/.kubescape/bin/kubescape"
  else echo "kubescape не найден (установите или задайте KUBESCAPE=...)" >&2; exit 1; fi
fi
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  if [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"
  else PY="python3"; fi
fi

# --- конфиг: автопоиск + чтение scan-секции (приоритет CLI > конфиг > дефолт) ---
if [ -z "$CONFIG" ]; then
  for c in ksreport.yaml ksreport.yml; do [ -f "$c" ] && CONFIG="$c" && break; done
fi
CFG_NAME=""; CFG_OUTPUT_DIR=""; CFG_FRAMEWORK=""; CFG_WITH_CVE=""; CFG_SCANNER=""; CFG_BDU=""
if [ -n "$CONFIG" ] && [ -f "$CONFIG" ]; then
  eval "$("$PY" -m ksreport.confget "$CONFIG" 2>/dev/null)" || true
fi

NAME="${NAME:-${CFG_NAME:-cluster}}"
OUT_DIR="${OUT_DIR:-${CFG_OUTPUT_DIR:-out}}"
FRAMEWORK="${FRAMEWORK:-${CFG_FRAMEWORK:-all}}"
[ -z "$WITH_CVE" ] && WITH_CVE="${CFG_WITH_CVE:-0}"
SCANNER="${SCANNER_CLI:-${SCANNER:-${CFG_SCANNER:-grype}}}"
[ -z "$BDU" ] && BDU="${CFG_BDU:-}"

mkdir -p "$OUT_DIR"
KS_JSON="$OUT_DIR/ks-results.json"

# --- 1. скан кластера ---
echo "[scan-and-report] kubescape scan ($FRAMEWORK)…"
KS_ARGS=(scan)
[ "$FRAMEWORK" != "all" ] && KS_ARGS+=(framework "$FRAMEWORK")
KS_ARGS+=(--format json --output "$KS_JSON")
[ -n "${KUBECONFIG:-}" ] && KS_ARGS+=(--kubeconfig "$KUBECONFIG")
"$KS" "${KS_ARGS[@]}"

# --- 2. (опц.) скан образов на CVE ---
VULN_ARGS=()
if [ "$WITH_CVE" = "1" ]; then
  if command -v "$SCANNER" >/dev/null; then
    echo "[scan-and-report] Скан образов кластера на CVE ($SCANNER)…"
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    "$SCRIPT_DIR/scan-images.sh" "$OUT_DIR/vuln-reports" --scanner "$SCANNER" || true
    for f in "$OUT_DIR"/vuln-reports/*.json; do
      [ -e "$f" ] && VULN_ARGS+=(--vuln "$f")
    done
  else
    echo "[scan-and-report] $SCANNER не найден — раздел CVE пропущен" >&2
  fi
fi

# --- 3. отчёты ---
REPORT_ARGS=(-m ksreport.cli -i "$KS_JSON" -o "$OUT_DIR" -n "$NAME")
[ -n "$COMPARE" ] && REPORT_ARGS+=(--compare "$COMPARE")
[ -n "$BDU" ] && REPORT_ARGS+=(--bdu "$BDU")
[ -n "$CONFIG" ] && REPORT_ARGS+=(--config "$CONFIG")
[ "$HTML" = "1" ] && REPORT_ARGS+=(--html)
# безопасно для пустого массива при set -u (в т.ч. bash 3.2 на macOS)
REPORT_ARGS+=(${VULN_ARGS[@]+"${VULN_ARGS[@]}"})
echo "[scan-and-report] Генерация отчётов…"
"$PY" "${REPORT_ARGS[@]}"

echo "[scan-and-report] Готово. Отчёты в $OUT_DIR/ (базовое имя: $NAME)"
