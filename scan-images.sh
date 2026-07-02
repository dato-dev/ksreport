#!/usr/bin/env bash
# Сканирует все уникальные образы из кластера на CVE и складывает JSON-файлы
# в каталог. Затем их можно скормить ksreport через --vuln.
#
# Использование:
#   KUBECONFIG=./kubeconfig ./scan-images.sh [OUT_DIR] [--scanner grype|trivy]
#
# Сканер:
#   --scanner grype  (по умолчанию) — тот же движок, что kubescape использует внутри
#   --scanner trivy                 — если в инфраструктуре уже стоит Trivy
#   либо через переменную окружения: SCANNER=trivy ./scan-images.sh
#
# Требует: kubectl + выбранный сканер (grype или trivy).
# Образы тянутся НАПРЯМУЮ из реестра (grype registry: / trivy --image-src remote),
# а не через локальный docker-демон — они НЕ оседают в `docker images` и docker
# для скана не нужен. Приватные образы требуют логина в реестр (~/.docker/config.json).
# Почему не kubescape: image-scan в kubescape v4.0.9 падает с panic
# (см. https://github.com/kubescape/kubescape/issues/2445).
set -euo pipefail

OUT_DIR="vuln-reports"
SCANNER="${SCANNER:-grype}"

# разбор аргументов: позиционный OUT_DIR + --scanner/-s
while [ $# -gt 0 ]; do
  case "$1" in
    --scanner|-s) SCANNER="$2"; shift 2 ;;
    -h|--help)    grep '^#' "$0" | sed 's/^# \?//'; exit 0 ;;
    -*)           echo "Неизвестный аргумент: $1" >&2; exit 1 ;;
    *)            OUT_DIR="$1"; shift ;;
  esac
done

case "$SCANNER" in
  grype|trivy) ;;
  *) echo "Неизвестный сканер: $SCANNER (ожидался grype или trivy)" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR"
command -v kubectl   >/dev/null || { echo "kubectl не найден" >&2; exit 1; }
command -v "$SCANNER" >/dev/null || { echo "$SCANNER не найден (установите его)" >&2; exit 1; }

# scan_one <image> <out_json> → 0 при успехе.
# Тянем образы напрямую из реестра (grype registry: / trivy --image-src remote),
# НЕ через локальный docker-демон — образы не оседают в `docker images`.
scan_one() {
  if [ "$SCANNER" = "trivy" ]; then
    trivy image --image-src remote --quiet --format json --output "$2" "$1" 2>/dev/null
  else
    grype "registry:$1" -o json > "$2" 2>/dev/null
  fi
}

echo "[scan-images] Сканер: $SCANNER"
echo "[scan-images] Собираю список образов из кластера…"
# уникальные образы из всех подов всех namespace (включая init-контейнеры)
IMAGES=$(kubectl get pods --all-namespaces \
  -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{range .spec.initContainers[*]}{.image}{"\n"}{end}{end}' \
  2>/dev/null | sort -u | grep -v '^$' || true)

COUNT=$(printf '%s\n' "$IMAGES" | grep -c . || true)
echo "[scan-images] Найдено уникальных образов: $COUNT"

i=0
while IFS= read -r img; do
  [ -z "$img" ] && continue
  i=$((i + 1))
  safe=$(printf '%s' "$img" | tr '/:@' '___')
  out="$OUT_DIR/${safe}.json"
  echo "[scan-images] ($i/$COUNT) $SCANNER $img"
  if scan_one "$img" "$out"; then
    echo "            → $out"
  else
    echo "            ! не удалось просканировать $img (пропуск)" >&2
    rm -f "$out"
  fi
done <<< "$IMAGES"

echo ""
echo "[scan-images] Готово. Сгенерировать отчёт с разделом CVE:"
echo "  .venv/bin/python -m ksreport.cli -i ks-results.json -n cluster \\"
printf '    %s\n' "$OUT_DIR"/*.json | sed 's/^/    --vuln /' | tr '\n' ' '
echo ""
