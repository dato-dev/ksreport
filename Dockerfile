# ksreport в одном образе вместе с kubescape, grype, trivy и kubectl — для CI/CD.
#
# Multi-stage: в builder скачиваются бинари и через uv собирается venv, в финальный
# образ копируется только готовое (без curl/uv и кэшей сборки) → меньше размер.
# Зависимости фиксируются uv.lock — сборка воспроизводима.
#
# Сборка (рекомендуется без provenance/sbom-аттестаций — компактнее):
#   docker build --provenance=false -t ksreport .
#
# Запуск (отчёт по кластеру + CVE):
#   docker run --rm \
#     -v "$PWD/kubeconfig:/kubeconfig:ro" \
#     -v "$PWD/out:/work/out" \
#     -e KUBECONFIG=/kubeconfig \
#     ksreport ./scan-and-report.sh -n prod --with-cve --html
#
# Превратить готовый JSON в отчёты (кластер не нужен):
#   docker run --rm -v "$PWD:/work" ksreport ksreport -i ks-results.json -o out -n prod
#
# Платформа зафиксирована linux/amd64: бинари kubescape/kubectl — amd64 (норма для CI).
# На Apple Silicon соберётся/запустится через эмуляцию.

# ---------- builder: бинари + venv ----------
FROM python:3.11-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates bash binutils \
    && rm -rf /var/lib/apt/lists/*

# kubescape (install-скрипт сам резолвит версию/арх, ставит в /usr/local/bin)
RUN curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | bash \
    && kubescape version

# grype — движок сканирования образов на CVE (по умолчанию)
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
        | sh -s -- -b /usr/local/bin

# trivy — альтернативный сканер образов (--scanner trivy)
RUN curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin

# kubectl — для перечисления образов кластера (scan-images.sh)
RUN curl -sSL "https://dl.k8s.io/release/$(curl -sSL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" \
        -o /usr/local/bin/kubectl \
    && chmod +x /usr/local/bin/kubectl

# strip снимает символы с Go-бинарей (kubescape -65M); уже стрипнутые не меняются
RUN strip /usr/local/bin/kubescape /usr/local/bin/grype /usr/local/bin/kubectl /usr/local/bin/trivy 2>/dev/null || true

# uv — быстрый менеджер пакетов (бинарь из официального образа)
COPY --from=ghcr.io/astral-sh/uv:0.11.25 /uv /usr/local/bin/uv

# изолированный venv с ksreport и зависимостями (uv sync из uv.lock).
# uv-venv не содержит pip/setuptools — финальный образ компактнее.
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md ./
COPY ksreport/ ./ksreport/
RUN uv sync --frozen --no-dev --no-editable \
    && find /opt/venv -name '__pycache__' -type d -prune -exec rm -rf {} + \
    && find /opt/venv -type d -name tests -path '*/numpy/*' -prune -exec rm -rf {} + \
    && find /opt/venv -type d -name tests -path '*/matplotlib/*' -prune -exec rm -rf {} +

# ---------- финальный образ ----------
FROM python:3.11-slim

LABEL org.opencontainers.image.source="https://github.com/dato-dev/ksreport" \
      org.opencontainers.image.title="ksreport" \
      org.opencontainers.image.description="Kubernetes security reports (kubescape + grype/trivy + BDU FSTEC) in PDF/XLSX/HTML" \
      org.opencontainers.image.licenses="MIT"

# в рантайме нужны только bash (скрипты) и ca-certificates (HTTPS к кластеру/БД grype)
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates bash \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/kubescape /usr/local/bin/grype /usr/local/bin/kubectl /usr/local/bin/trivy /usr/local/bin/
COPY --from=builder /opt/venv /opt/venv

# venv в PATH → команды `ksreport` и `python3 -m ksreport.cli` используют его
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    MPLBACKEND=Agg

WORKDIR /work
COPY scan-images.sh scan-and-report.sh ./
RUN chmod +x scan-images.sh scan-and-report.sh

CMD ["ksreport", "--help"]
