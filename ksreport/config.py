"""Конфиг-файл ksreport.yaml — альтернатива флагам CLI.

Приоритет: флаг CLI > значение из конфига > встроенный дефолт. Если `--config`
не задан, ищется `ksreport.yaml`/`.yml` в текущем каталоге.

Пример ksreport.yaml:

    output_dir: reports
    name: prod
    cluster: prod-eu
    min_severity: High
    fail_on: 70
    formats: [pdf, xlsx, html]     # какие форматы строить
    vuln:                          # готовые CVE-JSON (grype/Trivy)
      - out/vuln-reports/a.json
    bdu: vulxml.zip

    scan:                          # параметры полного прогона (scan-and-report.sh)
      framework: all               # all | nsa | mitre | cis-…
      with_cve: true               # сканировать образы на CVE
      scanner: trivy               # grype | trivy

    brand:                         # оформление отчёта
      title: "Аудит безопасности кластера"   # заголовок обложки/шапки
      footer: "ООО «Ромашка» · конфиденциально"  # подпись (низ PDF/HTML)
      color: "#B71C1C"             # акцентный цвет (заголовки, шапки таблиц)
      logo: /work/logo.png         # логотип на титуле PDF и в шапке HTML

    exceptions:                    # принятые риски — убрать из детализации
      controls: [C-0016, C-0034]
      cves: [CVE-2021-3711]

Секцию `scan:` читает shell-скрипт scan-and-report.sh (через `ksreport.confget`),
остальные ключи — эта Python-часть (CLI ksreport).
"""
from __future__ import annotations

import logging
import os

logger = logging.getLogger("ksreport.config")

_DEFAULT_NAMES = ("ksreport.yaml", "ksreport.yml")


def load_config(path: str | None = None) -> dict:
    """Загружает YAML-конфиг. Возвращает {} если файла нет и путь не задан явно."""
    if path is None:
        path = next((n for n in _DEFAULT_NAMES if os.path.exists(n)), None)
        if path is None:
            return {}
    try:
        import yaml
    except ImportError as e:      # PyYAML в зависимостях; страховка
        raise ValueError("для конфиг-файла нужен PyYAML (pip/uv add pyyaml)") from e
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"конфиг {path} должен быть YAML-объектом (ключ: значение)")
    logger.info("Загружен конфиг: %s", path)
    logger.debug("Ключи конфига: %s", ", ".join(sorted(data)) or "—")
    return data


def brand_color(brand: dict) -> str | None:
    """Валидирует brand.color → '#RRGGBB' или None (с предупреждением)."""
    import re
    c = (brand or {}).get("color")
    if not c:
        return None
    c = str(c).strip()
    if not c.startswith("#"):
        c = "#" + c
    if re.fullmatch(r"#[0-9A-Fa-f]{6}", c):
        return c.upper()
    logger.warning("brand.color неверный (%s) — ожидается hex #RRGGBB, использую дефолт", c)
    return None


def apply_exceptions(report, vulns, exceptions: dict) -> tuple[int, int]:
    """Убирает принятые риски из детализации. Возвращает (контролей, CVE) исключено.

    Compliance-score НЕ пересчитывается (это оценка kubescape) — исключения влияют
    только на детальные таблицы/списки и счётчики нарушений.
    """
    if not exceptions:
        return 0, 0
    ctrl_ex = {str(c).strip() for c in (exceptions.get("controls") or [])}
    cve_ex = {str(c).strip().upper() for c in (exceptions.get("cves") or [])}

    n_ctrl = 0
    if ctrl_ex:
        n_ctrl = sum(1 for c in report.controls if c.control_id in ctrl_ex)
        report.controls = [c for c in report.controls if c.control_id not in ctrl_ex]
        report.violations = [v for v in report.violations if v.control_id not in ctrl_ex]
        for r in report.resources:      # почистить ссылки в ресурсах
            r.failed_controls = [cid for cid in r.failed_controls if cid not in ctrl_ex]

    n_cve = 0
    if cve_ex and vulns is not None:
        n_cve = sum(1 for v in vulns.vulns if (v.cve_id or "").upper() in cve_ex)
        vulns.vulns = [v for v in vulns.vulns if (v.cve_id or "").upper() not in cve_ex]

    if n_ctrl or n_cve:
        logger.info("Исключено по конфигу (принятые риски): контролей %d, CVE %d",
                    n_ctrl, n_cve)
    return n_ctrl, n_cve
