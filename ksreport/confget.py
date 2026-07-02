"""Извлекает scan-параметры из ksreport.yaml в виде shell-переменных.

Используется `scan-and-report.sh`, чтобы оркестрация (framework / --with-cve /
--scanner) тоже могла задаваться конфигом, а не только флагами. Печатает строки
вида `CFG_KEY='value'` (безопасно для `eval`). Молчит на stdout при любой ошибке —
скрипт возьмёт свои дефолты.

Использование:
    eval "$(python -m ksreport.confget [ksreport.yaml])"
"""
from __future__ import annotations

import shlex
import sys


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    path = argv[0] if argv else None
    try:
        from .config import load_config
        cfg = load_config(path)
    except Exception:
        return 0  # тихо: пусть скрипт использует дефолты
    scan = cfg.get("scan") or {}
    values = {
        "CFG_NAME": cfg.get("name", ""),
        "CFG_OUTPUT_DIR": cfg.get("output_dir", ""),
        "CFG_FRAMEWORK": scan.get("framework", ""),
        "CFG_WITH_CVE": "1" if scan.get("with_cve") else "",
        "CFG_SCANNER": scan.get("scanner", ""),
        "CFG_BDU": cfg.get("bdu", ""),
    }
    for key, val in values.items():
        print(f"{key}={shlex.quote(str(val))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
