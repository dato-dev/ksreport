"""CLI: превращает JSON-вывод kubescape в отчёты PDF + XLSX."""
from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
import tempfile

from .log import setup_logging
from .model import parse_report
from .pdf_report import write_pdf
from .xlsx_report import write_xlsx
from .html_report import write_html

log = logging.getLogger("ksreport.cli")


def _load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _run_kubescape(targets: str, out_json: str) -> dict:
    """Опционально: запускает kubescape scan и читает результат."""
    cmd = ["kubescape", "scan"]
    if targets and targets != "all":
        cmd += ["framework", targets]
    cmd += ["--format", "json", "--output", out_json]
    log.info("Запуск kubescape: %s", " ".join(cmd))
    subprocess.run(cmd, check=True)
    return _load_json(out_json)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ksreport",
        description="Генератор отчётов (PDF + XLSX) по результатам kubescape.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("-i", "--input", metavar="results.json",
                     help="готовый JSON-вывод `kubescape scan --format json`")
    src.add_argument("--scan", metavar="FRAMEWORK", nargs="?", const="all",
                     help="запустить kubescape scan самому (например: nsa, mitre, all)")
    p.add_argument("-o", "--output-dir", default=None,
                   help="каталог для отчётов (по умолчанию текущий)")
    p.add_argument("-n", "--name", default=None,
                   help="базовое имя файлов отчётов")
    p.add_argument("--cluster", default=None, help="имя кластера для титульной страницы")
    p.add_argument("--config", metavar="ksreport.yaml",
                   help="файл конфигурации (по умолчанию ищется ksreport.yaml в текущем каталоге)")
    p.add_argument("--min-severity", choices=["Critical", "High", "Medium", "Low"],
                   help="включать в детальные таблицы только нарушения не ниже этой критичности")
    p.add_argument("--fail-on", type=float, metavar="SCORE",
                   help="вернуть код выхода 2, если compliance ниже порога (для CI/CD)")
    p.add_argument("--compare", metavar="baseline.json",
                   help="предыдущий скан для раздела «Динамика» (сравнение во времени)")
    p.add_argument("--vuln", metavar="vuln.json", action="append",
                   help="JSON со сканом образа (grype или Trivy) для раздела CVE; "
                        "можно указать несколько раз для разных образов")
    p.add_argument("--bdu", metavar="vulxml.zip",
                   help="выгрузка БДУ ФСТЭК (vulxml.zip или export.xml) — "
                        "сопоставить CVE с идентификаторами БДУ России")
    p.add_argument("--html", action="store_true",
                   help="дополнительно сгенерировать интерактивный HTML-отчёт")
    p.add_argument("--pdf-only", action="store_true")
    p.add_argument("--xlsx-only", action="store_true")
    p.add_argument("--html-only", action="store_true",
                   help="сгенерировать только HTML")
    g = p.add_mutually_exclusive_group()
    g.add_argument("-v", "--verbose", action="store_true",
                   help="подробный вывод (DEBUG)")
    g.add_argument("-q", "--quiet", action="store_true",
                   help="только предупреждения и ошибки")
    return p


_VALID_FORMATS = ("pdf", "xlsx", "html")


def _resolve(args, cfg: dict) -> None:
    """Накладывает конфиг на args (CLI > конфиг > дефолт) и вычисляет форматы/бренд."""
    args.output_dir = args.output_dir or cfg.get("output_dir") or "."
    args.name = args.name or cfg.get("name") or "kubescape-report"
    args.cluster = args.cluster or cfg.get("cluster") or ""
    args.min_severity = args.min_severity or cfg.get("min_severity")
    if args.fail_on is None:
        args.fail_on = cfg.get("fail_on")
    args.compare = args.compare or cfg.get("compare")
    args.bdu = args.bdu or cfg.get("bdu")
    if not args.vuln:
        v = cfg.get("vuln")
        args.vuln = ([v] if isinstance(v, str) else list(v)) if v else None

    if args.min_severity and args.min_severity not in ("Critical", "High", "Medium", "Low"):
        raise ValueError(f"min_severity в конфиге неверный: {args.min_severity}")

    # форматы: CLI-флаги *-only/--html > конфиг formats > дефолт pdf+xlsx
    if args.html_only:
        fmts = ["html"]
    elif args.pdf_only:
        fmts = ["pdf"]
    elif args.xlsx_only:
        fmts = ["xlsx"]
    else:
        fmts = [f.lower() for f in (cfg.get("formats") or ["pdf", "xlsx"])]
        if args.html and "html" not in fmts:
            fmts.append("html")
    bad = [f for f in fmts if f not in _VALID_FORMATS]
    if bad:
        raise ValueError(f"неизвестные форматы в конфиге: {', '.join(bad)}")
    args._formats = fmts
    args._brand = cfg.get("brand") or {}
    args._exceptions = cfg.get("exceptions") or {}


def _run(args) -> int:
    if args.scan is not None:
        with tempfile.TemporaryDirectory() as td:
            data = _run_kubescape(args.scan, os.path.join(td, "ks.json"))
    else:
        log.debug("Чтение JSON kubescape: %s", args.input)
        data = _load_json(args.input)

    report = parse_report(data, cluster_name=args.cluster)

    delta = None
    if args.compare:
        from .compare import compare
        log.debug("Чтение baseline для сравнения: %s", args.compare)
        baseline = parse_report(_load_json(args.compare))
        delta = compare(baseline, report)

    vulns = None
    if args.vuln:
        from .vulns import load_vuln_files
        vulns = load_vuln_files(args.vuln)
        if args.bdu:
            from .bdu import load_bdu, enrich
            bdu_map = load_bdu(args.bdu)
            matched = enrich(vulns, bdu_map)
            log.info("БДУ ФСТЭК: сопоставлено CVE→БДУ %d из %d (записей в базе: %d)",
                     matched, len(vulns.vulns), len(bdu_map))
            if matched == 0 and vulns.vulns:
                log.warning("Ни одна CVE не сопоставлена с БДУ — проверьте, что передан "
                            "корректный файл выгрузки ФСТЭК (vulxml.zip)")

    # принятые риски (exceptions) из конфига — убрать из детализации
    if args._exceptions:
        from .config import apply_exceptions
        apply_exceptions(report, vulns, args._exceptions)

    os.makedirs(args.output_dir, exist_ok=True)
    base = os.path.join(args.output_dir, args.name)

    kw = dict(min_severity=args.min_severity, delta=delta, vulns=vulns)
    writers = {
        "pdf": lambda: write_pdf(report, base + ".pdf", brand=args._brand, **kw),
        "xlsx": lambda: write_xlsx(report, base + ".xlsx", brand=args._brand, **kw),
        "html": lambda: write_html(report, base + ".html", brand=args._brand, **kw),
    }
    written = [writers[f]() for f in args._formats]

    log.info("Отчёты сформированы:")
    for w in written:
        log.info("  • %s", w)

    n_failed = sum(1 for c in report.controls if c.status == "failed")
    if report.overall_compliance is not None:
        log.info("Compliance: %.1f%% | проваленных контролей: %d | затронутых ресурсов: %d",
                 report.overall_compliance, n_failed, report.resource_counters.get("failed", 0))
    else:
        log.info("Проваленных контролей: %d", n_failed)
    if delta is not None and delta.compliance_change is not None:
        log.info("Динамика compliance: %+.1f п.п. (исправлено контролей: %d, регрессий: %d)",
                 delta.compliance_change, len(delta.fixed), len(delta.regressed))
    if vulns is not None and vulns.vulns:
        sc = vulns.severity_counts
        log.info("CVE: %d уязвимостей, образов: %d (Critical: %d, High: %d, устранимых: %d)",
                 len(vulns.vulns), len(set(vulns.images)),
                 sc.get("Critical", 0), sc.get("High", 0), len(vulns.fixable))

    # CI-порог
    if args.fail_on is not None and report.overall_compliance is not None:
        if report.overall_compliance < args.fail_on:
            log.error("FAIL: compliance %.1f%% < порога %.1f%%",
                      report.overall_compliance, args.fail_on)
            return 2
    return 0


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    setup_logging(verbose=args.verbose, quiet=args.quiet)
    try:
        from .config import load_config
        _resolve(args, load_config(args.config))
        return _run(args)
    except FileNotFoundError as e:
        log.error("Файл не найден: %s", e.filename or e)
    except (json.JSONDecodeError, ValueError) as e:
        log.error("Некорректные входные данные: %s", e)
    except subprocess.CalledProcessError as e:
        log.error("kubescape завершился с ошибкой (код %s)", e.returncode)
    except KeyboardInterrupt:
        log.warning("Прервано пользователем")
        return 130
    except Exception as e:  # неожиданное — кратко, детали под --verbose
        log.error("Непредвиденная ошибка: %s", e, exc_info=args.verbose)
    return 1


if __name__ == "__main__":
    sys.exit(main())
