"""Генерация XLSX-отчёта (openpyxl)."""
from __future__ import annotations

import logging

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill, Border, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

from .model import Report, SEVERITY_ORDER, severity_at_least

logger = logging.getLogger("ksreport.xlsx")

HEADER_FILL = PatternFill("solid", fgColor="1F4E78")
HEADER_FONT = Font(color="FFFFFF", bold=True, size=11)
TITLE_FONT = Font(bold=True, size=14, color="1F4E78")
THIN = Side(style="thin", color="D0D0D0")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)

SEV_FILL = {
    "Critical": PatternFill("solid", fgColor="F4CCCC"),
    "High": PatternFill("solid", fgColor="FCE5CD"),
    "Medium": PatternFill("solid", fgColor="FFF2CC"),
    "Low": PatternFill("solid", fgColor="D9EAD3"),
    "Unknown": PatternFill("solid", fgColor="EFEFEF"),
}


def _style_header(ws, row: int, ncols: int):
    for col in range(1, ncols + 1):
        c = ws.cell(row=row, column=col)
        c.fill = HEADER_FILL
        c.font = HEADER_FONT
        c.alignment = Alignment(vertical="center", horizontal="left", wrap_text=True)
        c.border = BORDER


def _autosize(ws, widths: dict[int, int]):
    for col, w in widths.items():
        ws.column_dimensions[get_column_letter(col)].width = w


def _summary_sheet(wb: Workbook, report: Report):
    ws = wb.active
    ws.title = "Сводка"
    ws["A1"] = "Отчёт безопасности Kubernetes (kubescape)"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = f"Кластер: {report.cluster}"
    ws["A3"] = f"Сформирован: {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')}"

    rows = [
        ("Общий compliance score", f"{report.overall_compliance:.1f}%"
            if report.overall_compliance is not None else "—"),
        ("Failed ресурсов", report.resource_counters.get("failed", 0)),
        ("Passed ресурсов", report.resource_counters.get("passed", 0)),
        ("Skipped ресурсов", report.resource_counters.get("skipped", 0)),
        ("Проваленных контролей", sum(1 for c in report.controls if c.status == "failed")),
        ("Всего контролей", len(report.controls)),
    ]
    start = 5
    for i, (k, v) in enumerate(rows):
        ws.cell(row=start + i, column=1, value=k).font = Font(bold=True)
        ws.cell(row=start + i, column=2, value=v)

    # Распределение по критичности
    r = start + len(rows) + 1
    ws.cell(row=r, column=1, value="Критичность").font = Font(bold=True)
    ws.cell(row=r, column=2, value="Ресурсов").font = Font(bold=True)
    ws.cell(row=r, column=3, value="Контролей").font = Font(bold=True)
    for j, sev in enumerate([s for s in SEVERITY_ORDER if s != "Unknown"], start=1):
        rr = r + j
        ws.cell(row=rr, column=1, value=sev).fill = SEV_FILL[sev]
        ws.cell(row=rr, column=2, value=report.resource_severity.get(sev, 0))
        ws.cell(row=rr, column=3, value=report.control_severity.get(sev, 0))

    # Контекст скана
    ctx = report.context
    r2 = r + 6
    ws.cell(row=r2, column=1, value="Контекст скана").font = TITLE_FONT
    ctx_rows = [
        ("Версия Kubernetes", ctx.k8s_version or "—"),
        ("Версия kubescape", ctx.kubescape_version or "—"),
        ("Облачный провайдер", ctx.cloud_provider or "—"),
        ("Сканированные фреймворки", ", ".join(ctx.frameworks_scanned) or "—"),
        ("Контролей без оценки", ", ".join(ctx.not_evaluated) or "—"),
        ("Не собрано типов ресурсов", len(ctx.failed_pulls)),
    ]
    for i, (k, v) in enumerate(ctx_rows, start=1):
        ws.cell(row=r2 + i, column=1, value=k).font = Font(bold=True)
        ws.cell(row=r2 + i, column=2, value=v)
    _autosize(ws, {1: 32, 2: 40, 3: 16})


def _table(ws, headers: list[str], rows: list[list], name: str,
           widths: dict[int, int], sev_col: int | None = None):
    ws.append(headers)
    _style_header(ws, 1, len(headers))
    for row in rows:
        ws.append(row)
    # подкраска по severity
    if sev_col is not None:
        for i, row in enumerate(rows, start=2):
            sev = row[sev_col - 1]
            fill = SEV_FILL.get(sev)
            if fill:
                ws.cell(row=i, column=sev_col).fill = fill
    nrows = len(rows) + 1
    ref = f"A1:{get_column_letter(len(headers))}{nrows}"
    if rows:
        tbl = Table(displayName=name, ref=ref)
        tbl.tableStyleInfo = TableStyleInfo(
            name="TableStyleLight9", showRowStripes=True)
        ws.add_table(tbl)
    ws.freeze_panes = "A2"
    _autosize(ws, widths)


def _frameworks_sheet(wb: Workbook, report: Report):
    ws = wb.create_sheet("Фреймворки")
    rows = [[f.name,
             round(f.compliance_score, 1) if f.compliance_score is not None else None,
             f.status, f.failed_controls, f.passed_controls, f.skipped_controls]
            for f in report.frameworks]
    _table(ws, ["Фреймворк", "Compliance %", "Статус",
                "Failed контролей", "Passed контролей", "Skipped контролей"],
           rows, "Frameworks", {1: 24, 2: 14, 3: 12, 4: 16, 5: 16, 6: 16})


def _controls_sheet(wb: Workbook, report: Report, min_severity=None):
    ws = wb.create_sheet("Контроли")
    ctrls = [c for c in report.controls
             if c.status != "failed" or severity_at_least(c.severity, min_severity)]
    rows = [[c.control_id, c.name, c.severity, c.status, c.category,
             ", ".join(c.frameworks), c.failed, c.passed, c.skipped,
             round(c.compliance_score, 1) if c.compliance_score is not None else None]
            for c in ctrls]
    _table(ws, ["Control ID", "Название", "Критичность", "Статус", "Категория",
                "Фреймворки", "Failed", "Passed", "Skipped", "Compliance %"],
           rows, "Controls",
           {1: 12, 2: 48, 3: 13, 4: 10, 5: 22, 6: 26, 7: 9, 8: 9, 9: 9, 10: 13},
           sev_col=3)
    # делаем Control ID кликабельной ссылкой на документацию
    for i, c in enumerate(ctrls, start=2):
        if c.docs_url:
            cell = ws.cell(row=i, column=1)
            cell.hyperlink = c.docs_url
            cell.font = Font(color="1F4E78", underline="single")


def _resources_sheet(wb: Workbook, report: Report, min_severity=None):
    ws = wb.create_sheet("Ресурсы")
    rows = [[r.namespace or "—", r.kind, r.name, r.worst_severity,
             len(r.failed_controls), ", ".join(r.failed_controls)]
            for r in report.affected_resources
            if severity_at_least(r.worst_severity, min_severity)]
    _table(ws, ["Namespace", "Kind", "Имя", "Макс. критичность",
                "Failed контролей", "Список Control ID"],
           rows, "Resources",
           {1: 22, 2: 18, 3: 40, 4: 16, 5: 16, 6: 50}, sev_col=4)


def _namespaces_sheet(wb: Workbook, report: Report):
    ws = wb.create_sheet("Namespaces")
    rows = [[n.namespace, n.failed_resources, n.violations, n.worst_severity]
            for n in report.namespaces]
    _table(ws, ["Namespace", "Затронуто ресурсов", "Нарушений", "Макс. критичность"],
           rows, "Namespaces", {1: 28, 2: 18, 3: 14, 4: 18}, sev_col=4)


def _violations_sheet(wb: Workbook, report: Report, min_severity=None):
    ws = wb.create_sheet("Нарушения")
    vlist = [v for v in report.violations
             if severity_at_least(v.severity, min_severity)]
    rows = [[v.namespace, v.kind, v.name, v.control_id, v.control_name,
             v.severity, v.fix_path, v.fix_value]
            for v in vlist]
    _table(ws, ["Namespace", "Kind", "Ресурс", "Control ID", "Контроль",
                "Критичность", "Путь исправления", "Рекомендуемое значение"],
           rows, "Violations",
           {1: 20, 2: 14, 3: 32, 4: 12, 5: 40, 6: 13, 7: 42, 8: 22}, sev_col=6)
    # ссылка на документацию контроля
    for i, v in enumerate(vlist, start=2):
        if v.docs_url:
            cell = ws.cell(row=i, column=4)
            cell.hyperlink = v.docs_url
            cell.font = Font(color="1F4E78", underline="single")


def _delta_sheet(wb: Workbook, delta):
    ws = wb.create_sheet("Динамика")
    ws["A1"] = "Сравнение с предыдущим сканом"
    ws["A1"].font = TITLE_FONT
    ch = delta.compliance_change
    ws["A3"] = "Compliance было"
    ws["B3"] = round(delta.compliance_before, 1) if delta.compliance_before is not None else "—"
    ws["A4"] = "Compliance стало"
    ws["B4"] = round(delta.compliance_after, 1) if delta.compliance_after is not None else "—"
    ws["A5"] = "Изменение, п.п."
    ws["B5"] = round(ch, 1) if ch is not None else "—"
    ws["A6"] = "Исправлено контролей"
    ws["B6"] = len(delta.fixed)
    ws["A7"] = "Регрессий (стало failed)"
    ws["B7"] = len(delta.regressed)
    for r in range(3, 8):
        ws.cell(row=r, column=1).font = Font(bold=True)

    # таблица изменений
    start = 9
    headers = ["Тип", "Control ID", "Контроль", "Критичность", "Было", "Стало",
               "Failed было", "Failed стало"]
    ws.append([]) if ws.max_row < start - 1 else None
    for col, h in enumerate(headers, start=1):
        ws.cell(row=start, column=col, value=h)
    _style_header(ws, start, len(headers))
    rdata = ([("Регрессия", d) for d in delta.regressed]
             + [("Исправлено", d) for d in delta.fixed]
             + [("Изменение", d) for d in delta.changed])
    for i, (kind, d) in enumerate(rdata, start=start + 1):
        vals = [kind, d.control_id, d.name, d.severity, d.before, d.after,
                d.failed_before, d.failed_after]
        for col, v in enumerate(vals, start=1):
            ws.cell(row=i, column=col, value=v)
        fill = SEV_FILL.get(d.severity)
        if fill:
            ws.cell(row=i, column=4).fill = fill
    ws.freeze_panes = f"A{start + 1}"
    _autosize(ws, {1: 13, 2: 12, 3: 44, 4: 13, 5: 10, 6: 10, 7: 12, 8: 13})


def _cve_sheet(wb: Workbook, vulns):
    ws = wb.create_sheet("CVE")
    vlist = vulns.sorted_vulns
    has_bdu = any(v.bdu_id for v in vulns.vulns)
    headers = ["Критичность", "CVE", "Образ", "Пакет", "Установлено",
               "Исправлено в", "Устранимо"]
    widths = {1: 13, 2: 20, 3: 26, 4: 22, 5: 18, 6: 18, 7: 11}
    if has_bdu:
        headers += ["БДУ ФСТЭК", "Крит. ФСТЭК", "CVSS ФСТЭК"]
        widths.update({8: 18, 9: 13, 10: 11, 11: 60})
    else:
        widths[8] = 60
    headers.append("Описание")
    rows = []
    for v in vlist:
        row = [v.severity, v.cve_id, v.image, v.package, v.installed_version,
               v.fixed_version or "—", "да" if v.fixable else "нет"]
        if has_bdu:
            row += [v.bdu_id or "—", v.bdu_severity or "—", v.bdu_cvss or "—"]
        row.append(v.title)
        rows.append(row)
    _table(ws, headers, rows, "CVEs", widths, sev_col=1)
    # ссылки: CVE (кол.2) и БДУ (кол.8, если есть)
    for i, v in enumerate(vlist, start=2):
        if v.url:
            c = ws.cell(row=i, column=2)
            c.hyperlink = v.url
            c.font = Font(color="1F4E78", underline="single")
        if has_bdu and v.bdu_url:
            c = ws.cell(row=i, column=8)
            c.hyperlink = v.bdu_url
            c.font = Font(color="1F4E78", underline="single")


def write_xlsx(report: Report, path: str, min_severity=None, delta=None, vulns=None,
               brand=None):
    global HEADER_FILL, TITLE_FONT
    from .config import brand_color
    color = brand_color(brand or {})
    if color:
        hexc = color.lstrip("#")
        HEADER_FILL = PatternFill("solid", fgColor=hexc)
        TITLE_FONT = Font(bold=True, size=14, color=hexc)
    wb = Workbook()
    _summary_sheet(wb, report)
    if delta is not None:
        _delta_sheet(wb, delta)
    _frameworks_sheet(wb, report)
    _controls_sheet(wb, report, min_severity)
    _namespaces_sheet(wb, report)
    _resources_sheet(wb, report, min_severity)
    _violations_sheet(wb, report, min_severity)
    if vulns is not None and vulns.vulns:
        _cve_sheet(wb, vulns)
    wb.save(path)
    logger.debug("XLSX записан: %s (листов: %d)", path, len(wb.sheetnames))
    return path
