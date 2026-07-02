"""Генерация PDF-отчёта (reportlab + графики matplotlib)."""
from __future__ import annotations

import io
import os

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (BaseDocTemplate, Frame, Image, PageTemplate,
                                Paragraph, Spacer, Table, TableStyle,
                                PageBreak, KeepTogether)

import logging

from . import charts
from .fonts import register_fonts
from .model import Report, SEVERITY_ORDER, severity_at_least

logger = logging.getLogger("ksreport.pdf")

# Заполняется при register_fonts() в write_pdf()
FONT = "Helvetica"
FONT_BOLD = "Helvetica-Bold"
# Текст подвала (переопределяется брендом из конфига)
_FOOTER_TEXT = "kubescape security report"

SEV_HEX = {
    "Critical": colors.HexColor("#b71c1c"),
    "High": colors.HexColor("#e65100"),
    "Medium": colors.HexColor("#f9a825"),
    "Low": colors.HexColor("#2e7d32"),
    "Negligible": colors.HexColor("#9e9e9e"),
    "Unknown": colors.HexColor("#9e9e9e"),
}
PRIMARY = colors.HexColor("#1F4E78")


def _styles():
    ss = getSampleStyleSheet()
    # применяем кириллический шрифт ко всем базовым стилям
    for name in ss.byName:
        st = ss[name]
        if not hasattr(st, "fontName"):
            continue
        if "Bold" in (st.fontName or "") or "Heading" in name or name == "Title":
            st.fontName = FONT_BOLD
        else:
            st.fontName = FONT
    ss.add(ParagraphStyle("H1x", parent=ss["Heading1"], textColor=PRIMARY, fontSize=18,
                          fontName=FONT_BOLD))
    ss.add(ParagraphStyle("H2x", parent=ss["Heading2"], textColor=PRIMARY, fontSize=13,
                          spaceBefore=10, fontName=FONT_BOLD))
    ss.add(ParagraphStyle("Cell", parent=ss["BodyText"], fontSize=8, leading=10,
                          fontName=FONT))
    ss.add(ParagraphStyle("LinkCell", parent=ss["BodyText"], fontSize=8, leading=10,
                          fontName=FONT, textColor=PRIMARY))
    ss.add(ParagraphStyle("CellB", parent=ss["BodyText"], fontSize=8, leading=10,
                          fontName=FONT_BOLD))
    ss.add(ParagraphStyle("Cover", parent=ss["Title"], fontSize=26, textColor=PRIMARY,
                          alignment=TA_CENTER, fontName=FONT_BOLD))
    ss.add(ParagraphStyle("CoverSub", parent=ss["Normal"], fontSize=13,
                          alignment=TA_CENTER, textColor=colors.HexColor("#444444"),
                          fontName=FONT))
    return ss


def _img(png: bytes, width: float) -> Image:
    bio = io.BytesIO(png)
    img = Image(bio)
    ratio = img.imageHeight / img.imageWidth
    img.drawWidth = width
    img.drawHeight = width * ratio
    return img


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont(FONT, 8)
    canvas.setFillColor(colors.HexColor("#888888"))
    canvas.drawString(2 * cm, 1.0 * cm, _FOOTER_TEXT)
    canvas.drawRightString(A4[0] - 2 * cm, 1.0 * cm, f"стр. {doc.page}")
    canvas.restoreState()


def _sev_table(report: Report, ss) -> Table:
    data = [["Критичность", "Ресурсов", "Контролей"]]
    for sev in [s for s in SEVERITY_ORDER if s != "Unknown"]:
        data.append([sev, str(report.resource_severity.get(sev, 0)),
                     str(report.control_severity.get(sev, 0))])
    t = Table(data, colWidths=[4 * cm, 3 * cm, 3 * cm])
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), FONT_BOLD),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]
    for i, sev in enumerate([s for s in SEVERITY_ORDER if s != "Unknown"], start=1):
        style.append(("TEXTCOLOR", (0, i), (0, i), SEV_HEX[sev]))
        style.append(("FONTNAME", (0, i), (0, i), FONT_BOLD))
    t.setStyle(TableStyle(style))
    return t


def _controls_table(report: Report, ss, limit: int = 40, min_severity=None) -> Table:
    failed = [c for c in report.failed_controls
              if severity_at_least(c.severity, min_severity)][:limit]
    head = ["ID", "Контроль", "Крит.", "Failed", "Фреймворки"]
    data = [[Paragraph(f"<b>{h}</b>", ss["Cell"]) for h in head]]
    for c in failed:
        cid = (f'<a href="{c.docs_url}"><u>{c.control_id}</u></a>'
               if c.docs_url else c.control_id)
        data.append([
            Paragraph(cid, ss["LinkCell"]),
            Paragraph(c.name, ss["Cell"]),
            Paragraph(c.severity, ss["CellB"]),
            Paragraph(str(c.failed), ss["Cell"]),
            Paragraph(", ".join(c.frameworks) or "—", ss["Cell"]),
        ])
    t = Table(data, colWidths=[1.6 * cm, 7.0 * cm, 1.7 * cm, 1.4 * cm, 5.3 * cm],
              repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f8fb")]),
    ]
    for i, c in enumerate(failed, start=1):
        style.append(("TEXTCOLOR", (2, i), (2, i), SEV_HEX.get(c.severity)))
    t.setStyle(TableStyle(style))
    return t


def _resources_table(report: Report, ss, limit: int = 40, min_severity=None) -> Table:
    res = [r for r in report.affected_resources
           if severity_at_least(r.worst_severity, min_severity)][:limit]
    head = ["Namespace", "Kind", "Имя", "Крит.", "Failed"]
    data = [[Paragraph(f"<b>{h}</b>", ss["Cell"]) for h in head]]
    for r in res:
        data.append([
            Paragraph(r.namespace or "—", ss["Cell"]),
            Paragraph(r.kind, ss["Cell"]),
            Paragraph(r.name, ss["Cell"]),
            Paragraph(r.worst_severity, ss["CellB"]),
            Paragraph(str(len(r.failed_controls)), ss["Cell"]),
        ])
    t = Table(data, colWidths=[3.8 * cm, 2.8 * cm, 6.2 * cm, 2.0 * cm, 2.2 * cm],
              repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f8fb")]),
    ]
    for i, r in enumerate(res, start=1):
        style.append(("TEXTCOLOR", (3, i), (3, i), SEV_HEX.get(r.worst_severity)))
    t.setStyle(TableStyle(style))
    return t


def _violations_table(report: Report, ss, limit: int = 45, min_severity=None) -> Table:
    vlist = [v for v in report.violations_with_fix
             if severity_at_least(v.severity, min_severity)][:limit]
    head = ["Крит.", "Namespace", "Ресурс", "ID", "Путь → значение"]
    data = [[Paragraph(f"<b>{h}</b>", ss["Cell"]) for h in head]]
    for v in vlist:
        cid = (f'<a href="{v.docs_url}"><u>{v.control_id}</u></a>'
               if v.docs_url else v.control_id)
        fix = v.fix_path + (f" = <b>{v.fix_value}</b>" if v.fix_value else "")
        data.append([
            Paragraph(v.severity, ss["CellB"]),
            Paragraph(v.namespace, ss["Cell"]),
            Paragraph(f"{v.kind}/{v.name}", ss["Cell"]),
            Paragraph(cid, ss["LinkCell"]),
            Paragraph(fix, ss["Cell"]),
        ])
    t = Table(data, colWidths=[1.5 * cm, 2.7 * cm, 4.0 * cm, 1.6 * cm, 7.2 * cm],
              repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f8fb")]),
    ]
    for i, v in enumerate(vlist, start=1):
        style.append(("TEXTCOLOR", (0, i), (0, i), SEV_HEX.get(v.severity)))
    t.setStyle(TableStyle(style))
    return t


def _coverage_block(report: Report, ss):
    ctx = report.context
    items = []
    items.append(Paragraph(
        f"<b>Версия Kubernetes:</b> {ctx.k8s_version or '—'} &nbsp;·&nbsp; "
        f"<b>kubescape:</b> {ctx.kubescape_version or '—'} &nbsp;·&nbsp; "
        f"<b>облако:</b> {ctx.cloud_provider or 'не определено'}", ss["BodyText"]))
    items.append(Spacer(1, 0.3 * cm))
    if ctx.not_evaluated:
        items.append(Paragraph(
            f"<b>Контроли без оценки ({len(ctx.not_evaluated)}):</b> "
            f"{', '.join(ctx.not_evaluated)}. Обычно требуют установки "
            f"kubescape-оператора в кластере.", ss["BodyText"]))
        items.append(Spacer(1, 0.3 * cm))
    if ctx.failed_pulls:
        items.append(Paragraph(
            f"<b>Не удалось собрать типы ресурсов ({len(ctx.failed_pulls)}):</b>",
            ss["BodyText"]))
        for gvr in ctx.failed_pulls:
            items.append(Paragraph(f"• {gvr}", ss["Cell"]))
    if not ctx.not_evaluated and not ctx.failed_pulls:
        items.append(Paragraph("Скан выполнен с полным покрытием.", ss["BodyText"]))
    return KeepTogether(items)


def _exec_summary(report: Report, ss, width):
    """Executive summary: топ-риски простым языком + светофор по фреймворкам."""
    flow = [Paragraph("Резюме для руководства", ss["H1x"]), Spacer(1, 0.3 * cm)]
    score = report.overall_compliance
    verdict = ("высокий уровень соответствия" if (score or 0) >= 75 else
               "средний уровень соответствия, есть что улучшать" if (score or 0) >= 50 else
               "низкий уровень соответствия, требуются меры")
    n_failed = sum(1 for c in report.controls if c.status == "failed")
    flow.append(Paragraph(
        f"Общий compliance score кластера <b>{report.cluster}</b> — "
        f"<b>{score:.1f}%</b> ({verdict}). Провалено контролей: <b>{n_failed}</b>, "
        f"затронуто ресурсов: <b>{report.resource_counters.get('failed', 0)}</b>."
        if score is not None else
        f"Провалено контролей: <b>{n_failed}</b>.", ss["BodyText"]))
    flow.append(Spacer(1, 0.3 * cm))

    # светофор по фреймворкам
    cells = [[Paragraph("<b>Фреймворк</b>", ss["Cell"]),
              Paragraph("<b>Соответствие</b>", ss["Cell"]),
              Paragraph("<b>Оценка</b>", ss["Cell"])]]
    for f in report.frameworks:
        sc = f.compliance_score
        if sc is None:
            light, txt = colors.HexColor("#9e9e9e"), "—"
        elif sc >= 75:
            light, txt = SEV_HEX["Low"], "хорошо"
        elif sc >= 50:
            light, txt = SEV_HEX["Medium"], "средне"
        else:
            light, txt = SEV_HEX["Critical"], "критично"
        cells.append([Paragraph(f.name, ss["Cell"]),
                      Paragraph(f"{sc:.0f}%" if sc is not None else "—", ss["Cell"]),
                      Paragraph(f'<font color="#{light.hexval()[2:]}">●</font> {txt}', ss["Cell"])])
    t = Table(cells, colWidths=[6 * cm, 3 * cm, 4 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    flow.append(t)
    flow.append(Spacer(1, 0.4 * cm))

    # топ-5 рисков
    top = report.failed_controls[:5]
    if top:
        flow.append(Paragraph("Топ-5 приоритетных рисков:", ss["H2x"]))
        for i, c in enumerate(top, start=1):
            fw = f" · входит в {', '.join(c.frameworks)}" if c.frameworks else ""
            flow.append(Paragraph(
                f"{i}. <b>[{c.severity}] {c.name}</b> ({c.control_id}) — "
                f"затронуто ресурсов: {c.failed}{fw}.", ss["BodyText"]))
            flow.append(Spacer(1, 0.1 * cm))
    return flow


def _delta_section(delta, ss):
    flow = [Paragraph("Динамика (сравнение с предыдущим сканом)", ss["H1x"]),
            Spacer(1, 0.3 * cm)]
    ch = delta.compliance_change
    if ch is not None:
        arrow = "▲ улучшение" if ch > 0 else "▼ ухудшение" if ch < 0 else "без изменений"
        col = SEV_HEX["Low"] if ch > 0 else SEV_HEX["Critical"] if ch < 0 else colors.grey
        flow.append(Paragraph(
            f'Compliance: {delta.compliance_before:.1f}% → '
            f'<b>{delta.compliance_after:.1f}%</b> '
            f'(<font color="#{col.hexval()[2:]}"><b>{ch:+.1f} п.п., {arrow}</b></font>)',
            ss["BodyText"]))
    flow.append(Paragraph(
        f"Исправлено контролей: <b>{len(delta.fixed)}</b>, "
        f"новых провалов (регрессий): <b>{len(delta.regressed)}</b>.", ss["BodyText"]))
    flow.append(Spacer(1, 0.3 * cm))

    def _mk(title, items, color):
        if not items:
            return []
        out = [Paragraph(title, ss["H2x"])]
        rows = [[Paragraph("<b>ID</b>", ss["Cell"]),
                 Paragraph("<b>Контроль</b>", ss["Cell"]),
                 Paragraph("<b>Крит.</b>", ss["Cell"]),
                 Paragraph("<b>Failed</b>", ss["Cell"])]]
        for d in items[:25]:
            delta_txt = (f"{d.failed_before}→{d.failed_after}"
                         if d.failed_before or d.failed_after else "—")
            rows.append([Paragraph(d.control_id, ss["Cell"]),
                         Paragraph(d.name, ss["Cell"]),
                         Paragraph(d.severity, ss["CellB"]),
                         Paragraph(delta_txt, ss["Cell"])])
        t = Table(rows, colWidths=[1.8 * cm, 8.8 * cm, 1.9 * cm, 2.5 * cm], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), color),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dddddd")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f8fb")]),
        ]))
        out += [t, Spacer(1, 0.3 * cm)]
        return out

    flow += _mk(f"Регрессии — стало failed ({len(delta.regressed)})",
                delta.regressed, SEV_HEX["Critical"])
    flow += _mk(f"Исправлено ({len(delta.fixed)})", delta.fixed, SEV_HEX["Low"])
    return flow


def _cve_table(vulns, ss, limit: int = 45) -> Table:
    vlist = vulns.sorted_vulns[:limit]
    has_bdu = any(v.bdu_id for v in vulns.vulns)
    head = ["Крит.", "CVE", "Образ", "Пакет", "Установлено", "Исправлено в"]
    if has_bdu:
        head.append("БДУ ФСТЭК")
    data = [[Paragraph(f"<b>{h}</b>", ss["Cell"]) for h in head]]
    for v in vlist:
        cve = (f'<a href="{v.url}"><u>{v.cve_id}</u></a>' if v.url else v.cve_id)
        row = [
            Paragraph(v.severity, ss["CellB"]),
            Paragraph(cve, ss["LinkCell"]),
            Paragraph(v.image, ss["Cell"]),
            Paragraph(v.package, ss["Cell"]),
            Paragraph(v.installed_version, ss["Cell"]),
            Paragraph(v.fixed_version or "—", ss["Cell"]),
        ]
        if has_bdu:
            if v.bdu_id:
                extra = " · ".join(x for x in (v.bdu_severity, v.bdu_cvss) if x)
                bdu = f'<a href="{v.bdu_url}"><u>{v.bdu_id}</u></a>'
                if extra:
                    bdu += f'<br/><font size="7" color="#666666">{extra}</font>'
            else:
                bdu = "—"
            row.append(Paragraph(bdu, ss["LinkCell"]))
        data.append(row)
    if has_bdu:
        widths = [1.6 * cm, 2.7 * cm, 2.3 * cm, 2.3 * cm, 2.2 * cm, 2.4 * cm, 2.5 * cm]
    else:
        widths = [1.9 * cm, 3.0 * cm, 2.8 * cm, 2.8 * cm, 2.6 * cm, 2.9 * cm]
    t = Table(data, colWidths=widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f8fb")]),
    ]
    for i, v in enumerate(vlist, start=1):
        style.append(("TEXTCOLOR", (0, i), (0, i), SEV_HEX.get(v.severity)))
    t.setStyle(TableStyle(style))
    return t


def _cve_section(vulns, ss, width, n_section: int):
    flow = [Paragraph(f"{n_section}. Уязвимости образов (CVE)", ss["H1x"]),
            Spacer(1, 0.2 * cm)]
    counts = vulns.severity_counts
    crit_high = counts.get("Critical", 0) + counts.get("High", 0)
    flow.append(Paragraph(
        f"Просканировано образов: <b>{len(set(vulns.images))}</b>. "
        f"Найдено уязвимостей: <b>{len(vulns.vulns)}</b> "
        f"(Critical+High: <b>{crit_high}</b>, устранимых обновлением: "
        f"<b>{len(vulns.fixable)}</b>). CVE кликабельны.", ss["BodyText"]))
    n_bdu = sum(1 for v in vulns.vulns if v.bdu_id)
    if n_bdu:
        flow.append(Paragraph(
            f"Сопоставлено с БДУ ФСТЭК России: <b>{n_bdu}</b> уязвимостей "
            f"(идентификаторы кликабельны, ведут на bdu.fstec.ru).", ss["BodyText"]))
    flow.append(Spacer(1, 0.3 * cm))
    flow.append(_img(charts.cve_severity_bar(vulns), width=width * 0.65))
    flow.append(Spacer(1, 0.3 * cm))
    if vulns.vulns:
        flow.append(_cve_table(vulns, ss))
        if len(vulns.vulns) > 45:
            flow.append(Spacer(1, 0.2 * cm))
            flow.append(Paragraph(
                f"… показаны первые 45 из {len(vulns.vulns)}. "
                f"Полный список — в XLSX (лист «CVE»).", ss["Cell"]))
    return flow


def write_pdf(report: Report, path: str, min_severity=None, delta=None, vulns=None,
              brand=None):
    global FONT, FONT_BOLD, _FOOTER_TEXT, PRIMARY
    FONT, FONT_BOLD = register_fonts()
    brand = brand or {}
    _FOOTER_TEXT = brand.get("footer") or "kubescape security report"
    cover_title = brand.get("title") or "Отчёт безопасности<br/>Kubernetes"
    from .config import brand_color
    _color = brand_color(brand)
    PRIMARY = colors.HexColor(_color) if _color else colors.HexColor("#1F4E78")
    ss = _styles()
    doc = BaseDocTemplate(path, pagesize=A4,
                          leftMargin=2 * cm, rightMargin=2 * cm,
                          topMargin=2 * cm, bottomMargin=1.6 * cm,
                          title="Kubescape Security Report")
    frame = Frame(doc.leftMargin, doc.bottomMargin,
                  doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="all", frames=[frame], onPage=_footer)])

    story = []
    width = doc.width

    # ---- Обложка ----
    logo = brand.get("logo")
    if logo and os.path.exists(logo):
        try:
            limg = Image(logo)
            lw = 5 * cm
            limg.drawHeight = lw * limg.imageHeight / limg.imageWidth
            limg.drawWidth = lw
            limg.hAlign = "CENTER"
            story.append(Spacer(1, 3 * cm))
            story.append(limg)
            story.append(Spacer(1, 0.8 * cm))
        except Exception as e:
            logger.warning("Логотип не удалось вставить (%s): %s", logo, e)
            story.append(Spacer(1, 5 * cm))
    else:
        if logo:
            logger.warning("Файл логотипа не найден: %s", logo)
        story.append(Spacer(1, 5 * cm))
    story.append(Paragraph(cover_title, ss["Cover"]))
    story.append(Spacer(1, 0.6 * cm))
    story.append(Paragraph("На основе сканирования kubescape", ss["CoverSub"]))
    story.append(Spacer(1, 1.5 * cm))
    score = report.overall_compliance
    score_txt = f"{score:.1f}%" if score is not None else "—"
    ctx = report.context
    story.append(Paragraph(f"<b>Кластер:</b> {report.cluster}", ss["CoverSub"]))
    story.append(Paragraph(f"<b>Compliance score:</b> {score_txt}", ss["CoverSub"]))
    if ctx.k8s_version:
        story.append(Paragraph(f"<b>Kubernetes:</b> {ctx.k8s_version}", ss["CoverSub"]))
    if ctx.frameworks_scanned:
        story.append(Paragraph(
            f"<b>Фреймворки:</b> {', '.join(ctx.frameworks_scanned)}", ss["CoverSub"]))
    story.append(Paragraph(
        f"<b>Дата:</b> {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')}"
        + (f" · kubescape {ctx.kubescape_version}" if ctx.kubescape_version else ""),
        ss["CoverSub"]))
    story.append(PageBreak())

    # ---- Резюме для руководства ----
    story += _exec_summary(report, ss, width)
    story.append(PageBreak())

    # ---- Динамика (если есть baseline) ----
    if delta is not None:
        story += _delta_section(delta, ss)
        story.append(PageBreak())

    # ---- Резюме ----
    story.append(Paragraph("1. Краткое резюме", ss["H1x"]))
    story.append(Spacer(1, 0.3 * cm))
    donut = _img(charts.compliance_donut(report), width=6 * cm)
    sevtab = _sev_table(report, ss)
    summ = Table([[donut, sevtab]], colWidths=[7 * cm, width - 7 * cm])
    summ.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    story.append(summ)
    story.append(Spacer(1, 0.4 * cm))
    n_failed = sum(1 for c in report.controls if c.status == "failed")
    story.append(Paragraph(
        f"Просканировано контролей: <b>{len(report.controls)}</b>, из них провалено "
        f"<b>{n_failed}</b>. Затронуто ресурсов: "
        f"<b>{report.resource_counters.get('failed', 0)}</b>.", ss["BodyText"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(_img(charts.severity_bar(report), width=width * 0.7))
    story.append(PageBreak())

    # ---- Фреймворки ----
    story.append(Paragraph("2. Соответствие фреймворкам", ss["H1x"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(_img(charts.frameworks_bar(report), width=width * 0.85))
    story.append(PageBreak())

    # ---- Проблемы по namespace ----
    story.append(Paragraph("3. Проблемы по namespace", ss["H1x"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(_img(charts.namespaces_bar(report), width=width * 0.9))
    story.append(PageBreak())

    # ---- Топ проблемных контролей ----
    story.append(Paragraph("4. Наиболее проблемные контроли", ss["H1x"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(_img(charts.top_controls_bar(report), width=width * 0.9))
    story.append(PageBreak())

    # ---- Детализация контролей ----
    story.append(Paragraph("5. Проваленные контроли (детализация)", ss["H1x"]))
    story.append(Spacer(1, 0.15 * cm))
    story.append(Paragraph(
        "Control ID кликабелен — ведёт на официальное описание контроля "
        "(причина, риск, как исправить).", ss["Cell"]))
    story.append(Spacer(1, 0.3 * cm))
    if min_severity:
        story.append(Paragraph(
            f"Фильтр: показаны только контроли с критичностью ≥ {min_severity}.",
            ss["Cell"]))
        story.append(Spacer(1, 0.2 * cm))
    if report.failed_controls:
        story.append(_controls_table(report, ss, min_severity=min_severity))
    else:
        story.append(Paragraph("Проваленных контролей нет 🎉", ss["BodyText"]))
    story.append(PageBreak())

    # ---- Пути исправления ----
    story.append(Paragraph("6. Пути исправления", ss["H1x"]))
    story.append(Spacer(1, 0.15 * cm))
    vfix = report.violations_with_fix
    story.append(Paragraph(
        f"Конкретные места в манифестах и рекомендуемые значения. "
        f"Всего нарушений с путём исправления: <b>{len(vfix)}</b>. "
        f"Полный список — в XLSX (лист «Нарушения»).", ss["Cell"]))
    story.append(Spacer(1, 0.3 * cm))
    if vfix:
        story.append(_violations_table(report, ss, min_severity=min_severity))
    else:
        story.append(Paragraph("Путей исправления не найдено.", ss["BodyText"]))
    story.append(PageBreak())

    # ---- Затронутые ресурсы ----
    story.append(Paragraph("7. Затронутые ресурсы", ss["H1x"]))
    story.append(Spacer(1, 0.3 * cm))
    if report.affected_resources:
        story.append(_resources_table(report, ss, min_severity=min_severity))
        if len(report.affected_resources) > 40:
            story.append(Spacer(1, 0.2 * cm))
            story.append(Paragraph(
                f"… показаны первые 40 из {len(report.affected_resources)}. "
                f"Полный список — в XLSX-отчёте.", ss["Cell"]))
    else:
        story.append(Paragraph("Затронутых ресурсов нет.", ss["BodyText"]))
    story.append(PageBreak())

    # ---- Покрытие скана ----
    story.append(Paragraph("8. Покрытие скана", ss["H1x"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(_coverage_block(report, ss))

    # ---- Уязвимости образов (CVE) ----
    if vulns is not None and vulns.vulns:
        story.append(PageBreak())
        story += _cve_section(vulns, ss, width, n_section=9)

    doc.build(story)
    logger.debug("PDF записан: %s (шрифт: %s)", path, FONT)
    return path
