"""Генерация интерактивного HTML-отчёта (один самодостаточный файл).

Особенности:
  • без внешних зависимостей (работает офлайн, можно положить в портал/Confluence);
  • липкая навигация с якорями по разделам;
  • фильтры по критичности + текстовый поиск в каждой большой таблице;
  • графики matplotlib встроены как base64-PNG.
"""
from __future__ import annotations

import base64
import html
import logging

from . import charts
from .model import Report, SEVERITY_ORDER, severity_at_least

logger = logging.getLogger("ksreport.html")

SEV_COLOR = {
    "Critical": "#b71c1c", "High": "#e65100", "Medium": "#f9a825",
    "Low": "#2e7d32", "Negligible": "#9e9e9e", "Unknown": "#9e9e9e",
}


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _png(data: bytes) -> str:
    b64 = base64.b64encode(data).decode("ascii")
    return f'<img class="chart" src="data:image/png;base64,{b64}" alt="chart"/>'


def _sev_badge(sev: str) -> str:
    return f'<span class="sev" style="background:{SEV_COLOR.get(sev, "#9e9e9e")}">{_e(sev)}</span>'


def _sev_filter_bar(table_id: str) -> str:
    """Кнопки-фильтры по severity + поле поиска для таблицы table_id."""
    btns = ['<button class="f active" data-sev="all" onclick="flt(this)">Все</button>']
    for s in ["Critical", "High", "Medium", "Low"]:
        btns.append(f'<button class="f" data-sev="{s}" '
                    f'style="border-color:{SEV_COLOR[s]}" onclick="flt(this)">{s}</button>')
    return (f'<div class="controls" data-target="{table_id}">'
            + "".join(btns)
            + f'<input class="search" type="search" placeholder="Поиск…" '
              f'oninput="srch(this)"/></div>')


def _table(table_id: str, headers: list[str], rows: list[list[str]],
           sev_index: int | None = None) -> str:
    import re
    ths = "".join(f"<th>{_e(h)}</th>" for h in headers)
    trs = []
    for r in rows:
        # чистая severity (без HTML-бейджа) для фильтрации
        sev = re.sub("<[^>]+>", "", str(r[sev_index])).strip() if sev_index is not None else ""
        # data-text для поиска (весь текст строки без HTML)
        plain = re.sub("<[^>]+>", "", " ".join(str(c) for c in r)).lower()
        tds = "".join(f"<td>{c}</td>" for c in r)
        trs.append(f'<tr data-sev="{_e(sev)}" data-text="{_e(plain)}">{tds}</tr>')
    # обёртка со скроллом: широкие таблицы (CVE + БДУ) не ломают вёрстку карточки
    return (f'<div class="tbl"><table id="{table_id}"><thead><tr>{ths}</tr></thead>'
            f'<tbody>{"".join(trs)}</tbody></table></div>')


def _logo_html(brand: dict) -> str:
    """Логотип в шапку HTML как base64-img (или пусто)."""
    import os
    path = brand.get("logo")
    if not path:
        return ""
    if not os.path.exists(path):
        logger.warning("Файл логотипа не найден: %s", path)
        return ""
    try:
        ext = os.path.splitext(path)[1].lstrip(".").lower() or "png"
        mime = "svg+xml" if ext == "svg" else ext
        with open(path, "rb") as f:
            b64 = base64.b64encode(f.read()).decode("ascii")
        return (f'<img class="logo" src="data:image/{mime};base64,{b64}" alt="logo"/>')
    except Exception as e:
        logger.warning("Логотип не удалось вставить (%s): %s", path, e)
        return ""


def write_html(report: Report, path: str, min_severity=None, delta=None, vulns=None,
               brand=None):
    brand = brand or {}
    from .config import brand_color
    primary = brand_color(brand) or "#1F4E78"
    logo_html = _logo_html(brand)
    ctx = report.context
    score = report.overall_compliance
    score_txt = f"{score:.1f}%" if score is not None else "—"
    n_failed = sum(1 for c in report.controls if c.status == "failed")

    nav = [("summary", "Резюме"), ("frameworks", "Фреймворки"),
           ("namespaces", "Namespaces"), ("controls", "Контроли"),
           ("violations", "Пути исправления"), ("resources", "Ресурсы"),
           ("coverage", "Покрытие")]
    if delta is not None:
        nav.insert(1, ("delta", "Динамика"))
    if vulns is not None and vulns.vulns:
        nav.append(("cve", "CVE"))
    nav_html = "".join(f'<a href="#{i}">{_e(t)}</a>' for i, t in nav)

    parts = []

    # ---- Резюме ----
    sev_cards = "".join(
        f'<div class="card"><div class="num" style="color:{SEV_COLOR[s]}">'
        f'{report.resource_severity.get(s, 0)}</div><div class="lbl">{s}</div></div>'
        for s in ["Critical", "High", "Medium", "Low"])
    parts.append(f'''<section id="summary"><h2>Резюме</h2>
<div class="grid">
  <div class="card big"><div class="num">{score_txt}</div><div class="lbl">Compliance</div></div>
  <div class="card"><div class="num">{n_failed}</div><div class="lbl">Failed контролей</div></div>
  <div class="card"><div class="num">{report.resource_counters.get("failed", 0)}</div><div class="lbl">Затронуто ресурсов</div></div>
  {sev_cards}
</div>
{_png(charts.severity_bar(report))}
</section>''')

    # ---- Динамика ----
    if delta is not None:
        ch = delta.compliance_change
        ch_txt = (f'<span style="color:{"#2e7d32" if (ch or 0) > 0 else "#b71c1c"}">'
                  f'{ch:+.1f} п.п.</span>') if ch is not None else "—"
        drows = ([["Регрессия", _e(d.control_id), _e(d.name), _sev_badge(d.severity),
                   f"{d.failed_before}→{d.failed_after}"] for d in delta.regressed]
                 + [["Исправлено", _e(d.control_id), _e(d.name), _sev_badge(d.severity),
                     f"{d.failed_before}→{d.failed_after}"] for d in delta.fixed])
        parts.append(f'''<section id="delta"><h2>Динамика</h2>
<p>Compliance: {delta.compliance_before:.1f}% → <b>{delta.compliance_after:.1f}%</b> ({ch_txt}).
Исправлено: <b>{len(delta.fixed)}</b>, регрессий: <b>{len(delta.regressed)}</b>.</p>
{_table("delta-t", ["Тип", "ID", "Контроль", "Крит.", "Failed"], drows, sev_index=3)}
</section>''')

    # ---- Фреймворки ----
    frows = [[_e(f.name), f"{f.compliance_score:.0f}%" if f.compliance_score is not None else "—",
              _e(f.status), str(f.failed_controls), str(f.passed_controls)]
             for f in report.frameworks]
    parts.append(f'''<section id="frameworks"><h2>Соответствие фреймворкам</h2>
{_png(charts.frameworks_bar(report))}
{_table("fw-t", ["Фреймворк", "Compliance", "Статус", "Failed", "Passed"], frows)}
</section>''')

    # ---- Namespaces ----
    nrows = [[_e(n.namespace), str(n.failed_resources), str(n.violations), _sev_badge(n.worst_severity)]
             for n in report.namespaces]
    parts.append(f'''<section id="namespaces"><h2>Проблемы по namespace</h2>
{_png(charts.namespaces_bar(report))}
{_table("ns-t", ["Namespace", "Затронуто ресурсов", "Нарушений", "Макс. крит."], nrows, sev_index=3)}
</section>''')

    # ---- Контроли ----
    ctrls = [c for c in report.controls
             if c.status != "failed" or severity_at_least(c.severity, min_severity)]
    crows = [[f'<a href="{_e(c.docs_url)}" target="_blank">{_e(c.control_id)}</a>',
              _e(c.name), _sev_badge(c.severity), _e(c.status),
              _e(", ".join(c.frameworks)), str(c.failed)]
             for c in ctrls]
    parts.append(f'''<section id="controls"><h2>Контроли</h2>
{_sev_filter_bar("ctrl-t")}
{_table("ctrl-t", ["ID", "Название", "Крит.", "Статус", "Фреймворки", "Failed"], crows, sev_index=2)}
</section>''')

    # ---- Пути исправления ----
    vfix = [v for v in report.violations_with_fix
            if severity_at_least(v.severity, min_severity)]
    vrows = [[_sev_badge(v.severity), _e(v.namespace), f"{_e(v.kind)}/{_e(v.name)}",
              f'<a href="{_e(v.docs_url)}" target="_blank">{_e(v.control_id)}</a>',
              f'<code>{_e(v.fix_path)}</code>' + (f' = <b>{_e(v.fix_value)}</b>' if v.fix_value else "")]
             for v in vfix]
    parts.append(f'''<section id="violations"><h2>Пути исправления <span class="count">{len(vfix)}</span></h2>
{_sev_filter_bar("viol-t")}
{_table("viol-t", ["Крит.", "Namespace", "Ресурс", "ID", "Путь → значение"], vrows, sev_index=0)}
</section>''')

    # ---- Ресурсы ----
    rrows = [[_e(r.namespace or "—"), _e(r.kind), _e(r.name), _sev_badge(r.worst_severity),
              str(len(r.failed_controls)), _e(", ".join(r.failed_controls))]
             for r in report.affected_resources
             if severity_at_least(r.worst_severity, min_severity)]
    parts.append(f'''<section id="resources"><h2>Затронутые ресурсы</h2>
{_sev_filter_bar("res-t")}
{_table("res-t", ["Namespace", "Kind", "Имя", "Макс. крит.", "Failed", "Контроли"], rrows, sev_index=3)}
</section>''')

    # ---- Покрытие ----
    cov = []
    cov.append(f"<b>Kubernetes:</b> {_e(ctx.k8s_version or '—')} · "
               f"<b>kubescape:</b> {_e(ctx.kubescape_version or '—')} · "
               f"<b>облако:</b> {_e(ctx.cloud_provider or 'не определено')}")
    if ctx.not_evaluated:
        cov.append(f"<b>Контроли без оценки:</b> {_e(', '.join(ctx.not_evaluated))}")
    if ctx.failed_pulls:
        items = "".join(f"<li>{_e(g)}</li>" for g in ctx.failed_pulls)
        cov.append(f"<b>Не собрано типов ресурсов ({len(ctx.failed_pulls)}):</b><ul>{items}</ul>")
    parts.append(f'<section id="coverage"><h2>Покрытие скана</h2>'
                 + "".join(f"<p>{c}</p>" for c in cov) + "</section>")

    # ---- CVE ----
    if vulns is not None and vulns.vulns:
        sc = vulns.severity_counts
        crit_high = sc.get("Critical", 0) + sc.get("High", 0)
        has_bdu = any(v.bdu_id for v in vulns.vulns)
        cverows = []
        for v in vulns.sorted_vulns:
            row = [_sev_badge(v.severity),
                   f'<a href="{_e(v.url)}" target="_blank">{_e(v.cve_id)}</a>' if v.url else _e(v.cve_id),
                   _e(v.image), _e(v.package), _e(v.installed_version),
                   _e(v.fixed_version) or "—"]
            if has_bdu:
                if v.bdu_id:
                    extra = " · ".join(x for x in (v.bdu_severity, v.bdu_cvss) if x)
                    cell = f'<a href="{_e(v.bdu_url)}" target="_blank">{_e(v.bdu_id)}</a>'
                    if extra:
                        cell += f'<br><span class="sub">{_e(extra)}</span>'
                    row.append(cell)
                else:
                    row.append("—")
            cverows.append(row)
        cve_headers = ["Крит.", "CVE", "Образ", "Пакет", "Установлено", "Исправлено в"]
        if has_bdu:
            cve_headers.append("БДУ ФСТЭК")
        n_bdu = sum(1 for v in vulns.vulns if v.bdu_id)
        bdu_note = (f' · сопоставлено с <b>БДУ ФСТЭК</b>: <b>{n_bdu}</b>' if n_bdu else "")
        parts.append(f'''<section id="cve"><h2>Уязвимости образов (CVE) <span class="count">{len(vulns.vulns)}</span></h2>
<p>Образов: <b>{len(set(vulns.images))}</b> · Critical+High: <b>{crit_high}</b> ·
устранимых обновлением: <b>{len(vulns.fixable)}</b>{bdu_note}</p>
{_png(charts.cve_severity_bar(vulns))}
{_sev_filter_bar("cve-t")}
{_table("cve-t", cve_headers, cverows, sev_index=0)}
</section>''')

    doc = _PAGE.format(
        cluster=_e(report.cluster),
        date=report.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        score=score_txt,
        k8s=_e(ctx.k8s_version or "—"),
        nav=nav_html,
        body="\n".join(parts),
        title=_e(brand.get("title") or "Отчёт безопасности Kubernetes"),
        footer=_e(brand.get("footer") or "Сгенерировано ksreport"),
        primary=primary,
        logo=logo_html,
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    logger.debug("HTML записан: %s (%d КБ)", path, len(doc) // 1024)
    return path


_PAGE = """<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Kubescape отчёт — {cluster}</title>
<style>
:root{{--p:{primary};--bg:#f5f7fa;--bd:#e0e4e8;}}
*{{box-sizing:border-box}}
body{{margin:0;font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#222;background:var(--bg)}}
header{{background:var(--p);color:#fff;padding:24px 32px}}
header h1{{margin:0 0 6px;font-size:22px}}
.hd{{display:flex;align-items:center;gap:14px}}
.logo{{height:40px;width:auto;background:#fff;border-radius:6px;padding:3px}}
header .meta{{opacity:.9;font-size:13px}}
nav{{position:sticky;top:0;z-index:10;background:#fff;border-bottom:1px solid var(--bd);
  padding:8px 32px;display:flex;gap:6px;flex-wrap:wrap;box-shadow:0 1px 4px rgba(0,0,0,.05)}}
nav a{{color:var(--p);text-decoration:none;padding:4px 10px;border-radius:6px;font-weight:600;font-size:13px}}
nav a:hover{{background:var(--bg)}}
main{{max-width:1400px;margin:0 auto;padding:24px 32px}}
section{{background:#fff;border:1px solid var(--bd);border-radius:10px;padding:20px 24px;margin-bottom:22px;scroll-margin-top:56px}}
h2{{color:var(--p);margin:0 0 16px;font-size:18px}}
.count{{background:var(--p);color:#fff;border-radius:20px;padding:1px 10px;font-size:13px;vertical-align:middle}}
.grid{{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:16px}}
.card{{background:var(--bg);border:1px solid var(--bd);border-radius:10px;padding:14px 18px;min-width:110px;text-align:center}}
.card.big{{background:var(--p);color:#fff}}
.card .num{{font-size:26px;font-weight:700}}
.card .lbl{{font-size:12px;opacity:.8}}
.chart{{max-width:560px;width:100%;height:auto;display:block;margin:10px 0}}
.tbl{{overflow-x:auto;margin-top:8px;border:1px solid var(--bd);border-radius:8px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th{{background:var(--p);color:#fff;text-align:left;padding:8px 10px;white-space:nowrap}}
td{{padding:7px 10px;border-bottom:1px solid var(--bd);vertical-align:top;overflow-wrap:anywhere}}
tr:nth-child(even) td{{background:#fafbfc}}
tr.hide{{display:none}}
.sub{{color:#777;font-size:11px}}
code{{background:#f0f2f5;padding:1px 5px;border-radius:4px;font-size:12px}}
a{{color:var(--p)}}
.sev{{color:#fff;border-radius:5px;padding:1px 8px;font-size:12px;font-weight:600;white-space:nowrap}}
.controls{{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px}}
.controls .f{{background:#fff;border:1.5px solid var(--bd);border-radius:6px;padding:4px 12px;cursor:pointer;font-weight:600;font-size:13px}}
.controls .f.active{{background:var(--p);color:#fff;border-color:var(--p)}}
.controls .search{{margin-left:auto;padding:5px 10px;border:1px solid var(--bd);border-radius:6px;min-width:180px}}
footer{{text-align:center;color:#888;padding:20px;font-size:12px}}
</style></head>
<body>
<header><div class="hd">{logo}<h1>{title} — {cluster}</h1></div>
<div class="meta">Compliance {score} · Kubernetes {k8s} · {date} · на основе kubescape</div></header>
<nav>{nav}</nav>
<main>{body}</main>
<footer>{footer}</footer>
<script>
function apply(box){{
  var t=document.getElementById(box.dataset.target);
  if(!t)return;
  var sevBtn=box.querySelector('.f.active');
  var sev=sevBtn?sevBtn.dataset.sev:'all';
  var q=(box.querySelector('.search').value||'').toLowerCase().trim();
  t.querySelectorAll('tbody tr').forEach(function(tr){{
    var okSev=(sev==='all')||(tr.dataset.sev===sev);
    var okQ=(!q)||((tr.dataset.text||'').indexOf(q)>=0);
    tr.classList.toggle('hide',!(okSev&&okQ));
  }});
}}
function flt(btn){{
  var box=btn.closest('.controls');
  box.querySelectorAll('.f').forEach(function(b){{b.classList.remove('active')}});
  btn.classList.add('active');
  apply(box);
}}
function srch(inp){{apply(inp.closest('.controls'));}}
</script>
</body></html>"""
