"""Генерация графиков (PNG) для PDF-отчёта через matplotlib."""
from __future__ import annotations

import io

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from .model import Report, SEVERITY_ORDER

SEVERITY_COLORS = {
    "Critical": "#b71c1c",
    "High": "#e65100",
    "Medium": "#f9a825",
    "Low": "#2e7d32",
    "Unknown": "#9e9e9e",
}


def _to_png(fig) -> bytes:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=130, bbox_inches="tight")
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def severity_bar(report: Report) -> bytes:
    """Столбчатая диаграмма затронутых ресурсов по критичности."""
    sevs = [s for s in SEVERITY_ORDER if s != "Unknown"]
    values = [report.resource_severity.get(s, 0) for s in sevs]
    fig, ax = plt.subplots(figsize=(5.2, 3.0))
    bars = ax.bar(sevs, values, color=[SEVERITY_COLORS[s] for s in sevs])
    ax.set_title("Затронутые ресурсы по критичности", fontsize=11)
    ax.set_ylabel("Кол-во ресурсов")
    ax.bar_label(bars, padding=2, fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    return _to_png(fig)


def compliance_donut(report: Report) -> bytes:
    """Бублик с общим compliance score."""
    score = report.overall_compliance or 0
    fig, ax = plt.subplots(figsize=(3.4, 3.4))
    color = SEVERITY_COLORS["Low"] if score >= 75 else \
        SEVERITY_COLORS["Medium"] if score >= 50 else SEVERITY_COLORS["Critical"]
    ax.pie([score, 100 - score], colors=[color, "#e0e0e0"],
           startangle=90, counterclock=False,
           wedgeprops=dict(width=0.32))
    ax.text(0, 0, f"{score:.0f}%", ha="center", va="center",
            fontsize=22, fontweight="bold")
    ax.set_title("Compliance score", fontsize=11)
    return _to_png(fig)


def frameworks_bar(report: Report) -> bytes:
    """Горизонтальная диаграмма compliance по фреймворкам."""
    fws = [f for f in report.frameworks if f.compliance_score is not None]
    fig, ax = plt.subplots(figsize=(5.2, max(2.0, 0.55 * len(fws) + 0.8)))
    if not fws:
        ax.text(0.5, 0.5, "Нет данных по фреймворкам", ha="center", va="center")
        ax.axis("off")
        return _to_png(fig)
    names = [f.name for f in fws]
    scores = [f.compliance_score for f in fws]
    colors = [SEVERITY_COLORS["Low"] if s >= 75 else
              SEVERITY_COLORS["Medium"] if s >= 50 else
              SEVERITY_COLORS["Critical"] for s in scores]
    bars = ax.barh(names, scores, color=colors)
    ax.set_xlim(0, 100)
    ax.invert_yaxis()
    ax.set_xlabel("Compliance score, %")
    ax.set_title("Соответствие по фреймворкам", fontsize=11)
    ax.bar_label(bars, fmt="%.0f%%", padding=3, fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    return _to_png(fig)


def cve_severity_bar(vuln_report) -> bytes:
    """Распределение CVE по критичности."""
    from .vulns import VULN_SEVERITY_ORDER
    counts = vuln_report.severity_counts
    sevs = [s for s in VULN_SEVERITY_ORDER if counts.get(s, 0) > 0]
    values = [counts[s] for s in sevs]
    fig, ax = plt.subplots(figsize=(5.2, 3.0))
    if not sevs:
        ax.text(0.5, 0.5, "Уязвимостей не найдено", ha="center", va="center")
        ax.axis("off")
        return _to_png(fig)
    bars = ax.bar(sevs, values,
                  color=[SEVERITY_COLORS.get(s, "#9e9e9e") for s in sevs])
    ax.set_title("Уязвимости образов (CVE) по критичности", fontsize=11)
    ax.set_ylabel("Кол-во CVE")
    ax.bar_label(bars, padding=2, fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    return _to_png(fig)


def namespaces_bar(report: Report, top_n: int = 12) -> bytes:
    """Топ namespace по числу затронутых ресурсов."""
    ns = report.namespaces[:top_n]
    fig, ax = plt.subplots(figsize=(5.4, max(2.0, 0.5 * len(ns) + 0.8)))
    if not ns:
        ax.text(0.5, 0.5, "Нет затронутых ресурсов", ha="center", va="center")
        ax.axis("off")
        return _to_png(fig)
    labels = [n.namespace for n in ns]
    values = [n.failed_resources for n in ns]
    colors = [SEVERITY_COLORS.get(n.worst_severity, "#9e9e9e") for n in ns]
    bars = ax.barh(labels, values, color=colors)
    ax.invert_yaxis()
    ax.set_xlabel("Затронуто ресурсов")
    ax.set_title(f"Топ-{len(ns)} namespace по проблемам", fontsize=11)
    ax.bar_label(bars, padding=2, fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    return _to_png(fig)


def top_controls_bar(report: Report, top_n: int = 10) -> bytes:
    """Топ контролей по числу затронутых ресурсов."""
    failed = [c for c in report.failed_controls if c.failed > 0][:top_n]
    fig, ax = plt.subplots(figsize=(5.4, max(2.0, 0.5 * len(failed) + 0.8)))
    if not failed:
        ax.text(0.5, 0.5, "Проваленных контролей нет", ha="center", va="center")
        ax.axis("off")
        return _to_png(fig)
    labels = [f"[{c.control_id}] {c.name[:34]}" for c in failed]
    values = [c.failed for c in failed]
    colors = [SEVERITY_COLORS.get(c.severity, "#9e9e9e") for c in failed]
    bars = ax.barh(labels, values, color=colors)
    ax.invert_yaxis()
    ax.set_xlabel("Затронуто ресурсов")
    ax.set_title(f"Топ-{len(failed)} проблемных контролей", fontsize=11)
    ax.bar_label(bars, padding=2, fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    return _to_png(fig)
