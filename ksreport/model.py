"""Модель данных и парсер JSON-вывода kubescape.

Работает с результатом команды:
    kubescape scan --format json --output results.json
(а также `kubescape scan framework all ...`).

Парсер намеренно «defensive»: схема kubescape немного отличается между
версиями, поэтому везде используются .get(...) с разумными значениями
по умолчанию.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger("ksreport.model")

# Порядок и веса критичности (severity)
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Unknown"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}


def severity_at_least(severity: str, minimum: Optional[str]) -> bool:
    """True, если severity не ниже порога minimum (None — без фильтра)."""
    if not minimum:
        return True
    return SEVERITY_RANK.get(severity, 99) <= SEVERITY_RANK.get(minimum, 99)


def control_docs_url(control_id: str) -> str:
    """Ссылка на официальную документацию контроля (ARMO Hub)."""
    cid = (control_id or "").strip().lower()
    if not cid:
        return ""
    return f"https://hub.armosec.io/docs/{cid}"


def severity_from_score_factor(score_factor: Optional[float]) -> str:
    """Маппинг scoreFactor kubescape -> текстовая критичность."""
    if score_factor is None:
        return "Unknown"
    try:
        sf = float(score_factor)
    except (TypeError, ValueError):
        return "Unknown"
    if sf >= 9:
        return "Critical"
    if sf >= 7:
        return "High"
    if sf >= 4:
        return "Medium"
    return "Low"


def _counters(d: dict[str, Any]) -> dict[str, int]:
    """Нормализует блок ResourceCounters в passed/failed/skipped."""
    d = d or {}
    return {
        "passed": int(d.get("passedResources", d.get("passed", 0)) or 0),
        "failed": int(d.get("failedResources", d.get("failed", 0)) or 0),
        "skipped": int(d.get("skippedResources", d.get("skipped", 0)) or 0),
        "excluded": int(d.get("excludedResources", d.get("excluded", 0)) or 0),
    }


@dataclass
class Control:
    control_id: str
    name: str
    status: str
    severity: str
    score_factor: float
    compliance_score: Optional[float]
    passed: int
    failed: int
    skipped: int
    category: str
    description: str = ""
    remediation: str = ""
    docs_url: str = ""
    # фреймворки, в которые входит контроль (NSA, MITRE, …)
    frameworks: list[str] = field(default_factory=list)
    # resourceID затронутых (failed) ресурсов
    failed_resource_ids: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.passed + self.failed + self.skipped


@dataclass
class FrameworkSummary:
    name: str
    status: str
    compliance_score: Optional[float]
    passed_controls: int
    failed_controls: int
    skipped_controls: int


@dataclass
class Resource:
    resource_id: str
    kind: str
    name: str
    namespace: str
    api_version: str
    failed_controls: list[str] = field(default_factory=list)
    worst_severity: str = "Unknown"


@dataclass
class Violation:
    """Конкретное нарушение: ресурс × контроль × путь исправления."""
    namespace: str
    kind: str
    name: str
    control_id: str
    control_name: str
    severity: str
    fix_path: str
    fix_value: str
    docs_url: str = ""


@dataclass
class NamespaceStat:
    namespace: str
    failed_resources: int
    violations: int
    worst_severity: str = "Unknown"


@dataclass
class ScanContext:
    """Метаданные скана для прозрачности отчёта."""
    k8s_version: str = ""
    kubescape_version: str = ""
    cloud_provider: str = ""
    frameworks_scanned: list[str] = field(default_factory=list)
    not_evaluated: list[str] = field(default_factory=list)   # контроли без оценки
    failed_pulls: list[str] = field(default_factory=list)     # типы ресурсов, что не удалось собрать


@dataclass
class Report:
    generated_at: datetime
    cluster: str
    overall_compliance: Optional[float]
    overall_score: Optional[float]
    resource_severity: dict[str, int]
    control_severity: dict[str, int]
    resource_counters: dict[str, int]
    frameworks: list[FrameworkSummary]
    controls: list[Control]
    resources: list[Resource]
    violations: list[Violation] = field(default_factory=list)
    namespaces: list[NamespaceStat] = field(default_factory=list)
    context: ScanContext = field(default_factory=ScanContext)

    @property
    def failed_controls(self) -> list[Control]:
        out = [c for c in self.controls if c.status == "failed"]
        out.sort(key=lambda c: (SEVERITY_RANK.get(c.severity, 99), -c.failed))
        return out

    @property
    def violations_with_fix(self) -> list["Violation"]:
        return [v for v in self.violations if v.fix_path]

    @property
    def affected_resources(self) -> list[Resource]:
        out = [r for r in self.resources if r.failed_controls]
        out.sort(key=lambda r: (SEVERITY_RANK.get(r.worst_severity, 99),
                                -len(r.failed_controls)))
        return out


def _parse_resource_object(obj: dict[str, Any], resource_id: str) -> tuple[str, str, str, str]:
    """Извлекает (kind, name, namespace, apiVersion) из k8s-объекта."""
    obj = obj or {}
    kind = obj.get("kind", "")
    api_version = obj.get("apiVersion", "")
    meta = obj.get("metadata", {}) or {}
    name = meta.get("name", "")
    namespace = meta.get("namespace", "")
    # fallback: парсим resourceID вида "apigroup/version/namespace/Kind/name"
    if not kind or not name:
        parts = [p for p in resource_id.split("/") if p != ""]
        if len(parts) >= 2:
            name = name or parts[-1]
            kind = kind or parts[-2]
    return kind, name, namespace, api_version


def parse_report(data: dict[str, Any], cluster_name: str = "") -> Report:
    summary = data.get("summaryDetails", {}) or {}

    # ---- Контроли (из summaryDetails.controls) ----
    controls_summary = summary.get("controls", {}) or {}

    # Соберём failed resourceID по каждому контролю из results
    failed_by_control: dict[str, list[str]] = {}
    resource_fail_map: dict[str, list[str]] = {}  # resourceID -> [controlID]
    # Сырые нарушения: (rid, cid, control_name, fix_path, fix_value)
    raw_violations: list[tuple[str, str, str, str, str]] = []
    for res in data.get("results", []) or []:
        rid = res.get("resourceID", "")
        for c in res.get("controls", []) or []:
            cid = c.get("controlID", "")
            cname = c.get("name", "")
            status = (c.get("status", {}) or {}).get("status", "")
            if isinstance(c.get("status"), str):
                status = c.get("status")
            if status == "failed":
                failed_by_control.setdefault(cid, []).append(rid)
                resource_fail_map.setdefault(rid, []).append(cid)
                # извлекаем конкретные пути исправления из failed-правил
                paths = []
                for rule in c.get("rules", []) or []:
                    if rule.get("status") != "failed":
                        continue
                    for p in rule.get("paths", []) or []:
                        fp = p.get("fixPath", {}) or {}
                        path = fp.get("path") or p.get("path") or p.get("reviewPath", "")
                        value = str(fp.get("value", "")) if fp.get("value") is not None else ""
                        if path:
                            paths.append((path, value))
                if paths:
                    for path, value in paths:
                        raw_violations.append((rid, cid, cname, path, value))
                else:
                    # нарушение без конкретного пути — всё равно фиксируем
                    raw_violations.append((rid, cid, cname, "", ""))

    controls: list[Control] = []
    for cid, c in controls_summary.items():
        score_factor = c.get("scoreFactor")
        # kubescape v4 отдаёт готовое поле severity; иначе выводим из scoreFactor
        severity = c.get("severity") or severity_from_score_factor(score_factor)
        if severity not in SEVERITY_RANK:
            severity = severity_from_score_factor(score_factor)
        cnt = _counters(c.get("ResourceCounters", {}))
        category = ""
        cat = c.get("category")
        if isinstance(cat, dict):
            category = cat.get("name", "")
        controls.append(Control(
            control_id=c.get("controlID", cid),
            name=c.get("name", ""),
            status=c.get("status", ""),
            severity=severity,
            score_factor=float(score_factor or 0),
            compliance_score=c.get("complianceScore", c.get("score")),
            passed=cnt["passed"], failed=cnt["failed"], skipped=cnt["skipped"],
            category=category,
            docs_url=control_docs_url(c.get("controlID", cid)),
            failed_resource_ids=failed_by_control.get(c.get("controlID", cid), []),
        ))
    controls.sort(key=lambda c: (SEVERITY_RANK.get(c.severity, 99), c.control_id))

    # ---- Фреймворки ----
    frameworks: list[FrameworkSummary] = []
    for fw in summary.get("frameworks", []) or []:
        fcontrols = fw.get("controls", {}) or {}
        passed = sum(1 for v in fcontrols.values() if v.get("status") == "passed")
        failed = sum(1 for v in fcontrols.values() if v.get("status") == "failed")
        skipped = sum(1 for v in fcontrols.values() if v.get("status") == "skipped")
        frameworks.append(FrameworkSummary(
            name=fw.get("name", ""),
            status=fw.get("status", ""),
            compliance_score=fw.get("complianceScore", fw.get("score")),
            passed_controls=passed, failed_controls=failed, skipped_controls=skipped,
        ))
    frameworks.sort(key=lambda f: (f.compliance_score if f.compliance_score is not None else 999))

    # маппинг контроль -> список фреймворков
    ctrl_to_fw: dict[str, list[str]] = {}
    for fw in summary.get("frameworks", []) or []:
        fname = fw.get("name", "")
        for cid in (fw.get("controls", {}) or {}):
            ctrl_to_fw.setdefault(cid, []).append(fname)
    for c in controls:
        c.frameworks = ctrl_to_fw.get(c.control_id, [])

    # ---- Ресурсы ----
    obj_by_id: dict[str, dict] = {}
    for r in data.get("resources", []) or []:
        obj_by_id[r.get("resourceID", "")] = r.get("object", {}) or {}

    sev_by_control = {c.control_id: c.severity for c in controls}
    resources: list[Resource] = []
    # объединяем ресурсы из resources[] и из results[]
    all_ids = set(obj_by_id) | set(resource_fail_map)
    for rid in all_ids:
        kind, name, namespace, api_version = _parse_resource_object(obj_by_id.get(rid, {}), rid)
        failed_ctrls = resource_fail_map.get(rid, [])
        worst = "Unknown"
        for cid in failed_ctrls:
            sev = sev_by_control.get(cid, "Unknown")
            if SEVERITY_RANK.get(sev, 99) < SEVERITY_RANK.get(worst, 99):
                worst = sev
        resources.append(Resource(
            resource_id=rid, kind=kind, name=name, namespace=namespace,
            api_version=api_version, failed_controls=failed_ctrls, worst_severity=worst,
        ))
    resources.sort(key=lambda r: (r.namespace, r.kind, r.name))

    # ---- Нарушения (с путями исправления) ----
    res_by_id = {r.resource_id: r for r in resources}
    violations: list[Violation] = []
    for rid, cid, cname, path, value in raw_violations:
        r = res_by_id.get(rid)
        violations.append(Violation(
            namespace=(r.namespace if r else "") or "—",
            kind=r.kind if r else "",
            name=r.name if r else rid,
            control_id=cid,
            control_name=cname,
            severity=sev_by_control.get(cid, "Unknown"),
            fix_path=path,
            fix_value=value,
            docs_url=control_docs_url(cid),
        ))
    violations.sort(key=lambda v: (SEVERITY_RANK.get(v.severity, 99),
                                   v.namespace, v.control_id))

    # ---- Сводка по namespace ----
    ns_map: dict[str, dict] = {}
    for r in resources:
        if not r.failed_controls:
            continue
        ns = r.namespace or "—"
        s = ns_map.setdefault(ns, {"res": 0, "worst": "Unknown"})
        s["res"] += 1
        if SEVERITY_RANK.get(r.worst_severity, 99) < SEVERITY_RANK.get(s["worst"], 99):
            s["worst"] = r.worst_severity
    ns_viol: dict[str, int] = {}
    for v in violations:
        ns_viol[v.namespace] = ns_viol.get(v.namespace, 0) + 1
    namespaces = [NamespaceStat(namespace=ns, failed_resources=s["res"],
                                violations=ns_viol.get(ns, 0), worst_severity=s["worst"])
                  for ns, s in ns_map.items()]
    namespaces.sort(key=lambda n: (-n.failed_resources, n.namespace))

    # ---- Контекст скана ----
    context = _parse_context(data, summary, controls)

    n_failed_ctrl = sum(1 for c in controls if c.status == "failed")
    logger.debug("Разобрано: контролей=%d (failed=%d), фреймворков=%d, ресурсов=%d, "
                 "нарушений=%d, namespace=%d",
                 len(controls), n_failed_ctrl, len(frameworks), len(resources),
                 len(violations), len(namespaces))
    if context.not_evaluated:
        logger.debug("Контроли без оценки: %s", ", ".join(context.not_evaluated))

    return Report(
        generated_at=datetime.now(timezone.utc),
        cluster=cluster_name or data.get("clusterName", "") or "kubescape-scan",
        overall_compliance=summary.get("complianceScore", summary.get("complianceScorev1")),
        overall_score=summary.get("score"),
        resource_severity=_norm_sev(summary.get("resourcesSeverityCounters", {})),
        control_severity=_norm_sev(summary.get("controlsSeverityCounters", {})),
        resource_counters=_counters(summary.get("ResourceCounters", {})),
        frameworks=frameworks,
        controls=controls,
        resources=resources,
        violations=violations,
        namespaces=namespaces,
        context=context,
    )


def _parse_context(data: dict, summary: dict, controls: list[Control]) -> ScanContext:
    api = data.get("clusterAPIServerInfo", {}) or {}
    meta = data.get("metadata", {}) or {}
    scan_meta = meta.get("scanMetadata", {}) or {}
    coverage = data.get("scanCoverage", {}) or {}

    failed_pulls = []
    for fp in coverage.get("failedGVRPulls", []) or []:
        gvr = fp.get("gvr", "")
        if gvr:
            failed_pulls.append(gvr)

    # контроли, которые не оценились (skipped) или совсем без результата
    not_eval = [c.control_id for c in controls if c.status == "skipped"]

    return ScanContext(
        k8s_version=api.get("gitVersion", ""),
        kubescape_version=scan_meta.get("kubescapeVersion", ""),
        cloud_provider=data.get("clusterCloudProvider", "") or "",
        frameworks_scanned=list(scan_meta.get("targetNames", []) or []),
        not_evaluated=not_eval,
        failed_pulls=failed_pulls,
    )


def _norm_sev(d: dict[str, Any]) -> dict[str, int]:
    """Нормализует счётчики severity. Поддерживает оба формата ключей:
    {"critical": N} и {"criticalSeverity": N} (kubescape v4)."""
    d = d or {}
    out = {s: 0 for s in SEVERITY_ORDER if s != "Unknown"}
    for k, v in d.items():
        key = k.replace("Severity", "").strip().capitalize()
        if key in out:
            out[key] = int(v or 0)
    return out
