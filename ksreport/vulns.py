"""Парсинг уязвимостей образов (CVE) из вывода grype или Trivy.

Поддерживаются два формата (автоопределение):
  • grype:  `grype <image> -o json`            → {matches:[{vulnerability, artifact}]}
  • Trivy:  `trivy image -f json <image>`       → {Results:[{Vulnerabilities:[...]}]}

Почему не kubescape: в текущем бинарнике (v4.0.9) `kubescape scan image`
падает с panic на выводе результатов. grype — это движок, который kubescape
использует внутри, так что схема совместима.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("ksreport.vulns")

# Критичность CVE (у grype есть Negligible, у обоих — Unknown)
VULN_SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
VULN_SEVERITY_RANK = {s: i for i, s in enumerate(VULN_SEVERITY_ORDER)}


def _norm_severity(s: str) -> str:
    s = (s or "").strip().capitalize()
    return s if s in VULN_SEVERITY_RANK else "Unknown"


@dataclass
class Vuln:
    cve_id: str
    severity: str
    package: str
    installed_version: str
    fixed_version: str
    image: str
    url: str = ""
    title: str = ""
    bdu_id: str = ""       # идентификатор БДУ ФСТЭК (BDU:ГГГГ-NNNNN), если сопоставлен
    bdu_url: str = ""
    bdu_severity: str = ""  # уровень опасности по ФСТЭК (Critical/High/Medium/Low)
    bdu_cvss: str = ""      # CVSS-оценка по ФСТЭК, напр. "9.8"

    @property
    def fixable(self) -> bool:
        return bool(self.fixed_version)


@dataclass
class VulnReport:
    images: list[str] = field(default_factory=list)
    vulns: list[Vuln] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        out = {s: 0 for s in VULN_SEVERITY_ORDER}
        for v in self.vulns:
            out[v.severity] = out.get(v.severity, 0) + 1
        return out

    @property
    def fixable(self) -> list[Vuln]:
        return [v for v in self.vulns if v.fixable]

    @property
    def sorted_vulns(self) -> list[Vuln]:
        # критичные и устранимые — выше
        return sorted(self.vulns, key=lambda v: (
            VULN_SEVERITY_RANK.get(v.severity, 99),
            not v.fixable, v.image, v.package))

    def extend(self, other: "VulnReport"):
        self.images.extend(other.images)
        self.vulns.extend(other.vulns)


def detect_format(data: dict[str, Any]) -> str:
    # grype: ключ matches есть всегда (даже пустой); либо descriptor.name == grype
    if "matches" in data:
        return "grype"
    desc = data.get("descriptor")
    if isinstance(desc, dict) and "grype" in str(desc.get("name", "")).lower():
        return "grype"
    # trivy: SchemaVersion/Trivy/ArtifactName есть всегда; Results может ОТСУТСТВОВАТЬ
    # (образ без пакетов/уязвимостей — pause, scratch, distroless) — это норма, не ошибка
    if "SchemaVersion" in data or "Trivy" in data or \
            ("ArtifactName" in data and "ArtifactType" in data):
        return "trivy"
    if "Results" in data:
        return "trivy"
    return "unknown"


def parse_grype(data: dict[str, Any]) -> VulnReport:
    src = data.get("source", {}) or {}
    target = src.get("target", {}) or {}
    image = ""
    if isinstance(target, dict):
        image = target.get("userInput") or (target.get("tags") or [""])[0] or ""
    image = image or "image"

    vulns = []
    for m in data.get("matches", []) or []:
        v = m.get("vulnerability", {}) or {}
        a = m.get("artifact", {}) or {}
        fix = v.get("fix", {}) or {}
        fixed = ", ".join(fix.get("versions", []) or [])
        vulns.append(Vuln(
            cve_id=v.get("id", ""),
            severity=_norm_severity(v.get("severity", "")),
            package=a.get("name", ""),
            installed_version=a.get("version", ""),
            fixed_version=fixed,
            image=image,
            url=v.get("dataSource", ""),
            title=(v.get("description", "") or "")[:140],
        ))
    return VulnReport(images=[image], vulns=vulns)


def parse_trivy(data: dict[str, Any]) -> VulnReport:
    image = data.get("ArtifactName", "") or "image"
    vulns = []
    for r in data.get("Results", []) or []:
        for v in r.get("Vulnerabilities", []) or []:
            vulns.append(Vuln(
                cve_id=v.get("VulnerabilityID", ""),
                severity=_norm_severity(v.get("Severity", "")),
                package=v.get("PkgName", ""),
                installed_version=v.get("InstalledVersion", ""),
                fixed_version=v.get("FixedVersion", "") or "",
                image=image,
                url=v.get("PrimaryURL", "") or (v.get("References") or [""])[0],
                title=(v.get("Title") or v.get("Description") or "")[:140],
            ))
    return VulnReport(images=[image], vulns=vulns)


def parse_vuln_data(data: dict[str, Any]) -> VulnReport:
    fmt = detect_format(data)
    if fmt == "grype":
        return parse_grype(data)
    if fmt == "trivy":
        return parse_trivy(data)
    raise ValueError("Не распознан формат JSON уязвимостей (ожидался grype или Trivy)")


def load_vuln_files(paths: list[str]) -> VulnReport:
    """Загружает один или несколько JSON (разные образы) в общий отчёт.

    Проблемный файл (битый JSON / нераспознанный формат) не валит весь прогон —
    он пропускается с предупреждением, остальные образы обрабатываются.
    """
    report = VulnReport()
    skipped = 0
    for p in paths:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            one = parse_vuln_data(data)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            logger.warning("Пропускаю CVE-файл %s: %s", p, e)
            skipped += 1
            continue
        logger.debug("CVE-файл %s: формат=%s, образ=%s, уязвимостей=%d",
                     p, detect_format(data), one.images[0] if one.images else "?",
                     len(one.vulns))
        report.extend(one)
    logger.debug("Загружено CVE: всего %d из %d файлов%s",
                 len(report.vulns), len(paths),
                 f" (пропущено: {skipped})" if skipped else "")
    return report
