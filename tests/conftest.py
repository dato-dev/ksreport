"""Общие фикстуры: минимальные, но реалистичные образцы схем.

Фикстуры фиксируют именно те варианты схем, на которых мы ловили баги:
  • kubescape v4 — счётчики severity с суффиксом `*Severity`, у контроля есть
    готовое поле `severity`;
  • kubescape legacy (v2/v3) — счётчики `critical/high/...`, severity выводится
    из scoreFactor;
  • Trivy без ключа `Results` (образ без пакетов) — не должен ронять разбор.
"""
from __future__ import annotations

import json
import zipfile

import pytest


@pytest.fixture
def ks_v4() -> dict:
    return {
        "clusterName": "test-cluster",
        "clusterAPIServerInfo": {"gitVersion": "v1.34.0"},
        "clusterCloudProvider": "",
        "metadata": {"scanMetadata": {"kubescapeVersion": "v4.0.9",
                                      "targetNames": ["nsa", "mitre"]}},
        "scanCoverage": {"failedGVRPulls": [{"gvr": "eks/v1/ClusterDescribe",
                                             "error": "no cloud"}]},
        "summaryDetails": {
            "complianceScore": 71.5,
            "score": 41.2,
            "resourcesSeverityCounters": {"criticalSeverity": 1, "highSeverity": 2,
                                          "mediumSeverity": 3, "lowSeverity": 4},
            "controlsSeverityCounters": {"criticalSeverity": 0, "highSeverity": 1},
            "ResourceCounters": {"passedResources": 10, "failedResources": 5,
                                 "skippedResources": 0},
            "frameworks": [
                {"name": "NSA", "complianceScore": 60.0, "status": "failed",
                 "controls": {"C-0016": {"status": "failed"},
                              "C-0017": {"status": "passed"}}},
                {"name": "MITRE", "complianceScore": 64.0, "status": "failed",
                 "controls": {"C-0016": {"status": "failed"}}},
            ],
            "controls": {
                "C-0016": {"controlID": "C-0016", "name": "Allow privilege escalation",
                           "status": "failed", "severity": "High", "scoreFactor": 7.0,
                           "complianceScore": 50.0,
                           "ResourceCounters": {"passedResources": 1,
                                                "failedResources": 2,
                                                "skippedResources": 0},
                           "category": {"name": "Workload"}},
                "C-0017": {"controlID": "C-0017", "name": "Immutable filesystem",
                           "status": "passed", "severity": "Low", "scoreFactor": 3.0,
                           "complianceScore": 100.0,
                           "ResourceCounters": {"passedResources": 3,
                                                "failedResources": 0}},
                "C-0069": {"controlID": "C-0069", "name": "KubeletInfo",
                           "status": "skipped", "scoreFactor": 4.0},
            },
        },
        "resources": [
            {"resourceID": "/v1/prod/Pod/nginx",
             "object": {"kind": "Pod", "apiVersion": "v1",
                        "metadata": {"name": "nginx", "namespace": "prod"}}},
        ],
        "results": [
            {"resourceID": "/v1/prod/Pod/nginx", "controls": [
                {"controlID": "C-0016", "name": "Allow privilege escalation",
                 "status": {"status": "failed"}, "rules": [
                     {"name": "r", "status": "failed", "paths": [
                         {"resourceID": "/v1/prod/Pod/nginx",
                          "fixPath": {"path": "spec.template.spec.x", "value": "false"}}]}]}]},
        ],
    }


@pytest.fixture
def ks_legacy() -> dict:
    """v2/v3-стиль: счётчики без суффикса Severity, severity из scoreFactor."""
    return {
        "summaryDetails": {
            "complianceScore": 50.0,
            "resourcesSeverityCounters": {"critical": 1, "high": 1, "medium": 0, "low": 0},
            "ResourceCounters": {"failedResources": 1, "passedResources": 0},
            "frameworks": [],
            "controls": {
                "C-0001": {"controlID": "C-0001", "name": "Forbidden registry",
                           "status": "failed", "scoreFactor": 9.0,
                           "ResourceCounters": {"failedResources": 1}},
            },
        },
        "results": [{"resourceID": "r1", "controls": [
            {"controlID": "C-0001", "status": {"status": "failed"}}]}],
        "resources": [{"resourceID": "r1",
                       "object": {"kind": "Pod",
                                  "metadata": {"name": "a", "namespace": "default"}}}],
    }


@pytest.fixture
def ks_empty() -> dict:
    return {"summaryDetails": {}}


@pytest.fixture
def ks_all_passed() -> dict:
    return {
        "summaryDetails": {
            "complianceScore": 100.0,
            "resourcesSeverityCounters": {},
            "ResourceCounters": {"passedResources": 5, "failedResources": 0},
            "frameworks": [{"name": "NSA", "complianceScore": 100.0, "status": "passed",
                            "controls": {"C-0016": {"status": "passed"}}}],
            "controls": {"C-0016": {"controlID": "C-0016", "name": "X",
                                    "status": "passed", "severity": "High",
                                    "scoreFactor": 7.0,
                                    "ResourceCounters": {"passedResources": 5,
                                                         "failedResources": 0}}},
        },
        "results": [],
        "resources": [],
    }


@pytest.fixture
def grype_doc() -> dict:
    return {
        "descriptor": {"name": "grype"},
        "source": {"type": "image", "target": {"userInput": "alpine:3.9"}},
        "matches": [
            {"vulnerability": {"id": "CVE-2021-3711", "severity": "Critical",
                               "dataSource": "https://nvd/CVE-2021-3711",
                               "fix": {"versions": ["1.1.1k-r0"], "state": "fixed"}},
             "artifact": {"name": "libssl1.1", "version": "1.1.1g-r0"}},
            {"vulnerability": {"id": "CVE-2022-0000", "severity": "Low",
                               "fix": {"versions": [], "state": "unknown"}},
             "artifact": {"name": "musl", "version": "1.1"}},
        ],
    }


@pytest.fixture
def trivy_doc() -> dict:
    return {
        "SchemaVersion": 2, "ArtifactName": "alpine:3.9",
        "ArtifactType": "container_image",
        "Results": [
            {"Target": "alpine:3.9", "Class": "os-pkgs", "Type": "alpine",
             "Vulnerabilities": [
                 {"VulnerabilityID": "CVE-2021-3711", "Severity": "HIGH",
                  "PkgName": "libssl1.1", "InstalledVersion": "1.1.1g-r0",
                  "FixedVersion": "1.1.1k-r0", "PrimaryURL": "https://x",
                  "Title": "openssl issue"},
             ]},
        ],
    }


@pytest.fixture
def trivy_no_results() -> dict:
    """Образ без пакетов (pause/scratch): Trivy НЕ отдаёт ключ Results — регрессия."""
    return {"SchemaVersion": 2, "ArtifactName": "registry.k8s.io/pause:3.9",
            "ArtifactType": "container_image", "Trivy": {}}


@pytest.fixture
def bdu_xml() -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?><vulnerabilities>'
        '<vul><identifier>BDU:2022-00756</identifier>'
        '<severity>Критический уровень опасности</severity>'
        '<cvss score="7.5"/><cvss3 score="9.8" vector="CVSS:3.1/AV:N"/>'
        '<identifiers><identifier type="CVE">CVE-2021-3711</identifier>'
        '<identifier type="CVE">CVE-2021-3712</identifier></identifiers></vul>'
        '<vul><identifier>BDU:2024-05535</identifier>'
        '<severity>Высокий уровень опасности</severity><cvss>8.1</cvss>'
        '<identifiers><identifier type="CVE">CVE-2024-5535</identifier></identifiers></vul>'
        '</vulnerabilities>')


@pytest.fixture
def bdu_zip(tmp_path, bdu_xml) -> str:
    p = tmp_path / "vulxml.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("export/vulxml.xml", bdu_xml.encode("utf-8"))
    return str(p)


@pytest.fixture
def write_json(tmp_path):
    def _w(name: str, data) -> str:
        p = tmp_path / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return str(p)
    return _w
