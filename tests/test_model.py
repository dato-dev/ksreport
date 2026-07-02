"""Тесты парсера kubescape-JSON и модели."""
from ksreport.model import parse_report, severity_from_score_factor, severity_at_least


def test_v4_severity_counters(ks_v4):
    r = parse_report(ks_v4)
    # регрессия: ключи *Severity должны распознаваться
    assert r.resource_severity == {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}
    assert r.control_severity["High"] == 1


def test_v4_control_severity_from_field(ks_v4):
    r = parse_report(ks_v4)
    by_id = {c.control_id: c for c in r.controls}
    assert by_id["C-0016"].severity == "High"       # из поля severity
    assert by_id["C-0016"].status == "failed"


def test_legacy_counters_and_scorefactor(ks_legacy):
    r = parse_report(ks_legacy)
    assert r.resource_severity["Critical"] == 1     # ключ 'critical' без суффикса
    # severity выводится из scoreFactor 9.0 -> Critical (поля severity нет)
    assert r.controls[0].severity == "Critical"


def test_fix_paths_and_violations(ks_v4):
    r = parse_report(ks_v4)
    vf = r.violations_with_fix
    assert len(vf) == 1
    assert vf[0].fix_path == "spec.template.spec.x"
    assert vf[0].fix_value == "false"
    assert vf[0].control_id == "C-0016"
    assert vf[0].namespace == "prod"


def test_namespaces(ks_v4):
    r = parse_report(ks_v4)
    ns = {n.namespace: n for n in r.namespaces}
    assert "prod" in ns
    assert ns["prod"].failed_resources == 1


def test_context(ks_v4):
    r = parse_report(ks_v4)
    assert r.context.k8s_version == "v1.34.0"
    assert r.context.kubescape_version == "v4.0.9"
    assert r.context.frameworks_scanned == ["nsa", "mitre"]
    assert "C-0069" in r.context.not_evaluated       # skipped -> not evaluated
    assert len(r.context.failed_pulls) == 1


def test_framework_mapping(ks_v4):
    r = parse_report(ks_v4)
    c16 = next(c for c in r.controls if c.control_id == "C-0016")
    assert set(c16.frameworks) == {"NSA", "MITRE"}


def test_control_docs_url(ks_v4):
    r = parse_report(ks_v4)
    c16 = next(c for c in r.controls if c.control_id == "C-0016")
    assert c16.docs_url == "https://hub.armosec.io/docs/c-0016"


def test_empty_does_not_crash(ks_empty):
    r = parse_report(ks_empty)
    assert r.controls == []
    assert r.overall_compliance is None
    assert r.violations == []


def test_all_passed(ks_all_passed):
    r = parse_report(ks_all_passed)
    assert r.overall_compliance == 100.0
    assert r.failed_controls == []
    assert r.affected_resources == []


def test_severity_from_score_factor():
    assert severity_from_score_factor(9) == "Critical"
    assert severity_from_score_factor(7) == "High"
    assert severity_from_score_factor(4) == "Medium"
    assert severity_from_score_factor(1) == "Low"
    assert severity_from_score_factor(None) == "Unknown"


def test_severity_at_least():
    assert severity_at_least("Critical", "High") is True
    assert severity_at_least("Medium", "High") is False
    assert severity_at_least("Low", None) is True     # без фильтра — всё проходит
