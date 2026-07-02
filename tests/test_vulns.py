"""Тесты парсеров CVE (grype/Trivy) и устойчивости загрузки."""
import pytest

from ksreport.vulns import (detect_format, parse_grype, parse_trivy,
                            parse_vuln_data, load_vuln_files)


def test_detect_grype(grype_doc):
    assert detect_format(grype_doc) == "grype"


def test_detect_trivy(trivy_doc):
    assert detect_format(trivy_doc) == "trivy"


def test_detect_trivy_without_results(trivy_no_results):
    # регрессия: Trivy без ключа Results всё равно распознаётся как trivy
    assert detect_format(trivy_no_results) == "trivy"


def test_detect_unknown():
    assert detect_format({"foo": "bar"}) == "unknown"


def test_parse_grype(grype_doc):
    r = parse_grype(grype_doc)
    assert r.images == ["alpine:3.9"]
    assert len(r.vulns) == 2
    v = r.vulns[0]
    assert v.cve_id == "CVE-2021-3711"
    assert v.severity == "Critical"
    assert v.fixed_version == "1.1.1k-r0"
    assert v.fixable is True
    assert r.vulns[1].fixable is False


def test_parse_trivy(trivy_doc):
    r = parse_trivy(trivy_doc)
    assert r.images == ["alpine:3.9"]
    assert len(r.vulns) == 1
    v = r.vulns[0]
    assert v.severity == "High"          # HIGH -> нормализовано
    assert v.package == "libssl1.1"


def test_parse_trivy_no_results_zero_vulns(trivy_no_results):
    r = parse_vuln_data(trivy_no_results)
    assert r.vulns == []                 # 0 уязвимостей, без ошибки


def test_load_skips_broken_file(tmp_path, write_json, grype_doc):
    good = write_json("g.json", grype_doc)
    bad = tmp_path / "bad.json"
    bad.write_text("{не json", encoding="utf-8")
    unknown = write_json("u.json", {"foo": 1})
    # один хороший + битый + нераспознанный: битый/нераспознанный пропускаются
    r = load_vuln_files([good, str(bad), unknown])
    assert len(r.vulns) == 2             # только из грайпа
    assert len(r.images) == 1


def test_sorted_and_severity_counts(grype_doc):
    r = parse_grype(grype_doc)
    # critical раньше low
    assert r.sorted_vulns[0].severity == "Critical"
    assert r.severity_counts["Critical"] == 1
    assert r.severity_counts["Low"] == 1
    assert len(r.fixable) == 1
