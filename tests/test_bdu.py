"""Тесты сопоставления с БДУ ФСТЭК."""
from ksreport.bdu import load_bdu, enrich
from ksreport.vulns import parse_grype


def test_load_from_zip(bdu_zip):
    m = load_bdu(bdu_zip)
    # один BDU может покрывать несколько CVE
    assert m["CVE-2021-3711"].full_id == "BDU:2022-00756"
    assert m["CVE-2021-3712"].full_id == "BDU:2022-00756"
    assert m["CVE-2024-5535"].full_id == "BDU:2024-05535"


def test_load_from_plain_xml(tmp_path, bdu_xml):
    p = tmp_path / "export.xml"
    p.write_text(bdu_xml, encoding="utf-8")
    m = load_bdu(str(p))
    assert "CVE-2021-3711" in m


def test_severity_and_cvss(bdu_zip):
    m = load_bdu(bdu_zip)
    e = m["CVE-2021-3711"]
    assert e.severity == "Critical"
    assert e.cvss == "9.8"               # max(7.5, 9.8) из атрибутов
    assert m["CVE-2024-5535"].cvss == "8.1"   # из текста <cvss>8.1</cvss>


def test_url(bdu_zip):
    m = load_bdu(bdu_zip)
    assert m["CVE-2021-3711"].url == "https://bdu.fstec.ru/vul/2022-00756"


def test_enrich(bdu_zip, grype_doc):
    vr = parse_grype(grype_doc)
    m = load_bdu(bdu_zip)
    matched = enrich(vr, m)
    assert matched == 1                  # только CVE-2021-3711 из грайпа есть в БДУ
    v = next(v for v in vr.vulns if v.cve_id == "CVE-2021-3711")
    assert v.bdu_id == "BDU:2022-00756"
    assert v.bdu_severity == "Critical"
    assert v.bdu_cvss == "9.8"
