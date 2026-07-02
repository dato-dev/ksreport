"""Дым-тесты генераторов: файлы создаются и непусты, бренд/БДУ не роняют сборку."""
import os

from ksreport.model import parse_report
from ksreport.vulns import parse_grype
from ksreport.bdu import load_bdu, enrich
from ksreport.pdf_report import write_pdf
from ksreport.xlsx_report import write_xlsx
from ksreport.html_report import write_html


def _nonempty(path):
    return os.path.exists(path) and os.path.getsize(path) > 0


def test_pdf_xlsx_html_basic(ks_v4, tmp_path):
    r = parse_report(ks_v4)
    pdf = write_pdf(r, str(tmp_path / "r.pdf"))
    xlsx = write_xlsx(r, str(tmp_path / "r.xlsx"))
    html = write_html(r, str(tmp_path / "r.html"))
    assert _nonempty(pdf) and _nonempty(xlsx) and _nonempty(html)


def test_reports_with_cve_bdu_and_brand(ks_v4, grype_doc, bdu_zip, tmp_path):
    r = parse_report(ks_v4)
    vr = parse_grype(grype_doc)
    enrich(vr, load_bdu(bdu_zip))
    brand = {"title": "Аудит", "footer": "конфиденциально", "color": "#B71C1C"}
    kw = dict(vulns=vr, brand=brand)
    assert _nonempty(write_pdf(r, str(tmp_path / "r.pdf"), **kw))
    assert _nonempty(write_html(r, str(tmp_path / "r.html"), **kw))
    # БДУ severity/CVSS должны попасть в HTML
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "BDU:2022-00756" in html
    assert "9.8" in html


def test_html_empty_cluster(ks_empty, tmp_path):
    r = parse_report(ks_empty)
    assert _nonempty(write_html(r, str(tmp_path / "e.html")))


def test_xlsx_min_severity_filter(ks_v4, tmp_path):
    r = parse_report(ks_v4)
    out = write_xlsx(r, str(tmp_path / "r.xlsx"), min_severity="Critical")
    assert _nonempty(out)
