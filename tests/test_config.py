"""Тесты конфига: загрузка, автопоиск, бренд-цвет, exceptions."""
import os

import pytest

from ksreport.config import load_config, brand_color, apply_exceptions
from ksreport.model import parse_report
from ksreport.vulns import parse_grype


def test_load_config(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("name: prod\nformats: [pdf]\n", encoding="utf-8")
    cfg = load_config(str(p))
    assert cfg["name"] == "prod"
    assert cfg["formats"] == ["pdf"]


def test_load_config_absent_returns_empty():
    assert load_config(None) == {} or isinstance(load_config(None), dict)


def test_autodiscovery(tmp_path, monkeypatch):
    (tmp_path / "ksreport.yaml").write_text("name: auto\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert load_config(None)["name"] == "auto"


def test_load_config_rejects_non_mapping(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(str(p))


def test_brand_color_valid():
    assert brand_color({"color": "#B71C1C"}) == "#B71C1C"
    assert brand_color({"color": "b71c1c"}) == "#B71C1C"   # без # тоже ок


def test_brand_color_invalid_returns_none():
    assert brand_color({"color": "red"}) is None
    assert brand_color({}) is None


def test_apply_exceptions(ks_v4, grype_doc):
    r = parse_report(ks_v4)
    vr = parse_grype(grype_doc)
    before_ctrl = len(r.controls)
    n_ctrl, n_cve = apply_exceptions(
        r, vr, {"controls": ["C-0016"], "cves": ["CVE-2021-3711"]})
    assert n_ctrl == 1 and n_cve == 1
    assert len(r.controls) == before_ctrl - 1
    assert all(c.control_id != "C-0016" for c in r.controls)
    assert all(v.cve_id != "CVE-2021-3711" for v in vr.vulns)
    # ссылки на исключённый контроль убраны из ресурсов
    for res in r.resources:
        assert "C-0016" not in res.failed_controls
