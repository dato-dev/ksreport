"""Тесты сравнения сканов (динамика)."""
import copy

from ksreport.compare import compare
from ksreport.model import parse_report


def test_compare_fixed_and_regressed(ks_v4):
    current = parse_report(ks_v4)   # C-0016 failed, C-0017 passed

    baseline_data = copy.deepcopy(ks_v4)
    ctrls = baseline_data["summaryDetails"]["controls"]
    ctrls["C-0016"]["status"] = "passed"   # passed -> failed => регрессия
    ctrls["C-0017"]["status"] = "failed"   # failed -> passed => исправлено
    baseline = parse_report(baseline_data)

    d = compare(baseline, current)
    assert "C-0016" in {x.control_id for x in d.regressed}
    assert "C-0017" in {x.control_id for x in d.fixed}


def test_compliance_change(ks_v4):
    current = parse_report(ks_v4)
    baseline_data = copy.deepcopy(ks_v4)
    baseline_data["summaryDetails"]["complianceScore"] = 60.0
    baseline = parse_report(baseline_data)
    d = compare(baseline, current)
    assert round(d.compliance_change, 1) == 11.5    # 71.5 - 60.0
