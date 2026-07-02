"""Сравнение двух сканов (динамика во времени)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .model import Report, SEVERITY_ORDER, SEVERITY_RANK


@dataclass
class ControlDelta:
    control_id: str
    name: str
    severity: str
    before: str   # статус в baseline
    after: str    # статус в текущем
    failed_before: int
    failed_after: int


@dataclass
class Delta:
    compliance_before: float | None
    compliance_after: float | None
    resource_severity_before: dict[str, int]
    resource_severity_after: dict[str, int]
    fixed: list[ControlDelta] = field(default_factory=list)        # было failed -> стало passed
    regressed: list[ControlDelta] = field(default_factory=list)    # было passed/нет -> стало failed
    changed: list[ControlDelta] = field(default_factory=list)      # severity или счётчик изменились

    @property
    def compliance_change(self) -> float | None:
        if self.compliance_before is None or self.compliance_after is None:
            return None
        return self.compliance_after - self.compliance_before


def compare(baseline: Report, current: Report) -> Delta:
    """current — новый скан, baseline — предыдущий."""
    b = {c.control_id: c for c in baseline.controls}
    c = {c.control_id: c for c in current.controls}

    fixed, regressed, changed = [], [], []
    for cid in sorted(set(b) | set(c)):
        bc = b.get(cid)
        cc = c.get(cid)
        b_status = bc.status if bc else "—"
        c_status = cc.status if cc else "—"
        ref = cc or bc
        d = ControlDelta(
            control_id=cid, name=ref.name, severity=ref.severity,
            before=b_status, after=c_status,
            failed_before=bc.failed if bc else 0,
            failed_after=cc.failed if cc else 0,
        )
        if b_status == "failed" and c_status == "passed":
            fixed.append(d)
        elif c_status == "failed" and b_status in ("passed", "—", "skipped"):
            regressed.append(d)
        elif b_status == "failed" and c_status == "failed" and d.failed_before != d.failed_after:
            changed.append(d)

    sev_key = lambda d: (SEVERITY_RANK.get(d.severity, 99), d.control_id)
    regressed.sort(key=sev_key)
    fixed.sort(key=sev_key)
    changed.sort(key=lambda d: (SEVERITY_RANK.get(d.severity, 99),
                                -(d.failed_after - d.failed_before)))

    return Delta(
        compliance_before=baseline.overall_compliance,
        compliance_after=current.overall_compliance,
        resource_severity_before=baseline.resource_severity,
        resource_severity_after=current.resource_severity,
        fixed=fixed, regressed=regressed, changed=changed,
    )
