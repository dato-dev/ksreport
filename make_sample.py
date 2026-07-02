"""Генерирует синтетический JSON в формате вывода kubescape для тестов/демо.

Структура повторяет `kubescape scan --format json`.
"""
import json
import random
import sys

random.seed(7)

CONTROLS = [
    ("C-0016", "Allow privilege escalation", 7.0, "Workload"),
    ("C-0017", "Immutable container filesystem", 3.0, "Workload"),
    ("C-0013", "Non-root containers", 6.0, "Workload"),
    ("C-0086", "CVE-2022-0185 vulnerability", 9.0, "Node"),
    ("C-0046", "Insecure capabilities", 7.0, "Workload"),
    ("C-0260", "Missing network policies", 8.0, "Network"),
    ("C-0009", "Resource limits", 7.0, "Workload"),
    ("C-0034", "Automatic mapping of service account", 6.0, "RBAC"),
    ("C-0057", "Privileged container", 8.0, "Workload"),
    ("C-0211", "Apply Security Context", 4.0, "Workload"),
    ("C-0078", "Images from allowed registry", 5.0, "Supply chain"),
    ("C-0074", "Container runtime socket mounted", 6.0, "Node"),
]

NAMESPACES = ["default", "kube-system", "production", "staging", "monitoring"]
KINDS = ["Deployment", "Pod", "DaemonSet", "StatefulSet", "Service"]
FRAMEWORKS = [("NSA", 58.0), ("MITRE", 64.0), ("cis-v1.23", 47.5),
              ("ArmoBest", 61.0), ("DevOpsBest", 72.0)]


def make():
    resources = []
    results = []
    control_fail_counts = {cid: 0 for cid, *_ in CONTROLS}

    for i in range(60):
        ns = random.choice(NAMESPACES)
        kind = random.choice(KINDS)
        name = f"{kind.lower()}-{i:02d}"
        rid = f"/v1/{ns}/{kind}/{name}"
        resources.append({
            "resourceID": rid,
            "object": {"apiVersion": "apps/v1", "kind": kind,
                       "metadata": {"name": name, "namespace": ns}},
        })
        rcontrols = []
        for cid, cname, sf, cat in CONTROLS:
            failed = random.random() < (0.45 if sf >= 7 else 0.25)
            status = "failed" if failed else "passed"
            if failed:
                control_fail_counts[cid] += 1
            rcontrols.append({"controlID": cid, "name": cname,
                              "status": {"status": status}})
        results.append({"resourceID": rid, "controls": rcontrols,
                        "status": {"status": "failed"}})

    controls_summary = {}
    csev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for cid, cname, sf, cat in CONTROLS:
        failed = control_fail_counts[cid]
        passed = 60 - failed
        controls_summary[cid] = {
            "controlID": cid, "name": cname,
            "status": "failed" if failed else "passed",
            "scoreFactor": sf,
            "complianceScore": round(100 * passed / 60, 1),
            "ResourceCounters": {"passedResources": passed,
                                 "failedResources": failed,
                                 "skippedResources": 0},
            "category": {"name": cat},
        }
        if failed:
            sev = ("critical" if sf >= 9 else "high" if sf >= 7
                   else "medium" if sf >= 4 else "low")
            csev[sev] += 1

    frameworks = []
    for fname, score in FRAMEWORKS:
        fctrls = {cid: {"status": controls_summary[cid]["status"]}
                  for cid, *_ in CONTROLS}
        frameworks.append({"name": fname, "status": "failed",
                           "complianceScore": score, "controls": fctrls})

    rsev = {"critical": 12, "high": 28, "medium": 35, "low": 19}
    summary = {
        "frameworks": frameworks,
        "controls": controls_summary,
        "complianceScore": 59.3,
        "score": 41.2,
        "resourcesSeverityCounters": rsev,
        "controlsSeverityCounters": csev,
        "ResourceCounters": {"passedResources": 18, "failedResources": 42,
                             "skippedResources": 0},
    }
    return {"summaryDetails": summary, "results": results,
            "resources": resources, "clusterName": "demo-cluster"}


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "sample_results.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(make(), f, indent=2)
    print("written", out)
