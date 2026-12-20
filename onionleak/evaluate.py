"""Score a scan against the lab's ground truth (TP / FP / FN per planted leak + success criteria)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .models import SEV_RANK


@dataclass
class Row:
    service: str
    item: str
    expected: str
    result: str            # TP | FP | FN | TN
    detail: str = ""


@dataclass
class Evaluation:
    rows: list[Row] = field(default_factory=list)
    criteria: list[dict] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(c["pass"] for c in self.criteria)

    def count(self, r: str) -> int:
        return sum(1 for x in self.rows if x.result == r)


def evaluate(report: dict, truth: dict) -> Evaluation:
    ev = Evaluation()
    by_label = {t["label"]: t for t in report["targets"] if t.get("label")}
    planted_total = planted_found = 0
    scanned = 0

    for svc, spec in truth["services"].items():
        t = by_label.get(svc)
        if not t or t["state"] != "scanned":
            for leak in spec.get("leaks", []):
                planted_total += 1
                ev.rows.append(Row(svc, leak["name"], "finding", "FN", "service was not scanned"))
            continue
        scanned += 1
        findings = t["findings"]
        have = {f["check"] for f in findings}
        claimed: set[str] = set()
        for leak in spec.get("leaks", []):
            planted_total += 1
            need = set(leak["checks"])
            claimed |= need
            if need <= have:
                planted_found += 1
                ev.rows.append(Row(svc, leak["name"], ", ".join(sorted(need)), "TP"))
            else:
                ev.rows.append(Row(svc, leak["name"], ", ".join(sorted(need)), "FN",
                                   "missing: " + ", ".join(sorted(need - have)) + ". " + leak.get("why_missed", "")))
        # true negatives: virtual hosts must be downgraded, never reported as High+
        for vh in spec.get("downgrade", []):
            hits = [f for f in findings if f["check"] == vh["check"]]
            bad = [f for f in hits if SEV_RANK[f["severity"]] > SEV_RANK[vh["max_severity"]]]
            if bad or not hits:
                ev.rows.append(Row(svc, vh["name"], f"≤ {vh['max_severity']}", "FP" if bad else "FN",
                                   "reported too high" if bad else "not detected"))
            else:
                ev.rows.append(Row(svc, vh["name"], f"≤ {vh['max_severity']}", "TN",
                                   f"{len(hits)} downgraded"))
        allowed = claimed | set(spec.get("allowed", [])) | {d["check"] for d in spec.get("downgrade", [])}
        floor = spec.get("max_unexpected_severity", "info")
        for f in findings:
            if f["check"] in allowed or f["check"] == "correlate.cluster":
                continue
            if SEV_RANK[f["severity"]] > SEV_RANK[floor]:
                ev.rows.append(Row(svc, f["title"], "no finding", "FP", f["evidence"].splitlines()[0]))
        if spec.get("expect_clean"):
            above = [f for f in findings if SEV_RANK[f["severity"]] > 0]
            ev.rows.append(Row(svc, "hardened control", "0 findings above Info",
                               "TN" if not above else "FP", f"{len(above)} above Info"))

    corr = truth.get("correlation")
    corr_ok = None
    if corr:
        want = set(corr["members"])
        corr_ok = any(want <= set(c["members"]) and c["similarity"] >= corr.get("min_similarity", 0)
                      for c in report.get("clusters", []))
        ev.rows.append(Row("(cross-service)", "operator correlation", " + ".join(sorted(want)),
                           "TP" if corr_ok else "FN"))

    n_expected = len(truth["services"])
    recall = planted_found / planted_total if planted_total else 0
    hardened = [s for s, v in truth["services"].items() if v.get("expect_clean")]
    fp_hard = sum(1 for r in ev.rows if r.service in hardened and r.result == "FP")
    vh_ok = all(r.result == "TN" for r in ev.rows if r.item.startswith("virtual hosts"))
    c = ev.criteria
    c.append(dict(n=1, name="v3 compatibility", target=f"{n_expected} of {n_expected} scanned (OnionScan: 0 of {n_expected})",
                  result=f"{scanned} of {n_expected}", **{"pass": scanned == n_expected}))
    c.append(dict(n=2, name="Detection rate (recall)", target="≥ 8 of 9 planted leaks",
                  result=f"{planted_found} of {planted_total} ({recall:.0%})",
                  **{"pass": planted_found >= truth.get("min_detections", 8)}))
    c.append(dict(n=3, name="False positives on hardened service", target="0 findings above Info",
                  result=f"{fp_hard}", **{"pass": fp_hard == 0}))
    c.append(dict(n=4, name="Virtual-host filtering", target="site1.com / site2.com downgraded",
                  result="downgraded" if vh_ok else "FAILED", **{"pass": vh_ok}))
    if corr is not None:
        c.append(dict(n=5, name="Correlation", target=f"grouped, similarity ≥ {corr.get('min_similarity', 0.9)}",
                      result="grouped" if corr_ok else "not grouped", **{"pass": bool(corr_ok)}))
    return ev


def load(path: str) -> dict:
    with open(path) as f:
        return json.load(f)
