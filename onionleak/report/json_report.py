from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from .. import __version__
from ..narrative import executive_summary, target_narrative
from ..models import SEV_RANK, SEVERITIES, Target


def build_report(targets: list[Target], clusters, modules: list[str], scope: str,
                 proxy: str, started: float, finished: float) -> dict:
    sev = Counter(f.severity for t in targets for f in t.findings)
    for t in targets:
        t.narrative = target_narrative(t, clusters)
    return {
        "tool": "OnionLeak", "version": __version__,
        "executive_summary": executive_summary(targets, clusters),
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(finished - started, 1),
        "scope": scope, "proxy": proxy, "modules": modules,
        "summary": {
            "targets": len(targets),
            "scanned": sum(t.state == "scanned" for t in targets),
            "unreachable": sum(t.state == "unreachable" for t in targets),
            "skipped": sum(t.state == "skipped" for t in targets),
            "findings": {s: sev.get(s, 0) for s in SEVERITIES},
            "max_score": max((t.score or 0 for t in targets), default=0),
        },
        "clusters": [c.to_dict() for c in clusters],
        "targets": [t.to_dict() for t in targets],
    }


def write_json(report: dict, path: str) -> None:
    with open(path, "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)


def _key(f: dict) -> tuple:
    return (f["check"], f["evidence"].split("\n")[0].split("   «")[0])


def compare(before: dict, after: dict) -> dict:
    """Per-service delta between two scans of the same services (the find-fix-retest cycle)."""
    b = {t["label"] or t["address"]: t for t in before["targets"]}
    out = []
    for t in after["targets"]:
        name = t["label"] or t["address"]
        old = b.get(name)
        if not old or t["state"] != "scanned" or old["state"] != "scanned":
            continue
        ok = {_key(f): f for f in old["findings"]}
        nk = {_key(f): f for f in t["findings"]}
        out.append({
            "name": name, "before": old["score"], "after": t["score"],
            "fixed": sorted((ok[k] for k in ok.keys() - nk.keys()), key=lambda f: -SEV_RANK[f["severity"]]),
            "new": sorted((nk[k] for k in nk.keys() - ok.keys()), key=lambda f: -SEV_RANK[f["severity"]]),
            "remaining": len(ok.keys() & nk.keys()),
        })
    return {"before_time": before["generated"], "after_time": after["generated"], "services": out}
