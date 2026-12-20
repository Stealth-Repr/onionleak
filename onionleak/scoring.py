"""Severity weights, per-service exposure score and a CVSS v3.1 calculator."""
from __future__ import annotations

import math

WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}


def exposure_score(findings) -> int:
    return min(100, sum(WEIGHTS[f.severity] for f in findings))


def risk_band(score: int, findings) -> str:
    if not any(f.severity != "info" for f in findings):
        return "Clean"
    if score >= 70:
        return "Critical"
    if score >= 40:
        return "High"
    if score >= 10:
        return "Moderate"
    return "Low"


# ---------------------------------------------------------------- CVSS v3.1
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31(vector: str) -> float:
    """Base score for a CVSS:3.1 vector string."""
    m = dict(p.split(":") for p in vector.split("/")[1:])
    changed = m["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    base = min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10)
    return _roundup(base)


def cvss_band(score: float) -> str:
    if score == 0:
        return "info"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"
