"""Turn a target's findings into a short, plain-English narrative — for the report and the CLI.

Every sentence is assembled from fields already on real Finding/Cluster objects (check id,
severity, detail). Nothing here invents a fact that is not already in a finding: an empty
findings list produces an empty narrative, and an absent cluster produces no correlation sentence.
This exists so a reader (including a non-technical one, or the student in a viva) gets a one-
paragraph "so what" instead of having to read every row of the findings table themselves.
"""
from __future__ import annotations

from .models import SEV_RANK, Target

# deterministic numeric confidence per Finding.confidence tag (used for display only; it never
# feeds scoring or CVSS, which stay evidence-weight based)
CONFIDENCE_PCT = {"confirmed": 95, "needs-validation": 55, "likely-internal": 35}

_CATEGORY_PHRASES = {
    "status": "its server-status page", "headers": "its response headers",
    "tracking": "shared analytics/advertising identifiers", "files": "exposed files",
    "content": "page content or image metadata",
}


def confidence_pct(finding_or_tag) -> int:
    tag = finding_or_tag if isinstance(finding_or_tag, str) else finding_or_tag.confidence
    return CONFIDENCE_PCT.get(tag, 70)


def _lead_findings(target: Target, n: int = 3) -> list:
    conf = [f for f in target.findings if f.severity != "info" and f.confidence == "confirmed"]
    conf.sort(key=lambda f: -SEV_RANK[f.severity])
    return conf[:n]


def target_narrative(target: Target, clusters) -> str:
    """One short paragraph summarising what this service actually leaks, or that it does not."""
    if target.state != "scanned":
        return f"{target.name} could not be assessed ({target.state}: {target.error}); treat this as untested, not clean."

    confirmed = [f for f in target.findings if f.severity != "info" and f.confidence == "confirmed"]
    if not confirmed:
        qualifier = ""
        shaky = [f for f in target.findings if f.confidence != "confirmed" and f.severity != "info"]
        if shaky:
            qualifier = f" ({len(shaky)} item(s) need manual validation before being ruled out)"
        return f"{target.name} shows no confirmed information disclosure{qualifier}."

    cats = sorted({f.module for f in confirmed}, key=lambda m: -max(SEV_RANK[f.severity] for f in confirmed if f.module == m))
    channels = [_CATEGORY_PHRASES.get(c, c) for c in cats]
    top = _lead_findings(target)
    worst = top[0]
    sentence = (f"{target.name} discloses information that can unmask its real infrastructure through "
                f"{len(channels)} independent channel{'s' if len(channels) != 1 else ''}: "
                f"{', '.join(channels)}.")
    sentence += f" The single most severe issue is \"{worst.title}\" ({worst.severity}, CVSS {worst.cvss:.1f})."
    mine = next((c for c in clusters if target.name in c.members), None)
    if mine:
        others = ", ".join(m for m in mine.members if m != target.name)
        sentence += (f" It is also linked to {others} with {mine.similarity:.0%} evidence strength, "
                     "indicating a shared operator.")
    return sentence


def executive_summary(targets: list[Target], clusters) -> str:
    """A few sentences for the top of a report, computed strictly from the scan results."""
    scanned = [t for t in targets if t.state == "scanned"]
    if not scanned:
        return "No target could be reached; no assessment was possible."
    worst = max(scanned, key=lambda t: t.score or 0)
    clean = [t for t in scanned if (t.score or 0) == 0]
    leaking = [t for t in scanned if (t.score or 0) > 0]
    parts = [f"{len(scanned)} service(s) were assessed; {len(leaking)} disclosed information above "
             f"Info level and {len(clean)} showed none."]
    if leaking:
        parts.append(f"The highest-exposure service is {worst.name} (score {worst.score}/100, {worst.band}).")
    if clusters:
        biggest = max(clusters, key=lambda c: len(c.members))
        parts.append(f"{len(biggest.members)} of the assessed services appear to share an operator "
                     f"({', '.join(biggest.members)}).")
    crit = sum(1 for t in scanned for f in t.findings if f.severity == "critical")
    if crit:
        parts.append(f"{crit} critical-severity finding(s) require immediate remediation.")
    return " ".join(parts)
