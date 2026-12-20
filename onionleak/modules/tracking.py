"""Analytics, advertising and chat identifiers that tie an onion service to a clearnet account."""
from __future__ import annotations

from ..checks import make
from ..context import ScanContext
from ..models import Finding
from ..patterns import TRACKERS
from ._util import line_of


def scan_text(text: str, url: str = "") -> list[tuple[str, str, str, str]]:
    """-> list of (check, tracker name, id, evidence line) found in one document."""
    hits, seen = [], set()
    lower = text.lower()
    for t in TRACKERS:
        if t.context and not any(c in lower for c in t.context):
            continue
        for m in t.regex.finditer(text):
            ident = m.group(1) if t.regex.groups else m.group(0)
            if (t.check, ident) in seen:
                continue
            seen.add((t.check, ident))
            hits.append((t.check, t.name, ident, line_of(text, m.group(0))))
    return hits


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    docs = [(p.url, p.text) for p in ctx.pages()]
    for u in ctx.assets("script")[:5]:        # same-origin JS only; never third-party hosts
        res = ctx.fetch(u)
        if res.ok and res.status == 200:
            docs.append((u, res.text))
    for url, text in docs:
        for check, name, ident, ev in scan_text(text, url):
            if (check, ident) in seen:
                continue
            seen.add((check, ident))
            findings.append(make(check, f"{name} ID {ident}   «{ev}»", url,
                                 tracker=name, id=ident))
    return findings
