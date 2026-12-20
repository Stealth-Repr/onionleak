"""Scan pipeline: validate -> reach -> modules -> correlate -> score."""
from __future__ import annotations

import time
from typing import Callable

from .context import ScanContext
from .fingerprint import fingerprint_favicon
from .models import SEV_RANK, Finding, Target
from .modules import MODULES
from .modules.correlate import Cluster, correlate
from .scoring import exposure_score, risk_band
from .session import OnionSession


def scan_target(t: Target, session: OnionSession, modules: list[str],
                progress: Callable[[str, str], None] = lambda *_: None) -> Target:
    start = time.monotonic()
    n0 = len(session.log)
    if t.state == "skipped":
        return t
    ctx = ScanContext(t, session)
    home = ctx.home()
    if not home.ok:
        t.state, t.error = "unreachable", home.error or "no response"
        t.requests = session.log[n0:]
        t.duration = time.monotonic() - start
        progress("unreachable", t.error)
        return t
    t.state = "scanned"
    t.page_source = home.text
    for name in modules:
        progress("module", name)
        try:
            found = MODULES[name](ctx)
        except Exception as e:                       # one broken module must not hide the others
            t.incomplete.append(f"module:{name} ({type(e).__name__}: {e})")
            continue
        t.findings.extend(found)
        progress("found", f"{name}:{len(found)}")
    try:
        fingerprint_favicon(ctx)
    except Exception:
        pass
    t.incomplete = sorted(set(t.incomplete))
    t.requests = session.log[n0:]
    t.duration = time.monotonic() - start
    return t


def finalise(targets: list[Target], do_correlate: bool = True) -> list[Cluster]:
    clusters = correlate(targets) if do_correlate and len(targets) > 1 else []
    for t in targets:
        if t.state == "scanned":
            t.findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.check))
            t.score = exposure_score(t.findings)
            t.band = risk_band(t.score, t.findings)
    return clusters


def worst(targets: list[Target]) -> str:
    sev = [f.severity for t in targets for f in t.findings]
    return max(sev, key=lambda s: SEV_RANK[s], default="info")
