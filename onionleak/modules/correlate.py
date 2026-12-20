"""Cross-service correlation: which scanned services look like the same operator?

Evidence, strongest first: shared tracking IDs, shared wallets, shared emails (including the
developer emails found in .git), and near-identical page source (difflib similarity ratio,
Jin et al. Eq. 1). Services are grouped with union-find.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from itertools import combinations

from ..checks import make
from ..models import Target

THRESHOLD = 0.9


@dataclass
class Cluster:
    members: list[str]
    reasons: list[str] = field(default_factory=list)
    similarity: float = 0.0

    def to_dict(self) -> dict:
        return {"members": self.members, "reasons": self.reasons, "similarity": round(self.similarity, 3)}


def normalise(source: str, target: Target) -> str:
    # Script blocks are dropped: operators copy a site and then add analytics/ad code, which
    # should not hide the copy. Own address and onion addresses are dropped for the same reason.
    s = re.sub(r"(?is)<script\b.*?(?:</script>|/>)", "", source)
    s = s.replace(target.host, "")
    s = re.sub(r"[a-z2-7]{56}\.onion", "", s)
    return re.sub(r"\s+", " ", s).strip()


def similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    if sm.real_quick_ratio() < 0.5 or sm.quick_ratio() < 0.5:
        return 0.0
    return sm.ratio()


def identifiers(t: Target) -> dict[str, set[str]]:
    ids: dict[str, set[str]] = {"tracking ID": set(), "wallet": set(), "email": set(), "favicon hash": set()}
    h = t.fingerprint.get("favicon_mmh3")
    if h is not None:
        ids["favicon hash"].add(str(h))
    for f in t.findings:
        d = f.detail
        if f.module == "tracking" and "id" in d:
            ids["tracking ID"].add(f"{d['tracker']} {d['id']}")
        elif f.check.startswith("content.wallet") and "address" in d:
            ids["wallet"].add(d["address"])
        elif f.check == "content.email":
            ids["email"].add(d["email"])
        elif f.check == "files.git":
            ids["email"].update(d.get("emails", []))
    return ids


def correlate(targets: list[Target], threshold: float = THRESHOLD) -> list[Cluster]:
    live = [t for t in targets if t.state == "scanned"]
    parent = {t.base_url: t.base_url for t in live}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    reasons: dict[frozenset, list[str]] = {}
    sims: dict[frozenset, float] = {}
    ids = {t.base_url: identifiers(t) for t in live}
    for a, b in combinations(live, 2):
        key = frozenset((a.base_url, b.base_url))
        why: list[str] = []
        for kind in ("tracking ID", "wallet", "email", "favicon hash"):
            for shared in sorted(ids[a.base_url][kind] & ids[b.base_url][kind]):
                why.append(f"shared {kind}: {shared}")
        sim = similarity(normalise(a.page_source, a), normalise(b.page_source, b))
        if sim >= threshold:
            why.append(f"page source {sim:.0%} similar (threshold {threshold:.0%})")
        sims[key] = sim
        if why:
            reasons[key] = why
            parent[find(a.base_url)] = find(b.base_url)

    groups: dict[str, list[Target]] = {}
    for t in live:
        groups.setdefault(find(t.base_url), []).append(t)
    clusters = []
    for members in groups.values():
        if len(members) < 2:
            continue
        hosts = {m.base_url for m in members}
        why = [r for k, v in reasons.items() if k <= hosts for r in v]
        best = max((s for k, s in sims.items() if k <= hosts), default=0.0)
        c = Cluster([m.name for m in members], why, best)
        clusters.append(c)
        for m in members:
            others = ", ".join(x.name for x in members if x is not m)
            m.findings.append(make("correlate.cluster",
                                   f"Likely the same operator as: {others}\n" + "\n".join(why),
                                   similarity=round(best, 3), members=c.members))
    return clusters
