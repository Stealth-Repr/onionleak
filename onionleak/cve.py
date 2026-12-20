"""CVE enrichment for disclosed software versions (NVD CVE API 2.0).

Opt-in (`--cve`): this is OnionLeak's own research lookup, not a request to the scanned target.
It runs direct (never through Tor — there is nothing target-identifying in "nginx 1.24.0"), with a
short timeout and NVD's own rate limit respected; any network or API failure degrades to "lookup
unavailable" and never breaks the scan. Matching is by product name + exact version via NVD's
keyword search, so results are a starting point for manual triage, not a guaranteed match.
"""
from __future__ import annotations

import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MIN_GAP = 6.5          # seconds between requests: stays under NVD's unauthenticated 5-req/30s limit
TIMEOUT = 6
MAX_RESULTS = 5

# product name as it appears in a Server/X-Powered-By banner -> NVD keyword search term
PRODUCT_KEYWORDS = {
    "apache": "apache http server", "nginx": "nginx", "microsoft-iis": "microsoft iis",
    "lighttpd": "lighttpd", "litespeed": "litespeed", "openresty": "openresty",
    "caddy": "caddy", "jetty": "eclipse jetty", "tomcat": "apache tomcat",
    "php": "php", "openssl": "openssl",
}
VERSION_RE = re.compile(r"^([A-Za-z][\w.\-]*)[/ ](\d+(?:\.\d+){1,3})")


@dataclass
class CVE:
    id: str
    severity: str
    score: float
    summary: str

    def to_dict(self) -> dict:
        return self.__dict__


class CVELookup:
    """Caches results in-process and throttles requests across the whole scan."""

    def __init__(self):
        self._cache: dict[tuple[str, str], list[CVE] | None] = {}
        self._last = 0.0

    def parse(self, evidence: str) -> tuple[str, str] | None:
        m = VERSION_RE.match(evidence.strip())
        if not m:
            return None
        name = m.group(1).lower()
        return (name, m.group(2)) if name in PRODUCT_KEYWORDS else None

    def lookup(self, product: str, version: str) -> list[CVE] | None:
        """-> list of CVEs (possibly empty), or None if the lookup itself failed."""
        key = (product, version)
        if key in self._cache:
            return self._cache[key]
        wait = MIN_GAP - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        keyword = f"{PRODUCT_KEYWORDS[product]} {version}"
        url = f"{NVD_URL}?keywordSearch={urllib.parse.quote(keyword)}&resultsPerPage={MAX_RESULTS}"
        try:
            with urllib.request.urlopen(url, timeout=TIMEOUT) as r:
                data = __import__("json").loads(r.read())
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            self._cache[key] = None
            return None
        out = []
        for item in data.get("vulnerabilities", [])[:MAX_RESULTS]:
            cve = item.get("cve", {})
            cid = cve.get("id", "?")
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            metrics = cve.get("metrics", {})
            sev, score = "unknown", 0.0
            for key2 in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key2):
                    m0 = metrics[key2][0]["cvssData"]
                    score = m0.get("baseScore", 0.0)
                    sev = metrics[key2][0].get("baseSeverity", m0.get("baseSeverity", "unknown")).lower()
                    break
            out.append(CVE(cid, sev, score, (desc[:160] + "…") if len(desc) > 160 else desc))
        out.sort(key=lambda c: -c.score)
        self._cache[key] = out
        return out


def enrich(findings, lookup: "CVELookup") -> int:
    """Attach `detail['cves']` / `detail['cve_error']` to every headers.server_version finding
    in place. Returns how many lookups were attempted (for a one-line CLI summary)."""
    attempted = 0
    for f in findings:
        if f.check != "headers.server_version":
            continue
        parsed = lookup.parse(f.evidence.split(": ", 1)[-1].split("\n")[0])
        if not parsed:
            continue
        attempted += 1
        cves = lookup.lookup(*parsed)
        if cves is None:
            f.detail["cve_error"] = "CVE lookup unavailable (network or API error)"
        elif not cves:
            f.detail["cve_error"] = ("no CVE matched this version by keyword search — absence of a "
                                      "match is not proof the version is unaffected; check the "
                                      "vendor's advisories directly")
        else:
            f.detail["cves"] = [c.to_dict() for c in cves]
    return attempted
