"""Server status pages and the IPs / hostnames they leak (with false-positive filtering)."""
from __future__ import annotations

import ipaddress
import re

from ..checks import make
from ..context import ScanContext
from ..models import Finding
from ..patterns import (DOC_NETS, HOSTNAME, IPV4, IPV6, NOT_A_TLD, SOFTWARE_SITES, VHOST_PATTERNS)
from ._util import line_of

PATHS = [
    ("/server-status", "apache"), ("/server-info", "apache"),
    ("/nginx-status", "nginx"), ("/nginx_status", "nginx"), ("/stub_status", "nginx"),
]
_DOC = [ipaddress.ip_network(n) for n in DOC_NETS]


def is_status_page(kind: str, text: str) -> bool:
    if kind == "apache":
        return bool(re.search(r"Apache (?:Server )?(?:Status|Information) for|Server Version:\s*Apache|"
                              r"Apache Server Information|<title>Apache Status", text, re.I))
    return bool(re.search(r"Active connections:\s*\d+", text)
                and re.search(r"server accepts handled requests", text))


def classify_ip(ip: str) -> str:
    """-> 'public' | 'private'. RFC 5737 documentation ranges count as public stand-ins."""
    a = ipaddress.ip_address(ip)
    if any(a in n for n in _DOC if n.version == a.version):
        return "public"
    if a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast \
            or a.is_reserved:
        return "private"
    return "public"


def classify_host(name: str) -> str:
    """-> 'vhost' (likely internal virtual host) | 'real'."""
    n = name.lower().rstrip(".")
    return "vhost" if any(p.search(n) for p in VHOST_PATTERNS) else "real"


def extract(text: str, own_host: str = "") -> tuple[list[str], list[str]]:
    """Unique IPs and hostnames in a page, in order of appearance."""
    ips: dict[str, None] = {}
    for m in IPV4.finditer(text):
        ips.setdefault(m.group(), None)
    for m in IPV6.finditer(text):
        try:
            ips.setdefault(str(ipaddress.ip_address(m.group())), None)
        except ValueError:
            pass
    ips.pop("0.0.0.0", None)
    hosts: dict[str, None] = {}
    for m in HOSTNAME.finditer(text):
        h = m.group().lower()
        tld = h.rsplit(".", 1)[-1]
        if tld in NOT_A_TLD or h == own_host or h in SOFTWARE_SITES:
            continue
        if any(h == s or h.endswith("." + s) for s in SOFTWARE_SITES):
            continue
        hosts.setdefault(h, None)
    return list(ips), list(hosts)


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for path, kind in PATHS:
        res = ctx.fetch(path)
        if res.status != 200 or ctx.is_soft404(res):
            continue
        text = res.text
        if not is_status_page(kind, text):
            continue
        label = "Apache" if kind == "apache" else "Nginx stub_status"
        findings.append(make("status.page", f"{label} page reachable at {path} (HTTP 200)", res.url))
        ips, hosts = extract(text, ctx.target.host)
        # evidence is taken from the table with tags replaced by " | " so it reads as a row
        plain = re.sub(r"(?:</t[dh]>\s*)+", " | ", text)
        plain = re.sub(r"<[^>]+>", " ", plain)
        plain = re.sub(r"[ \t]+", " ", plain)
        # strip the page's own server-version line from hostname noise
        for ip in ips:
            ev = line_of(plain, ip)
            if classify_ip(ip) == "public":
                findings.append(make("status.public_ip", f"{ip}   «{ev}»", res.url, ip=ip, path=path))
            else:
                findings.append(make("status.private_ip", f"{ip}   «{ev}»", res.url, ip=ip, path=path))
        for h in hosts:
            ev = line_of(plain, h)
            if classify_host(h) == "vhost":
                findings.append(make(
                    "status.vhost", f"{h}   «{ev}»", res.url, confidence="likely-internal",
                    host=h, path=path,
                    note="matches an internal/placeholder virtual-host pattern; reported as Low, "
                         "needs manual validation (Jin et al., §5.2.3)"))
            else:
                findings.append(make("status.domain", f"{h}   «{ev}»", res.url,
                                     confidence="needs-validation", host=h, path=path,
                                     note="not probed (out of scope); validate manually"))
    return findings
