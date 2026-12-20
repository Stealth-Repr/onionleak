"""Banner and version disclosure: response headers and default error pages."""
from __future__ import annotations

import re

from ..checks import make
from ..context import ScanContext
from ..models import Finding
from ._util import line_of

VERSION = re.compile(r"([A-Za-z][\w.\-]*)/(\d+(?:\.\d+)+[\w.\-]*)")
HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
           "x-runtime", "via")
BODY_BANNER = re.compile(
    r"(Apache|nginx|Microsoft-IIS|lighttpd|LiteSpeed|OpenResty|Caddy|Jetty|Tomcat)/(\d+(?:\.\d+)+)"
    r"(?:\s+\(([^)]+)\))?", re.I)


def classify(name: str, value: str) -> tuple[str, str]:
    """-> (check id, product label) for one header value."""
    if name == "via":
        return "headers.via", value
    if name in ("x-aspnet-version", "x-aspnetmvc-version"):
        return "headers.server_version", f"ASP.NET {value}"
    if VERSION.search(value) or re.search(r"\d+\.\d+", value):
        return "headers.server_version", value
    if "(" in value or " " in value.strip():
        return "headers.os_hint", value
    return "headers.product", value


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    home = ctx.home()
    if not home.ok:
        return findings

    fp = ctx.target.fingerprint
    for name in HEADERS:
        value = home.header(name)
        if not value:
            continue
        fp[name] = value
        check, label = classify(name, value)
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        findings.append(make(check, f"{name.title()}: {value}", home.url, header=name, value=value))

    # default error page (random path => 404) often repeats the banner in its footer
    err = ctx.soft404()
    if err and err.ok:
        for m in BODY_BANNER.finditer(err.text):
            banner = m.group(0)
            if any(m.group(1).lower() in s and m.group(2) in s for s in seen):
                continue
            seen.add(banner.lower())
            fp["error_page"] = banner
            findings.append(make("headers.server_version",
                                 f"Default error page footer: {line_of(err.text, banner)}",
                                 err.url, header="error-page", value=banner))
            break
    return findings
