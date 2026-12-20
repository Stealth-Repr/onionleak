"""One catalogue for every check: title, default severity, CVSS vector, CWE and fix.

Keeping this in one place means severities, scores and remediation advice stay consistent
between the Python modules, the NSE scripts, the HTML report and the evaluation harness.
"""
from __future__ import annotations

from dataclasses import dataclass

from .models import Finding
from .scoring import cvss31

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N"


@dataclass(frozen=True)
class Check:
    id: str
    module: str
    title: str
    severity: str
    vector: str
    cwe: str
    fix: str


def _c(id, module, title, severity, tail, cwe, fix):
    return Check(id, module, title, severity, f"{NET}/{tail}", cwe, fix)


_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"

CATALOG: dict[str, Check] = {c.id: c for c in [
    # status ---------------------------------------------------------------
    Check("status.page", "status", "Server status page exposed", "low", _LOW, "CWE-200",
          "Disable mod_status / stub_status, or restrict it to 127.0.0.1 "
          "(Apache: `Require local`; Nginx: `allow 127.0.0.1; deny all;`)."),
    _c("status.public_ip", "status", "Public IP address leaked on status page", "high",
       "S:U/C:H/I:N/A:N", "CWE-497",
       "Remove the status page. The IP can be used to find the real host with Shodan/Censys; "
       "then rotate the server's address, because it is already exposed."),
    _c("status.domain", "status", "Real hostname leaked on status page", "medium",
       "S:U/C:L/I:N/A:N", "CWE-497",
       "Remove the status page and check whether this hostname hosts the same operator's "
       "clearnet site."),
    Check("status.vhost", "status", "Virtual host name on status page", "low", _LOW,
          "CWE-200", "Disable the status page. The name looks like an internal virtual host "
          "and was downgraded; confirm manually."),
    Check("status.private_ip", "status", "Private/loopback address on status page", "info",
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "CWE-200",
          "Informational: private addresses do not reveal a public location."),
    # headers --------------------------------------------------------------
    _c("headers.server_version", "headers", "Exact software version disclosed", "medium",
       "S:U/C:L/I:N/A:N", "CWE-200",
       "Hide versions: Nginx `server_tokens off;`, Apache `ServerTokens Prod` and "
       "`ServerSignature Off`, PHP `expose_php = Off`."),
    Check("headers.os_hint", "headers", "Operating system / module detail disclosed", "low", _LOW,
          "CWE-200", "Use `ServerTokens Prod` (Apache) so the OS string is not sent."),
    Check("headers.product", "headers", "Server product name disclosed", "info",
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "CWE-200",
          "Informational: product name alone is low value."),
    _c("headers.via", "headers", "Via header reveals proxy chain", "medium",
       "S:U/C:L/I:N/A:N", "CWE-200", "Strip the Via header at the edge proxy."),
    # tracking -------------------------------------------------------------
    _c("tracking.ga_ua", "tracking", "Google Analytics (UA) ID links this service to a clearnet account",
       "high", "S:C/C:H/I:N/A:N", "CWE-359",
       "Remove analytics from onion services. Any site using the same ID belongs to the same operator."),
    _c("tracking.ga4", "tracking", "Google Analytics 4 ID links this service to a clearnet account",
       "high", "S:C/C:H/I:N/A:N", "CWE-359", "Remove analytics from onion services."),
    _c("tracking.adsense", "tracking", "Google AdSense publisher ID links this service to a payout account",
       "high", "S:C/C:H/I:N/A:N", "CWE-359",
       "Remove ad code. AdSense IDs map directly to a real, paid-to identity."),
    _c("tracking.gsv", "tracking", "Google Search Console verification token", "high",
       "S:C/C:H/I:N/A:N", "CWE-359",
       "Remove the verification meta tag; it ties this site to a Google account that owns other domains."),
    _c("tracking.jivo", "tracking", "JivoSite widget ID links this service to a clearnet account", "high",
       "S:C/C:H/I:N/A:N", "CWE-359", "Remove third-party chat widgets from onion services."),
    _c("tracking.freecounter", "tracking", "Freecounterstat ID links this service to a clearnet account",
       "high", "S:C/C:H/I:N/A:N", "CWE-359", "Remove third-party counters."),
    _c("tracking.juicyads", "tracking", "Juicy Ads zone ID links this service to an ad account", "high",
       "S:C/C:H/I:N/A:N", "CWE-359", "Remove ad code."),
    _c("tracking.gtm", "tracking", "Google Tag Manager container ID", "medium",
       "S:U/C:L/I:N/A:N", "CWE-359", "Remove tag manager snippets from onion services."),
    # files ----------------------------------------------------------------
    _c("files.git", "files", "Exposed .git repository", "critical", "S:U/C:H/I:H/A:N", "CWE-527",
       "Delete `.git` from the web root and block it (`location ~ /\\.git { deny all; }`). "
       "Rotate any credentials in history and treat the source as public."),
    _c("files.env", "files", "Exposed .env file with configuration secrets", "critical",
       "S:U/C:H/I:H/A:N", "CWE-538",
       "Remove the file from the web root, block dotfiles, and rotate every secret it contained."),
    _c("files.backup", "files", "Downloadable backup archive", "high", "S:U/C:H/I:N/A:N", "CWE-530",
       "Remove backups from the web root; store them off-server."),
    _c("files.sensitive", "files", "Sensitive file exposed", "high", "S:U/C:H/I:N/A:N", "CWE-538",
       "Remove the file and block it at the web server."),
    _c("files.listing", "files", "Directory listing enabled", "medium", "S:U/C:L/I:N/A:N", "CWE-548",
       "Apache: `Options -Indexes`. Nginx: `autoindex off;`."),
    _c("files.ds_store", "files", ".DS_Store exposed (leaks file names)", "medium",
       "S:U/C:L/I:N/A:N", "CWE-538", "Delete .DS_Store files and block dotfiles."),
    Check("files.robots_sensitive", "files", "robots.txt advertises sensitive paths", "low", _LOW,
          "CWE-200", "Do not list sensitive paths in robots.txt; protect them with authentication."),
    Check("files.robots", "files", "robots.txt present", "info",
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "CWE-200", "Informational."),
    # content --------------------------------------------------------------
    _c("content.exif_gps", "content", "Image contains GPS coordinates (EXIF)", "high",
       "S:U/C:H/I:N/A:N", "CWE-200",
       "Strip metadata before publishing: `exiftool -all= image.jpg`. Re-strip in your upload pipeline."),
    _c("content.exif_device", "content", "Image metadata reveals device or author", "medium",
       "S:U/C:L/I:N/A:N", "CWE-200", "Strip metadata with `exiftool -all=`."),
    _c("content.email", "content", "Email address published on the page", "high",
       "S:U/C:H/I:N/A:N", "CWE-359",
       "Use a dedicated, unlinkable mailbox (or a PGP-only contact) for onion services."),
    _c("content.pgp", "content", "PGP key embedded in page", "medium", "S:U/C:L/I:N/A:N", "CWE-359",
       "Check the key's user IDs: they often contain a real name or email."),
    _c("content.wallet_btc", "content", "Bitcoin address published", "medium",
       "S:U/C:L/I:N/A:N", "CWE-359",
       "Use a fresh address per service; reuse links this service to every other place it appears."),
    _c("content.wallet_eth", "content", "Ethereum address published", "medium",
       "S:U/C:L/I:N/A:N", "CWE-359", "Use a fresh address per service."),
    _c("content.wallet_xmr", "content", "Monero address published", "medium",
       "S:U/C:L/I:N/A:N", "CWE-359", "Use a fresh address per service."),
    # correlate ------------------------------------------------------------
    Check("correlate.cluster", "correlate", "Services appear to share an operator", "info",
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "CWE-200",
          "If these services should be unlinkable, separate their content, identifiers and wallets."),
]}


def make(check_id: str, evidence: str, url: str = "", severity: str | None = None,
         confidence: str = "confirmed", fix: str | None = None, title: str | None = None,
         **detail) -> Finding:
    c = CATALOG[check_id]
    return Finding(
        check=c.id, module=c.module, title=title or c.title, severity=severity or c.severity,
        evidence=evidence.strip(), fix=fix or c.fix, url=url, cvss=cvss31(c.vector),
        vector=c.vector, cwe=c.cwe, confidence=confidence, detail=detail)
