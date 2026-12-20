"""Every regex OnionLeak uses, in one file so it is easy to audit and extend.

Tracking-code patterns follow the identifier families studied in Jin et al. (2024), §5.1.2.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Tracker:
    check: str
    name: str
    regex: re.Pattern
    context: tuple[str, ...] = ()   # page must also contain one of these words (cuts false positives)


TRACKERS: tuple[Tracker, ...] = (
    Tracker("tracking.ga_ua", "Google Analytics (UA)", re.compile(r"\bUA-\d{4,10}-\d{1,3}\b")),
    Tracker("tracking.ga4", "Google Analytics 4", re.compile(r"\bG-[A-Z0-9]{8,12}\b"),
            ("gtag", "googletagmanager", "google-analytics")),
    Tracker("tracking.gtm", "Google Tag Manager", re.compile(r"\bGTM-[A-Z0-9]{4,8}\b")),
    Tracker("tracking.adsense", "Google AdSense", re.compile(r"\bca-pub-\d{10,16}\b")),
    Tracker("tracking.gsv", "Google site verification",
            re.compile(r"google-site-verification[\"']?\s+content=[\"']([A-Za-z0-9_-]{20,})[\"']", re.I)),
    Tracker("tracking.jivo", "JivoSite",
            re.compile(r"jivosite\.com/widget(?:\.js)?[/?#]?(?:id=)?([A-Za-z0-9]{6,12})", re.I)),
    Tracker("tracking.freecounter", "Freecounterstat",
            re.compile(r"freecounterstat\.com/[^\"'\s]*?[?&]c=([A-Za-z0-9]+)", re.I)),
    Tracker("tracking.juicyads", "Juicy Ads",
            re.compile(r"juicyads\.com[^\"'\s]*?adzone=(\d+)", re.I)),
)

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
PGP_BLOCK = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----")
BTC_LEGACY = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
BTC_BECH32 = re.compile(r"\bbc1[ac-hj-np-z02-9]{11,71}\b")
ETH = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
XMR = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")

IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
HOSTNAME = re.compile(
    r"(?<![\w@./-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])", re.I)

# Words that look like hostnames but are file names or software sites.
NOT_A_TLD = {
    "html", "htm", "php", "c", "h", "js", "css", "png", "jpg", "jpeg", "gif", "ico", "svg", "txt",
    "conf", "so", "json", "xml", "py", "asp", "aspx", "cgi", "pl", "zip", "log", "md", "cfg", "ini",
    "map", "woff", "woff2", "ttf", "pdf", "gz", "tar", "sql", "lua", "go", "rb", "sh", "yml", "yaml",
    "exe", "dll", "bak", "old", "tmp", "lock", "env", "git", "onion", "pem", "crt", "key",
}
SOFTWARE_SITES = {"apache.org", "nginx.org", "nginx.com", "php.net", "w3.org", "mozilla.org",
                  "openssl.org", "ubuntu.com", "debian.org", "github.com", "google.com",
                  "googletagmanager.com", "google-analytics.com", "googlesyndication.com"}

# Names that indicate an internal / placeholder virtual host rather than a real clearnet domain
# (Jin et al. §5.2.3 warn these produce false clearnet links).
VHOST_PATTERNS = [
    re.compile(r"^(?:www\.)?(?:site|host|vhost|web|server|test|dev|demo|staging|stage|local)\d*\.[a-z]+$"),
    re.compile(r"(^|\.)localhost$"),
    re.compile(r"\.(?:local|localdomain|internal|lan|intranet|home|corp|test|invalid|example)$"),
    re.compile(r"^(?:www\.)?example\.(?:com|net|org)$"),
]

# Documentation ranges (RFC 5737 / RFC 3849). Python's ipaddress calls them non-global, but the
# lab uses them as stand-ins for "a public IP", so they are classified as public.
DOC_NETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")

SENSITIVE_PATH_WORDS = re.compile(
    r"admin|backup|\.git|\.env|private|secret|config|db|sql|dump|upload|internal|staging|passwd|login", re.I)
