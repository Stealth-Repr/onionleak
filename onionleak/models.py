"""Data model shared by every module: Finding, Target and the severity scale."""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 ... critical=4


class ScopeError(ValueError):
    """Raised when a target is outside what OnionLeak is allowed to scan."""


@dataclass
class Finding:
    check: str                 # stable id, e.g. "status.public_ip"
    module: str
    title: str
    severity: str
    evidence: str
    fix: str
    url: str = ""
    cvss: float = 0.0
    vector: str = ""
    cwe: str = ""
    confidence: str = "confirmed"   # confirmed | needs-validation | likely-internal
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class RequestLog:
    url: str
    status: int | None
    elapsed: float
    via: str
    attempts: int = 1
    error: str = ""
    bytes: int = 0


@dataclass
class Target:
    raw: str
    label: str = ""
    host: str = ""
    port: int = 80
    scheme: str = "http"
    kind: str = "v3"           # v3 | v2 | local
    base_url: str = ""
    state: str = "pending"     # pending | scanned | unreachable | skipped
    error: str = ""
    findings: list[Finding] = field(default_factory=list)
    score: int | None = None
    band: str = ""
    incomplete: list[str] = field(default_factory=list)   # probes that timed out
    fingerprint: dict = field(default_factory=dict)
    requests: list[RequestLog] = field(default_factory=list)
    duration: float = 0.0
    page_source: str = ""      # used by correlate, not serialised
    narrative: str = ""        # one-paragraph plain-English summary, set by build_report()

    @property
    def name(self) -> str:
        return self.label or self.display()

    def display(self) -> str:
        h = self.host
        return h if len(h) < 30 else h[:10] + "…" + h[-12:]

    def to_dict(self) -> dict:
        return {
            "label": self.label, "address": self.host, "port": self.port,
            "kind": self.kind, "base_url": self.base_url, "state": self.state,
            "error": self.error, "score": self.score, "band": self.band,
            "incomplete": self.incomplete, "fingerprint": self.fingerprint,
            "duration": round(self.duration, 2), "narrative": self.narrative,
            "findings": [f.to_dict() for f in sorted(
                self.findings, key=lambda f: (-SEV_RANK[f.severity], f.check))],
            "requests": [r.__dict__ for r in self.requests],
        }


# --------------------------------------------------------------------- addresses
_V3 = re.compile(r"^[a-z2-7]{56}$")
_V2 = re.compile(r"^[a-z2-7]{16}$")


def is_valid_v3(host: str) -> bool:
    """Validate a v3 onion address, including its embedded SHA3 checksum."""
    host = host.lower()
    if not _V3.match(host):
        return False
    raw = base64.b32decode(host.upper())
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:]
    if version != b"\x03":
        return False
    return hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2] == checksum


_LOCAL = {"127.0.0.1", "localhost", "::1"}


def parse_target(raw: str, label: str = "", allow_local: bool = True,
                 allow_clearnet: bool = False) -> Target:
    """Turn user input into a Target, enforcing the rules of engagement."""
    text = raw.strip()
    if not text:
        raise ScopeError("empty target")
    explicit_scheme = "://" in text
    if not explicit_scheme:
        text = "http://" + text
    parts = urlsplit(text)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https"):
        raise ScopeError(f"unsupported scheme '{parts.scheme}' (HTTP/HTTPS only)")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    t = Target(raw=raw.strip(), label=label, host=host, port=port, scheme=parts.scheme)
    default = (parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443)
    t.base_url = f"{parts.scheme}://{host}" + ("" if default else f":{port}")

    if host.endswith(".onion"):
        name = host[:-6].split(".")[-1]          # ignore subdomain prefixes
        if _V2.match(name):
            t.kind = "v2"
            t.state = "skipped"
            t.error = ("v2 onion addresses were retired by the Tor network in October 2021 "
                       "and cannot be reached")
            return t
        if not _V3.match(name):
            raise ScopeError(f"'{host}' is not a valid onion address (expected 56 base32 characters)")
        if not is_valid_v3(name):
            raise ScopeError(f"'{name}.onion' has a bad v3 checksum, check for typos")
        t.kind = "v3"
        t.host = name + ".onion"
        t.base_url = t.base_url.replace(host, t.host)
        return t
    if allow_local and host in _LOCAL:
        t.kind = "local"
        return t
    if allow_clearnet:
        _check_clearnet_host(host)
        t.kind = "clearnet"
        if not explicit_scheme:                    # bare "example.com" means https
            t.scheme = "https"
            t.port = parts.port or 443
            t.base_url = f"https://{host}" + (f":{parts.port}" if parts.port else "")
        return t
    raise ScopeError(
        f"'{host}' is out of scope: OnionLeak only scans .onion services "
        "(loopback is allowed for lab development; clearnet needs --allow-clearnet --authorised-by)")


def _check_clearnet_host(host: str) -> None:
    """Even with authorisation, never point the scanner at internal networks."""
    import ipaddress
    if not host or "." not in host and ":" not in host:
        raise ScopeError(f"'{host}' is not a valid domain name")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return                                      # a normal domain name
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        raise ScopeError(f"'{host}' is an internal/reserved address: refused even with authorisation")
