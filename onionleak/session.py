"""Tor-routed HTTP session.

* `socks5h://` makes the Tor client resolve `.onion` names, never the local resolver.
* Timeouts are 30 s with 3 retries: Tor circuits drop packets (Jin et al. reached 100% of
  reachable sites with three retries).
* A failed request is returned as a result with `.error` set. It is never treated as "clean".
"""
from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import requests
import urllib3

from .models import RequestLog

urllib3.disable_warnings()
DEFAULT_PROXY = "socks5h://127.0.0.1:9050"
UA = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"   # Tor Browser UA


@dataclass
class Fetch:
    url: str
    status: int | None = None
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    elapsed: float = 0.0
    attempts: int = 0
    error: str = ""
    via: str = "tor"
    truncated: bool = False

    @property
    def ok(self) -> bool:          # got an HTTP response at all
        return self.status is not None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


def tor_proxy_up(proxy: str = DEFAULT_PROXY, timeout: float = 3.0) -> tuple[bool, str]:
    """Is something listening on the SOCKS port, and does it speak SOCKS5?"""
    u = urlsplit(proxy)
    try:
        with socket.create_connection((u.hostname, u.port or 9050), timeout=timeout) as s:
            s.sendall(b"\x05\x01\x00")
            reply = s.recv(2)
            if reply == b"\x05\x00":
                return True, "SOCKS5 proxy answered"
            return False, "port is open but it is not a SOCKS5 proxy"
    except OSError as e:
        return False, f"cannot reach {u.hostname}:{u.port} ({e.strerror or e})"


class OnionSession:
    def __init__(self, proxy: str = DEFAULT_PROXY, timeout: float = 30, retries: int = 3,
                 verbose=None, backoff: float = 1.5, force_tor: bool = False):
        self.proxy, self.timeout, self.retries, self.backoff = proxy, timeout, retries, backoff
        self.force_tor = force_tor
        self.log: list[RequestLog] = []
        self.verbose = verbose        # callable(RequestLog) for live output
        self._tor = self._make(proxies={"http": proxy, "https": proxy})
        self._direct = self._make(proxies={})

    @staticmethod
    def _make(proxies):
        s = requests.Session()
        s.headers.update({"User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.5"})
        s.proxies = proxies
        s.trust_env = False            # never inherit HTTP(S)_PROXY from the environment
        s.verify = False               # onion services are authenticated by their address
        return s

    def get(self, url: str, max_bytes: int = 2_000_000) -> Fetch:
        host = urlsplit(url).hostname or ""
        onion = host.endswith(".onion") or self.force_tor
        sess, via = (self._tor, "tor") if onion else (self._direct, "direct")
        res = Fetch(url=url, via=via)
        t0 = time.monotonic()
        for attempt in range(1, self.retries + 1):
            res.attempts = attempt
            try:
                r = sess.get(url, timeout=self.timeout, stream=True, allow_redirects=False)
                chunks, n = [], 0
                for chunk in r.iter_content(8192):
                    chunks.append(chunk)
                    n += len(chunk)
                    if n >= max_bytes:
                        res.truncated = True
                        break
                r.close()
                res.status = r.status_code
                res.headers = {k.lower(): v for k, v in r.headers.items()}
                res.body = b"".join(chunks)[:max_bytes]
                res.error = ""
                break
            except requests.RequestException as e:
                res.error = _short(e)
                if attempt < self.retries:
                    time.sleep(self.backoff * attempt)
        res.elapsed = time.monotonic() - t0
        entry = RequestLog(url=url, status=res.status, elapsed=round(res.elapsed, 2), via=via,
                           attempts=res.attempts, error=res.error, bytes=len(res.body))
        self.log.append(entry)
        if self.verbose:
            self.verbose(entry)
        return res


def _short(e: Exception) -> str:
    msg = str(e)
    for needle, text in (("timed out", "timed out"), ("Connection refused", "connection refused"),
                         ("SOCKS", "Tor SOCKS error (service unreachable or descriptor not found)"),
                         ("Max retries", "connection failed")):
        if needle in msg:
            return text
    return type(e).__name__
