"""Per-target scan context: cached fetches, a soft-404 baseline and bounded same-site crawling.

OnionLeak never leaves the target. It fetches the root page, the pages and images that the
root links to *on the same address*, and a fixed list of well-known paths. There is no crawler.
"""
from __future__ import annotations

import difflib
import hashlib
import secrets
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .models import Target
from .session import Fetch, OnionSession

MAX_PAGES = 8
MAX_ASSETS = 10


class ScanContext:
    def __init__(self, target: Target, session: OnionSession):
        self.target, self.session = target, session
        self._cache: dict[str, Fetch] = {}
        self._soft404: Fetch | None = None
        self._soft404_done = False
        self._soup: dict[str, BeautifulSoup] = {}

    # -- fetching ------------------------------------------------------------
    def url(self, path: str) -> str:
        return urljoin(self.target.base_url + "/", path.lstrip("/")) if path.startswith("/") else path

    def fetch(self, path: str, max_bytes: int = 2_000_000) -> Fetch:
        url = self.url(path)
        key = f"{url}|{max_bytes}"
        if key not in self._cache:
            res = self.session.get(url, max_bytes=max_bytes)
            self._cache[key] = res
            if res.error and not res.ok:
                self.target.incomplete.append(urlsplit(url).path or "/")
        return self._cache[key]

    def home(self) -> Fetch:
        return self.fetch("/")

    def same_origin(self, url: str) -> bool:
        a, b = urlsplit(url), urlsplit(self.target.base_url)
        return a.hostname == b.hostname and (a.port or 80) == (b.port or 80)

    # -- soft-404 baseline ------------------------------------------------------
    def soft404(self) -> Fetch | None:
        """Response for a path that cannot exist. Servers that answer 200 to everything would
        otherwise make every probe look like a hit."""
        if not self._soft404_done:
            self._soft404 = self.fetch(f"/onionleak-{secrets.token_hex(6)}")
            self._soft404_done = True
        return self._soft404

    def is_soft404(self, res: Fetch) -> bool:
        base = self.soft404()
        if res.status != 200 or base is None or base.status != 200:
            return False
        if hashlib.sha1(res.body).digest() == hashlib.sha1(base.body).digest():
            return True
        return difflib.SequenceMatcher(None, res.text[:4000], base.text[:4000]).ratio() > 0.9

    # -- same-origin pages & assets ----------------------------------------------
    def soup(self, res: Fetch) -> BeautifulSoup:
        if res.url not in self._soup:
            self._soup[res.url] = BeautifulSoup(res.text, "html.parser")
        return self._soup[res.url]

    def pages(self) -> list[Fetch]:
        """Root page plus HTML pages it links to on the same address."""
        home = self.home()
        out = [home] if home.ok and home.status == 200 else []
        if not out:
            return out
        seen = {home.url}
        for a in self.soup(home).find_all("a", href=True):
            link = urljoin(home.url, a["href"]).split("#")[0]
            if link in seen or not self.same_origin(link) or len(out) >= MAX_PAGES:
                continue
            if urlsplit(link).path.lower().rsplit(".", 1)[-1] in ("jpg", "jpeg", "png", "gif", "zip",
                                                                  "pdf", "gz", "mp4", "exe"):
                continue
            seen.add(link)
            res = self.fetch(link)
            if res.ok and res.status == 200 and "html" in res.header("content-type", "html"):
                out.append(res)
        return out

    def assets(self, kind: str) -> list[str]:
        """Same-origin URLs of `img` or `script` assets referenced from fetched pages."""
        attr = {"img": "src", "script": "src"}[kind]
        urls: list[str] = []
        for page in self.pages():
            for tag in self.soup(page).find_all(kind, **{attr: True}):
                u = urljoin(page.url, tag[attr])
                if self.same_origin(u) and u not in urls:
                    urls.append(u)
        if kind == "img":
            for page in self.pages():
                for link in self.soup(page).find_all("link", href=True):
                    if "icon" in " ".join(link.get("rel", [])):
                        u = urljoin(page.url, link["href"])
                        if self.same_origin(u) and u not in urls:
                            urls.append(u)
                for meta in self.soup(page).find_all("meta", attrs={"property": "og:image"}):
                    u = urljoin(page.url, meta.get("content", ""))
                    if self.same_origin(u) and u not in urls:
                        urls.append(u)
        return urls[:MAX_ASSETS]
