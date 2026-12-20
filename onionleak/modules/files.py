"""Exposed files: .git, .env, backups, listings. Every hit is content-validated (no soft-404 hits)."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..checks import make
from ..context import ScanContext
from ..models import Finding
from ..patterns import EMAIL, SENSITIVE_PATH_WORDS
from ._util import mask

SECRET_KEY = re.compile(r"PASS|SECRET|TOKEN|KEY|CRED|PWD|AUTH", re.I)
LISTING = re.compile(r"<title>Index of /|<h1>Index of /|Directory listing for /", re.I)
LIST_DIRS = ["/", "/uploads/", "/files/", "/images/", "/img/", "/backup/", "/backups/", "/static/",
             "/assets/", "/logs/", "/old/", "/tmp/"]
BACKUPS = [  # path, magic bytes
    ("/backup.zip", b"PK\x03\x04"), ("/backup.tar.gz", b"\x1f\x8b"), ("/backup.sql", b"-- "),
    ("/db.sql", b"-- "), ("/site.zip", b"PK\x03\x04"), ("/www.zip", b"PK\x03\x04"),
    ("/backup.tar", b"ustar"),
]


def parse_env(text: str) -> list[tuple[str, str]]:
    return re.findall(r"^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$", text, re.M)


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []

    # ---- .git ----------------------------------------------------------------
    head = ctx.fetch("/.git/HEAD", 4096)
    if head.status == 200 and re.match(r"^ref:\s*refs/", head.text) and not ctx.is_soft404(head):
        ev = [f"/.git/HEAD → {head.text.strip()}"]
        emails: dict[str, None] = {}
        remotes: list[str] = []
        names: dict[str, None] = {}
        cfg = ctx.fetch("/.git/config", 65536)
        if cfg.status == 200 and "[core]" in cfg.text:
            ev.append("/.git/config readable")
            for m in re.finditer(r"^\s*url\s*=\s*(\S+)", cfg.text, re.M):
                remotes.append(re.sub(r"//[^/@]+:[^/@]+@", "//***:***@", m.group(1)))
            for m in re.finditer(r"^\s*email\s*=\s*(\S+)", cfg.text, re.M):
                emails.setdefault(m.group(1))
            for m in re.finditer(r"^\s*name\s*=\s*(.+)$", cfg.text, re.M):
                names.setdefault(m.group(1).strip())
        log = ctx.fetch("/.git/logs/HEAD", 65536)
        if log.status == 200 and "<" in log.text and not ctx.is_soft404(log):
            ev.append("/.git/logs/HEAD readable (commit history)")
            for m in re.finditer(r"^\S+ \S+ (.+?)\s*<([^>]+@[^>]+)>", log.text, re.M):
                emails.setdefault(m.group(2))
                names.setdefault(m.group(1).strip())
        if emails:
            ev.append("developer email: " + ", ".join(emails))
        if set(names) - {""}:
            ev.append("developer name: " + ", ".join(n for n in names if n))
        if remotes:
            ev.append("remote: " + ", ".join(remotes))
        findings.append(make("files.git", "\n".join(ev), head.url,
                             emails=list(emails), remotes=remotes))

    # ---- .env ----------------------------------------------------------------
    env = ctx.fetch("/.env", 65536)
    if env.status == 200 and not ctx.is_soft404(env) and "<html" not in env.text[:200].lower():
        pairs = parse_env(env.text)
        if pairs:
            lines = [f"{k}={mask(v.strip(chr(34) + chr(39)))}" + ("   ← secret" if SECRET_KEY.search(k) else "")
                     for k, v in pairs[:12]]
            findings.append(make("files.env", f"{len(pairs)} variables exposed (values masked):\n"
                                 + "\n".join(lines), env.url,
                                 keys=[k for k, _ in pairs]))

    # ---- backups -------------------------------------------------------------
    for path, magic in BACKUPS:
        res = ctx.fetch(path, 4096)
        hit = res.status == 200 and (res.body.startswith(magic) or (
            path.endswith(("tar", "sql")) and magic in res.body[:300]))
        if hit and not ctx.is_soft404(res):
            size = res.header("content-length") or "unknown"
            findings.append(make("files.backup", f"{path} is downloadable (size {size} bytes, "
                                 f"magic bytes {res.body[:4]!r})", res.url))

    # ---- other sensitive files -----------------------------------------------
    for path, check, test, label in [
        ("/.htpasswd", "files.sensitive", lambda r: re.search(r"^\w[\w.-]*:\S{8,}", r.text, re.M),
         ".htpasswd (password hashes)"),
        ("/phpinfo.php", "files.sensitive", lambda r: "phpinfo()" in r.text or "PHP Version" in r.text,
         "phpinfo() page"),
        ("/.svn/wc.db", "files.sensitive", lambda r: r.body.startswith(b"SQLite format"),
         ".svn working-copy database"),
        ("/.hg/hgrc", "files.sensitive", lambda r: "[paths]" in r.text or "[ui]" in r.text,
         "Mercurial repository config"),
    ]:
        res = ctx.fetch(path, 65536)
        if res.status == 200 and not ctx.is_soft404(res) and test(res):
            findings.append(make(check, f"{label} readable at {path}", res.url, title=f"Exposed {label}"))

    ds = ctx.fetch("/.DS_Store", 8192)
    if ds.status == 200 and ds.body.startswith(b"\x00\x00\x00\x01Bud1") and not ctx.is_soft404(ds):
        names = sorted({m.decode("utf-16-be", "ignore") for m in
                        re.findall(rb"(?:\x00[\x21-\x7e]){3,40}", ds.body)})[:8]
        findings.append(make("files.ds_store", ".DS_Store readable"
                             + (f"; file names: {', '.join(names)}" if names else ""), ds.url))

    # ---- robots.txt ----------------------------------------------------------
    rb = ctx.fetch("/robots.txt", 65536)
    if rb.status == 200 and not ctx.is_soft404(rb) and re.search(r"(?i)^(user-agent|disallow)", rb.text, re.M):
        dis = re.findall(r"(?im)^\s*Disallow:\s*(\S+)", rb.text)
        sens = [d for d in dis if SENSITIVE_PATH_WORDS.search(d)]
        if sens:
            findings.append(make("files.robots_sensitive",
                                 "Disallow entries reveal: " + ", ".join(sens[:8]), rb.url))
        else:
            findings.append(make("files.robots", f"robots.txt lists {len(dis)} disallowed path(s)", rb.url))

    # ---- directory listings --------------------------------------------------
    dirs = list(LIST_DIRS)
    for page in ctx.pages():                       # also check directories the site links to
        for tag in ctx.soup(page).find_all(["img", "a", "script"]):
            ref = tag.get("src") or tag.get("href") or ""
            if ref and not ref.startswith(("http", "#", "mailto:")):
                d = urlsplit(ctx.url("/" + ref.lstrip("/") if ref.startswith("/") else
                                     urlsplit(page.url).path.rsplit("/", 1)[0] + "/" + ref)).path
                d = d.rsplit("/", 1)[0] + "/"
                if d not in dirs and len(dirs) < 20:
                    dirs.append(d)
    for d in dirs:
        res = ctx.fetch(d, 65536)
        if res.status == 200 and LISTING.search(res.text):
            entries = re.findall(r'href="([^"?/][^"]*)"', res.text)[:6]
            findings.append(make("files.listing", f"Directory listing at {d}"
                                 + (f": {', '.join(entries)}" if entries else ""), res.url))
    return findings
