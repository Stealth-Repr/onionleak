"""Page content: emails, PGP keys, image EXIF (GPS) and cryptocurrency addresses."""
from __future__ import annotations

import hashlib
import io
import re

import exifread
from PIL import Image

from ..checks import make
from ..context import ScanContext
from ..models import Finding
from ..patterns import BTC_BECH32, BTC_LEGACY, ETH, EMAIL, PGP_BLOCK, XMR
from ._util import line_of

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
JUNK_EMAIL_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "woff", "woff2"}


def valid_btc_legacy(addr: str) -> bool:
    """Base58Check validation: kills random 26-35 char strings that merely look like addresses."""
    n = 0
    for ch in addr:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    if len(raw) != 25:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def find_wallets(text: str) -> list[tuple[str, str]]:
    out: dict[tuple[str, str], None] = {}
    for m in BTC_LEGACY.finditer(text):
        if valid_btc_legacy(m.group()):
            out[("content.wallet_btc", m.group())] = None
    for m in BTC_BECH32.finditer(text):
        out[("content.wallet_btc", m.group())] = None
    for m in ETH.finditer(text):
        out[("content.wallet_eth", m.group())] = None
    for m in XMR.finditer(text):
        out[("content.wallet_xmr", m.group())] = None
    return list(out)


def find_emails(text: str) -> list[str]:
    seen: dict[str, None] = {}
    for m in EMAIL.finditer(text):
        e = m.group().lower()
        if e.rsplit(".", 1)[-1] in JUNK_EMAIL_TLDS or re.search(r"@\d+x", e):   # logo@2x.png
            continue
        seen.setdefault(e)
    return list(seen)


# --------------------------------------------------------------------------- EXIF
def _deg(vals, ref) -> float | None:
    try:
        d, m, s = (float(v.num) / float(v.den) if hasattr(v, "num") else float(v) for v in vals)
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    deg = d + m / 60 + s / 3600
    return -deg if str(ref).strip().upper() in ("S", "W") else deg


def read_exif(data: bytes) -> dict:
    """-> {'gps': (lat, lon)|None, 'make':…, 'model':…, 'software':…, 'author':…, 'taken':…}"""
    info: dict = {"gps": None}
    try:
        tags = exifread.process_file(io.BytesIO(data), details=False)
    except Exception:
        tags = {}
    g = lambda k: str(tags[k]).strip() if k in tags else ""
    lat, lon = tags.get("GPS GPSLatitude"), tags.get("GPS GPSLongitude")
    if lat and lon:
        la = _deg(lat.values, g("GPS GPSLatitudeRef"))
        lo = _deg(lon.values, g("GPS GPSLongitudeRef"))
        if la is not None and lo is not None:
            info["gps"] = (round(la, 6), round(lo, 6))
    info.update(make=g("Image Make"), model=g("Image Model"), software=g("Image Software"),
                author=g("Image Artist") or g("Image XPAuthor"), taken=g("EXIF DateTimeOriginal"))
    if not any(info[k] for k in ("make", "model", "author")) and not info["gps"]:
        try:                              # fall back to Pillow for formats exifread skips (e.g. WebP)
            ex = Image.open(io.BytesIO(data)).getexif()
            info["make"], info["model"] = str(ex.get(0x010F, "")), str(ex.get(0x0110, ""))
            info["author"] = str(ex.get(0x013B, ""))
        except Exception:
            pass
    return info


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    pages = ctx.pages()

    emails: dict[str, str] = {}
    wallets: dict[tuple[str, str], str] = {}
    for p in pages:
        text = p.text
        for e in find_emails(text):
            emails.setdefault(e, p.url)
        for key in find_wallets(text):
            wallets.setdefault(key, p.url)
        if PGP_BLOCK.search(text):
            findings.append(make("content.pgp", "PGP public key block embedded in " + p.url, p.url))
    for e, url in emails.items():
        findings.append(make("content.email", f"{e}   «{line_of(next(p.text for p in pages if p.url == url), e)}»",
                             url, email=e))
    for (check, addr), url in wallets.items():
        findings.append(make(check, f"{addr}   «{line_of(next(p.text for p in pages if p.url == url), addr)}»",
                             url, address=addr))

    for url in ctx.assets("img"):
        res = ctx.fetch(url, 5_000_000)
        if res.status != 200 or not res.body[:3] in (b"\xff\xd8\xff",) and not res.body[:4] in (
                b"RIFF", b"\x89PNG", b"II*\x00", b"MM\x00*"):
            continue
        ex = read_exif(res.body)
        path = url.replace(ctx.target.base_url, "")
        if ex["gps"]:
            lat, lon = ex["gps"]
            extra = " · ".join(x for x in (f"{ex['make']} {ex['model']}".strip(), ex["taken"]) if x)
            findings.append(make("content.exif_gps",
                                 f"{path}: GPS {lat}, {lon}" + (f" ({extra})" if extra else ""), url,
                                 lat=lat, lon=lon))
        elif ex["make"] or ex["model"] or ex["author"]:
            bits = [f"{k}: {ex[k]}" for k in ("make", "model", "software", "author") if ex[k]]
            findings.append(make("content.exif_device", f"{path}: " + ", ".join(bits), url))
    return findings
