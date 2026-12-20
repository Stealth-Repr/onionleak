"""Favicon hashing: the same infrastructure-fingerprinting trick Shodan/Censys use.

A favicon is usually untouched when a site is cloned or when the same operator stands up several
services from one template, so two services with an identical hash are strong, cheap evidence of
shared infrastructure — independent of (and a check on) the page-source similarity in `correlate.py`.
Hash = MurmurHash3 x86 32-bit of the base64-encoded bytes, Shodan's convention, reimplemented here
in pure Python so the project adds no new dependency.
"""
from __future__ import annotations

import base64

from .context import ScanContext

_MASK = 0xFFFFFFFF


def mmh3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h = seed
    nblocks = length // 4
    for i in range(nblocks):
        k = int.from_bytes(data[i * 4:i * 4 + 4], "little")
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        k = (k * c2) & _MASK
        h ^= k
        h = ((h << 13) | (h >> 19)) & _MASK
        h = (h * 5 + 0xE6546B64) & _MASK
    tail = data[nblocks * 4:]
    k = 0
    for i, b in enumerate(reversed(tail)):
        k = (k << 8) | b
    if tail:
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        k = (k * c2) & _MASK
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h - 0x100000000 if h >= 0x80000000 else h   # signed, matching mmh3/Shodan output


def favicon_hash(data: bytes) -> int:
    b64 = base64.encodebytes(data)
    return mmh3_32(b64)


def fingerprint_favicon(ctx: ScanContext) -> int | None:
    """Fetch /favicon.ico (or a <link rel=icon> the page points at) and hash it. None if absent."""
    res = ctx.fetch("/favicon.ico", 200_000)
    if not (res.status == 200 and res.body and not ctx.is_soft404(res)):
        urls = [u for u in ctx.assets("img") if "icon" in u.lower()]
        res = ctx.fetch(urls[0], 200_000) if urls else None
    if not res or res.status != 200 or not res.body:
        return None
    h = favicon_hash(res.body)
    ctx.target.fingerprint["favicon_mmh3"] = h
    return h
