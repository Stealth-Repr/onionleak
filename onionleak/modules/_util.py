from __future__ import annotations

import re


def line_of(text: str, needle: str, width: int = 200) -> str:
    """The source line that contains `needle`, trimmed. Used as finding evidence."""
    i = text.find(needle)
    if i < 0:
        return needle
    start = text.rfind("\n", 0, i) + 1
    end = text.find("\n", i)
    line = text[start: end if end != -1 else len(text)].strip()
    if len(line) > width:
        k = line.find(needle)
        a = max(0, k - width // 2)
        line = ("…" if a else "") + line[a: a + width] + "…"
    return re.sub(r"\s+", " ", line)


def mask(value: str, keep: int = 2) -> str:
    return value if len(value) <= keep else value[:keep] + "*" * min(8, len(value) - keep)
