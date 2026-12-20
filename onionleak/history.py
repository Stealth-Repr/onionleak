"""Score history across scans: opt-in, append-only, plain JSONL (one line per run, per service).

This is what makes "fix and re-scan" into a real trend instead of a one-off comparison: run the
same `--history-file` across every scan of a service and the HTML report grows a small sparkline.
Nothing is written unless `--history-file` is given explicitly — no background state, nothing to
silently accumulate, and the file is a plain-text, append-only ledger you can read or diff yourself.
"""
from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass


@dataclass
class HistoryPoint:
    ts: str
    score: int
    band: str


def append(path: str, report: dict) -> None:
    p = pathlib.Path(path)
    with p.open("a") as f:
        for t in report["targets"]:
            if t["state"] != "scanned":
                continue
            f.write(json.dumps({"ts": report["generated"], "host": t["address"], "label": t["label"],
                                "score": t["score"], "band": t["band"]}) + "\n")


def read(path: str) -> dict[str, list[HistoryPoint]]:
    """-> {service label or host: [HistoryPoint, ...]} in file order (oldest first)."""
    p = pathlib.Path(path)
    out: dict[str, list[HistoryPoint]] = {}
    if not p.exists():
        return out
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        key = row.get("label") or row["host"]
        out.setdefault(key, []).append(HistoryPoint(row["ts"], row["score"], row["band"]))
    return out


_BLOCKS = "▁▂▃▄▅▆▇█"


def sparkline(points: list[HistoryPoint]) -> str:
    """A text sparkline of a service's score history, 0-100 mapped to 8 levels."""
    if not points:
        return ""
    return "".join(_BLOCKS[min(7, p.score * 8 // 101)] for p in points)
