from __future__ import annotations

from importlib import resources

from jinja2 import Environment, select_autoescape

from ..narrative import confidence_pct

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _gauge(score) -> str:
    """SVG ring for the exposure score."""
    s = score or 0
    r, c = 42, 2 * 3.14159 * 42
    colour = ("#34d399" if s == 0 else "#fbbf24" if s < 10 else "#fb923c" if s < 40
              else "#f87171" if s < 70 else "#e11d48")
    return (f'<svg viewBox="0 0 100 100" class="gauge" role="img" aria-label="exposure score {s}">'
            f'<circle cx="50" cy="50" r="{r}" fill="none" stroke="#2a2f45" stroke-width="9"/>'
            f'<circle cx="50" cy="50" r="{r}" fill="none" stroke="{colour}" stroke-width="9" '
            f'stroke-linecap="round" stroke-dasharray="{c * s / 100:.1f} {c:.1f}" '
            f'transform="rotate(-90 50 50)"/>'
            f'<text x="50" y="52" text-anchor="middle" class="g-num">{s}</text>'
            f'<text x="50" y="68" text-anchor="middle" class="g-sub">/ 100</text></svg>')


def write_html(report: dict, path: str, evaluation=None, comparison: dict | None = None, history=None) -> None:
    env = Environment(autoescape=select_autoescape(default=True))
    env.globals["gauge"] = lambda s: __import__("markupsafe").Markup(_gauge(s))
    def _short(s, n=44):
        s = str(s)
        return s if len(s) <= n else s[:n // 2 - 1] + "…" + s[-n // 2:]
    env.filters["short"] = _short
    env.filters["confidence"] = confidence_pct
    tpl = env.from_string(resources.files("onionleak.report").joinpath("template.html").read_text())
    from ..history import sparkline as _spark
    history_view = {name: {"points": pts, "spark": _spark(pts)} for name, pts in (history or {}).items() if len(pts) > 1}
    html = tpl.render(r=report, sev_order=SEV_ORDER, ev=evaluation, cmp=comparison, history=history_view)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
