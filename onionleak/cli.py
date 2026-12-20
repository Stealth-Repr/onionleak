"""onionleak command line."""
from __future__ import annotations

import argparse
import json
import sys
import time

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .engine import finalise, scan_target, worst
from .models import SEV_RANK, ScopeError, Target, parse_target
from .modules import DESCRIPTIONS, MODULES
from .narrative import executive_summary, target_narrative
from .report import build_report, compare, write_html, write_json
from .session import DEFAULT_PROXY, OnionSession, tor_proxy_up

SEV_STYLE = {"critical": "bold white on red3", "high": "bold red", "medium": "dark_orange",
             "low": "yellow", "info": "cyan"}
BAND_STYLE = {"Clean": "green", "Low": "yellow", "Moderate": "dark_orange", "High": "red",
              "Critical": "bold red"}
ROE = ("Authorised targets only: services you own or have written permission to test "
       "(PECA 2016). OnionLeak does not crawl and does not follow links to other services.")

con = Console(highlight=False, record=True)
err = Console(stderr=True, highlight=False)

BANNER = r"""
  ___        _             _
 / _ \ _ __ (_) ___  _ __ | |    ___  __ _| | __
| | | | '_ \| |/ _ \| '_ \| |   / _ \/ _` | |/ /
| |_| | | | | | (_) | | | | |__|  __/ (_| |   <
 \___/|_| |_|_|\___/|_| |_|_____\___|\__,_|_|\_\
"""


def banner() -> None:
    con.print(Text(BANNER, style="bold magenta"), end="")
    con.print(f"  [dim]information-disclosure scanner for Tor v3 onion services · v{__version__}[/]\n")


def read_targets(args) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = [(a, "") for a in args.targets]
    if args.file:
        with open(args.file) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                if "=" in line and " " not in line:
                    label, addr = line.split("=", 1)
                    out.append((addr, label))
                    continue
                parts = line.split()
                out.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return out


def cmd_scan(args) -> int:
    banner()
    modules = list(MODULES) if args.modules == "all" else [m.strip() for m in args.modules.split(",")]
    bad = [m for m in modules if m not in MODULES]
    if bad:
        err.print(f"[red]unknown module(s): {', '.join(bad)}[/]  (choose from {', '.join(MODULES)})")
        return 2
    if args.allow_clearnet and not (args.authorised_by or "").strip():
        err.print("[red]--allow-clearnet requires --authorised-by \"<name of the person who authorised this test>\"[/]")
        return 2
    if args.authorised_by and not args.allow_clearnet:
        err.print("[yellow]note:[/] --authorised-by is only used together with --allow-clearnet")
    try:
        raw = read_targets(args)
    except FileNotFoundError as e:
        err.print(f"[red]cannot read targets file:[/] {e.filename}. "
                  "Create it with `cd lab && ./get-addresses.sh` (lab must be running), or pass addresses directly.")
        return 2
    if not raw:
        err.print("[red]no targets given[/] (pass addresses or -f targets.txt)")
        return 2

    allowed = None
    if args.scope_file:
        with open(args.scope_file) as f:
            allowed = {l.split("#")[0].strip().lower().removeprefix("http://").rstrip("/")
                       for l in f if l.split("#")[0].strip()}

    targets: list[Target] = []
    for text, label in raw:
        try:
            t = parse_target(text, label, allow_clearnet=args.allow_clearnet)
            if allowed is not None and t.host not in allowed and f"{t.host}:{t.port}" not in allowed:
                raise ScopeError(f"{t.host} is not listed in the scope file {args.scope_file}")
            targets.append(t)
        except ScopeError as e:
            err.print(f"[red]refused[/] {text[:70]}: {e}")
    if not targets:
        return 2

    clear = [t for t in targets if t.kind == "clearnet"]
    if clear:
        con.print(Panel(
            f"Clearnet target(s) scanned under explicit authorisation by [bold]{args.authorised_by}[/]:\n"
            + "\n".join(f"  • {t.base_url}" for t in clear)
            + ("\nTraffic goes through Tor (--via-tor)." if args.via_tor else "\nTraffic goes DIRECT from this machine (add --via-tor to use Tor)."),
            border_style="yellow", title="out-of-lab scope"))
    uses_tor = any(t.kind == "v3" for t in targets) or args.via_tor
    if uses_tor and not args.no_tor_check:
        ok, why = tor_proxy_up(args.proxy)
        if not ok:
            err.print(f"[red]Tor is not reachable:[/] {why}\n"
                      "Start Tor (`sudo systemctl start tor`, or Tor Browser on port 9150 with "
                      "`--proxy socks5h://127.0.0.1:9150`) and retry.")
            return 3
        con.print(f"[green]✓[/] Tor SOCKS proxy at {args.proxy.split('//')[1]}: {why}")
    con.print(f"[dim]scope: {len(targets)} target(s) · modules: {', '.join(modules)} · "
              f"timeout {args.timeout:g}s × {args.retries} tries[/]")
    con.print(f"[dim]{ROE}[/]\n")

    def on_request(r):
        if args.quiet:
            return
        st = "[red]ERR[/]" if r.status is None else (f"[green]{r.status}[/]" if r.status < 400 else f"[dim]{r.status}[/]")
        path = r.url.split("//", 1)[1].split("/", 1)
        path = "/" + (path[1] if len(path) > 1 else "")
        retry = f" [yellow]({r.attempts} tries)[/]" if r.attempts > 1 else ""
        con.print(f"  [dim]{r.via:<6}[/] {st} {r.elapsed:>5.1f}s  {path[:70]}{retry}" +
                  (f"  [red]{r.error}[/]" if r.error else ""))

    session = OnionSession(args.proxy, args.timeout, args.retries, verbose=on_request, force_tor=args.via_tor)
    started = time.time()
    for t in targets:
        con.rule(f"[bold]{t.name}[/]  [dim]{t.base_url}[/]", align="left", style="magenta")
        if t.state == "skipped":
            con.print(f"  [yellow]skipped:[/] {t.error}")
            continue
        scan_target(t, session, modules, progress=lambda kind, msg: (
            con.print(f"[bold cyan]▸ {msg}[/]") if kind == "module" and not args.quiet else None))
        if t.state == "unreachable":
            con.print(f"  [red]unreachable:[/] {t.error} [dim](not a clean result: nothing was tested)[/]")
    clusters = finalise(targets, do_correlate="correlate" not in args.skip)
    if args.cve:
        from .cve import CVELookup, enrich
        lookup = CVELookup()
        n = sum(enrich(t.findings, lookup) for t in targets if t.state == "scanned")
        if n:
            con.print(f"[dim]looked up {n} disclosed version(s) against the NVD (direct connection, "
                      "not through Tor; this is OnionLeak's own research query, not a probe of the "
                      "target)[/]")
    finished = time.time()

    for t in targets:
        if t.state == "scanned":
            print_target(t, clusters)
    con.rule("[bold]executive summary[/]", align="left", style="magenta")
    con.print(executive_summary(targets, clusters))
    if clusters:
        con.rule("[bold]operator correlation[/]", align="left", style="magenta")
        for c in clusters:
            con.print(Panel("\n".join(["[bold]" + " ⟷ ".join(c.members) + "[/]", *c.reasons]),
                            border_style="yellow", title="likely the same operator"))
    print_summary(targets)

    report = build_report(targets, clusters, modules,
                          scope=("Targets were supplied by the operator and are owned or authorised for testing."
                         + (f" Clearnet scanning enabled under explicit authorisation by {args.authorised_by}." if args.allow_clearnet else "")),
                          proxy=args.proxy, started=started, finished=finished)
    evaluation = None
    if args.truth:
        from .evaluate import evaluate, load
        evaluation = evaluate(report, load(args.truth))
        report["evaluation"] = {"passed": evaluation.passed, "criteria": evaluation.criteria,
                                "rows": [r.__dict__ for r in evaluation.rows]}
        print_evaluation(evaluation)
    comparison = None
    if args.baseline:
        with open(args.baseline) as f:
            comparison = compare(json.load(f), report)
        print_comparison(comparison)
    history = None
    if args.history_file:
        from .history import append as history_append, read as history_read
        history_append(args.history_file, report)
        history = history_read(args.history_file)
        from .history import sparkline
        for t in targets:
            if t.state == "scanned" and t.name in history:
                pts = history[t.name]
                con.print(f"  [dim]history ({len(pts)} run(s)):[/] {sparkline(pts)}  "
                          f"{' -> '.join(str(p.score) for p in pts[-5:])}")
    if args.output:
        write_json(report, args.output + ".json")
        write_html(report, args.output + ".html", evaluation, comparison, history)
        con.print(f"\n[green]✓[/] wrote [bold]{args.output}.json[/] and [bold]{args.output}.html[/]")

    if args.save_terminal:
        from rich.terminal_theme import MONOKAI
        con.save_html(args.save_terminal, theme=MONOKAI)
    if args.fail_on and SEV_RANK[worst(targets)] >= SEV_RANK[args.fail_on] and \
            any(f.severity != "info" for t in targets for f in t.findings):
        con.print(f"[red]exit 1: findings at or above '{args.fail_on}' (CI gate)[/]")
        return 1
    if all(t.state != "scanned" for t in targets):
        return 3
    return 0


def print_target(t: Target, clusters=()) -> None:
    con.print()
    head = Text.assemble((f"{t.name}  ", "bold"), (f"exposure {t.score}/100  ", BAND_STYLE.get(t.band, "")),
                         (f"[{t.band}]", BAND_STYLE.get(t.band, "")))
    narrative = target_narrative(t, clusters)
    con.print(f"[italic dim]{narrative}[/]" if t.score == 0 else f"[italic]{narrative}[/]")
    tab = Table(title=head, box=box.ROUNDED, title_justify="left", expand=True, show_lines=False)
    tab.add_column("Sev", no_wrap=True)
    tab.add_column("Finding")
    tab.add_column("Evidence", overflow="fold")
    shown = [f for f in t.findings]
    if not shown:
        tab.add_row("[green]OK[/]", "No findings", "")
    for f in shown:
        ev = f.evidence.splitlines()
        tag = "" if f.confidence == "confirmed" else f" [yellow]({f.confidence.replace('-', ' ')})[/]"
        cve_tag = ""
        if f.detail.get("cves"):
            top = f.detail["cves"][0]
            more = f" +{len(f.detail['cves']) - 1} more" if len(f.detail["cves"]) > 1 else ""
            cve_tag = f" [bold red]{top['id']}[/] [dim](CVSS {top['score']}){more}[/]"
        elif f.detail.get("cve_error"):
            short_err = "no CVE match" if "no CVE matched" in f.detail["cve_error"] else "CVE lookup unavailable"
            cve_tag = f" [dim]({short_err})[/]"
        tab.add_row(Text(f.severity.upper(), style=SEV_STYLE[f.severity]), f"{f.title}{tag}{cve_tag}",
                    (ev[0][:90] + (f" [dim](+{len(ev) - 1} lines)[/]" if len(ev) > 1 else "")))
    con.print(tab)
    if t.incomplete:
        con.print(f"[yellow]⚠ incomplete: these probes timed out, so they are not proven clean: "
                  f"{', '.join(t.incomplete[:6])}[/]")


def print_summary(targets: list[Target]) -> None:
    con.rule("[bold]summary[/]", align="left", style="magenta")
    tab = Table(box=box.SIMPLE_HEAD)
    for c in ("Service", "State", "Score", "Crit", "High", "Med", "Low"):
        tab.add_column(c, justify="right" if c not in ("Service", "State") else "left")
    for t in targets:
        n = lambda s: str(sum(f.severity == s for f in t.findings))
        bar = "" if t.score is None else f"{t.score:>3} {'█' * -(-t.score // 10):<10}"
        tab.add_row(t.name, t.state, Text(bar, style=BAND_STYLE.get(t.band, "")) if bar else "—",
                    n("critical"), n("high"), n("medium"), n("low"))
    con.print(tab)


def print_evaluation(ev) -> None:
    con.rule("[bold]evaluation vs ground truth[/]", align="left", style="magenta")
    tab = Table(box=box.SIMPLE_HEAD)
    for c in ("#", "Criterion", "Target", "Result", ""):
        tab.add_column(c)
    for c in ev.criteria:
        tab.add_row(str(c["n"]), c["name"], c["target"], c["result"],
                    "[green]PASS[/]" if c["pass"] else "[red]FAIL[/]")
    con.print(tab)
    con.print(f"TP {ev.count('TP')}  TN {ev.count('TN')}  FP {ev.count('FP')}  FN {ev.count('FN')}")
    for r in ev.rows:
        if r.result in ("FP", "FN"):
            con.print(f"  [red]{r.result}[/] {r.service}: {r.item} {r.detail}")


def print_comparison(cmp: dict) -> None:
    con.rule("[bold]fix & re-scan[/]", align="left", style="magenta")
    for s in cmp["services"]:
        arrow = "[green]↓[/]" if (s["after"] or 0) < (s["before"] or 0) else "→"
        con.print(f"[bold]{s['name']}[/]  {s['before']} {arrow} [bold]{s['after']}[/]")
        for f in s["fixed"]:
            con.print(f"   [green]✓ resolved[/] [{f['severity']}] {f['title']}")
        for f in s["new"]:
            con.print(f"   [red]+ new[/] [{f['severity']}] {f['title']}")


def cmd_compare(args) -> int:
    with open(args.before) as f1, open(args.after) as f2:
        b, a = json.load(f1), json.load(f2)
    cmp = compare(b, a)
    print_comparison(cmp)
    return 0


def cmd_evaluate(args) -> int:
    from .evaluate import evaluate, load
    ev = evaluate(load(args.report), load(args.truth))
    print_evaluation(ev)
    return 0 if ev.passed else 1


def cmd_check(args) -> int:
    ok, why = tor_proxy_up(args.proxy)
    con.print(("[green]✓[/] " if ok else "[red]✗[/] ") + f"{args.proxy}: {why}")
    return 0 if ok else 3


def cmd_modules(args) -> int:
    tab = Table(box=box.SIMPLE_HEAD)
    tab.add_column("Module", style="bold")
    tab.add_column("What it checks")
    for k, v in DESCRIPTIONS.items():
        tab.add_row(k, v)
    con.print(tab)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="onionleak", description=__doc__)
    p.add_argument("--version", action="version", version=f"onionleak {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan one or more onion services")
    s.add_argument("targets", nargs="*", help="v3 .onion addresses (or URLs)")
    s.add_argument("-f", "--file", help="file with one address per line (optional label after it)")
    s.add_argument("--modules", default="all", help="comma list (status,headers,tracking,files,content)")
    s.add_argument("--skip", default="", help="set to 'correlate' to disable cross-service correlation")
    s.add_argument("-o", "--output", help="write <OUTPUT>.json and <OUTPUT>.html")
    s.add_argument("--proxy", default=DEFAULT_PROXY, help=f"Tor SOCKS5 proxy (default {DEFAULT_PROXY})")
    s.add_argument("--timeout", type=float, default=30)
    s.add_argument("--retries", type=int, default=3)
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   help="exit 1 if any finding is at/above this severity (CI gate)")
    s.add_argument("--allow-clearnet", action="store_true",
                   help="allow a non-onion domain (only with --authorised-by; for targets you were explicitly told to test)")
    s.add_argument("--authorised-by", help="who authorised the test (recorded in the report)")
    s.add_argument("--via-tor", action="store_true", help="send clearnet traffic through Tor too")
    s.add_argument("--scope-file", help="only scan addresses listed in this authorisation file")
    s.add_argument("--cve", action="store_true",
                   help="look up disclosed software versions against the NVD (direct, non-Tor, opt-in)")
    s.add_argument("--truth", help="ground-truth JSON: evaluate the scan (TP/FP/FN)")
    s.add_argument("--baseline", help="earlier report.json: show what was fixed since")
    s.add_argument("--history-file", help="append this scan's scores to a JSONL ledger and show the trend in the report")
    s.add_argument("--no-tor-check", action="store_true", help="skip the SOCKS pre-flight check")
    s.add_argument("--save-terminal", help="save the coloured terminal output as HTML (for screenshots)")
    s.add_argument("-q", "--quiet", action="store_true", help="hide the per-request log")
    s.set_defaults(fn=cmd_scan)

    c = sub.add_parser("compare", help="compare two reports (find, fix, re-test)")
    c.add_argument("before"); c.add_argument("after"); c.set_defaults(fn=cmd_compare)
    e = sub.add_parser("evaluate", help="score a report.json against ground truth")
    e.add_argument("report"); e.add_argument("--truth", required=True); e.set_defaults(fn=cmd_evaluate)
    k = sub.add_parser("check-tor", help="verify the Tor SOCKS proxy is running")
    k.add_argument("--proxy", default=DEFAULT_PROXY); k.set_defaults(fn=cmd_check)
    m = sub.add_parser("modules", help="list scan modules"); m.set_defaults(fn=cmd_modules)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except KeyboardInterrupt:
        err.print("\n[yellow]interrupted[/]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
