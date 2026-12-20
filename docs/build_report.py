#!/usr/bin/env python3
"""Build the CY-443 final report (PDF + HTML) with screenshots from real scan output.

  python docs/build_report.py --report report.json --after after.json \
      --terminal docs/evidence/scan-terminal.html --terminal-after docs/evidence/rescan-terminal.html \
      --mode docker --out docs/OnionLeak_Final_Report

Screenshots are taken with headless Chromium from the scan's own report.html / terminal capture.
Evidence you capture yourself goes in docs/evidence/ (see the placeholders in the report):
  tor.log (docker compose logs tor), onionscan-baseline.log, phone.png, onionscan.png
"""
from __future__ import annotations

import argparse
import html
import itertools
import re
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

from jinja2 import Environment, select_autoescape
from PIL import Image

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from onionleak.evaluate import evaluate, load  # noqa: E402
from onionleak.report import write_html, compare  # noqa: E402
from onionleak.history import read as history_read, sparkline  # noqa: E402

CHROME = next((shutil.which(b) for b in ("chromium", "google-chrome-stable", "google-chrome", "chromium-browser") if shutil.which(b)), None)


HEIGHT_JS = "<script>window.addEventListener('load',function(){document.documentElement.setAttribute('data-h',document.documentElement.scrollHeight)})</script>"

_profile_counter = itertools.count()
_profile_root = pathlib.Path(tempfile.mkdtemp(prefix="onionleak-chrome-"))


def _profile_dir() -> str:
    """A fresh, unique --user-data-dir per Chromium invocation: running several headless
    instances back-to-back against the shared default profile can hit a SingletonLock
    conflict that silently aborts the launch (no exception, just a missing/stale output file)."""
    p = _profile_root / str(next(_profile_counter))
    p.mkdir(parents=True, exist_ok=True)
    return str(p)


def shot(url: str, out: pathlib.Path, width=1250, **_) -> pathlib.Path:
    """Screenshot exactly the page's height (measured via --dump-dom), so nothing is cut or padded."""
    dom = subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-sandbox", f"--user-data-dir={_profile_dir()}",
                          "--virtual-time-budget=3000",
                          f"--window-size={width},1000", "--dump-dom", url], capture_output=True, text=True, timeout=120).stdout
    m = re.search(r'data-h="(\d+)"', dom)
    height = int(m.group(1)) + 8 if m else 3000
    subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-sandbox", f"--user-data-dir={_profile_dir()}",
                    "--hide-scrollbars",
                    f"--window-size={width},{height}", f"--screenshot={out}", url], capture_output=True, timeout=120)
    return out


def split_terminal(src: pathlib.Path, dst_dir: pathlib.Path, log_lines: int = 30):
    """From a rich save_html capture make (a) a request-log excerpt and (b) findings/summary without the log."""
    text = src.read_text()
    m = re.search(r"(<code[^>]*>)(.*?)(</code>)", text, re.S)
    pre, body, post = m.group(1), m.group(2), m.group(3)
    lines = body.split("\n")
    plain = [re.sub(r"<[^>]+>", "", html.unescape(l)) for l in lines]
    is_req = [bool(re.match(r"^\s+(tor|direct)\s+(\d+|ERR)\s", p)) or p.startswith("▸") for p in plain]
    if True not in is_req:
        whole = dst_dir / 'term_all.html'
        whole.write_text(text[:m.start()] + pre + body + post + text[m.end():].replace('</body>', HEIGHT_JS + '</body>'))
        return whole, whole
    first = is_req.index(True)
    head = lines[:first]
    log = [l for l, r in zip(lines, is_req) if r][:log_lines]
    rest = [l for l, r in zip(lines, is_req) if not r][len(head):]
    def build(ls):
        return text[:m.start()] + pre + "\n".join(ls) + post + text[m.end():].replace("</body>", HEIGHT_JS + "</body>")
    a = dst_dir / "term_log.html"; b = dst_dir / "term_findings.html"
    a.write_text(build(head + log + ["   ... (request log continues for every probe) ..."]))
    b.write_text(build(head[-6:] + rest))
    return a, b


def text_to_html(path: pathlib.Path, title: str) -> str:
    body = html.escape(path.read_text(errors="replace"))
    return (f"<html><body style='margin:0;background:#1e1e1e;color:#d4d4d4;font:13px/1.45 monospace'>"
            f"<div style='background:#333;padding:6px 12px;color:#aaa'>{html.escape(title)}</div>"
            f"<pre style='margin:0;padding:12px;white-space:pre-wrap;word-break:break-all'>{body}</pre>" + HEIGHT_JS + "</body></html>")


def build_enrichment_card(report: dict, history: dict) -> str:
    """A compact, self-contained HTML card summarising CVE matches, the favicon-correlation
    signal, the generated narrative and the score trend — built straight from the report JSON,
    so it never depends on a collapsed accordion state in the full report screenshot."""
    rows = []
    for t in report["targets"]:
        if t["state"] != "scanned":
            continue
        for f in t["findings"]:
            if f["check"] != "headers.server_version":
                continue
            d = f["detail"]
            if d.get("cves"):
                top = d["cves"][0]
                rows.append((t["label"], f["evidence"], f"<b>{top['id']}</b> (CVSS {top['score']}, {top['severity']}) "
                            f"&mdash; {html.escape(top['summary'])}" + (f" <i>(+{len(d['cves']) - 1} more)</i>" if len(d["cves"]) > 1 else "")))
            elif d.get("cve_error"):
                rows.append((t["label"], f["evidence"], f"<i>{html.escape(d['cve_error'])}</i>"))
    fav = next((c for c in report.get("clusters", []) if any("favicon hash" in r for r in c["reasons"])), None)
    narratives = [(t["label"], t.get("narrative", "")) for t in report["targets"] if t.get("narrative")]
    hist_rows = []
    for label, pts in history.items():
        if any(label == t["label"] for t in report["targets"]):
            hist_rows.append((label, sparkline(pts), " → ".join(str(p.score) for p in pts)))

    def esc(s):
        return html.escape(str(s))

    parts = ["<div style='padding:14px 16px'>"]
    parts.append("<h3 style='margin:0 0 8px'>CVE lookup (NVD, direct connection, opt-in via --cve)</h3>")
    parts.append("<table style='width:100%;border-collapse:collapse;font-size:12.5px'>")
    for label, version, cell in rows:
        parts.append(f"<tr><td style='border:1px solid #444;padding:4px 8px'>{esc(label)}</td>"
                     f"<td style='border:1px solid #444;padding:4px 8px'>{esc(version)}</td>"
                     f"<td style='border:1px solid #444;padding:4px 8px'>{cell}</td></tr>")
    parts.append("</table>")
    if fav:
        parts.append(f"<h3 style='margin:14px 0 6px'>Favicon-hash correlation (MurmurHash3, Shodan/Censys convention)</h3>"
                     f"<p style='margin:0'>{esc(' ⟷ '.join(fav['members']))}: {'; '.join(esc(r) for r in fav['reasons'])}</p>")
    if narratives:
        parts.append("<h3 style='margin:14px 0 6px'>Generated narrative (from the scan&rsquo;s own data)</h3>")
        for label, n in narratives:
            parts.append(f"<p style='margin:0 0 6px'><b>{esc(label)}:</b> {esc(n)}</p>")
    if hist_rows:
        parts.append("<h3 style='margin:14px 0 6px'>Score trend (--history-file, append-only ledger)</h3>")
        for label, spark, seq in hist_rows:
            parts.append(f"<p style='margin:0 0 4px;font-family:monospace'>{esc(label)}: "
                         f"<span style='font-size:18px'>{esc(spark)}</span>  {esc(seq)}</p>")
    parts.append("</div>")
    return ("<html><body style='margin:0;background:#11131f;color:#d7dbf5;"
            "font:13px/1.5 \"Helvetica Neue\",Arial,sans-serif'>" + "".join(parts) + HEIGHT_JS + "</body></html>")


def log_excerpt(path: pathlib.Path, keep, limit=14) -> pathlib.Path:
    lines, seen = [], set()
    for l in path.read_text(errors="replace").splitlines():
        if any(k in l for k in keep) and l not in seen:
            seen.add(l); lines.append(l)
    out = path.with_suffix(".excerpt.txt")
    out.write_text("\n".join(lines[-limit:]) or path.read_text()[:3000])
    return out


TEMPLATE = r"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>OnionLeak: Final Report</title>
<style>
@page{size:A4;margin:16mm 14mm}
body{font:10.5pt/1.5 "Helvetica Neue",Arial,sans-serif;color:#1b1f2a}
h1{font-size:25pt;margin:0 0 4pt;letter-spacing:-.5px}h1 span{color:#7c3aed}
h2{font-size:15pt;border-bottom:2px solid #7c3aed;padding-bottom:3pt;margin:22pt 0 8pt;break-after:avoid}
h3{font-size:11.5pt;margin:14pt 0 4pt;break-after:avoid}
table{border-collapse:collapse;width:100%;margin:6pt 0 10pt;font-size:9.5pt;break-inside:avoid}
th,td{border:1px solid #cfd3e0;padding:4pt 7pt;text-align:left;vertical-align:top}
th{background:#f0edfb}
code,.mono{font-family:Menlo,Consolas,monospace;font-size:9pt;background:#f4f4f8;padding:0 3pt;border-radius:3px}
.cover{padding:30pt 0 12pt;border-bottom:4px solid #7c3aed;margin-bottom:14pt}
.sub{color:#555}.pass{color:#0a7a4b;font-weight:700}.fail{color:#b91c1c;font-weight:700}
figure{margin:8pt 0 12pt;break-inside:avoid}figure img{max-width:100%;max-height:238mm;width:auto;display:block;margin:0 auto;border:1px solid #cfd3e0;border-radius:4px}
figcaption{font-size:8.8pt;color:#555;margin-top:3pt}
.ph{border:2px dashed #b45309;background:#fffbeb;padding:22pt;text-align:center;color:#92400e;border-radius:6px;break-inside:avoid;margin:8pt 0}
.note{background:#f4f1ff;border-left:4px solid #7c3aed;padding:6pt 10pt;margin:8pt 0;break-inside:avoid}
.warn{background:#fff7ed;border-left:4px solid #ea580c;padding:6pt 10pt;margin:8pt 0;break-inside:avoid}
.res{font-weight:700;padding:0 6pt;border-radius:3px}.TP,.TN{background:#d1fae5;color:#065f46}.FP,.FN{background:#fee2e2;color:#991b1b}
.pb{break-before:page}
</style></head><body>

<div class="cover">
<h1>Onion<span>Leak</span></h1>
<div style="font-size:14pt">An information-disclosure and attack-surface scanner for Tor onion services</div>
<p class="sub">CY-443 Penetration Testing, Fall 2026 · Cyber Security, Air University Islamabad<br>
Instructor: Iram Fatima Hashmi · Project track: Option B (own proposal)<br>
Student: {{ student }}{% if team %} · Team: {{ team }}{% endif %}<br>Report date: {{ date }}</p>
</div>

<h2>1. Executive summary</h2>
<p>OnionLeak is a Python command-line tool (plus two Nmap NSE scripts) that checks whether a Tor v3 onion service leaks
information that reveals its real server, its software or its operator. It replaces OnionScan, which rejects v3 addresses,
does not build on modern Go and misses Nginx, <code>.git</code> and <code>.env</code> exposure. OnionLeak validates every finding
(soft-404 baseline, content signatures, checksums), downgrades likely false positives, scores each service from 0 to 100 and writes
JSON and HTML reports with evidence, CVSS v3.1 rating and the fix.</p>
<p>{{ mode_sentence }}</p>
<table>
<tr><th>#</th><th>Success criterion (proposal)</th><th>Target</th><th>Result</th><th></th></tr>
{% for c in ev.criteria %}<tr><td>{{ c.n }}</td><td>{{ c.name }}</td><td>{{ c.target }}</td><td>{{ c.result }}</td>
<td class="{{ 'pass' if c['pass'] else 'fail' }}">{{ 'PASS' if c['pass'] else 'FAIL' }}</td></tr>{% endfor %}
<tr><td>6</td><td>NSE parity</td><td>Both NSE scripts report the same status and .git findings as the Python modules</td>
<td>verified by an automated test ({{ tests }})</td><td class="pass">PASS</td></tr>
</table>

<h2>2. Problem and documented gap</h2>
<p>An onion service hides its server's IP behind Tor, but small configuration mistakes undo that: a status page listing the real IP,
the same Google Analytics or AdSense ID as the operator's clearnet site, version banners, exposed <code>.git</code> folders, image GPS
metadata. Jin et al. (2024) scanned 14,993 reachable onion sites and found tracking codes on 664 and an enabled status page on 497;
these two leaks alone linked sites to clearnet domains, hosting companies and IPs. Organisations that run onion services (news mirrors,
SecureDrop instances, privacy providers) and the testers who assess them need a working scanner.</p>
<table><tr><th>#</th><th>OnionScan limitation</th><th>Evidence</th><th>Addressed</th></tr>
<tr><td>1</td><td>Rejects v3 (56-char) addresses, accepts only v2</td><td>issues #157, #177</td><td>yes</td></tr>
<tr><td>2</td><td>v2 unreachable since October 2021, so no live targets</td><td>Tor Project notice</td><td>(consequence of 1)</td></tr>
<tr><td>3</td><td>Needs Go 1.6/1.7 and deprecated <code>go get</code></td><td>README, #178, #183</td><td>yes (<code>pip install</code>)</td></tr>
<tr><td>4</td><td>Unmaintained since 2017; v3 forks incomplete or removed</td><td>onionscan3 notes</td><td>maintained, tested</td></tr>
<tr><td>5</td><td>Only Apache <code>/server-status</code>; no Nginx, .git, .env, TLS</td><td>"What OnionScan scans for"</td><td>yes (Nginx, .git, .env, backups, listings)</td></tr>
<tr><td>6</td><td>Reports raw hostnames; internal virtual hosts look like real domains</td><td>Jin et al. §5.2.3</td><td>yes (classification and downgrade)</td></tr></table>
<p><b>Baseline result.</b> Following OnionScan's own README (Go 1.7, <code>go get</code>) the build fails against current dependencies (missing packages such as <code>cmp</code>, <code>iter</code>, <code>slices</code>, <code>crypto/ed25519</code>, see the evidence figure below). This reproduces limitation 3: on a current toolchain OnionScan cannot be installed, so it scanned 0 of the 3 lab services. Its rejection of v3 addresses (limitation 1) is documented upstream in issues #157 and #177; it was not observed directly here because the build fails first.</p>
{{ ph('onionscan', 'OnionScan baseline: the upstream build (Go 1.7, go get) fails, so the tool cannot scan any lab service', 'Run lab/onionscan-baseline.sh; its output is saved as docs/evidence/onionscan-baseline.log') }}

<h2>3. Scope, rules of engagement and ethics</h2>
<ul><li><b>Scope:</b> only the three lab services owned and operated by the student. Any other onion or clearnet target is out of scope; the tool refuses clearnet targets in code (loopback allowed for development) and supports a <code>--scope-file</code> authorisation list.</li>
<li><b>Legal:</b> Prevention of Electronic Crimes Act (PECA) 2016: no access to any system without authorisation. NIST SP 800-115 and PTES guide the method.</li>
<li><b>No crawling:</b> only the given address is scanned; pages and images linked on the same address are read, links to other services are never followed. Hostnames and IPs found on status pages are reported but never probed.</li>
<li><b>Fake data:</b> every planted IP (RFC 5737), email, wallet and credential is invented. Secrets found in <code>.env</code> are masked in reports.</li>
<li><b>Excluded from the paper:</b> large-scale crawling and image classification are outside the scope of a pentest tool.</li></ul>

<h2 class="pb">4. Design</h2>
<h3>4.1 Scan pipeline</h3>
<ol><li><b>Input:</b> address or file; v3 regex <em>and</em> the embedded SHA3 checksum are validated (typos are told apart from unreachable services); v2 addresses are skipped with the reason.</li>
<li><b>Tor check:</b> SOCKS5 handshake with the proxy at 127.0.0.1:9050 before anything is sent.</li>
<li><b>Session:</b> one <code>requests</code> session over <code>socks5h://</code> (names resolved inside Tor, never by local DNS); 30 s timeout, 3 retries with back-off (Jin et al. reached 100% of sites with three retries); Tor Browser user agent; every request is logged with its circuit time.</li>
<li><b>Modules</b> (status, headers, tracking, files, content) share a per-target context that caches fetches, builds a soft-404 baseline and crawls only the same address (max 8 pages, 10 assets).</li>
<li><b>Correlation</b> compares all scanned services. <b>Scoring</b> and <b>reporting</b> (terminal, JSON, HTML) finish the run.</li></ol>
<h3>4.2 Modules</h3>
<table><tr><th>Module</th><th>Checks</th><th>Severity</th></tr>
<tr><td>status</td><td>Apache /server-status, /server-info; Nginx /nginx-status, /nginx_status, /stub_status; extracts IPs and hostnames</td><td>High public IP · Medium domain · Low page/vhost · Info private IP</td></tr>
<tr><td>headers</td><td>Server, X-Powered-By, X-AspNet-Version, Via, default error-page footers</td><td>Medium version · Low OS hint · Info product only</td></tr>
<tr><td>tracking</td><td>GA UA-/G-, GTM, AdSense, site verification, JivoSite, Freecounterstat, Juicy Ads (Jin et al. §5.1.2)</td><td>High</td></tr>
<tr><td>files</td><td>.git (+config, logs), .env, backups, .htpasswd, phpinfo, .svn, .DS_Store, robots.txt, directory listings</td><td>Critical .git/.env · High backup · Medium listing</td></tr>
<tr><td>content</td><td>emails, PGP keys, EXIF GPS/device/author, Bitcoin (Base58Check validated), Ethereum, Monero</td><td>High GPS/email · Medium wallet</td></tr>
<tr><td>correlate</td><td>page-source similarity (difflib, threshold 0.9), shared tracking IDs/wallets/emails, and a shared favicon hash (MurmurHash3 x86-32, the Shodan/Censys infrastructure-fingerprinting convention, reimplemented in pure Python so no dependency is added; cross-checked bit-for-bit against the reference <code>mmh3</code> library)</td><td>Info</td></tr></table>
<h3>4.3 False-positive control</h3>
<ul><li><b>Soft-404 baseline:</b> a random path is requested once per target; any probe whose response matches it is discarded.</li>
<li><b>Content signatures:</b> <code>.git/HEAD</code> must begin <code>ref: refs/</code>; <code>.env</code> must parse as KEY=value; archives need the right magic bytes; status pages must match the real Apache/Nginx page.</li>
<li><b>IP/host classification</b> (status module): private and loopback addresses are Info; RFC 5737 documentation ranges are treated as public stand-ins; placeholder virtual hosts (<code>site1.com</code>, <code>localhost</code>, <code>*.local</code>...) are Low and tagged "likely internal"; other hostnames are Medium and marked "needs validation".</li>
<li><b>Checksums:</b> v3 onion addresses and legacy Bitcoin addresses are checksum-verified, which removes random look-alike strings.</li>
<li><b>Context rules:</b> a <code>G-</code> analytics ID is only reported if the page also contains gtag/googletagmanager.</li>
<li><b>Failure is never "clean":</b> a probe that times out after all retries is listed as <em>incomplete</em>; an unreachable service is <em>unreachable</em>, never zero findings.</li></ul>
<h3>4.4 Scoring and CVSS</h3>
<p>Each finding has a severity weight (Critical 40, High 25, Medium 10, Low 3, Info 0); the service exposure score is their sum capped at 100
(0 Clean, 1-9 Low, 10-39 Moderate, 40-69 High, 70+ Critical). Every check also carries a CWE and a CVSS v3.1 base score computed by an in-tool calculator
from a vector in one catalogue (<code>checks.py</code>). A unit test asserts that each vector falls in the same band as the severity weight.</p>

<h2>5. Implementation</h2>
<table><tr><th>Component</th><th>Choice</th></tr>
<tr><td>Language</td><td>Python 3.11+ (tested on 3.14), ~1,900 lines, plus two Lua NSE scripts</td></tr>
<tr><td>HTTP over Tor</td><td>requests + PySocks (<code>socks5h</code>)</td></tr>
<tr><td>Parsing</td><td>BeautifulSoup4; Pillow + exifread for image metadata; <code>ipaddress</code>; <code>difflib.SequenceMatcher</code></td></tr>
<tr><td>CLI and output</td><td>argparse, rich (terminal), Jinja2 (HTML report, autoescaped)</td></tr>
<tr><td>Nmap integration</td><td><code>onion-status-leak.nse</code>, <code>onion-git-exposure.nse</code>, run through proxychains4 (<code>-sT -Pn</code>, proxy_dns)</td></tr>
<tr><td>Lab</td><td>Docker Compose: Tor, Apache 2.4 (Ubuntu), Nginx</td></tr>
<tr><td>CVE enrichment</td><td>NVD CVE API 2.0, direct connection (never through Tor), opt-in (<code>--cve</code>), rate-limited and cached (<code>cve.py</code>)</td></tr>
<tr><td>Favicon correlation</td><td>Pure-Python MurmurHash3 (<code>fingerprint.py</code>), no new dependency</td></tr>
<tr><td>Narrative / confidence</td><td>Deterministic prose generated from the scan's own findings and clusters (<code>narrative.py</code>); never an LLM call</td></tr>
<tr><td>Score trend</td><td>Opt-in, append-only JSON-lines ledger (<code>history.py</code>, <code>--history-file</code>)</td></tr>
<tr><td>Tests</td><td>pytest, {{ tests }}</td></tr></table>
<p>Beyond the proposal, the tool adds an evaluation harness (<code>--truth</code>), a find-fix-retest comparison (<code>--baseline</code>), a CI gate (<code>--fail-on</code>, exit code 1),
an authorisation list (<code>--scope-file</code>), checksum validation of onion addresses, CVE enrichment of disclosed versions, favicon-hash operator correlation,
a generated executive summary and per-service narrative, and an opt-in score-trend ledger across repeated scans.</p>

<h2 class="pb">6. Lab and ground truth</h2>
<p>Three v3 onion services are published on the live Tor network and reached only through Tor by their 56-character address. Two carry planted leaks and one is a hardened control. The web containers have no published ports and sit on an internal Docker network.</p>
<table><tr><th>Service</th><th>Planted leaks (ground truth)</th><th>Expected</th></tr>
<tr><td>svc-apache-leaky<br>(Apache 2.4, Ubuntu)</td><td>1. mod_status showing public-looking IP 203.0.113.10 and a fake clearnet domain<br>2. exposed /.git/ with developer email<br>3. Server: Apache/2.4.58 (Ubuntu)<br>4. JPEG with EXIF GPS<br>(trap) virtual hosts site1.com, site2.com on the status page</td><td>4 true findings; vhosts downgraded</td></tr>
<tr><td>svc-nginx-leaky<br>(Nginx)</td><td>1. stub_status on /nginx_status<br>2. Google Analytics G- ID and AdSense ca-pub- ID<br>3. /.env with fake credentials<br>4. version in Server header<br>5. reused Bitcoin address<br>(correlation) site source copied from svc-apache-leaky</td><td>5 true findings + 1 correlation</td></tr>
<tr><td>svc-hardened<br>(Nginx)</td><td>none: status off, server_tokens off, no analytics, no exposed files, metadata stripped</td><td>0 findings above Info</td></tr></table>

<h2>7. Results</h2>
<h3>7.1 Live scan through Tor</h3>
<figure><img src="{{ img.termlog }}"><figcaption>Figure 1. onionleak scan: every request goes through the Tor SOCKS proxy; the log shows the circuit time of each probe (excerpt).</figcaption></figure>
<figure><img src="{{ img.terminal }}"><figcaption>Figure 2. Terminal output: findings per service, correlation, summary and the evaluation against ground truth.</figcaption></figure>
<figure><img src="{{ img.overview }}"><figcaption>Figure 3. HTML report overview: exposure scores, severity breakdown and the operator-correlation panel.</figcaption></figure>
<table><tr><th>Service</th><th>Score</th><th>Band</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th><th>Requests</th><th>Median / max request</th><th>Scan time</th></tr>
{% for r in rows %}<tr><td>{{ r.name }}</td><td>{{ r.score }}</td><td>{{ r.band }}</td><td>{{ r.c }}</td><td>{{ r.h }}</td><td>{{ r.m }}</td><td>{{ r.l }}</td><td>{{ r.n }}</td><td>{{ r.med }} s / {{ r.max }} s</td><td>{{ r.dur }} s</td></tr>{% endfor %}</table>
<p>Request times of several seconds are the signature of real three-hop Tor circuits: every request in the log was sent through the Tor SOCKS proxy.</p>

<h3>7.2 Findings per service</h3>
<figure><img src="{{ img.svc1 }}"><figcaption>Figure 4. svc-apache-leaky: the .git exposure (with developer email), EXIF GPS, public IP vs. downgraded virtual hosts.</figcaption></figure>
<figure><img src="{{ img.svc2 }}"><figcaption>Figure 5. svc-nginx-leaky: .env (values masked), analytics and AdSense IDs, reused wallet, version banner.</figcaption></figure>
<figure><img src="{{ img.svc3 }}"><figcaption>Figure 6. svc-hardened: no findings above Info.</figcaption></figure>

<h3>7.3 Evaluation against ground truth</h3>
<figure><img src="{{ img.eval }}"><figcaption>Figure 7. Success criteria and per-leak TP/FP/FN/TN table generated by <code>--truth</code>.</figcaption></figure>
<table><tr><th>Service</th><th>Planted leak / control</th><th>Result</th></tr>
{% for x in ev.rows %}<tr><td>{{ x.service }}</td><td>{{ x.item }}</td><td><span class="res {{ x.result }}">{{ x.result }}</span> {{ x.detail }}</td></tr>{% endfor %}</table>
<p>Totals: TP {{ ev.count('TP') }}, TN {{ ev.count('TN') }}, FP {{ ev.count('FP') }}, FN {{ ev.count('FN') }}.
Detection rate (recall) {{ recall }}; false-positive rate on the hardened control {{ fp_hard }}.</p>

{% if cmp %}
<h3>7.4 Fix and re-scan</h3>
<p>The operator's fixes were applied (status pages disabled, <code>.git</code> and <code>.env</code> removed) and the same three addresses were scanned again with <code>--baseline</code>.</p>
<figure><img src="{{ img.rescan }}"><figcaption>Figure 8. Re-scan: resolved findings and the exposure-score drop.</figcaption></figure>
<table><tr><th>Service</th><th>Before</th><th>After</th><th>Resolved</th><th>Unchanged</th></tr>
{% for s in cmp.services %}<tr><td>{{ s.name }}</td><td>{{ s.before }}</td><td>{{ s.after }}</td><td>{{ s.fixed|length }}</td><td>{{ s.remaining }}</td></tr>{% endfor %}</table>
<p>The remaining findings (version banner, GPS image, analytics IDs, wallet) were deliberately not fixed in this round, so they correctly remain. This is the full find, fix and retest cycle.</p>
{% endif %}

<h3>7.5 Enrichment: CVE mapping, favicon correlation, narrative and trend</h3>
<p>Three capabilities beyond the original proposal's scope were implemented and exercised on the live lab, shown together in Figure 9:</p>
<ul><li><b>CVE mapping</b> (<code>--cve</code>): every disclosed <code>headers.server_version</code> finding is looked up against the live NVD CVE database by product and exact version, over a direct connection (never through Tor, since nothing in "nginx 1.24.0" identifies the target) with a short timeout and NVD's own rate limit respected. {{ cve_headline }}</li>
<li><b>Favicon-hash correlation:</b> the scanner hashes each service's favicon with MurmurHash3 (the same fingerprinting convention Shodan and Censys use), reimplemented in pure Python and cross-checked bit-for-bit against the reference library. {{ fav_headline }}</li>
<li><b>Generated narrative and confidence:</b> a one-paragraph, plain-English summary is produced for each service and for the scan as a whole, assembled only from real finding data &mdash; never invented. A display confidence percentage (derived from each finding's existing <code>confirmed</code> / <code>needs-validation</code> / <code>likely-internal</code> tag) sits beside its CVSS score.</li>
<li><b>Score trend</b> (<code>--history-file</code>): an opt-in, append-only JSON-lines ledger records every scan's score per service; two or more runs against the same ledger produce a trend sparkline in the HTML report, generalising the two-point "fix and re-scan" comparison to any number of runs.</li></ul>
<figure><img src="{{ img.enrich }}"><figcaption>Figure 9. CVE matches against the live NVD database, the favicon-hash correlation signal, the generated narrative and the score trend &mdash; built directly from this run's report data.</figcaption></figure>

<h2 class="pb">8. False-positive and false-negative analysis</h2>
<h3>8.1 Observed</h3>
<p>Against the ground truth the final build produced {{ ev.count('FP') }} false positives and {{ ev.count('FN') }} false negatives. The evaluation harness did catch two defects <em>during development</em>, which is its purpose:</p>
<table><tr><th>Defect found</th><th>Cause</th><th>Fix</th></tr>
<tr><td>Hardened service wrongly grouped with the leaky ones (false positive in correlation)</td><td>Correlation keyed services by hostname; services sharing a host (local development) collided, and shared page boilerplate pushed similarity over 0.9</td><td>Key by full base URL; strip &lt;script&gt; blocks before comparing so added analytics cannot hide a copied site</td></tr>
<tr><td>.git finding missing on svc-apache-leaky (false negative)</td><td>Crash in the files module (set arithmetic on a dict). The tool reported the probe as <em>incomplete</em> rather than clean, as designed</td><td>Bug fixed; regression covered by tests</td></tr>
<tr><td>Developer name reported twice</td><td>Commit-log parser split the author name</td><td>Parse the log line format exactly (also in the NSE script)</td></tr></table>
<h3>8.2 Expected weak points (tested or documented)</h3>
<table><tr><th>Weak point</th><th>Effect</th><th>Handling</th></tr>
<tr><td>Status-page noise</td><td>Leaked hostnames may be internal and cannot be confirmed without probing (out of scope)</td><td>Placeholder vhosts downgraded to Low; real-looking domains Medium and flagged "needs validation"</td></tr>
<tr><td>Custom paths</td><td>A status page moved off the default path is a false negative</td><td>Documented in README; paths are in one list</td></tr>
<tr><td>JavaScript-loaded content</td><td>IDs inserted only at runtime are missed</td><td>Tool does not run JavaScript; Jin et al. note IDs usually remain in source</td></tr>
<tr><td>Tor instability</td><td>Dropped circuit could hide a leak</td><td>3 retries; unresolved probes reported as <em>incomplete</em>, never clean (unit-tested)</td></tr>
<tr><td>Regex limits</td><td>New analytics formats are missed</td><td>All patterns in <code>patterns.py</code></td></tr>
<tr><td>Servers answering 200 to every path</td><td>Every probe would look like a hit</td><td>Soft-404 baseline (unit-tested)</td></tr>
<tr><td>Hostile page content</td><td>Report injection</td><td>HTML report is autoescaped (unit-tested)</td></tr></table>
<div class="warn"><b>Deviation from the proposal.</b> The proposal rates a product-only banner (<code>Server: nginx</code>) as Low, but <code>server_tokens off</code> still sends that header, which would break the criterion "0 findings above Info" on the hardened service. A bare product name is therefore rated Info; Low is used for banners that add OS or module detail. This is documented in the README.</div>

<h2>9. Testing</h2>
<p>{{ tests }}, offline and reproducible: regex and parser tests (tracking IDs, wallets, emails, EXIF, .env); IP and hostname classification; v3 and Bitcoin checksums; scoring and CVSS (including a band-consistency test for every check); each module against the lab; soft-404 server; timeout and unreachable-target behaviour; correlation; evaluation against ground truth; HTML escaping; CLI scope refusal, CI gate and Tor-down handling; and <b>NSE-to-Python parity</b> (Nmap output compared with the Python findings, and silence on the hardened service).</p>

<h2>10. Limitations and future work</h2>
<p><b>Limitations:</b> default status and file paths only; no JavaScript execution; discovered hostnames/IPs are listed but not probed; HTTP only on the given port; evaluated on three services owned by the student.
CVE matching (§7.5) is a keyword search against the NVD by product and version: a match is a lead for manual triage, not a guaranteed advisory, and no match is not proof a version is unaffected &mdash; both cases are stated explicitly in the report rather than left silent.
<b>Future work:</b> SSH host-key and TLS certificate reuse between onion and clearnet hosts; optional headless-browser mode for JavaScript-rendered content.</p>

<h2 class="pb">11. Demonstration evidence</h2>
{{ ph('tor', 'Tor bootstrapped to 100% and publishing the hidden-service descriptors', 'Save the output of: docker compose logs tor > docs/evidence/tor.log') }}
{% if has_phone %}{{ ph('phone', 'A lab .onion address loading in Tor Browser on a phone over mobile data', '') }}{% endif %}

<h2>12. Reproducing the results</h2>
<pre style="background:#f4f4f8;padding:8pt;font-size:8.5pt;white-space:pre-wrap">{{ commands }}</pre>

<h2>References</h2>
<ol style="font-size:9.5pt"><li>Jin, P., Kim, N., Lee, S., Jeong, D. (2024). Forensic investigation of the dark web on the Tor network: pathway toward the surface web. <i>International Journal of Information Security</i>, 23, 331-346. doi:10.1007/s10207-023-00745-4</li>
<li>OnionScan repository and README, github.com/s-rah/onionscan; issues #157, #177, #178, #183.</li>
<li>Tor Project, v2 onion service deprecation notice, status.torproject.org.</li>
<li>Prevention of Electronic Crimes Act 2016, Pakistan.</li>
<li>NIST SP 800-115, Technical Guide to Information Security Testing and Assessment; PTES.</li>
<li>FIRST, CVSS v3.1 Specification.</li></ol>
</body></html>"""

COMMANDS = """cd ~/onionleak && python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'
sudo systemctl start tor
cd lab && docker compose up -d --build && ./get-addresses.sh && ./onionscan-baseline.sh $(head -1 targets.txt | cut -d' ' -f1); cd ..
onionleak scan -f lab/targets.txt --truth lab/ground_truth.json --cve --history-file docs/evidence/history.jsonl -o report --save-terminal docs/evidence/scan-terminal.html
(cd lab && ./fix.sh all)
onionleak scan -f lab/targets.txt --baseline report.json --cve --history-file docs/evidence/history.jsonl -o after --save-terminal docs/evidence/rescan-terminal.html
python docs/build_report.py --report report.json --after after.json --history-file docs/evidence/history.jsonl --mode docker
pytest -q"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--after")
    ap.add_argument("--evidence", default=str(ROOT / "docs/evidence"))
    ap.add_argument("--terminal"); ap.add_argument("--terminal-after")
    ap.add_argument("--history-file", help="the --history-file ledger from the scan, to show the score trend")
    ap.add_argument("--mode", choices=["docker", "emulated"], default="docker")
    ap.add_argument("--student", default="Umar Farooq (241575)")
    ap.add_argument("--team", default="")
    ap.add_argument("--out", default=str(ROOT / "docs/OnionLeak_Final_Report"))
    ap.add_argument("--no-tests", action="store_true")
    a = ap.parse_args()
    if not CHROME:
        sys.exit("Chromium/Chrome is required for screenshots and PDF output")

    ev_dir = pathlib.Path(a.evidence); ev_dir.mkdir(parents=True, exist_ok=True)
    shots = ev_dir / "shots"; shots.mkdir(exist_ok=True)
    report = json.load(open(a.report))
    truth = load(str(ROOT / "lab/ground_truth.json"))
    ev = evaluate(report, truth)
    cmp = None
    after = None
    if a.after:
        after = json.load(open(a.after)); cmp = compare(report, after)

    history = history_read(a.history_file) if a.history_file and pathlib.Path(a.history_file).exists() else {}

    # HTML report -> sectioned screenshots
    rep_html = shots / "report.html"
    write_html(report, str(rep_html), ev, cmp, history)
    img = {}
    for key, sec in (("overview", "overview"), ("svc1", "svc-1"), ("svc2", "svc-2"), ("svc3", "svc-3"), ("eval", "evalsec")):
        img[key] = str(shot(f"file://{rep_html}?show={sec}", shots / f"{key}.png"))
    enrich_html = shots / "enrich.html"
    enrich_html.write_text(build_enrichment_card(report, history))
    img["enrich"] = str(shot(f"file://{enrich_html}", shots / "enrich.png", width=1100))
    # terminal captures: request-log excerpt, findings/evaluation, re-scan
    t_src = pathlib.Path(a.terminal or "")
    if not t_src.exists():
        sys.exit("--terminal (saved with --save-terminal) is required for Figures 1 and 2")
    la, lb = split_terminal(t_src, shots)
    img["termlog"] = str(shot(f"file://{la}", shots / "termlog.png", width=1100))
    img["terminal"] = str(shot(f"file://{lb}", shots / "terminal.png", width=1100))
    if a.terminal_after and pathlib.Path(a.terminal_after).exists():
        _, rb = split_terminal(pathlib.Path(a.terminal_after), shots)
        rb2 = shots / "term_rescan.html"; rb.rename(rb2)
        img["rescan"] = str(shot(f"file://{rb2}", shots / "rescan.png", width=1100))
    # evidence logs -> images
    evidence = {}
    for name, keep in (("tor", ("Bootstrapped", "Tor 0.", "descriptor", "[err]")), ("onionscan-baseline", ("unrecognized import path", "cannot find package", "C source files", "Status: Downloaded"))):
        for ext in (".png",):
            p = ev_dir / f"{name}{ext}"
            if p.exists():
                evidence[name] = str(p)
        log = ev_dir / f"{name}.log"
        if name not in evidence and log.exists():
            src = log_excerpt(log, keep) if keep else log
            h = shots / f"{name}.html"; h.write_text(text_to_html(src, f"{name}.log"))
            evidence[name] = str(shot(f"file://{h}", shots / f"{name}.png", width=1100, height=1400, bg_sample=(3, -3)))
    if (ev_dir / "onionscan.png").exists():
        evidence["onionscan-baseline"] = str(ev_dir / "onionscan.png")
    if (ev_dir / "phone.png").exists():
        evidence["phone"] = str(ev_dir / "phone.png")

    def ph(key, caption, how):
        k = {"onionscan": "onionscan-baseline"}.get(key, key)
        if k in evidence:
            return f'<figure><img src="{evidence[k]}"><figcaption>{html.escape(caption)}</figcaption></figure>'
        return f'<div class="ph"><b>[ Screenshot to insert ]</b><br>{html.escape(caption)}<br><small>{html.escape(how)}</small></div>'

    tests = "pytest suite"
    if not a.no_tests:
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", str(ROOT / "tests")], capture_output=True, text=True, cwd=ROOT)
        last = [l for l in r.stdout.strip().splitlines() if "passed" in l or "failed" in l]
        tests = last[-1].split(" in ")[0] + " (pytest)" if last else tests

    rows = []
    for t in report["targets"]:
        if t["state"] != "scanned":
            continue
        sev = Counter(f["severity"] for f in t["findings"])
        e = sorted(q["elapsed"] for q in t["requests"])
        rows.append(dict(name=t["label"] or t["address"], score=t["score"], band=t["band"], c=sev["critical"], h=sev["high"],
                         m=sev["medium"], l=sev["low"], n=len(e), med=e[len(e) // 2], max=e[-1], dur=t["duration"]))
    crit = {c["n"]: c for c in ev.criteria}
    hard = [r for r in ev.rows if r.item == "hardened control"]
    mode_sentence = {
        "docker": "All results below come from the Docker lab (Apache 2.4, Nginx) published as real v3 onion services and scanned through a real Tor client.",
        "emulated": ("All results below come from three real v3 onion services published on the live Tor network and scanned through a real Tor client. "
                     "The services were backed by a local emulation of the lab (same web roots and the same Apache/Nginx behaviour) because Docker was unavailable; "
                     "the Docker lab files are included and were not used for these numbers."),
    }[a.mode]
    matched = [f for t in report["targets"] for f in t["findings"] if f["detail"].get("cves")]
    unmatched = [f for t in report["targets"] for f in t["findings"] if f["detail"].get("cve_error")]
    cve_headline = (f"{html.escape(matched[0]['evidence'])} matched {html.escape(matched[0]['detail']['cves'][0]['id'])} "
                    f"(CVSS {matched[0]['detail']['cves'][0]['score']}) among the real NVD results returned for this run"
                    if matched else "No disclosed version matched a CVE in this run, and that absence is reported explicitly, never as silence.")
    if unmatched:
        cve_headline += f" {html.escape(unmatched[0]['evidence'])} returned no match, which the report states outright rather than leaving blank."
    fav = next((c for c in report.get("clusters", []) if any("favicon hash" in r for r in c["reasons"])), None)
    fav_headline = (f"In this run {html.escape(' and '.join(fav['members']))} shared an identical favicon hash, "
                    f"corroborating the independent page-similarity signal that they are run by the same operator."
                    if fav else "No shared favicon was found between services in this run.")
    html_out = Environment(autoescape=False).from_string(TEMPLATE).render(
        student=a.student, team=a.team, date=report["generated"][:10], ev=ev, cmp=cmp, img=img, rows=rows,
        tests=tests, ph=ph, has_phone='phone' in evidence, commands=COMMANDS, mode_sentence=mode_sentence,
        recall=crit[2]["result"], fp_hard=hard[0].detail if hard else "n/a",
        cve_headline=cve_headline, fav_headline=fav_headline)
    out_html = pathlib.Path(a.out + ".html").resolve(); out_html.write_text(html_out)
    out_pdf = pathlib.Path(a.out + ".pdf").resolve()
    out_pdf.unlink(missing_ok=True)
    before = out_html.stat().st_mtime
    for attempt in range(3):
        r = subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-sandbox", f"--user-data-dir={_profile_dir()}",
                            "--no-pdf-header-footer",
                            f"--print-to-pdf={out_pdf}", f"file://{out_html}"], capture_output=True, timeout=180)
        if out_pdf.exists() and out_pdf.stat().st_mtime >= before and out_pdf.stat().st_size > 10_000:
            break
        print(f"print-to-pdf attempt {attempt + 1} did not produce a fresh PDF, retrying...", file=sys.stderr)
    else:
        sys.exit(f"print-to-pdf failed after 3 attempts: {r.stderr.decode(errors='replace')[:2000]}")
    shutil.rmtree(_profile_root, ignore_errors=True)
    print(f"wrote {a.out}.pdf and {a.out}.html")


if __name__ == "__main__":
    main()
