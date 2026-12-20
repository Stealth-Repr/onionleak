# OnionLeak

**An information-disclosure and attack-surface scanner for Tor v3 onion services.**
CY-443 Penetration Testing, Fall 2026, Air University Islamabad (Option B: own project).

OnionLeak checks whether an onion service leaks what unmasks its real server, its software or its
operator: status pages with IPs, analytics IDs, version banners, exposed `.git`/`.env`, image GPS,
reused wallets. It validates its own findings to cut false positives, scores each service, and
writes a JSON + HTML pentest report with the evidence and the fix.

## The gap it fills
| OnionScan limitation | Evidence | OnionLeak |
|---|---|---|
| Rejects v3 (56-char) addresses | issues [#157](https://github.com/s-rah/onionscan/issues/157), [#177](https://github.com/s-rah/onionscan/issues/177) | v3 native, checksum-validated |
| v2 unreachable since Oct 2021 | Tor Project deprecation notice | v2 detected and skipped with a reason |
| Needs Go 1.6/1.7 and `go get` | README, #178, #183 | `pip install .` |
| Only Apache `/server-status`; no Nginx, `.git`, `.env` | "What OnionScan scans for" | Nginx, `.git`, `.env`, backups, listings |
| Raw hostnames, no validation | Jin et al. 2024 §5.2.3 | private IPs Info, placeholder vhosts Low, the rest "validate manually" |

## Install
```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'           # Python 3.11+
sudo systemctl start tor          # SOCKS5 on 127.0.0.1:9050 (Tor Browser: --proxy socks5h://127.0.0.1:9150)
onionleak check-tor
```

## Usage
```bash
onionleak scan abcd...xyz.onion
onionleak scan -f lab/targets.txt --modules status,files,tracking -o report     # report.json + report.html
onionleak scan -f targets.txt --scope-file authorised.txt --fail-on high         # CI gate: exit 1 on High+
onionleak scan -f targets.txt --truth lab/ground_truth.json -o report            # TP/FP/FN vs ground truth
onionleak scan -f targets.txt --baseline before.json -o after                    # find, fix, re-scan delta
onionleak compare before.json after.json
onionleak scan -f targets.txt --cve                                              # CVE lookup for disclosed versions (NVD, opt-in)
onionleak scan -f targets.txt --history-file history.jsonl                       # append scores, show the trend across runs
proxychains4 -f lab/proxychains-tor.conf nmap -sT -Pn -p 80 \
    --script nse/onion-status-leak.nse,nse/onion-git-exposure.nse <addr>.onion
```
Exit codes: `0` ok, `1` findings at/above `--fail-on`, `2` bad input or out of scope, `3` Tor or target unreachable.

### Scanning a target you were explicitly told to test (e.g. by the instructor)
By design OnionLeak refuses non-onion targets. For an authorised exception:
```bash
onionleak scan example.com --allow-clearnet --authorised-by "Instructor name" -o instructor
onionleak scan example.com --allow-clearnet --authorised-by "Instructor name" --via-tor   # route through Tor
```
The authoriser is printed at scan time and recorded in the report; internal/private addresses stay refused.
Onion-specific checks still apply to what the server returns; Tor-only paths (status pages on `.onion`) work on any HTTP(S) site.

## Modules
| Module | Checks | Severity |
|---|---|---|
| `status` | Apache `/server-status`, `/server-info`; Nginx `/nginx-status`, `/nginx_status`, `/stub_status`; extracts IPs and hostnames | High (public IP), Medium (domain), Low (page, vhost), Info (private IP) |
| `headers` | `Server`, `X-Powered-By`, `X-AspNet-Version`, `Via`, default error-page footers | Medium (version), Low (OS/module hint), Info (product only) |
| `tracking` | GA `UA-`/`G-`, GTM, AdSense, site verification, JivoSite, Freecounterstat, Juicy Ads (Jin et al. §5.1.2) | High |
| `files` | `.git` (config and logs give developer emails), `.env`, backups, `.htpasswd`, phpinfo, `.svn`, `.DS_Store`, robots.txt, directory listings | Critical (`.git`, `.env`), High (backup), Medium (listing) |
| `content` | emails, PGP keys, image EXIF (GPS, device, author), BTC (Base58Check-validated), ETH, XMR | High (GPS, email), Medium (wallet, device) |
| `correlate` | page-source similarity (difflib, threshold 0.9), shared tracking IDs/wallets/emails, and a shared favicon hash (MurmurHash3, the Shodan/Censys fingerprinting convention — pure-Python, no new dependency) | Info |

Score = sum of weights (Critical 40, High 25, Medium 10, Low 3, Info 0), capped at 100. Each finding
also carries a CWE and a CVSS v3.1 base score computed from its vector; a test asserts every vector
lands in the same band as its severity.

## Beyond detection: enrichment, narrative and trend
- **`--cve`** looks up every disclosed software version (`headers.server_version`) against the NVD CVE API. This is OnionLeak's own research query, not a probe of the target — it goes **direct, never through Tor** (there is nothing target-identifying in "nginx 1.24.0"), with a short timeout and NVD's own unauthenticated rate limit respected. A network failure or a no-match result is shown explicitly ("CVE lookup unavailable" / "no CVE matched by keyword search — absence of a match is not proof the version is unaffected"), never silently hidden. Matching is by product + exact version via keyword search, so treat results as a lead for manual triage, not a guaranteed match.
- **Executive summary and per-service narrative**: a short, plain-English paragraph is generated for the report and the CLI from the scan's own data (severities, CWEs, the correlation cluster) — never invented. A confidence percentage (derived from each finding's `confirmed` / `needs-validation` / `likely-internal` tag) is shown next to its CVSS score.
- **`--history-file ledger.jsonl`** appends each scan's per-service score to a plain, append-only JSON-lines file you can read or diff yourself (nothing is written unless you pass this flag). Point two or more scans at the same file and the HTML report grows a small sparkline — the "fix and re-scan" idea generalised to any number of runs, not just two.

## How it avoids wrong answers
- **Soft-404 baseline:** a request for a random path is compared with every probe, so servers that answer 200 to everything produce nothing.
- **Content validation:** `.git/HEAD` must start `ref: refs/`, `.env` must parse as `KEY=value`, archives need the right magic bytes, status pages must match their real signature.
- **Checksums:** v3 onion addresses and Bitcoin addresses are checksum-verified.
- **Secrets are masked** in evidence (`.env` values keep two characters).
- **Failure is never "clean":** a probe that times out after 3 retries is listed as *incomplete*; an unreachable service is *unreachable*, not zero findings.

## Rules of engagement
Scan only services you own or have written permission to test (PECA 2016). OnionLeak refuses clearnet
targets (loopback is allowed for lab development), has **no crawler**, reads only same-address pages
and images, and never probes hostnames or IPs it discovers. `--scope-file` refuses anything not on your
authorisation list. All lab data is invented (RFC 5737 IPs, fake emails, wallet and credentials).

## The lab
Three real v3 onion services: one Tor container, web containers on an internal no-egress network, no published ports.

| Service | Planted leaks | Expected |
|---|---|---|
| `svc-apache-leaky` | mod_status with `203.0.113.10` and a domain; `/.git/` with developer email; `Apache/2.4.x (Ubuntu)`; JPEG with GPS; vhosts `site1.com`/`site2.com` (trap) | 4 true findings, vhosts downgraded |
| `svc-nginx-leaky` | `stub_status`; GA `G-` and AdSense IDs; `/.env`; `nginx/1.27.x` version; reused BTC address; site copied from apache | 5 true findings + 1 correlation |
| `svc-hardened` | nothing | 0 findings above Info |

```bash
cd lab && python build_content.py             # regenerate web roots (already committed)
docker compose up -d --build                  # publishes the 3 services on the Tor network
docker compose logs tor | grep -i bootstrapped
./get-addresses.sh                            # writes targets.txt
./onionscan-baseline.sh $(head -1 targets.txt | cut -d' ' -f1)    # OnionScan fails on v3
cd .. && onionleak scan -f lab/targets.txt --truth lab/ground_truth.json -o report
cd lab && ./fix.sh apache-status && cd .. && onionleak scan -f lab/targets.txt --baseline report.json -o after
```
No Docker or Tor handy? `python lab/fakelab.py` serves the same web roots with Apache/Nginx behaviour on
127.0.0.1:18081-18083 and writes `lab/targets.local.txt`; the test suite uses it.

## Tests
`pytest` (85 tests, offline, about 30 s): regexes, IP/host classification, EXIF, checksums, CVSS, scoring,
every module against the lab, soft-404 and timeout behaviour, correlation, evaluation against ground truth,
HTML escaping, CLI scope and CI gate, and NSE-to-Python parity.

## Known limitations
Default status and file paths only (a moved status page is a false negative) · no JavaScript execution
(runtime-injected IDs are missed) · discovered hostnames and IPs are listed, not probed · HTTP only on the
given port · regex families are fixed (kept in `onionleak/patterns.py` to extend) · a bare `Server: nginx`
is Info rather than Low so the hardened control can meet "0 findings above Info".

## Future work
SSH host-key and TLS certificate reuse · NVD CVE mapping for disclosed versions · favicon hashing · headless-browser mode.

## References
Jin et al. (2024), *Forensic investigation of the dark web on the Tor network*, IJIS 23, 331-346, doi:10.1007/s10207-023-00745-4 ·
OnionScan (github.com/s-rah/onionscan) · Tor Project v2 deprecation · PECA 2016 · NIST SP 800-115 · PTES.
