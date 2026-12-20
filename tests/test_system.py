"""End-to-end: full scan of the lab emulation, evaluation vs ground truth, reports, CLI, NSE parity."""
import json
import pathlib
import re
import shutil
import subprocess
import time

import pytest

from onionleak.cli import main as cli_main
from onionleak.engine import finalise, scan_target
from onionleak.evaluate import evaluate, load
from onionleak.models import parse_target
from onionleak.modules import MODULES
from onionleak.report import build_report, compare, write_html, write_json
from onionleak.session import OnionSession

ROOT = pathlib.Path(__file__).parent.parent
TRUTH = ROOT / "lab/ground_truth.json"


def full_scan(lab, fixed_report=None):
    targets = []
    for name, url in lab.items():
        targets.append(parse_target(url, label=name))
    s = OnionSession(timeout=5, retries=1, backoff=0)
    t0 = time.time()
    for t in targets:
        scan_target(t, s, list(MODULES))
    clusters = finalise(targets)
    return build_report(targets, clusters, list(MODULES), "test", s.proxy, t0, time.time()), targets


def test_success_criteria_all_pass(lab):
    report, _ = full_scan(lab)
    ev = evaluate(report, load(TRUTH))
    assert ev.passed, [c for c in ev.criteria if not c["pass"]]
    assert ev.count("FP") == 0 and ev.count("FN") == 0
    recall = next(c for c in ev.criteria if c["n"] == 2)
    assert recall["result"].startswith("9 of 9")


def test_scores(lab):
    report, targets = full_scan(lab)
    by = {t.label: t for t in targets}
    assert by["svc-hardened"].score == 0 and by["svc-hardened"].band == "Clean"
    assert by["svc-apache-leaky"].score >= 70 and by["svc-nginx-leaky"].score >= 70


def test_correlation_groups_the_copied_site_only(lab):
    report, _ = full_scan(lab)
    assert len(report["clusters"]) == 1
    c = report["clusters"][0]
    assert set(c["members"]) == {"svc-apache-leaky", "svc-nginx-leaky"} and c["similarity"] >= 0.9


def test_findings_carry_fix_cvss_cwe(lab):
    report, _ = full_scan(lab)
    for t in report["targets"]:
        for f in t["findings"]:
            assert f["fix"] and f["cwe"].startswith("CWE-") and 0 <= f["cvss"] <= 10 and f["evidence"]


def test_fix_and_rescan_reduces_score():
    import sys
    sys.path.insert(0, str(ROOT / "lab"))
    import fakelab
    urls1, s1 = fakelab.start(ports={"apache": 0, "nginx": 0, "hardened": 0})
    urls2, s2 = fakelab.start({("apache", "status"), ("apache", "git")}, ports={"apache": 0, "nginx": 0, "hardened": 0})
    try:
        before, _ = full_scan(urls1)
        after, _ = full_scan(urls2)
        cmp = compare(before, after)
        ap = next(s for s in cmp["services"] if s["name"] == "svc-apache-leaky")
        assert ap["after"] < ap["before"]
        titles = " ".join(f["title"] for f in ap["fixed"])
        assert "Exposed .git" in titles and "Public IP" in titles
        assert ap["new"] == []
    finally:
        for s in s1 + s2:
            s.shutdown()


def test_reports_written(lab, tmp_path):
    report, _ = full_scan(lab)
    ev = evaluate(report, load(TRUTH))
    write_json(report, str(tmp_path / "r.json"))
    write_html(report, str(tmp_path / "r.html"), ev, None)
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["summary"]["scanned"] == 3 and data["tool"] == "OnionLeak"
    html = (tmp_path / "r.html").read_text()
    assert "svc-apache-leaky" in html and "203.0.113.10" in html and "PASS" in html
    assert "Demo-Password-Not-Real-1" not in html                      # masked in the report too


def test_html_escapes_hostile_content(tmp_path):
    from onionleak.checks import make
    from onionleak.models import Target
    t = Target(raw="x", host="127.0.0.1", base_url="http://127.0.0.1", state="scanned", score=3, band="Low")
    t.findings = [make("status.page", "<script>alert(1)</script>", "http://127.0.0.1/<img src=x>")]
    rep = build_report([t], [], ["status"], "s", "p", 0, 1)
    write_html(rep, str(tmp_path / "x.html"))
    html = (tmp_path / "x.html").read_text()
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)" in html


def test_cli_scan_and_ci_gate(lab, tmp_path, capsys):
    tf = tmp_path / "t.txt"
    tf.write_text("\n".join(f"{u.split('//')[1]} {n}" for n, u in lab.items()))
    out = str(tmp_path / "rep")
    rc = cli_main(["scan", "-f", str(tf), "-o", out, "--truth", str(TRUTH), "-q", "--fail-on", "high",
                   "--timeout", "5", "--retries", "1"])
    assert rc == 1                                  # leaks found => CI build fails
    assert (tmp_path / "rep.json").exists() and (tmp_path / "rep.html").exists()
    hard = tmp_path / "h.txt"
    hard.write_text(f"{lab['svc-hardened'].split('//')[1]} svc-hardened\n")
    assert cli_main(["scan", "-f", str(hard), "-q", "--fail-on", "low", "--timeout", "5", "--retries", "1"]) == 0


def test_cli_refuses_clearnet(capsys):
    rc = cli_main(["scan", "https://www.example.com", "-q"])
    assert rc == 2 and "out of scope" in capsys.readouterr().err


def test_cli_scope_file_blocks_unlisted(lab, tmp_path, capsys):
    scope = tmp_path / "scope.txt"
    scope.write_text("127.0.0.1:1\n")
    rc = cli_main(["scan", lab["svc-hardened"], "--scope-file", str(scope), "-q"])
    assert rc == 2 and "scope file" in capsys.readouterr().err


def test_cli_reports_tor_down(capsys):
    from conftest import make_v3
    rc = cli_main(["scan", make_v3(), "--proxy", "socks5h://127.0.0.1:9"])
    assert rc == 3 and "Tor is not reachable" in capsys.readouterr().err


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap not installed")
def test_nse_parity_with_python_modules(lab):
    """Both NSE scripts must report the same status/.git findings as the Python modules."""
    report, _ = full_scan(lab)
    py = next(t for t in report["targets"] if t["label"] == "svc-apache-leaky")
    py_pairs = set()
    for f in py["findings"]:
        d = f["detail"]
        if f["check"].startswith("status.") and f["check"] != "status.page":
            py_pairs.add((f["check"], d.get("ip") or d.get("host")))
        if f["check"] == "files.git":
            py_pairs.add(("files.git", "HEAD"))
            py_pairs.update(("git.email", e) for e in d["emails"])
    port = lab["svc-apache-leaky"].rsplit(":", 1)[1]
    out = subprocess.run(["nmap", "-sT", "-sV", "-Pn", "-p", port,
                          "--script", str(ROOT / "nse/onion-status-leak.nse") + "," + str(ROOT / "nse/onion-git-exposure.nse"),
                          "127.0.0.1"], capture_output=True, text=True, timeout=120).stdout
    nse = set()
    for m in re.finditer(r"\[(\w+)\] (status\.\w+|files\.git|git\.email) (\S+)", out):
        check, val = m.group(2), m.group(3)
        nse.add((check, "HEAD" if check == "files.git" else val))
    nse.discard(("status.page", "/server-status"))
    assert nse == py_pairs, (nse ^ py_pairs)
    # the NSE scripts must stay silent on the hardened service
    port = lab["svc-hardened"].rsplit(":", 1)[1]
    quiet = subprocess.run(["nmap", "-sT", "-sV", "-Pn", "-p", port, "--script",
                            str(ROOT / "nse/onion-status-leak.nse") + "," + str(ROOT / "nse/onion-git-exposure.nse"),
                            "127.0.0.1"], capture_output=True, text=True, timeout=120).stdout
    assert "[CRITICAL]" not in quiet and "[HIGH]" not in quiet and "status." not in quiet


def test_cli_clearnet_needs_authoriser(capsys):
    rc = cli_main(["scan", "example.com", "--allow-clearnet", "-q"])
    assert rc == 2 and "--authorised-by" in capsys.readouterr().err


def test_cli_clearnet_runs_and_records_authoriser(lab, tmp_path, monkeypatch):
    """A clearnet-style target scanned under authorisation is labelled and recorded in the report."""
    out = str(tmp_path / "c")
    rc = cli_main(["scan", lab["svc-hardened"], "--allow-clearnet", "--authorised-by", "Dr Test", "-q",
                   "-o", out, "--timeout", "5", "--retries", "1"])
    assert rc == 0
    assert "Dr Test" in json.loads((tmp_path / "c.json").read_text())["scope"]


def test_favicon_hash_strengthens_correlation(lab):
    report, _ = full_scan(lab)
    c = report["clusters"][0]
    assert any("favicon hash" in r for r in c["reasons"])
