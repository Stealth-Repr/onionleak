"""Module tests against the local lab emulation (same web roots and server behaviour as the Docker lab)."""
import http.server
import threading
import time

from conftest import ctx_for
from onionleak.modules import content, files, headers, status, tracking
from onionleak.session import OnionSession


def checks(findings):
    return {f.check for f in findings}


def sev(findings, check):
    return {f.severity for f in findings if f.check == check}


# ------------------------------------------------------------------- apache-leaky
def test_apache_status_ip_and_domain_high_medium(apache):
    f = status.run(apache)
    assert sev(f, "status.public_ip") == {"high"}
    assert any(x.detail.get("ip") == "203.0.113.10" for x in f)
    assert sev(f, "status.domain") == {"medium"}


def test_apache_vhosts_downgraded_not_high(apache):
    f = status.run(apache)
    vh = [x for x in f if x.check == "status.vhost"]
    assert {x.detail["host"] for x in vh} == {"site1.com", "site2.com"}
    assert all(x.severity == "low" and x.confidence == "likely-internal" for x in vh)
    assert not any(x.detail.get("host") in ("site1.com", "site2.com") and x.severity in ("high", "medium") for x in f)


def test_apache_loopback_is_info(apache):
    f = status.run(apache)
    assert sev(f, "status.private_ip") == {"info"}


def test_apache_git_critical_with_email(apache):
    f = [x for x in files.run(apache) if x.check == "files.git"]
    assert len(f) == 1 and f[0].severity == "critical"
    assert "dana.whitfield@northwind-demo.net" in f[0].evidence
    assert "Dana Whitfield" in f[0].evidence


def test_apache_banner_version(apache):
    f = headers.run(apache)
    assert sev(f, "headers.server_version") == {"medium"}
    assert any("2.4.58" in x.evidence for x in f)


def test_apache_exif_gps_high(apache):
    f = [x for x in content.run(apache) if x.check == "content.exif_gps"]
    assert len(f) == 1 and f[0].severity == "high" and "48.8584" in f[0].evidence


# ------------------------------------------------------------------- nginx-leaky
def test_nginx_stub_status_low(nginx):
    f = status.run(nginx)
    assert checks(f) == {"status.page"} and sev(f, "status.page") == {"low"}


def test_nginx_tracking_ids(nginx):
    f = tracking.run(nginx)
    assert {"tracking.ga4", "tracking.adsense"} <= checks(f)
    assert all(x.severity == "high" for x in f if x.check in ("tracking.ga4", "tracking.adsense"))


def test_nginx_env_critical_values_masked(nginx):
    f = [x for x in files.run(nginx) if x.check == "files.env"]
    assert len(f) == 1 and f[0].severity == "critical"
    assert "DB_PASSWORD" in f[0].evidence
    assert "Demo-Password-Not-Real-1" not in f[0].evidence      # secrets are never copied into reports


def test_nginx_bitcoin(nginx):
    f = [x for x in content.run(nginx) if x.check == "content.wallet_btc"]
    assert len(f) == 1 and f[0].severity == "medium"


# ------------------------------------------------------------------- hardened control
def test_hardened_has_nothing_above_info(hardened):
    allf = []
    for m in (status, headers, tracking, files, content):
        allf += m.run(hardened)
    assert [x for x in allf if x.severity != "info"] == []
    assert not hardened.target.incomplete


# ------------------------------------------------------------------- robustness
class _Soft404(http.server.BaseHTTPRequestHandler):
    """Answers 200 + the same page to every path (a classic scanner false-positive trap)."""
    def do_GET(self):
        body = b"<html><body><h1>Welcome</h1><p>Nothing to see.</p></body></html>"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass


def test_soft404_server_produces_no_false_positives(session):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Soft404)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ctx = ctx_for(f"http://127.0.0.1:{srv.server_address[1]}", session)
        allf = []
        for m in (status, files, tracking, content):
            allf += m.run(ctx)
        assert allf == []
    finally:
        srv.shutdown()


class _Slow(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b"<html>ok</html>"
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        else:
            time.sleep(2)                       # simulate a dropped Tor circuit
    def log_message(self, *a): pass


def test_timeout_is_incomplete_never_clean():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from onionleak.engine import scan_target
        from onionleak.models import parse_target
        t = parse_target(f"http://127.0.0.1:{srv.server_address[1]}")
        scan_target(t, OnionSession(timeout=0.3, retries=2, backoff=0), ["files"])
        assert t.state == "scanned" and "/.env" in t.incomplete
    finally:
        srv.shutdown()


def test_dead_target_is_unreachable_not_clean():
    from onionleak.engine import scan_target
    from onionleak.models import parse_target
    t = parse_target("http://127.0.0.1:9")
    scan_target(t, OnionSession(timeout=1, retries=2, backoff=0), ["status"])
    assert t.state == "unreachable" and t.error and t.findings == []


def test_retries_are_attempted():
    s = OnionSession(timeout=1, retries=3, backoff=0)
    r = s.get("http://127.0.0.1:9/")
    assert r.attempts == 3 and not r.ok and r.error


def test_favicon_fingerprint_matches_between_cloned_services(apache, nginx, hardened):
    from onionleak.fingerprint import fingerprint_favicon
    a = fingerprint_favicon(apache)
    n = fingerprint_favicon(nginx)
    h = fingerprint_favicon(hardened)
    assert a is not None and a == n, "apache and nginx share the same deploy-template favicon"
    assert h is not None and h != a, "the hardened control uses a different favicon"
