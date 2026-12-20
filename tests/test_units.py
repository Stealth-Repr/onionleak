"""Offline unit tests: regexes, classification, parsers, scoring (no Tor, no network)."""
import pytest

from conftest import make_v3
from onionleak.checks import CATALOG, make
from onionleak.models import ScopeError, is_valid_v3, parse_target
from onionleak.modules.content import find_emails, find_wallets, read_exif, valid_btc_legacy
from onionleak.modules.files import parse_env
from onionleak.modules.headers import classify
from onionleak.modules.status import classify_host, classify_ip, extract, is_status_page
from onionleak.modules.tracking import scan_text
from onionleak.scoring import WEIGHTS, cvss31, cvss_band, exposure_score, risk_band


# ---------------------------------------------------------------- addresses & scope
def test_v3_checksum_roundtrip():
    assert is_valid_v3(make_v3().removesuffix(".onion"))


def test_v3_bad_checksum_rejected():
    good = make_v3().removesuffix(".onion")
    bad = good[:-2] + ("aa" if good[-2:] != "aa" else "bb")
    with pytest.raises(ScopeError, match="checksum|valid"):
        parse_target(bad + ".onion")


def test_v2_is_skipped_with_reason():
    t = parse_target("expyuzz4wqqyqhjn.onion")
    assert t.kind == "v2" and t.state == "skipped" and "2021" in t.error


def test_clearnet_is_out_of_scope():
    for bad in ("example.com", "http://8.8.8.8", "https://google.com/x", "192.168.1.5"):
        with pytest.raises(ScopeError, match="out of scope"):
            parse_target(bad)


def test_loopback_allowed_for_lab_dev():
    assert parse_target("127.0.0.1:18081").kind == "local"


def test_url_forms_normalise():
    a = make_v3()
    assert parse_target(f"http://{a}/path").base_url == f"http://{a}"
    assert parse_target(a.upper()).host == a


# ---------------------------------------------------------------- scoring
def test_weights_match_spec():
    assert WEIGHTS == {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}


def test_score_capped_at_100():
    fs = [make("files.env", "x")] * 5
    assert exposure_score(fs) == 100


def test_score_sum_and_band():
    fs = [make("status.public_ip", "x"), make("status.page", "x")]
    assert exposure_score(fs) == 28
    assert risk_band(28, fs) == "Moderate"
    assert risk_band(0, [make("headers.product", "x")]) == "Clean"


def test_cvss_known_vectors():
    assert cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N") == 5.3
    assert cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


@pytest.mark.parametrize("check", sorted(CATALOG))
def test_catalog_cvss_consistent_with_severity(check):
    """Every check's CVSS vector must land in the same band as its severity weight."""
    c = CATALOG[check]
    assert cvss_band(cvss31(c.vector)) == c.severity


# ---------------------------------------------------------------- status module
def test_ip_classification():
    assert classify_ip("10.1.2.3") == classify_ip("192.168.0.9") == classify_ip("127.0.0.1") == "private"
    assert classify_ip("172.16.5.5") == classify_ip("172.31.255.1") == "private"
    assert classify_ip("172.32.0.1") == "public"
    assert classify_ip("8.8.8.8") == "public"
    assert classify_ip("203.0.113.10") == "public"     # RFC 5737 stand-in counts as public
    assert classify_ip("::1") == "private"
    assert classify_ip("169.254.1.1") == "private"


def test_host_classification():
    for h in ("site1.com", "site2.com", "localhost", "db.local", "app.internal", "www.example.com", "dev3.net"):
        assert classify_host(h) == "vhost", h
    for h in ("portal.northwind-demo.net", "shop.acme.co.uk", "mail.real-company.org"):
        assert classify_host(h) == "real", h


def test_extract_ignores_filenames_and_versions():
    page = "Apache/2.4.58 (Ubuntu) mod_status.c index.html style.css 1.2.3.4 evil.example.net apache.org"
    ips, hosts = extract(page)
    assert ips == ["1.2.3.4"]
    assert hosts == ["evil.example.net"]


def test_extract_rejects_bad_octets():
    assert extract("version 999.1.1.1 and 256.2.3.4")[0] == []


def test_status_signatures_need_real_content():
    assert is_status_page("nginx", "Active connections: 3 \nserver accepts handled requests\n 1 1 1")
    assert not is_status_page("nginx", "<html>Active connections are important</html>")
    assert is_status_page("apache", "<h1>Apache Server Status for x</h1>")
    assert not is_status_page("apache", "<h1>Welcome</h1>")


# ---------------------------------------------------------------- headers
def test_header_classification():
    assert classify("server", "Apache/2.4.58 (Ubuntu)")[0] == "headers.server_version"
    assert classify("server", "Apache (Ubuntu)")[0] == "headers.os_hint"
    assert classify("server", "nginx")[0] == "headers.product"
    assert classify("x-powered-by", "PHP/8.1.2")[0] == "headers.server_version"
    assert classify("via", "1.1 proxy-7.internal")[0] == "headers.via"


# ---------------------------------------------------------------- tracking
def test_tracking_regexes():
    html = ("<script>gtag('config','G-AB12CD34EF');</script> UA-12345678-1 "
            "client=ca-pub-1234567890123456 GTM-ABC123 "
            '<meta name="google-site-verification" content="abcdefghijklmnopqrstuvwxyz012345">')
    got = {(c, i) for c, _, i, _ in scan_text(html)}
    assert ("tracking.ga4", "G-AB12CD34EF") in got
    assert ("tracking.ga_ua", "UA-12345678-1") in got
    assert ("tracking.adsense", "ca-pub-1234567890123456") in got
    assert ("tracking.gtm", "GTM-ABC123") in got
    assert any(c == "tracking.gsv" for c, _ in got)


def test_ga4_needs_context():
    """A product code like G-FORCE12345 must not be reported without gtag context."""
    assert scan_text("Our new model G-FORCE12345 is here") == []


def test_tracking_dedupes():
    assert len(scan_text("UA-1111111-1 and again UA-1111111-1")) == 1


# ---------------------------------------------------------------- content
def test_btc_checksum_validation():
    assert valid_btc_legacy("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
    assert not valid_btc_legacy("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3")     # one char off


def test_wallets_filter_lookalikes():
    text = ("addr 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 junk 1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
            "eth 0x52908400098527886E0F7030069857D2E4169EE7")
    got = find_wallets(text)
    assert ("content.wallet_btc", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2") in got
    assert all(a != "1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" for _, a in got)
    assert any(c == "content.wallet_eth" for c, _ in got)


def test_email_filter_skips_image_names():
    assert find_emails("write to Ann@Example.org or logo@2x.png") == ["ann@example.org"]


def test_exif_gps_parsed(tmp_path):
    import pathlib
    p = pathlib.Path(__file__).parent.parent / "lab/svc-apache-leaky/www/assets/img/warehouse.jpg"
    info = read_exif(p.read_bytes())
    assert info["gps"] == pytest.approx((48.8584, 2.2945), abs=1e-3)
    assert info["make"] == "Canon"


def test_exif_absent_when_stripped():
    import pathlib
    p = pathlib.Path(__file__).parent.parent / "lab/svc-hardened/www/assets/img/cover.jpg"
    info = read_exif(p.read_bytes())
    assert info["gps"] is None and not info["make"]


# ---------------------------------------------------------------- files
def test_env_parser():
    pairs = parse_env("APP=1\n# c\nexport DB_PASSWORD='x y'\nnot a pair\nlower=skip\n")
    assert [k for k, _ in pairs] == ["APP", "DB_PASSWORD"]


# ---------------------------------------------------------------- authorised clearnet
def test_clearnet_domain_allowed_only_with_flag():
    with pytest.raises(ScopeError, match="allow-clearnet"):
        parse_target("example.com")
    t = parse_target("example.com", allow_clearnet=True)
    assert t.kind == "clearnet" and t.base_url == "https://example.com"
    assert parse_target("http://example.com", allow_clearnet=True).base_url == "http://example.com"


def test_clearnet_still_refuses_internal_addresses():
    for bad in ("192.168.1.1", "10.0.0.5", "169.254.169.254", "http://172.16.0.9"):
        with pytest.raises(ScopeError, match="internal"):
            parse_target(bad, allow_clearnet=True)


# ---------------------------------------------------------------- CVE enrichment (offline)
def test_cve_version_parsing():
    from onionleak.cve import CVELookup
    l = CVELookup()
    assert l.parse("Apache/2.4.58 (Ubuntu)") == ("apache", "2.4.58")
    assert l.parse("nginx/1.24.0") == ("nginx", "1.24.0")
    assert l.parse("ASP.NET 4.0.30319") is None          # not in the curated product map
    assert l.parse("garbage, no version here") is None


def test_cve_enrich_attaches_findings_without_network(monkeypatch):
    from onionleak.cve import CVE, CVELookup, enrich
    f = make("headers.server_version", "Apache/2.4.58 (Ubuntu)")
    lookup = CVELookup()
    monkeypatch.setattr(lookup, "lookup", lambda p, v: [CVE("CVE-2023-99999", "high", 7.5, "demo")])
    n = enrich([f], lookup)
    assert n == 1 and f.detail["cves"][0]["id"] == "CVE-2023-99999"


def test_cve_enrich_marks_network_failure_explicitly(monkeypatch):
    from onionleak.cve import CVELookup, enrich
    f = make("headers.server_version", "nginx/1.24.0")
    lookup = CVELookup()
    monkeypatch.setattr(lookup, "lookup", lambda p, v: None)
    enrich([f], lookup)
    assert "cves" not in f.detail and "unavailable" in f.detail["cve_error"]


def test_cve_enrich_no_match_is_explicit_not_silent(monkeypatch):
    from onionleak.cve import CVELookup, enrich
    f = make("headers.server_version", "nginx/1.24.0")
    lookup = CVELookup()
    monkeypatch.setattr(lookup, "lookup", lambda p, v: [])
    enrich([f], lookup)
    assert "cves" not in f.detail and "not proof" in f.detail["cve_error"]


def test_cve_skips_unparseable_findings():
    from onionleak.cve import CVELookup, enrich
    f = make("headers.os_hint", "Apache (Ubuntu)")
    assert enrich([f], CVELookup()) == 0 and "cves" not in f.detail


# ---------------------------------------------------------------- favicon fingerprint
def test_mmh3_matches_known_vectors():
    from onionleak.fingerprint import mmh3_32
    # cross-checked against the reference `mmh3` C-extension library
    assert mmh3_32(b"") == 0
    assert mmh3_32(b"test") == -1167338989
    assert mmh3_32(b"a" * 17) == 2130955277


def test_favicon_hash_is_deterministic():
    from onionleak.fingerprint import favicon_hash
    data = b"\x00\x00\x01\x00" + b"\xAB" * 100
    assert favicon_hash(data) == favicon_hash(data)
    assert favicon_hash(data) != favicon_hash(data + b"\x00")


# ---------------------------------------------------------------- narrative
def test_narrative_clean_target_says_so():
    from onionleak.narrative import target_narrative
    from onionleak.models import Target
    t = Target(raw="x", host="h", base_url="http://h", state="scanned", findings=[])
    assert "no confirmed information disclosure" in target_narrative(t, [])


def test_narrative_unreachable_is_explicit():
    from onionleak.narrative import target_narrative
    from onionleak.models import Target
    t = Target(raw="x", host="h", base_url="http://h", state="unreachable", error="timed out")
    n = target_narrative(t, [])
    assert "untested, not clean" in n and "timed out" in n


def test_narrative_mentions_real_findings_only():
    from onionleak.narrative import target_narrative
    from onionleak.models import Target
    t = Target(raw="x", host="h", base_url="http://h", state="scanned",
              findings=[make("files.git", "x"), make("content.exif_gps", "x")])
    n = target_narrative(t, [])
    assert "2 independent channel" in n
    assert any(w in n for w in ("Exposed .git repository", "Image contains GPS"))


def test_narrative_mentions_cluster_when_present():
    from onionleak.narrative import target_narrative
    from onionleak.models import Target
    from onionleak.modules.correlate import Cluster
    t = Target(raw="x", host="h", base_url="http://h", state="scanned", findings=[make("files.git", "x")])
    t.name_override = None
    c = Cluster(members=[t.name, "other-svc"], reasons=["shared email: x"], similarity=0.95)
    assert "other-svc" in target_narrative(t, [c]) and "95%" in target_narrative(t, [c])


def test_confidence_pct_accepts_finding_or_string():
    from onionleak.narrative import confidence_pct
    f = make("status.vhost", "x", confidence="likely-internal")
    assert confidence_pct(f) == confidence_pct("likely-internal") == 35
    assert confidence_pct(make("files.git", "x")) == 95


def test_executive_summary_reflects_real_counts():
    from onionleak.narrative import executive_summary
    from onionleak.models import Target
    clean = Target(raw="a", host="a", base_url="http://a", state="scanned", score=0, band="Clean")
    leaky = Target(raw="b", host="b", base_url="http://b", state="scanned", score=70, band="High",
                   findings=[make("files.git", "x")])
    s = executive_summary([clean, leaky], [])
    assert "2 service(s)" in s and "1 disclosed" in s and "1 showed none" in s and leaky.name in s


def test_executive_summary_handles_nothing_reachable():
    from onionleak.narrative import executive_summary
    from onionleak.models import Target
    t = Target(raw="a", host="a", base_url="http://a", state="unreachable")
    assert "No target could be reached" in executive_summary([t], [])


# ---------------------------------------------------------------- history
def test_history_append_and_read_roundtrip(tmp_path):
    from onionleak.history import append, read, sparkline
    hf = tmp_path / "h.jsonl"
    rep1 = {"generated": "2026-01-01T00:00:00", "targets": [
        {"state": "scanned", "address": "x.onion", "label": "svc", "score": 100, "band": "Critical"}]}
    rep2 = {"generated": "2026-01-02T00:00:00", "targets": [
        {"state": "scanned", "address": "x.onion", "label": "svc", "score": 35, "band": "Moderate"},
        {"state": "unreachable", "address": "y.onion", "label": "down", "score": None, "band": ""}]}
    append(str(hf), rep1)
    append(str(hf), rep2)
    hist = read(str(hf))
    assert [p.score for p in hist["svc"]] == [100, 35]
    assert "down" not in hist                         # unreachable runs are never recorded
    assert len(sparkline(hist["svc"])) == 2


def test_history_file_is_append_only_plain_text(tmp_path):
    from onionleak.history import append
    hf = tmp_path / "h.jsonl"
    append(str(hf), {"generated": "t", "targets": [{"state": "scanned", "address": "a", "label": "", "score": 10, "band": "Low"}]})
    text = hf.read_text()
    assert text.count("\n") == 1 and '"score": 10' in text


def test_history_read_ignores_missing_file(tmp_path):
    from onionleak.history import read
    assert read(str(tmp_path / "nope.jsonl")) == {}
