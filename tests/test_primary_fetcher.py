"""Phase 2b following: the guarded primary-source fetcher.

These are the safety tests. The URL is untrusted, so the guards (allowlist,
HTTPS, IP rules, robots, content type, size, TLP) are what make following safe;
each is exercised here, including that a forbidden host is never contacted and
that the redirect guard holds even when the injected client would itself follow
redirects. HTTP is mocked and DNS is injected, so the suite stays offline.
"""

from __future__ import annotations

import httpx
import pytest

from valid.collectors.primary import (
    PrimaryConfig,
    fetch_primary,
    host_allowed,
    ips_safe,
    load_primary_config,
    vet_url,
)
from valid.config import ConfigError
from valid.extract import tlp_marking

AL = frozenset({"vendor.test", "cisa.test"})

CFG = PrimaryConfig(
    enabled=True, allowlist=AL, max_fetch_per_run=20, timeout_seconds=5,
    polite_delay_seconds=0, user_agent="valid-test", max_bytes=10_000, max_redirects=3,
)

PUBLIC = lambda host: ["93.184.216.34"]  # noqa: E731 - a global address, for the happy path
HTML = {"content-type": "text/html; charset=utf-8"}
BODY = "<html><body><p>Acme advisory. A patch is available.</p></body></html>"


def _client(routes, *, robots="User-agent: *\nAllow: /\n", robots_status=200,
            contacted=None, follow_redirects=False):
    def handler(request):
        if contacted is not None:
            contacted.append(request.url.host)
        if request.url.path == "/robots.txt":
            if robots_status != 200:
                return httpx.Response(robots_status)
            return httpx.Response(200, text=robots, headers={"content-type": "text/plain"})
        if request.url.path in routes:
            return routes[request.url.path]()
        return httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=follow_redirects)


def _page(body=BODY):
    return {"/advisory": lambda: httpx.Response(200, text=body, headers=HTML)}


# ---- host_allowed / vet_url / ips_safe (pure guards) ----

def test_host_allowed_exact_subdomain_and_boundary():
    assert host_allowed("vendor.test", AL)
    assert host_allowed("psirt.vendor.test", AL)
    assert host_allowed("VENDOR.TEST.", AL)
    assert not host_allowed("evil-vendor.test", AL)
    assert not host_allowed("vendor.test.evil.com", AL)
    assert not host_allowed("other.test", AL)


@pytest.mark.parametrize("url,ok", [
    ("https://vendor.test/a", True),
    ("https://vendor.test:443/a", True),
    ("http://vendor.test/a", False),
    ("ftp://vendor.test/a", False),
    ("https://u:p@vendor.test/a", False),
    ("https://vendor.test:8443/a", False),
    ("https://other.test/a", False),
])
def test_vet_url(url, ok):
    assert (vet_url(url, AL) == "vendor.test") is ok


@pytest.mark.parametrize("addrs,ok", [
    (["93.184.216.34"], True),
    (["10.0.0.1"], False),
    (["127.0.0.1"], False),
    (["169.254.0.1"], False),
    (["::1"], False),
    (["::ffff:127.0.0.1"], False),
    (["0.0.0.0"], False),
    (["224.0.0.1"], False),
    (["93.184.216.34", "10.0.0.1"], False),
    ([], False),
])
def test_ips_safe(addrs, ok):
    assert ips_safe("vendor.test", lambda h: addrs) is ok


def test_ips_safe_resolver_failures_are_unsafe():
    def oserr(host):
        raise OSError("dns down")

    def unicode_err(host):
        raise UnicodeError("label empty or too long")  # malformed IDNA, not an OSError
    assert ips_safe("vendor.test", oserr) is False
    assert ips_safe("vendor.test", unicode_err) is False


# ---- fetch_primary: happy path ----

def test_fetch_happy_path():
    r = fetch_primary("https://vendor.test/advisory", CFG, client=_client(_page()), resolver=PUBLIC)
    assert r.ok and r.url == "https://vendor.test/advisory"
    assert "Acme advisory" in r.html and r.tlp is None


# ---- fetch_primary: each rejection, with reason codes ----

def test_fetch_rejects_off_allowlist_and_never_contacts_it():
    contacted = []
    routes = {"/x": lambda: httpx.Response(200, text=BODY, headers=HTML)}
    r = fetch_primary("https://other.test/x", CFG,
                      client=_client(routes, contacted=contacted), resolver=PUBLIC)
    assert not r.ok and r.reason == "off_allowlist"
    assert "other.test" not in contacted      # vetted before any request


def test_fetch_rejects_non_https():
    r = fetch_primary("http://vendor.test/advisory", CFG, client=_client(_page()), resolver=PUBLIC)
    assert not r.ok and r.reason == "off_allowlist"


def test_fetch_rejects_private_ip():
    r = fetch_primary("https://vendor.test/advisory", CFG,
                      client=_client(_page()), resolver=lambda h: ["10.0.0.1"])
    assert not r.ok and r.reason == "bad_ip"


def test_fetch_resolver_unicode_error_is_rejected_not_raised():
    def boom(host):
        raise UnicodeError("label too long")
    r = fetch_primary("https://vendor.test/advisory", CFG, client=_client(_page()), resolver=boom)
    assert not r.ok and r.reason == "bad_ip"


def test_fetch_honors_robots_disallow():
    c = _client(_page(), robots="User-agent: *\nDisallow: /\n")
    assert fetch_primary("https://vendor.test/advisory", CFG, client=c, resolver=PUBLIC).reason == "robots"


def test_fetch_robots_403_skips_host():
    c = _client(_page(), robots_status=403)
    assert not fetch_primary("https://vendor.test/advisory", CFG, client=c, resolver=PUBLIC).ok


def test_fetch_robots_404_allows():
    c = _client(_page(), robots_status=404)
    assert fetch_primary("https://vendor.test/advisory", CFG, client=c, resolver=PUBLIC).ok


def test_fetch_robots_5xx_skips_host():
    c = _client(_page(), robots_status=503)
    assert not fetch_primary("https://vendor.test/advisory", CFG, client=c, resolver=PUBLIC).ok


def test_fetch_rejects_non_html_content_type():
    routes = {"/advisory": lambda: httpx.Response(200, content=b"%PDF-1.7",
              headers={"content-type": "application/pdf"})}
    r = fetch_primary("https://vendor.test/advisory", CFG, client=_client(routes), resolver=PUBLIC)
    assert not r.ok and r.reason == "non_html"


def test_fetch_rejects_oversized_body_via_stream():
    # Above the small robots.txt, below the 500-char body, so only the body trips it.
    small = PrimaryConfig(**{**CFG.__dict__, "max_bytes": 100})
    r = fetch_primary("https://vendor.test/advisory", small,
                      client=_client(_page("<html>" + "x" * 500 + "</html>")), resolver=PUBLIC)
    assert not r.ok and r.reason == "too_large"


def test_fetch_follows_redirect_within_allowlist():
    routes = {
        "/go": lambda: httpx.Response(302, headers={"location": "https://cisa.test/advisory"}),
        "/advisory": lambda: httpx.Response(200, text="<html><p>Final.</p></html>", headers=HTML),
    }
    r = fetch_primary("https://vendor.test/go", CFG, client=_client(routes), resolver=PUBLIC)
    assert r.ok and r.url == "https://cisa.test/advisory" and "Final." in r.html


def test_fetch_rejects_redirect_off_allowlist_and_never_contacts_it():
    contacted = []
    routes = {
        "/go": lambda: httpx.Response(302, headers={"location": "https://evil.test/x"}),
        "/x": lambda: httpx.Response(200, text=BODY, headers=HTML),
    }
    r = fetch_primary("https://vendor.test/go", CFG,
                      client=_client(routes, contacted=contacted), resolver=PUBLIC)
    assert not r.ok and r.reason == "off_allowlist"
    assert "evil.test" not in contacted


def test_redirect_guard_holds_even_with_a_redirect_following_client():
    # The shared client sets follow_redirects=True; the guard must force it off
    # per request so the off-allowlist hop is still re-vetted and never contacted.
    contacted = []
    routes = {
        "/go": lambda: httpx.Response(302, headers={"location": "https://evil.test/x"}),
        "/x": lambda: httpx.Response(200, text=BODY, headers=HTML),
    }
    c = _client(routes, contacted=contacted, follow_redirects=True)
    r = fetch_primary("https://vendor.test/go", CFG, client=c, resolver=PUBLIC)
    assert not r.ok and r.reason == "off_allowlist"
    assert "evil.test" not in contacted


def test_fetch_rejects_redirect_loop():
    routes = {"/loop": lambda: httpx.Response(302, headers={"location": "https://vendor.test/loop"})}
    r = fetch_primary("https://vendor.test/loop", CFG, client=_client(routes), resolver=PUBLIC)
    assert not r.ok and r.reason == "too_many_redirects"


def test_fetch_rejects_non_clear_tlp():
    r = fetch_primary("https://vendor.test/advisory", CFG,
                      client=_client(_page("<html><p>Sensitive. TLP:RED.</p></html>")), resolver=PUBLIC)
    assert not r.ok and r.reason == "tlp" and r.tlp == "RED"


def test_fetch_keeps_tlp_clear():
    r = fetch_primary("https://vendor.test/advisory", CFG,
                      client=_client(_page("<html><p>Public. TLP:CLEAR.</p></html>")), resolver=PUBLIC)
    assert r.ok and r.tlp == "CLEAR"


# ---- config loader ----

def test_load_primary_config_real_file_is_enabled_with_allowlist():
    # Following was enabled after a live smoke (the claims precedent).
    cfg = load_primary_config("config")
    assert cfg.enabled is True
    assert "www.cisa.gov" in cfg.allowlist
    assert host_allowed("msrc.microsoft.com", cfg.allowlist)
    assert cfg.max_fetch_per_run >= 1 and cfg.max_redirects >= 1


def test_load_primary_config_missing_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_primary_config(tmp_path)


def test_load_primary_config_parses_reliability_letter(tmp_path):
    (tmp_path / "primary_sources.yaml").write_text(
        "enabled: false\nreliability: b\nallowlist:\n  - www.cisa.gov\n", encoding="utf-8"
    )
    assert load_primary_config(tmp_path).reliability == "B"


def test_load_primary_config_rejects_bad_reliability(tmp_path):
    (tmp_path / "primary_sources.yaml").write_text(
        "enabled: false\nreliability: Z\nallowlist:\n  - www.cisa.gov\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError):
        load_primary_config(tmp_path)


def test_load_primary_config_rejects_bad_allowlist_entry(tmp_path):
    (tmp_path / "primary_sources.yaml").write_text(
        "enabled: false\nallowlist:\n  - https://www.cisa.gov\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError):
        load_primary_config(tmp_path)


# ---- tlp_marking ----

@pytest.mark.parametrize("text,expected", [
    ("nothing here", None),
    ("TLP:CLEAR", "CLEAR"),
    ("tlp: white", "CLEAR"),
    ("TLP:AMBER+STRICT applies", "AMBER+STRICT"),
    ("Marked TLP:RED", "RED"),
])
def test_tlp_marking(text, expected):
    assert tlp_marking(text) == expected
