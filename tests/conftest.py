from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

import httpx
import pytest

from valid import db
from valid.config import load_config

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _no_api_credentials(request, monkeypatch):
    """Safety net: strip every API credential from the environment so no offline
    test can reach the real Anthropic API and spend credit. The person running
    pytest usually has ANTHROPIC_API_KEY_VALID exported. A test marked `live`
    opts back in."""
    if request.node.get_closest_marker("live"):
        return
    for name in ("ANTHROPIC_API_KEY_VALID", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
                 # SMTP: a stray exported password must never cause a real send.
                 "VALID_SMTP_HOST", "VALID_SMTP_USERNAME", "VALID_SMTP_FROM",
                 "VALID_SMTP_TO", "SMTP_PASSWORD_VALID"):
        monkeypatch.delenv(name, raising=False)

EDGE_CVE = "CVE-2026-11111"     # KEV-listed FortiOS, analyzed by NVD
LIB_CVE = "CVE-2026-22222"      # news-only OpenSSL, not in KEV
PENDING_CVE = "CVE-2026-33333"  # KEV-listed, NVD awaiting analysis, odd product


def kev_catalog(today: date) -> dict:
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "vulnerabilities": [
            {
                "cveID": EDGE_CVE,
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "Fortinet FortiOS SSL VPN Heap-Based Buffer Overflow Vulnerability",
                "dateAdded": (today - timedelta(days=3)).isoformat(),
                "shortDescription": "FortiOS SSL VPN contains a heap-based buffer overflow.",
                "requiredAction": "Apply mitigations per vendor instructions.",
                "dueDate": (today + timedelta(days=18)).isoformat(),
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": PENDING_CVE,
                "vendorProject": "Acme",
                "product": "Widget Server",
                "vulnerabilityName": "Acme Widget Server Command Injection Vulnerability",
                "dateAdded": (today - timedelta(days=1)).isoformat(),
                "shortDescription": "Acme Widget Server contains a command injection flaw.",
                "requiredAction": "Apply mitigations per vendor instructions.",
                "dueDate": (today + timedelta(days=20)).isoformat(),
                "knownRansomwareCampaignUse": "Unknown",
            },
            {
                "cveID": "CVE-2019-0001",
                "vendorProject": "Old",
                "product": "Thing",
                "vulnerabilityName": "Old entry outside the lookback window",
                "dateAdded": "2019-01-01",
                "dueDate": "2019-02-01",
                "knownRansomwareCampaignUse": "Unknown",
            },
        ],
    }


def nvd_record(cve_id: str) -> dict | None:
    if cve_id == EDGE_CVE:
        return {
            "id": EDGE_CVE,
            "published": "2026-11-20T10:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "A heap-based buffer overflow in FortiOS SSL VPN allows a remote unauthenticated attacker to execute code."}],
            "metrics": {
                "cvssMetricV31": [
                    {"source": "psirt@fortinet.com", "type": "Secondary",
                     "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L", "baseScore": 9.4}},
                    {"source": "nvd@nist.gov", "type": "Primary",
                     "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8}},
                ]
            },
            "references": [
                {"url": "https://fortiguard.example/psirt/FG-IR-26-001", "tags": ["Vendor Advisory", "Patch"]},
                {"url": "https://exploit.example/poc", "tags": ["Exploit", "Third Party Advisory"]},
            ],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"}]}]}],
        }
    if cve_id == LIB_CVE:
        return {
            "id": LIB_CVE,
            "published": "2026-11-25T10:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Issue in OpenSSL certificate parsing could lead to denial of service."}],
            "metrics": {"cvssMetricV40": [
                {"source": "openssl-security@openssl.org", "type": "Secondary",
                 "cvssData": {"vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", "baseScore": 8.7}}]},
            "references": [{"url": "https://openssl.example/news/secadv", "tags": ["Vendor Advisory", "Patch"]}],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"}]}]}],
        }
    if cve_id == PENDING_CVE:
        return {
            "id": PENDING_CVE,
            "published": "2026-12-01T10:00:00.000",
            "vulnStatus": "Awaiting Analysis",
            "descriptions": [{"lang": "en", "value": "Acme Widget Server allows command injection via the admin API."}],
            "metrics": {},
            "references": [{"url": "https://acme.example/advisory", "tags": []}],
        }
    return None


EPSS = {
    EDGE_CVE: ("0.93412", "0.99810"),
    LIB_CVE: ("0.00410", "0.61000"),
}


def make_transport(today: date) -> httpx.MockTransport:
    rss = (FIXTURES / "feed.xml").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "known_exploited_vulnerabilities.json" in url:
            return httpx.Response(200, json=kev_catalog(today))
        if url.startswith("https://feeds.example/"):
            return httpx.Response(200, content=rss, headers={"content-type": "application/rss+xml"})
        if url.startswith("https://services.nvd.nist.gov/"):
            cve = request.url.params.get("cveId")
            rec = nvd_record(cve)
            body = {"vulnerabilities": [{"cve": rec}] if rec else []}
            return httpx.Response(200, json=body)
        if url.startswith("https://api.first.org/"):
            cves = request.url.params.get("cve", "").split(",")
            data = [
                {"cve": c, "epss": EPSS[c][0], "percentile": EPSS[c][1], "date": "2026-12-04"}
                for c in cves if c in EPSS
            ]
            return httpx.Response(200, json={"data": data})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.fixture
def cfg():
    c = load_config(ROOT / "config")
    c.sources = {
        "defaults": {"user_agent": "test", "timeout_seconds": 5, "polite_delay_seconds": 0},
        "sources": [
            {"id": "cisa-kev", "name": "CISA KEV", "type": "kev", "enabled": True, "reliability": "A",
             "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
             "options": {"lookback_days": 30}},
            {"id": "testfeed", "name": "Test Feed", "type": "rss", "enabled": True, "reliability": None,
             "url": "https://feeds.example/rss", "options": {"fetch_full_text": False, "max_items": 10}},
        ],
    }
    return c


@pytest.fixture
def conn():
    c = db.connect(":memory:")
    yield c
    c.close()


@pytest.fixture
def client():
    with httpx.Client(transport=make_transport(date.today())) as c:
        yield c
