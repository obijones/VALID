"""Defect 6: CISA Vulnrichment fallback CVSS source. Offline throughout, with
httpx.MockTransport for the fetch path and real trimmed CVE JSON 5.0 fixtures
(one where the vector comes from the CNA, one where it comes from CISA-ADP)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from valid import db
from valid.carver import score_item
from valid.report import render_index, render_item
from valid.enrich.vulnrichment import (
    cve_path,
    enrich_vulnrichment,
    fetch_vulnrichment,
    load_vulnrichment_cvss,
    parse_vulnrichment_cvss,
)
from valid.pipeline import build_inputs, facts_for, run_enrichment

FIXTURES = Path(__file__).parent / "fixtures"
CNA_RAW = json.loads((FIXTURES / "vulnrichment_cna.json").read_text())      # CVE-2024-3400
ADP_RAW = json.loads((FIXTURES / "vulnrichment_adp.json").read_text())      # CVE-2024-0014


# ---- path mapping ----

@pytest.mark.parametrize(
    "cve_id, expected",
    [
        ("CVE-2024-3400", "2024/3xxx/CVE-2024-3400.json"),
        ("CVE-2024-0014", "2024/0xxx/CVE-2024-0014.json"),     # sub-1000 -> 0xxx
        ("CVE-2026-98232", "2026/98xxx/CVE-2026-98232.json"),
        ("CVE-2024-123456", "2024/123xxx/CVE-2024-123456.json"),
    ],
)
def test_cve_path_bucket_rule(cve_id, expected):
    assert cve_path(cve_id) == expected


@pytest.mark.parametrize("bad", ["", "CVE-2024-1", "not-a-cve", "cve-2024-1234", "CVE-24-1234"])
def test_cve_path_rejects_malformed(bad):
    assert cve_path(bad) is None


# ---- parsing ----

def test_parse_prefers_cna_when_adp_has_no_cvss():
    # The CISA-ADP container here carries only SSVC/KEV, so the vector must come
    # from the CNA container.
    cvss = parse_vulnrichment_cvss(CNA_RAW)
    assert cvss is not None
    assert cvss.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert cvss.origin == "vulnrichment"
    assert cvss.source != "CISA-ADP"          # it came from the CNA
    assert cvss.base_score == 10


def test_parse_prefers_cisa_adp_when_present():
    cvss = parse_vulnrichment_cvss(ADP_RAW)
    assert cvss is not None
    assert cvss.vector == "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.origin == "vulnrichment"
    assert cvss.source == "CISA-ADP"


def test_parse_returns_none_when_no_cvss_anywhere():
    raw = {
        "containers": {
            "cna": {"providerMetadata": {"shortName": "acme"}, "metrics": []},
            "adp": [
                {
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [{"other": {"type": "ssvc", "content": {}}}],
                }
            ],
        }
    }
    assert parse_vulnrichment_cvss(raw) is None
    assert parse_vulnrichment_cvss(None) is None
    assert parse_vulnrichment_cvss({}) is None


def test_parse_prefers_v31_over_v40_within_a_container():
    raw = {
        "containers": {
            "cna": {
                "providerMetadata": {"shortName": "acme"},
                "metrics": [
                    {"cvssV4_0": {"version": "4.0",
                                  "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}},
                    {"cvssV3_1": {"version": "3.1",
                                  "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
                ],
            }
        }
    }
    cvss = parse_vulnrichment_cvss(raw)
    assert cvss.version == "3.1"


# ---- fetch and cache (MockTransport) ----

def _transport(routes):
    """routes: dict mapping a path substring to an httpx.Response factory."""
    def handler(request):
        url = str(request.url)
        for needle, make in routes.items():
            if needle in url:
                return make()
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_fetch_404_returns_none():
    with httpx.Client(transport=_transport({})) as client:
        assert fetch_vulnrichment(client, "CVE-2024-9999") is None


def test_fetch_malformed_id_does_not_hit_network():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(200, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert fetch_vulnrichment(client, "garbage") is None
    assert calls["n"] == 0


def test_enrich_stores_and_loads_cvss(conn):
    routes = {"CVE-2024-0014.json": lambda: httpx.Response(200, json=ADP_RAW)}
    with httpx.Client(transport=_transport(routes)) as client:
        stats = enrich_vulnrichment(conn, client, ["CVE-2024-0014"], sleep=False)
    assert stats == {"fetched": 1, "cached": 0, "not_found": 0, "errors": 0}
    cvss = load_vulnrichment_cvss(conn, "CVE-2024-0014")
    assert cvss is not None and cvss.source == "CISA-ADP"


def test_enrich_caches_404_and_does_not_refetch(conn):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        s1 = enrich_vulnrichment(conn, client, ["CVE-2024-0001"], sleep=False)
        s2 = enrich_vulnrichment(conn, client, ["CVE-2024-0001"], sleep=False)
    assert s1["not_found"] == 1
    assert s2["cached"] == 1
    assert calls["n"] == 1                 # second call served from the cached 404
    assert load_vulnrichment_cvss(conn, "CVE-2024-0001") is None


def test_enrich_network_error_is_counted_not_raised(conn, monkeypatch):
    # get_with_retry sleeps between retries on a network error; don't wait for it.
    monkeypatch.setattr("valid.http.time.sleep", lambda *_: None)

    def handler(request):
        raise httpx.ConnectError("boom", request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = enrich_vulnrichment(conn, client, ["CVE-2024-0014"], sleep=False)
    assert stats["errors"] == 1
    assert load_vulnrichment_cvss(conn, "CVE-2024-0014") is None


# ---- pipeline integration: the fallback only fires when NVD has no CVSS ----

def test_build_inputs_uses_fallback_when_nvd_has_no_cvss(cfg, conn):
    cve = "CVE-2024-0014"
    # NVD record present but still awaiting analysis: no metrics, so no CVSS.
    db.save_nvd(conn, cve, {"id": cve, "vulnStatus": "Awaiting Analysis",
                            "descriptions": [], "metrics": {}, "references": []})
    db.save_vulnrichment(conn, cve, ADP_RAW)
    conn.commit()

    inp = build_inputs(conn, cfg, cve)
    assert inp.nvd is not None and inp.nvd.cvss is None       # NVD gave nothing
    assert inp.cvss is not None                               # ... so the fallback filled in
    assert inp.cvss.origin == "vulnrichment"
    assert inp.cvss.source == "CISA-ADP"

    assessment = score_item(inp, cfg.rubric)
    assert any("CISA Vulnrichment" in flag for flag in assessment["flags"])
    assert not any(flag.startswith("No CVSS vector") for flag in assessment["flags"])

    # The report shows the provenance, spells out ADP and CNA, and uses no em-dash.
    assessment["scored_at"] = "2026-12-05T00:00:00+00:00"
    assessment["facts"] = facts_for(conn, inp, cfg)
    item = render_item(assessment)
    index = render_index([assessment], generated="2026-12-05T00:00:00+00:00")
    assert "from CISA Vulnrichment" in item
    assert inp.cvss.vector in item
    assert "Authorized Data Publisher" in index and "CVE Numbering Authority" in index
    assert "—" not in item + index


def test_build_inputs_prefers_nvd_cvss_over_fallback(cfg, conn):
    cve = "CVE-2024-0014"
    db.save_nvd(conn, cve, {
        "id": cve, "vulnStatus": "Analyzed", "descriptions": [], "references": [],
        "metrics": {"cvssMetricV31": [
            {"source": "nvd@nist.gov", "type": "Primary",
             "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
                          "baseScore": 4.2}}]},
    })
    db.save_vulnrichment(conn, cve, ADP_RAW)
    conn.commit()

    inp = build_inputs(conn, cfg, cve)
    assert inp.cvss.origin == "nvd"                           # NVD wins when it has a vector
    assert inp.cvss.base_score == 4.2


def test_run_enrichment_fetches_fallback_only_for_cves_lacking_nvd_cvss(cfg, conn):
    analyzed = "CVE-2024-3400"      # NVD will return a CVSS -> no fallback fetch
    pending = "CVE-2024-0014"       # NVD returns no CVSS -> fallback fetched
    hits = []

    def handler(request):
        url = str(request.url)
        if "services.nvd.nist.gov" in url:
            c = request.url.params.get("cveId")
            if c == analyzed:
                rec = {"id": c, "vulnStatus": "Analyzed", "descriptions": [], "references": [],
                       "metrics": {"cvssMetricV31": [
                           {"source": "nvd@nist.gov", "type": "Primary",
                            "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                         "baseScore": 10.0}}]}}
            else:
                rec = {"id": c, "vulnStatus": "Awaiting Analysis", "descriptions": [],
                       "metrics": {}, "references": []}
            return httpx.Response(200, json={"vulnerabilities": [{"cve": rec}]})
        if "api.first.org" in url:
            return httpx.Response(200, json={"data": []})
        if "raw.githubusercontent.com" in url:
            hits.append(url)
            if f"{pending}.json" in url:
                return httpx.Response(200, json=ADP_RAW)
            return httpx.Response(404)
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = run_enrichment(conn, client, [analyzed, pending], nvd_api_key=None, sleep=False)

    assert [h for h in hits if f"{analyzed}.json" in h] == []       # analyzed CVE never fetched
    assert any(f"{pending}.json" in h for h in hits)                 # pending CVE was
    assert stats["vulnrichment"]["fetched"] == 1
    assert load_vulnrichment_cvss(conn, pending) is not None
    assert load_vulnrichment_cvss(conn, analyzed) is None
