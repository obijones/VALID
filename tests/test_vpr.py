"""Tenable VPR enrichment: the per-CVE keying policy, the save guard, and the
best-effort HTTP behavior. All synthetic: no real CVE ids, no live network (httpx is
driven by a MockTransport)."""

from __future__ import annotations

import json

import httpx
import pytest

from valid import db
from valid.enrich.vpr import (
    classify, enrich_vpr, _cve_set, _next_data, _MAX_CONSEC_ERRORS)


def _plugin(pid, vpr, cves, *, severity="high", percentile=90.0):
    return {"_id": pid, "_source": {
        "vpr_score": vpr, "vpr_severity": severity, "vpr_percentile": percentile,
        "references": [{"id_type": "CVE", "id": c} for c in cves]}}


def _page(plugins):
    data = {"props": {"pageProps": {"plugins": plugins}}}
    # The real tag carries a per-response nonce; keep it so parsing is tested with one.
    return ('<html><head><script id="__NEXT_DATA__" type="application/json" '
            'nonce="deadbeef">' + json.dumps(data) + "</script></head><body></body></html>")


def _transport(pages, *, status=200):
    """A MockTransport mapping each cve path to a page body (or a status code)."""
    def handler(request: httpx.Request) -> httpx.Response:
        for cve, body in pages.items():
            if f"/cve/{cve}/plugins" in str(request.url):
                if isinstance(body, int):
                    return httpx.Response(body, text="blocked")
                return httpx.Response(status, text=body,
                                      headers={"content-type": "text/html"})
        return httpx.Response(404, text="not found")
    return httpx.MockTransport(handler)


# ---- pure: parsing and classification ----

def test_next_data_parses_despite_nonce():
    body = _page([_plugin("1", 7.4, ["CVE-9999-0001"])])
    data = _next_data(body)
    assert data["props"]["pageProps"]["plugins"][0]["_id"] == "1"


def test_cve_set_from_references_with_and_without_id_type():
    src = {"references": [
        {"id_type": "CVE", "id": "CVE-9999-0001"},
        {"id_type": "unknown", "id": "CVE-9999-0002"},   # bare CVE pattern still counts
        {"id_type": "CEA-ID", "id": "CEA-2021-0052"},    # not a CVE
    ]}
    assert _cve_set(src) == {"CVE-9999-0001", "CVE-9999-0002"}


def test_classify_single_cve_plugin_is_found():
    data = _next_data(_page([_plugin("1", "7.4", ["CVE-9999-0001"])]))  # string score
    r = classify(data, "CVE-9999-0001")
    assert r["status"] == "found" and r["vpr_score"] == 7.4 and r["cve_count"] == 1


def test_classify_rollup_only_is_approx_lowest():
    data = _next_data(_page([
        _plugin("1", 9.5, ["CVE-9999-0002", "CVE-9999-0009"]),
        _plugin("2", 6.1, ["CVE-9999-0002", "CVE-9999-0008"]),
    ]))
    r = classify(data, "CVE-9999-0002")
    assert r["status"] == "approx" and r["vpr_score"] == 6.1 and r["cve_count"] == 2


def test_classify_single_wins_over_rollup():
    data = _next_data(_page([
        _plugin("1", 9.5, ["CVE-9999-0003", "CVE-9999-0009"]),   # rollup
        _plugin("2", 3.0, ["CVE-9999-0003"]),                    # single-CVE
    ]))
    r = classify(data, "CVE-9999-0003")
    assert r["status"] == "found" and r["vpr_score"] == 3.0


def test_classify_no_plugins_is_none():
    r = classify(_next_data(_page([])), "CVE-9999-0004")
    assert r["status"] == "none" and r["vpr_score"] is None


def test_classify_plugins_but_not_this_cve_is_none():
    data = _next_data(_page([_plugin("1", 9.0, ["CVE-9999-9999"])]))
    assert classify(data, "CVE-9999-0004")["status"] == "none"


# ---- save guard ----

def test_save_vpr_error_never_clobbers_completed(conn):
    db.save_vpr(conn, "CVE-9999-0001", status="found", vpr_score=7.4)
    db.save_vpr(conn, "CVE-9999-0001", status="error")          # must not overwrite
    row = db.get_vpr(conn, "CVE-9999-0001")
    assert row["status"] == "found" and row["vpr_score"] == 7.4


def test_save_vpr_completed_replaces(conn):
    db.save_vpr(conn, "CVE-9999-0001", status="found", vpr_score=7.4)
    db.save_vpr(conn, "CVE-9999-0001", status="none")           # a completed check wins
    assert db.get_vpr(conn, "CVE-9999-0001")["status"] == "none"


def test_save_vpr_error_stored_when_no_prior_row(conn):
    db.save_vpr(conn, "CVE-9999-0001", status="error")
    assert db.get_vpr(conn, "CVE-9999-0001")["status"] == "error"


# ---- enrich_vpr: end to end over MockTransport ----

def test_enrich_found_approx_none(conn):
    pages = {
        "CVE-9999-0001": _page([_plugin("1", 7.4, ["CVE-9999-0001"])]),
        "CVE-9999-0002": _page([_plugin("1", 9.5, ["CVE-9999-0002", "CVE-9999-0009"]),
                                _plugin("2", 6.1, ["CVE-9999-0002", "CVE-9999-0008"])]),
        "CVE-9999-0003": _page([]),
    }
    ids = ["CVE-9999-0001", "CVE-9999-0002", "CVE-9999-0003"]
    with httpx.Client(transport=_transport(pages)) as client:
        stats = enrich_vpr(conn, client, ids, delay=0)
    assert stats == {"found": 1, "approx": 1, "none": 1, "error": 0,
                     "capped": 0, "stopped": 0}
    assert db.get_vpr(conn, "CVE-9999-0001")["status"] == "found"
    assert db.get_vpr(conn, "CVE-9999-0002")["vpr_score"] == 6.1
    assert db.get_vpr(conn, "CVE-9999-0003")["status"] == "none"


def test_enrich_missing_next_data_is_error_no_clobber(conn):
    db.save_vpr(conn, "CVE-9999-0001", status="found", vpr_score=7.4)
    pages = {"CVE-9999-0001": "<html>no next data here</html>"}
    with httpx.Client(transport=_transport(pages)) as client:
        stats = enrich_vpr(conn, client, ["CVE-9999-0001"], delay=0, refresh=True)
    assert stats["error"] == 1
    # the prior good score must survive the failed re-check
    assert db.get_vpr(conn, "CVE-9999-0001")["status"] == "found"


def test_enrich_403_stops_run(conn):
    pages = {"CVE-9999-0001": 403, "CVE-9999-0002": _page([_plugin("1", 5.0, ["CVE-9999-0002"])])}
    with httpx.Client(transport=_transport(pages)) as client:
        stats = enrich_vpr(conn, client, ["CVE-9999-0001", "CVE-9999-0002"], delay=0)
    assert stats["stopped"] == 1 and stats["error"] == 1
    assert db.get_vpr(conn, "CVE-9999-0001")["status"] == "error"
    assert db.get_vpr(conn, "CVE-9999-0002") is None   # never reached


def test_enrich_429_stops_run(conn):
    pages = {"CVE-9999-0001": 429, "CVE-9999-0002": _page([_plugin("1", 5.0, ["CVE-9999-0002"])])}
    with httpx.Client(transport=_transport(pages)) as client:
        stats = enrich_vpr(conn, client, ["CVE-9999-0001", "CVE-9999-0002"], delay=0)
    assert stats["stopped"] == 1
    assert db.get_vpr(conn, "CVE-9999-0002") is None


def test_enrich_cap_and_resume(conn):
    pages = {c: _page([_plugin("1", 5.0, [c])])
             for c in ("CVE-9999-0001", "CVE-9999-0002", "CVE-9999-0003")}
    ids = ["CVE-9999-0001", "CVE-9999-0002", "CVE-9999-0003"]
    with httpx.Client(transport=_transport(pages)) as client:
        first = enrich_vpr(conn, client, ids, cap=2, delay=0)
        assert first["found"] == 2 and first["capped"] == 1
        # resume: the two completed are skipped, the third is picked up
        second = enrich_vpr(conn, client, ids, cap=2, delay=0)
    assert second["found"] == 1 and second["capped"] == 0
    assert all(db.get_vpr(conn, c)["status"] == "found" for c in ids)


def test_enrich_skips_completed_unless_refresh(conn):
    pages = {"CVE-9999-0001": _page([_plugin("1", 5.0, ["CVE-9999-0001"])])}
    with httpx.Client(transport=_transport(pages)) as client:
        enrich_vpr(conn, client, ["CVE-9999-0001"], delay=0)
        again = enrich_vpr(conn, client, ["CVE-9999-0001"], delay=0)          # skipped
        refreshed = enrich_vpr(conn, client, ["CVE-9999-0001"], delay=0, refresh=True)
    assert again == {"found": 0, "approx": 0, "none": 0, "error": 0, "capped": 0, "stopped": 0}
    assert refreshed["found"] == 1


def test_enrich_errorstatus_page_is_error_not_none(conn):
    # A page that parses but carries an errorStatus (e.g. a soft 404) must be an error
    # and retried, never stored as a final "none".
    data = {"props": {"pageProps": {"errorStatus": 404, "plugins": []}}}
    body = ('<script id="__NEXT_DATA__" type="application/json" nonce="x">'
            + json.dumps(data) + "</script>")

    def handler(_req):
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = enrich_vpr(conn, client, ["CVE-9999-0001"], delay=0)
    assert stats["error"] == 1 and stats["none"] == 0
    assert db.get_vpr(conn, "CVE-9999-0001")["status"] == "error"


def test_enrich_non_200_with_body_is_error_not_none(conn):
    # A 404 that still carries valid JSON with no plugins must be an error, not "none".
    body = _page([])

    def handler(_req):
        return httpx.Response(404, text=body, headers={"content-type": "text/html"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = enrich_vpr(conn, client, ["CVE-9999-0001"], delay=0)
    assert stats["error"] == 1 and stats["none"] == 0


def test_enrich_stops_after_consecutive_errors(conn):
    # Pages that lack __NEXT_DATA__ (a soft block arriving as a 200) are errors; the
    # run must stop after the limit instead of grinding through the whole cohort.
    def handler(_req):
        return httpx.Response(200, text="<html>no json here</html>")
    ids = [f"CVE-9999-{i:04d}" for i in range(1, 11)]
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = enrich_vpr(conn, client, ids, delay=0)
    assert stats["stopped"] == 1
    assert stats["error"] == _MAX_CONSEC_ERRORS


def test_cli_vpr_refuses_db_without_cohort(tmp_path):
    # Scope guard: VPR is for the CVE Matrix cohort only. A database with no
    # batch_cohort table (e.g. production valid.db) is refused with exit code 2,
    # before any network request.
    from valid.cli import main
    dbpath = tmp_path / "valid.db"
    db.connect(str(dbpath)).close()
    rc = main(["--db", str(dbpath), "--config-dir", "config", "vpr"])
    assert rc == 2
