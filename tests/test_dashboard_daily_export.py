"""The daily self-contained HTML export (/export and /today/export, and the CLI
`export --daily` / `--today`): the same stakeholder file as the CVE Matrix export, built
from a daily window instead of a cohort, with Tenable VPR excluded and any analyst
override reason scrubbed. Needs the `web` extra; skipped cleanly without it.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("fastapi")

from valid import db  # noqa: E402
from valid.config import load_config  # noqa: E402
from valid.dashboard.export import (  # noqa: E402
    _scrub_analyst_reasons, build_window_data, render_daily_export, source_records)
from valid.pipeline import repatch_cve  # noqa: E402

from .test_dashboard_daily_columns import _add, _assess, _client, CONFIG  # noqa: E402

_VPR_PLUGIN_SENTINEL = "PLUGIN-SENTINEL-77"


def _make_vpr_table(conn, cve, score=9.9):
    # The vpr table already exists from migrations; just seed a row for this CVE, with a
    # distinctive plugin_id so a test can assert the VPR data never leaks into the file.
    conn.execute("INSERT INTO vpr (cve_id, vpr_score, vpr_severity, vpr_percentile, "
                 "status, plugin_id, cve_count, checked_at) VALUES (?,?,?,?,?,?,?,?)",
                 (cve, score, "Critical", 99.0, "found", _VPR_PLUGIN_SENTINEL, 1,
                  db.utcnow()))


def test_daily_export_route(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-0001", desc="remote code execution", kev=True)
    _add(conn, "CVE-9999-0002", nvd_vec="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         desc="local privilege escalation")
    conn.commit(); conn.close()
    r = _client(path).get("/export?days=0")
    assert r.status_code == 200
    assert "attachment" in r.headers.get("content-disposition", "")
    assert ".html" in r.headers.get("content-disposition", "")
    body = r.text
    # self-contained export shell + both CVEs + their source records
    assert 'id="CVE-9999-0001"' in body and 'id="CVE-9999-0002"' in body
    assert "Source records" in body
    assert "National Vulnerability Database" in body
    # dimension denominator for the legacy /60 scale
    assert "/10" in body
    # Tenable VPR fully excluded from the daily file
    assert '<th class="num">VPR</th>' not in body
    assert "Tenable VPR" not in body
    assert "www.tenable.com/cve/" not in body
    assert "VPR checked" not in body
    # CVE only: the daily description says so
    assert "This file lists CVEs only" in body
    # the scope sentence states exactly which CVEs this file holds (days=0 = all)
    assert "Every scored CVE" in body


def test_daily_export_excludes_vpr_even_when_table_present(tmp_path):
    # When migration adds a vpr table to the main database, the daily export must still
    # never pull it (include_vpr=False), so the EULA-limited scrape stays off the daily side.
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-0001", kev=True)
    _make_vpr_table(conn, "CVE-9999-0001")
    conn.commit(); conn.close()
    body = _client(path).get("/export?days=0").text
    assert '<th class="num">VPR</th>' not in body
    assert "Tenable VPR" not in body
    assert _VPR_PLUGIN_SENTINEL not in body  # no VPR field (even the plugin id) leaks


def test_daily_export_scrubs_analyst_override_reason(tmp_path):
    # Drive the REAL override path (save_override + repatch_cve), not a hand-built record,
    # so the scrub is tested against exactly what the dashboard stores.
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-0003", kev=True)
    cfg = load_config(CONFIG)
    db.save_override(conn, target_kind="cve", target_id="CVE-9999-0003",
                     field="dim:Effect", value="5", reason="SENTINEL-REASON-XYZ")
    assert repatch_cve(conn, cfg, "CVE-9999-0003", "dim:Effect") is True
    conn.commit(); conn.close()
    body = _client(path).get("/export?days=0").text
    assert "SENTINEL-REASON-XYZ" not in body        # the analyst's note never ships
    assert "Set by an analyst" in body              # only that an analyst set it
    # the EEI briefing is written from the dimension rules, so it is withheld entirely
    assert "Analyst briefing withheld from this export" in body


def test_scrub_analyst_reasons_unit():
    a = {"dimensions": [
        {"dimension": "Criticality", "rule": "Analyst override: secret",
         "evidence": ["analyst: secret", "Criticality assumes deployed."]},
        # a category override tags Recognizability's evidence though its rule is normal
        {"dimension": "Recognizability", "rule": "category discoverability",
         "evidence": ["analyst category: Edge and perimeter", "normal line"]},
        {"dimension": "Effect", "rule": "impact high", "evidence": ["kept"]}],
        "tier_evidence": "analyst reason: hush"}
    assert _scrub_analyst_reasons(a) is True
    assert a["dimensions"][0]["rule"] == "Set by an analyst."
    assert a["dimensions"][0]["evidence"] == ["Criticality assumes deployed."]
    # evidence is cleaned whatever the dimension's own rule says
    assert a["dimensions"][1]["rule"] == "category discoverability"
    assert a["dimensions"][1]["evidence"] == ["normal line"]
    assert a["dimensions"][2]["rule"] == "impact high"   # untouched
    assert a["dimensions"][2]["evidence"] == ["kept"]
    assert a["tier_evidence"] == "Set by an analyst."
    # no override markers -> returns False, nothing changed
    clean = {"dimensions": [{"dimension": "Effect", "rule": "r", "evidence": ["e"]}],
             "tier_evidence": "Effect 9 >= 8"}
    assert _scrub_analyst_reasons(clean) is False


def test_today_export_route(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-0001", kev=True)  # scored_at is now -> within "today"
    conn.commit(); conn.close()
    r = _client(path).get("/today/export")
    assert r.status_code == 200
    assert "attachment" in r.headers.get("content-disposition", "")
    assert 'id="CVE-9999-0001"' in r.text
    assert "Tenable VPR" not in r.text
    # Today has its own scope sentence (not a "review window")
    assert "scored or re-scored since local midnight" in r.text


def test_daily_export_empty_window(tmp_path):
    # No CVEs at all: a direct request must render a clear, empty page, not crash.
    path = str(tmp_path / "v.db")
    db.connect(path).close()
    r = _client(path).get("/export?days=0")
    assert r.status_code == 200
    assert "0 CVEs" in r.text


def test_build_window_data_order_and_no_vpr(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-0002")
    _add(conn, "CVE-9999-0001")
    _make_vpr_table(conn, "CVE-9999-0001")
    conn.commit()
    ro = db.connect(path)
    data = build_window_data(ro, ["CVE-9999-0001", "CVE-9999-0002"])
    assert [r["cve_id"] for r in data["rows"]] == ["CVE-9999-0001", "CVE-9999-0002"]
    assert all(r["vpr"] is None for r in data["rows"])   # VPR off by default
    assert data["counts"]["vpr_checked"] == 0
    # source_records over the same ids, VPR off
    recs = source_records(ro, ["CVE-9999-0001"], include_vpr=False)
    assert recs["CVE-9999-0001"]["vpr"] is None
    assert recs["CVE-9999-0001"]["nvd"] is not None
    ro.close(); conn.close()


def test_build_window_data_empty():
    import sqlite3
    conn = sqlite3.connect(":memory:")
    data = build_window_data(conn, [])
    assert data["rows"] == [] and data["counts"]["total"] == 0 and data["as_of"] is None
    assert source_records(conn, []) == {}
    conn.close()
