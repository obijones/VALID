"""The CVE Matrix columns and the plain-language why-popover, brought to the live daily
lists (/ and /today). Everything is derived at read time from records the daily runs
already store; Tenable VPR is deliberately NOT on the daily side. Same-title CVEs stay
folded, with a "varies" summary when members disagree.

Needs the `web` extra; skipped cleanly without it.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("fastapi")

from datetime import timedelta, timezone  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

from valid import db  # noqa: E402
from valid.dashboard import create_app  # noqa: E402
from valid.dashboard.export import group_summary, row_facts  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")
_V31_NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_V31_LOCAL = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _nvd(*, vec=_V31_NET, score=9.8, desc="x", status="Analyzed"):
    return json.dumps({
        "id": "CVE-9999-0000", "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov",
                    "cvssData": {"vectorString": vec, "baseScore": score}}]}})


def _assess(cve, *, tier="Act now", total=50, scores=None, title=None):
    dims = scores or {"Criticality": 8, "Accessibility": 9, "Recuperability": 7,
                      "Vulnerability": 6, "Effect": 9, "Recognizability": 5}
    return {
        "cve_id": cve, "tier": tier, "tier_meaning": "act now",
        "tier_evidence": "Criticality 8 >= 8", "total": total, "max_total": 60,
        "scored_at": db.utcnow(precise=True), "flags": [],
        "dimensions": [{"dimension": d, "score": s, "rule": f"{d} rule",
                        "evidence": [f"{d} evidence"], "confidence": "High"}
                       for d, s in dims.items()],
        "facts": {"title": title or f"{cve} title"},
    }


def _add(conn, cve, *, nvd_vec=_V31_NET, desc="remote code execution flaw",
         epss=0.5, kev=False, **akw):
    conn.execute("INSERT INTO items (cve_id, first_seen, origins, last_activity) "
                 "VALUES (?,?,?,?)", (cve, db.utcnow(), '["t"]', db.utcnow()))
    db.save_assessment(conn, _assess(cve, **akw))
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,1,?)",
                 (cve, db.utcnow(), _nvd(vec=nvd_vec, desc=desc)))
    conn.execute("INSERT INTO epss (cve_id,fetched_at,epss,percentile,score_date) "
                 "VALUES (?,?,?,?,?)", (cve, db.utcnow(), epss, 0.9, "2026-12-31"))
    if kev:
        conn.execute("INSERT INTO kev (cve_id, vendor_project, product, "
                     "vulnerability_name, short_description, updated_at) "
                     "VALUES (?,?,?,?,?,?)", (cve, "v", "p", "name", "sd", db.utcnow()))


def _client(path):
    return TestClient(create_app(path, config_dir=CONFIG, default_days=3650))


def test_daily_list_shows_matrix_columns(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-0001", nvd_vec=_V31_NET, desc="remote code execution", kev=True)
    conn.commit(); conn.close()
    r = _client(path).get("/?days=0")
    assert r.status_code == 200
    # Column headers ported from the matrix, minus VPR.
    for h in ("Remotely exploitable", "RCE", "CVSS 3.1", "CVSS 4.0", "EPSS Score",
              "CISA KEV"):
        assert h in r.text
    assert "VPR" not in r.text and "tenable.com/cve" not in r.text  # VPR excluded
    # Derived cells: network vector -> remotely exploitable; RCE text -> Yes.
    assert '<span class="yes">Yes</span>' in r.text
    assert "9.8" in r.text  # CVSS 3.1 base score
    # The dimension scores are clickable why-popover buttons wired to the daily route.
    assert 'data-why-template="/cve/{cve}/why/{dim}"' in r.text
    assert 'data-cve="CVE-9999-0001" data-dim="Effect"' in r.text
    assert 'data-cve="CVE-9999-0001" data-dim="Tier"' in r.text


def test_daily_remote_no_for_local_vector(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    # KEV listed, so KEV renders Yes; the only "No" cells are then RCE and Remotely
    # exploitable, both No for a local-vector, non-RCE CVE.
    _add(conn, "CVE-9999-0002", nvd_vec=_V31_LOCAL, desc="local privilege escalation",
         kev=True)
    conn.commit(); conn.close()
    r = _client(path).get("/?days=0")
    assert r.status_code == 200
    assert '<span class="yes">Yes</span>' in r.text                     # KEV = Yes
    assert r.text.count('<span class="no">No</span>') == 2             # RCE + Remote = No


def test_daily_why_popover_route(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-0003")
    conn.commit(); conn.close()
    c = _client(path)
    r = c.get("/cve/CVE-9999-0003/why/Effect")
    assert r.status_code == 200
    assert "why-title" in r.text and "CVE-9999-0003" in r.text
    assert 'href="/cve/CVE-9999-0003"' in r.text  # drill-down points at the daily page
    assert "/cve-matrix/" not in r.text            # not the matrix drill-down
    tier = c.get("/cve/CVE-9999-0003/why/Tier")
    assert tier.status_code == 200
    # the daily Today view is newest-first, so the tier popover drops the sort note
    assert "Rows sort by tier" not in tier.text
    assert c.get("/cve/CVE-9999-0003/why/Nope").status_code == 404   # unknown dimension
    assert c.get("/cve/CVE-9999-9999/why/Effect").status_code == 404  # unknown CVE


def test_why_blurb_matches_scale():
    from valid.dashboard.export import why_context
    det = {"dimension": "Vulnerability", "score": 4, "rule": "r", "evidence": [],
           "confidence": "High"}
    v1 = why_context({"max_total": 60, "dimensions": [det]}, "Vulnerability")
    v2 = why_context({"max_total": 30, "dimensions": [det]}, "Vulnerability")
    # v2 wording ("EPSS shown separately") must NOT appear on a legacy v1 row, whose
    # Vulnerability score actually folds EPSS in.
    assert "EPSS is shown separately" not in v1["blurb"]
    assert "EPSS percentile" in v1["blurb"]
    assert "EPSS is shown separately" in v2["blurb"]
    assert v1["out_of"] == 10 and v2["out_of"] == 5


def test_daily_merged_row_varies(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    # same tier + title -> one merged row; differ on a dimension and on RCE text.
    _add(conn, "CVE-9999-1001", desc="remote code execution", title="Shared product",
         scores={"Criticality": 8, "Accessibility": 9, "Recuperability": 7,
                 "Vulnerability": 6, "Effect": 9, "Recognizability": 5})
    _add(conn, "CVE-9999-1002", desc="information disclosure only", title="Shared product",
         scores={"Criticality": 8, "Accessibility": 9, "Recuperability": 7,
                 "Vulnerability": 4, "Effect": 9, "Recognizability": 5})
    conn.commit(); conn.close()
    r = _client(path).get("/?days=0")
    assert r.status_code == 200
    assert "multiple (2)" in r.text
    # RCE differs (Yes vs No) -> the folded RCE cell reads "varies"
    assert '<td><span class="muted" title="members differ">varies</span></td>' in r.text
    # Vulnerability differs (6 vs 4) -> that folded dimension cell shows "~"
    assert '<td class="dim"><span class="muted" title="members differ">~</span></td>' in r.text
    # both members and their per-CVE popover buttons live in the expander
    assert 'data-cve="CVE-9999-1001" data-dim="Vulnerability"' in r.text
    assert 'data-cve="CVE-9999-1002" data-dim="Vulnerability"' in r.text
    assert 'data-cve="CVE-9999-1001" data-dim="Tier"' in r.text  # per-member tier popover


def test_row_facts_and_group_summary(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _add(conn, "CVE-9999-2001", nvd_vec=_V31_NET, desc="remote code execution", kev=True,
         scores={"Criticality": 8, "Accessibility": 9, "Recuperability": 7,
                 "Vulnerability": 6, "Effect": 9, "Recognizability": 5})
    _add(conn, "CVE-9999-2002", nvd_vec=_V31_LOCAL, desc="nothing", kev=False,
         scores={"Criticality": 8, "Accessibility": 9, "Recuperability": 7,
                 "Vulnerability": 6, "Effect": 9, "Recognizability": 3})
    conn.commit()
    facts = row_facts(conn, ["CVE-9999-2001", "CVE-9999-2002"])
    conn.close()
    assert facts["CVE-9999-2001"]["remote"] == "Yes"
    assert facts["CVE-9999-2001"]["rce"] == "Yes"
    assert facts["CVE-9999-2001"]["kev"] is True
    assert facts["CVE-9999-2001"]["cvss_v31"] == 9.8
    assert facts["CVE-9999-2002"]["remote"] == "No"
    assert facts["CVE-9999-2002"]["kev"] is False
    # Build two members carrying mx + dimension lists, then summarize the fold.
    members = []
    for cve in ("CVE-9999-2001", "CVE-9999-2002"):
        a = _assess(cve)
        a["mx"] = facts[cve]
        members.append(a)
    # override Recognizability to differ: 5 vs 3
    members[0]["dimensions"] = [{"dimension": d, "score": s} for d, s in
        {"Criticality": 8, "Accessibility": 9, "Recuperability": 7,
         "Vulnerability": 6, "Effect": 9, "Recognizability": 5}.items()]
    members[1]["dimensions"] = [{"dimension": d, "score": s} for d, s in
        {"Criticality": 8, "Accessibility": 9, "Recuperability": 7,
         "Vulnerability": 6, "Effect": 9, "Recognizability": 3}.items()]
    s = group_summary(members)
    assert s["dims"]["Criticality"] == 8          # agree
    assert s["dims"]["Recognizability"] == "varies"  # differ
    assert s["kev"] == "varies"                    # True vs False
    assert s["rce"] == "varies"                    # Yes vs No/Unknown
    assert s["remote"] == "varies"


def test_row_facts_empty_is_empty(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    assert row_facts(conn, []) == {}
    conn.close()
