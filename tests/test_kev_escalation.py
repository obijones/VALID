"""KEV auto-escalation: a CVE CISA adds to KEV after it was first scored must
re-tier and become alertable, the one deliberate exception to score-once. The
signal is facts["kev"], which only a full score writes, so a KEV listing that
lands between a score and a dashboard edit is still caught. Escalate-only.
"""
from __future__ import annotations

import json

from valid import alert, db
from valid.carver import Inputs, score_item
from valid.collectors import run_collectors
from valid.criticality import Classification
from valid.cvss import parse_vector
from valid.enrich.nvd import NvdInfo
from valid.pipeline import (
    _kev_state_changed, item_ids, repatch_cve, rescore_for_kev_changes,
    run_enrichment, run_scoring,
)

from .conftest import EDGE_CVE, LIB_CVE


def test_kev_listing_moves_medium_to_emergency(cfg):
    # A high-criticality identity product with high (not full) impact and no
    # exploitation sits just inside MEDIUM; a KEV listing raises Vulnerability from
    # the best-effort baseline (3) to the confirmed-exploitation level (4), and that
    # one point lifts the total over the EMERGENCY threshold. This is the v2
    # analogue of the old KEV auto-escalation, now via the pure total band.
    cls = Classification(category="Identity and access", criticality=10,
                         recognizability=6, accessibility=4, method="keyword",
                         product_text="sso gateway", matched_keywords=["sso"], weight=2)
    cvss = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 7.5, "nvd", origin="nvd")
    nvd = NvdInfo(cve_id="CVE-9999-3", description="information disclosure", published=None,
                  status="Analyzed", cvss=cvss, references=[])
    base = Inputs(cve_id="CVE-9999-3", kev=None, nvd=nvd, epss=None, classification=cls)
    a0 = score_item(base, cfg.rubric)
    assert a0["tier"] == "MEDIUM"
    listed = Inputs(cve_id="CVE-9999-3", nvd=nvd, epss=None, classification=cls,
                    kev={"date_added": "2026-01-01", "known_ransomware_use": "Unknown"})
    a1 = score_item(listed, cfg.rubric)
    assert a1["tier"] == "EMERGENCY"
    assert a1["total"] == a0["total"] + 1


def _run(cfg, conn, client):
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    return {a["cve_id"]: a for a in run_scoring(conn, cfg, ids)}


def _dims(a):
    return {d["dimension"]: d["score"] for d in a["dimensions"]}


def test_kev_state_change_detection():
    # new listing, ransomware flip, same, and the escalate-only boundaries.
    assert _kev_state_changed(None, {"known_ransomware_use": "Unknown"}) is True
    assert _kev_state_changed({"known_ransomware_use": "Unknown"},
                              {"known_ransomware_use": "Known"}) is True
    assert _kev_state_changed({"known_ransomware_use": "Known"},
                              {"known_ransomware_use": "Known"}) is False
    assert _kev_state_changed(None, None) is False
    # escalate-only: a drop and a ransomware downgrade never fire.
    assert _kev_state_changed({"known_ransomware_use": "Unknown"}, None) is False
    assert _kev_state_changed({"known_ransomware_use": "Known"},
                              {"known_ransomware_use": "Unknown"}) is False


def test_newly_kev_listed_cve_is_rescored_and_alertable(cfg, conn, client):
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    # Score the edge CVE as if CISA had not listed it yet: pull its KEV row, keep
    # the raw entry to re-list it in a moment.
    raw = conn.execute("SELECT raw_json FROM kev WHERE cve_id = ?", (EDGE_CVE,)).fetchone()["raw_json"]
    conn.execute("DELETE FROM kev WHERE cve_id = ?", (EDGE_CVE,))
    conn.commit()
    before = {a["cve_id"]: a for a in run_scoring(conn, cfg, ids)}[EDGE_CVE]
    assert before["facts"]["kev"] is None
    # EDGE has a public exploit and all-HIGH impact, so it is EMERGENCY even before
    # any KEV listing (v2 tiers are pure total bands).
    assert before["tier"] == "EMERGENCY"

    # CISA lists it. The stage re-scores it this run and records the KEV facts.
    db.upsert_kev(conn, json.loads(raw))
    conn.commit()
    changed = rescore_for_kev_changes(conn, cfg)
    assert EDGE_CVE in [a["cve_id"] for a in changed]

    after = db.latest_assessment(conn, EDGE_CVE)
    assert after["tier"] == "EMERGENCY"
    assert after["facts"]["kev"] is not None

    cfg.alerts = {"enabled": True, "trigger_tiers": ["EMERGENCY"]}
    alertable = [x["cve_id"] for x in alert.alertable(conn, cfg, [after])]
    assert EDGE_CVE in alertable


def test_unchanged_kev_writes_no_new_assessment(cfg, conn, client):
    # Score-once holds: with KEV unchanged, the stage re-scores nothing.
    _run(cfg, conn, client)
    n_before = conn.execute("SELECT COUNT(*) AS c FROM assessments").fetchone()["c"]
    assert rescore_for_kev_changes(conn, cfg) == []
    n_after = conn.execute("SELECT COUNT(*) AS c FROM assessments").fetchone()["c"]
    assert n_after == n_before


def test_kev_rescore_fires_after_an_unrelated_edit_and_keeps_overrides(cfg, conn, client):
    # KEV arrives, then an analyst edits an unrelated dimension before the next
    # run. The patch carries the pre-KEV facts forward, so the stage must still
    # catch the KEV change, and the analyst's override must survive the rescore.
    _run(cfg, conn, client)
    assert db.latest_assessment(conn, LIB_CVE)["facts"]["kev"] is None

    db.upsert_kev(conn, {
        "cveID": LIB_CVE, "vendorProject": "OpenSSL", "product": "OpenSSL",
        "vulnerabilityName": "OpenSSL RCE", "dateAdded": "2026-02-01",
        "shortDescription": "exploited in the wild", "requiredAction": "patch",
        "dueDate": "2026-02-15", "knownRansomwareCampaignUse": "Unknown"})
    db.save_override(conn, target_kind="cve", target_id=LIB_CVE,
                     field="dim:Accessibility", value="5", reason="analyst note")
    repatch_cve(conn, cfg, LIB_CVE, "dim:Accessibility")
    patched = db.latest_assessment(conn, LIB_CVE)
    assert patched["facts"]["kev"] is None            # pre-KEV facts carried forward
    assert _dims(patched)["Accessibility"] == 5

    changed = rescore_for_kev_changes(conn, cfg)
    assert LIB_CVE in [a["cve_id"] for a in changed]
    after = db.latest_assessment(conn, LIB_CVE)
    # KEV now drives Vulnerability: confirmed exploitation (4) on a CVE with no
    # public exploit code.
    assert _dims(after)["Vulnerability"] == cfg.rubric["vulnerability"]["confirmed_exploited"]
    assert after["facts"]["kev"] is not None
    assert _dims(after)["Accessibility"] == 5         # override survived the rescore
