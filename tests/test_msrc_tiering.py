"""MSRC exploited-to-tiering: Microsoft's own 'Exploited:Yes' flag is the same
confirmed-exploitation signal as a CISA KEV listing, so it maxes the Vulnerability
dimension and lifts the CVE into the top tiers, and a CVE Microsoft newly marks
exploited after it was first scored re-tiers (the KEV-escalation pattern). The
stored signal is facts["msrc"], compared on the effective exploited state so
legacy KEV rows never churn.
"""
from __future__ import annotations

from valid import db
from valid.carver import Inputs, assign_tier, score_vulnerability
from valid.collectors import run_collectors
from valid.pipeline import (
    _msrc_exploitation_escalated, item_ids, repatch_cve, rescore_for_msrc_changes,
    run_enrichment, run_scoring,
)

from .conftest import EDGE_CVE, LIB_CVE


def _run(cfg, conn, client):
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    return {a["cve_id"]: a for a in run_scoring(conn, cfg, ids)}


def _dims(a):
    return {d["dimension"]: d["score"] for d in a["dimensions"]}


def _mark_exploited(conn, cve, status="Exploitation Detected"):
    db.upsert_msrc(conn, {
        "cve_id": cve, "exploited": True, "publicly_disclosed": False,
        "exploitation_status": status, "out_of_band": False,
        "update_guide_url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
    })
    conn.commit()


# ---- unit: the signal and the wording ----

def test_msrc_exploited_maxes_vulnerability(cfg):
    inp = Inputs(cve_id="CVE-2026-1", kev=None, nvd=None, epss=None,
                 classification=_dummy_classification(),
                 msrc={"exploited": 1, "exploitation_status": "Exploitation Detected",
                       "update_guide_url": "u"})
    d = score_vulnerability(inp, cfg.rubric)
    assert d.score == cfg.rubric["vulnerability"]["kev_listed"]
    assert "Microsoft" in d.rule


def test_tier_reason_names_the_source(cfg):
    kev = assign_tier(cfg.rubric, True, 9, 5, 40, exploited_source="KEV")
    assert kev["name"] == "Act now" and "KEV-listed" in kev["evidence"]
    ms = assign_tier(cfg.rubric, True, 9, 5, 40, exploited_source="Microsoft")
    assert ms["name"] == "Act now" and "Microsoft-reported" in ms["evidence"]
    # Default (no source given) keeps the historical KEV wording.
    assert "KEV-listed" in assign_tier(cfg.rubric, True, 9, 5, 40)["evidence"]


def test_change_detection_is_effective_state_and_escalate_only():
    row_ex = {"exploited": 1}
    # newly exploited, nothing recorded before -> fires
    assert _msrc_exploitation_escalated({}, row_ex, False) is True
    # legacy KEV row (has facts["kev"], no facts["msrc"]) -> already exploited, no churn
    assert _msrc_exploitation_escalated({"kev": {"date_added": "x"}}, row_ex, True) is False
    # already recorded as MSRC-exploited -> no re-fire
    assert _msrc_exploitation_escalated({"msrc": {"exploited": True}}, row_ex, False) is False
    # Microsoft does not mark it exploited -> no fire
    assert _msrc_exploitation_escalated({}, {"exploited": 0}, False) is False
    assert _msrc_exploitation_escalated({}, None, False) is False
    # escalate-only: a drop never fires
    assert _msrc_exploitation_escalated({"msrc": {"exploited": True}}, None, False) is False


# ---- stage: re-tier on a new MSRC exploited flag ----

def test_msrc_only_exploited_cve_escalates_and_rewindows(cfg, conn, client):
    before = _run(cfg, conn, client)[LIB_CVE]
    assert before["facts"]["msrc"] is None
    assert _dims(before)["Vulnerability"] != 10
    base_tier = before["tier"]
    activity_before = conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (LIB_CVE,)).fetchone()["last_activity"]

    _mark_exploited(conn, LIB_CVE)
    changed = rescore_for_msrc_changes(conn, cfg)
    assert LIB_CVE in [a["cve_id"] for a in changed]

    after = db.latest_assessment(conn, LIB_CVE)
    assert _dims(after)["Vulnerability"] == 10
    assert after["facts"]["msrc"]["exploited"] is True
    assert after["tier"] != base_tier                       # escalated out of its old tier
    assert "Microsoft-reported" in after["tier_evidence"]
    activity_after = conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (LIB_CVE,)).fetchone()["last_activity"]
    assert activity_after > activity_before                 # re-windowed via bump-on-change


def test_kev_listed_row_is_not_churned_by_msrc(cfg, conn, client):
    # EDGE_CVE is KEV-listed, so its stored state is already exploited. Microsoft
    # marking it exploited too must not select it for a rescore.
    _run(cfg, conn, client)
    assert db.latest_assessment(conn, EDGE_CVE)["facts"]["kev"] is not None
    _mark_exploited(conn, EDGE_CVE)
    assert EDGE_CVE not in [a["cve_id"] for a in rescore_for_msrc_changes(conn, cfg)]


def test_both_sources_keep_the_kev_label(cfg, conn, client):
    # KEV takes precedence for wording when both apply.
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    _mark_exploited(conn, EDGE_CVE)
    a = {x["cve_id"]: x for x in run_scoring(conn, cfg, ids)}[EDGE_CVE]
    assert "KEV-listed" in a["tier_evidence"]
    vuln = next(d for d in a["dimensions"] if d["dimension"] == "Vulnerability")
    assert "CISA KEV" in vuln["rule"]


def test_second_run_selects_nothing(cfg, conn, client):
    _run(cfg, conn, client)
    _mark_exploited(conn, LIB_CVE)
    assert rescore_for_msrc_changes(conn, cfg)          # first run escalates it
    assert rescore_for_msrc_changes(conn, cfg) == []    # second run is a no-op


def test_override_retier_keeps_the_exploited_gate(cfg, conn, client):
    # An MSRC-only exploited CVE, then an analyst edits an unrelated dimension. The
    # repatch's _retier must keep the exploited gate (Vulnerability 10, top tier).
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    _mark_exploited(conn, LIB_CVE)
    run_scoring(conn, cfg, ids)
    escalated_tier = db.latest_assessment(conn, LIB_CVE)["tier"]

    db.save_override(conn, target_kind="cve", target_id=LIB_CVE,
                     field="dim:Accessibility", value="7", reason="analyst note")
    repatch_cve(conn, cfg, LIB_CVE, "dim:Accessibility")
    after = db.latest_assessment(conn, LIB_CVE)
    assert _dims(after)["Accessibility"] == 7
    assert _dims(after)["Vulnerability"] == 10
    assert after["tier"] == escalated_tier


def _dummy_classification():
    from valid.criticality import Classification
    return Classification(category="web server", criticality=6, recognizability=6,
                          method="keyword", product_text="iis", matched_keywords=["iis"],
                          weight=2)
