"""MSRC exploited-to-Vulnerability: Microsoft's own 'Exploited:Yes' flag is the
same confirmed-exploitation signal as a CISA KEV listing, so under CARVER v2 it
sets the Vulnerability dimension to the confirmed-exploitation level (4, below a
public exploit's 5), and a CVE Microsoft newly marks exploited after it was first
scored is re-scored and re-windowed. The tier itself is a pure total band, so
exploitation raises Vulnerability but does not by itself force a tier change. The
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

def test_msrc_exploited_confirms_vulnerability(cfg):
    inp = Inputs(cve_id="CVE-9999-1", kev=None, nvd=None, epss=None,
                 classification=_dummy_classification(),
                 msrc={"exploited": 1, "exploitation_status": "Exploitation Detected",
                       "update_guide_url": "u"})
    d = score_vulnerability(inp, cfg.rubric)
    # v2: confirmed exploitation with no public exploit code is the 4 level, not 5.
    assert d.score == cfg.rubric["vulnerability"]["confirmed_exploited"]
    assert "Microsoft" in d.rule


def test_both_sources_keep_the_kev_label(cfg):
    # When both KEV and Microsoft confirm exploitation (and there is no public
    # exploit code), KEV takes precedence for the Vulnerability wording.
    inp = Inputs(cve_id="CVE-9999-2", kev={"date_added": "2026-01-01"}, nvd=None,
                 epss=None, classification=_dummy_classification(),
                 msrc={"exploited": 1, "exploitation_status": "Exploitation Detected",
                       "update_guide_url": "u"})
    d = score_vulnerability(inp, cfg.rubric)
    assert d.score == cfg.rubric["vulnerability"]["confirmed_exploited"]
    assert "CISA KEV" in d.rule


def test_tier_is_a_total_band_not_the_source(cfg):
    # v2 tiers are pure total bands, so the exploitation source does not change the
    # tier or its reason; the reason names the total threshold that fired.
    kev = assign_tier(cfg.rubric, True, 5, 5, 25, exploited_source="KEV")
    ms = assign_tier(cfg.rubric, True, 5, 5, 25, exploited_source="Microsoft")
    assert kev["name"] == "EMERGENCY" and ms["name"] == "EMERGENCY"
    assert kev["evidence"] == ms["evidence"] == "total 25 >= 25"
    assert assign_tier(cfg.rubric, True, 5, 5, 24)["name"] == "MEDIUM"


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

def test_msrc_only_exploited_cve_is_rescored_and_rewindows(cfg, conn, client):
    before = _run(cfg, conn, client)[LIB_CVE]
    assert before["facts"]["msrc"] is None
    base_vuln = _dims(before)["Vulnerability"]
    activity_before = conn.execute(
        "SELECT last_activity FROM items WHERE cve_id = ?", (LIB_CVE,)).fetchone()["last_activity"]

    _mark_exploited(conn, LIB_CVE)
    changed = rescore_for_msrc_changes(conn, cfg)
    assert LIB_CVE in [a["cve_id"] for a in changed]

    after = db.latest_assessment(conn, LIB_CVE)
    # v2: confirmed exploitation lifts Vulnerability to 4; the tier is a total band,
    # so it may or may not change, but Vulnerability rises and the signal is stored.
    assert _dims(after)["Vulnerability"] == cfg.rubric["vulnerability"]["confirmed_exploited"]
    assert _dims(after)["Vulnerability"] > base_vuln
    assert after["facts"]["msrc"]["exploited"] is True
    vuln = next(d for d in after["dimensions"] if d["dimension"] == "Vulnerability")
    assert "Microsoft" in vuln["rule"]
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


def test_edge_public_exploit_beats_the_exploited_label(cfg, conn, client):
    # EDGE is KEV-listed, MSRC-exploited AND has a public exploit with no user
    # interaction, so v2 Vulnerability is the top 5 (public exploit), which outranks
    # the confirmed-exploitation wording of either source.
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    _mark_exploited(conn, EDGE_CVE)
    a = {x["cve_id"]: x for x in run_scoring(conn, cfg, ids)}[EDGE_CVE]
    vuln = next(d for d in a["dimensions"] if d["dimension"] == "Vulnerability")
    assert vuln["score"] == cfg.rubric["vulnerability"]["public_exploit_no_user_action"]
    assert "Public exploit" in vuln["rule"]


def test_second_run_selects_nothing(cfg, conn, client):
    _run(cfg, conn, client)
    _mark_exploited(conn, LIB_CVE)
    assert rescore_for_msrc_changes(conn, cfg)          # first run escalates it
    assert rescore_for_msrc_changes(conn, cfg) == []    # second run is a no-op


def test_override_retier_preserves_the_exploitation_score(cfg, conn, client):
    # An MSRC-only exploited CVE, then an analyst edits an unrelated dimension. The
    # repatch's _retier recomputes the tier but keeps the confirmed-exploitation
    # Vulnerability score (4).
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    _mark_exploited(conn, LIB_CVE)
    run_scoring(conn, cfg, ids)
    before_tier = db.latest_assessment(conn, LIB_CVE)["tier"]

    db.save_override(conn, target_kind="cve", target_id=LIB_CVE,
                     field="dim:Accessibility", value="5", reason="analyst note")
    repatch_cve(conn, cfg, LIB_CVE, "dim:Accessibility")
    after = db.latest_assessment(conn, LIB_CVE)
    assert _dims(after)["Accessibility"] == 5
    assert _dims(after)["Vulnerability"] == cfg.rubric["vulnerability"]["confirmed_exploited"]
    # The tier is recomputed from the new total and stays a valid v2 tier.
    assert after["tier"] in {t["name"] for t in cfg.rubric["tiers"]}
    assert after["tier"] == before_tier


def _dummy_classification():
    from valid.criticality import Classification
    return Classification(category="web server", criticality=6, recognizability=6,
                          method="keyword", product_text="iis", matched_keywords=["iis"],
                          weight=2)
