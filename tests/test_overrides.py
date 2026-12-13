"""Phase 5 PR2 analyst overrides. This file: the CVE-side write-time patch
(repatch_cve). The non-CVE read overlay is in test_overrides_overlay.py.
"""
from __future__ import annotations

from valid import db
from valid.carver import score_item
from valid.config import load_config
from valid.pipeline import build_inputs, override_fields_for_cve, repatch_cve, run_scoring

from .conftest import ROOT

CVE = "CVE-2026-55555"


def _cfg():
    return load_config(ROOT / "config")


def _seed_scored(conn, cfg, cve=CVE):
    # A real score over empty evidence: classification is unclassified (default
    # Criticality), no CVSS (default Accessibility/Effect). Enough to patch.
    conn.execute("INSERT INTO items (cve_id, first_seen, origins, last_activity) "
                 "VALUES (?,?,?,?)", (cve, db.utcnow(), '["x"]', db.utcnow()))
    inp = build_inputs(conn, cfg, cve)
    a = score_item(inp, cfg.rubric)
    a["scored_at"] = db.utcnow(precise=True)
    a["facts"] = {"title": "t"}
    db.save_assessment(conn, a)
    conn.commit()
    return a


def _seed_scored_at(conn, cfg, when, cve=CVE):
    # Like _seed_scored but with a controlled (past) scored_at, so a later
    # repatch writes a strictly newer history row and `previous` resolves to this.
    conn.execute("INSERT INTO items (cve_id, first_seen, origins, last_activity) "
                 "VALUES (?,?,?,?)", (cve, when, '["x"]', when))
    inp = build_inputs(conn, cfg, cve)
    a = score_item(inp, cfg.rubric)
    a["scored_at"] = when
    a["facts"] = {"title": "t"}
    db.save_assessment(conn, a)
    conn.commit()
    return a


def _dim(assessment, name):
    return next(d for d in assessment["dimensions"] if d["dimension"] == name)


def test_dimension_override_sets_score_and_recomputes_total(conn):
    cfg = _cfg()
    before = _seed_scored(conn, cfg)
    base_effect = _dim(before, "Effect")["score"]
    base_total = before["total"]

    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="10", reason="mass data loss observed")
    assert repatch_cve(conn, cfg, CVE, "dim:Effect") is True

    after = db.latest_assessment(conn, CVE)
    eff = _dim(after, "Effect")
    assert eff["score"] == 10
    assert "Analyst override" in eff["rule"] and "mass data loss" in eff["rule"]
    assert after["total"] == base_total - base_effect + 10
    # The five untouched dimensions are byte-identical (scored-once preserved).
    for name in ("Criticality", "Accessibility", "Recuperability", "Vulnerability", "Recognizability"):
        assert _dim(after, name) == _dim(before, name)


def test_dimension_override_revert_restores_baseline(conn):
    cfg = _cfg()
    before = _seed_scored(conn, cfg)
    base = _dim(before, "Vulnerability")
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Vulnerability",
                     value="9", reason="exploit in the wild")
    repatch_cve(conn, cfg, CVE, "dim:Vulnerability")
    assert _dim(db.latest_assessment(conn, CVE), "Vulnerability")["score"] == 9

    db.clear_override(conn, target_kind="cve", target_id=CVE, field="dim:Vulnerability")
    repatch_cve(conn, cfg, CVE, "dim:Vulnerability")
    assert _dim(db.latest_assessment(conn, CVE), "Vulnerability") == base


def test_category_override_changes_criticality_and_recognizability(conn):
    cfg = _cfg()
    cats = cfg.criticality.get("categories", [])
    name = cats[0]["name"]
    _seed_scored(conn, cfg)
    db.save_override(conn, target_kind="cve", target_id=CVE, field="criticality_category",
                     value=name, reason="this is clearly an edge device")
    assert repatch_cve(conn, cfg, CVE, "criticality_category") is True

    after = db.latest_assessment(conn, CVE)
    crit = _dim(after, "Criticality")
    # Rule text distinguishes a dashboard override from the YAML overrides: map.
    assert "Analyst override (dashboard)" in crit["rule"]
    assert any("analyst reason" in e for e in crit["evidence"])
    # Recognizability also moves, since the category drives it too.
    assert any("analyst category" in e for e in _dim(after, "Recognizability")["evidence"])


def test_override_fields_are_the_six_dimensions_plus_category():
    fields = override_fields_for_cve(CVE)
    assert "dim:Criticality" in fields and "criticality_category" in fields
    assert len([f for f in fields if f.startswith("dim:")]) == 6


def test_repatch_returns_false_for_unscored_cve(conn):
    cfg = _cfg()
    assert repatch_cve(conn, cfg, "CVE-2026-00000", "dim:Effect") is False


def test_override_survives_a_full_rescore(conn):
    # run_scoring --rescore rebuilds every dimension from stored evidence; the
    # override must survive, or the README's "run --rescore for YAML changes"
    # advice would silently wipe dashboard corrections.
    cfg = _cfg()
    _seed_scored(conn, cfg)
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="10", reason="mass data loss")
    repatch_cve(conn, cfg, CVE, "dim:Effect")
    run_scoring(conn, cfg, [CVE], rescore=True)
    assert _dim(db.latest_assessment(conn, CVE), "Effect")["score"] == 10


def test_override_refreshes_the_report_change_pointer(conn):
    # Regression: repatch_cve used to keep the stale `previous` carried over from
    # the last scoring while writing a new scored_at, so the report's Change
    # column read "new" for a scored-once CVE an analyst had just edited.
    from valid.report import _change
    cfg = _cfg()
    before = _seed_scored_at(conn, cfg, "2020-01-01T00:00:00+00:00")
    assert _change(before) == "new"  # scored once, no prior assessment
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="10", reason="mass data loss observed")
    repatch_cve(conn, cfg, CVE, "dim:Effect")

    after = db.latest_assessment(conn, CVE)
    assert after["previous"]["scored_at"] == before["scored_at"]
    assert after["previous"]["total"] == before["total"]
    assert after["previous"]["tier"] == before["tier"]
    assert _change(after) != "new"  # the edit is reflected, not hidden


def test_override_tier_change_shows_in_change_column(conn):
    from valid.report import _change
    cfg = _cfg()
    before = _seed_scored_at(conn, cfg, "2020-01-01T00:00:00+00:00")
    for name in ("Criticality", "Accessibility", "Recuperability",
                 "Vulnerability", "Effect", "Recognizability"):
        db.save_override(conn, target_kind="cve", target_id=CVE, field=f"dim:{name}",
                         value="10", reason="analyst maxed every dimension")
    repatch_cve(conn, cfg, CVE, "dim:Effect")  # applies every active override

    after = db.latest_assessment(conn, CVE)
    assert after["total"] == 60
    assert after["tier"] != before["tier"]
    assert _change(after) == f"tier changed from {before['tier']}"


_ALL_DIMS = ("Criticality", "Accessibility", "Recuperability",
             "Vulnerability", "Effect", "Recognizability")


def test_previous_stays_at_baseline_across_edits(conn):
    # A chain of edits keeps `previous` anchored to the pipeline baseline, not the
    # immediately prior edit, so the Change column compares against the last
    # report rather than the analyst's own previous click.
    cfg = _cfg()
    seed = _seed_scored_at(conn, cfg, "2020-01-01T00:00:00+00:00")
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="5", reason="first edit")
    repatch_cve(conn, cfg, CVE, "dim:Effect")
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="7", reason="second edit")
    repatch_cve(conn, cfg, CVE, "dim:Effect")

    after = db.latest_assessment(conn, CVE)
    assert after["previous"]["scored_at"] == seed["scored_at"]
    assert after["previous"]["total"] == seed["total"]
    assert after["previous"]["tier"] == seed["tier"]


def test_reason_only_resave_keeps_a_promotion_visible(conn):
    # Promote (tier change), then re-save the same scores with a new reason. The
    # promotion must still show, not collapse to "no change".
    from valid.report import _change
    cfg = _cfg()
    before = _seed_scored_at(conn, cfg, "2020-01-01T00:00:00+00:00")
    for name in _ALL_DIMS:
        db.save_override(conn, target_kind="cve", target_id=CVE, field=f"dim:{name}",
                         value="10", reason="promote")
    repatch_cve(conn, cfg, CVE, "dim:Effect")
    promoted = db.latest_assessment(conn, CVE)
    assert _change(promoted) == f"tier changed from {before['tier']}"

    for name in _ALL_DIMS:  # same scores, new reason: a second edit
        db.save_override(conn, target_kind="cve", target_id=CVE, field=f"dim:{name}",
                         value="10", reason="clarified reason")
    repatch_cve(conn, cfg, CVE, "dim:Effect")
    after = db.latest_assessment(conn, CVE)
    assert after["tier"] == promoted["tier"]
    assert _change(after) == f"tier changed from {before['tier']}"


def test_edit_then_revert_reads_no_change(conn):
    # Edit a dimension, then clear it. Back at the baseline the last report showed,
    # so the Change column reads "no change", not a spurious delta.
    from valid.report import _change
    cfg = _cfg()
    before = _seed_scored_at(conn, cfg, "2020-01-01T00:00:00+00:00")
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="10", reason="edit")
    repatch_cve(conn, cfg, CVE, "dim:Effect")
    db.clear_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect")
    repatch_cve(conn, cfg, CVE, "dim:Effect")

    after = db.latest_assessment(conn, CVE)
    assert after["total"] == before["total"] and after["tier"] == before["tier"]
    assert _change(after) == "no change"


def test_rescore_after_a_patch_anchors_previous_to_the_baseline(conn):
    # A pipeline rescore that supersedes an analyst patch must compare against the
    # last pipeline score (the baseline), not the analyst's intermediate edit, so
    # the Change column stays honest when the automatic KEV re-tier fires after an
    # edit (bug #50, via the rescore path).
    cfg = _cfg()
    seed = _seed_scored_at(conn, cfg, "2020-01-01T00:00:00+00:00")
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="10", reason="analyst edit")
    repatch_cve(conn, cfg, CVE, "dim:Effect")
    run_scoring(conn, cfg, [CVE], rescore=True)

    after = db.latest_assessment(conn, CVE)
    assert after["previous"]["scored_at"] == seed["scored_at"]
    assert after["previous"]["total"] == seed["total"]
    assert after["previous"]["tier"] == seed["tier"]


def test_rescore_resets_the_change_anchor(conn):
    # A --rescore is a fresh pipeline score: the next edit anchors against it, not
    # an edit made before the rescore.
    cfg = _cfg()
    _seed_scored_at(conn, cfg, "2020-01-01T00:00:00+00:00")
    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Effect",
                     value="10", reason="edit before rescore")
    repatch_cve(conn, cfg, CVE, "dim:Effect")
    run_scoring(conn, cfg, [CVE], rescore=True)
    rescored = db.latest_assessment(conn, CVE)
    assert "analyst_patched" not in rescored  # a pipeline row carries no marker

    db.save_override(conn, target_kind="cve", target_id=CVE, field="dim:Vulnerability",
                     value="9", reason="edit after rescore")
    repatch_cve(conn, cfg, CVE, "dim:Vulnerability")
    after = db.latest_assessment(conn, CVE)
    assert after["previous"]["scored_at"] == rescored["scored_at"]


def test_db_category_wins_over_yaml_after_rescore(conn):
    cfg = _cfg()
    cats = cfg.criticality["categories"]
    yaml_cat, db_cat = cats[0]["name"], cats[1]["name"]
    cfg.criticality.setdefault("overrides", {})[CVE] = yaml_cat  # YAML override
    _seed_scored(conn, cfg)
    db.save_override(conn, target_kind="cve", target_id=CVE, field="criticality_category",
                     value=db_cat, reason="analyst says otherwise")
    repatch_cve(conn, cfg, CVE, "criticality_category")
    run_scoring(conn, cfg, [CVE], rescore=True)
    crit = _dim(db.latest_assessment(conn, CVE), "Criticality")
    # The dashboard override, not the YAML one, is the source after a rescore.
    assert "Analyst override (dashboard)" in crit["rule"]
    assert db_cat in crit["rule"]
