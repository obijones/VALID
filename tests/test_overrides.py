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
