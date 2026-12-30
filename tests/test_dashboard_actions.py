"""Phase 5 PR2 dashboard write actions: CSRF guard, server-side validation, the
read-write-but-never-migrate connection, the schema-lag disable, and that each
action persists and shows up on the re-rendered page.

Needs the `web` extra; skipped cleanly without it (CI installs it, so 0 skips).
"""
from __future__ import annotations

import hashlib

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from valid import db  # noqa: E402
from valid.carver import score_item  # noqa: E402
from valid.cluster import assign_non_cve_items  # noqa: E402
from valid.config import load_config  # noqa: E402
from valid.dashboard import create_app  # noqa: E402
from valid.pipeline import build_inputs  # noqa: E402
from valid.triage import FactKind, ItemType, StoryFact, Triage, process_triage  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")
CVE = "CVE-2026-77777"
HX = {"HX-Request": "true"}


def _seed(tmp_path):
    path = str(tmp_path / "valid.db")
    conn = db.connect(path)
    cfg = load_config(CONFIG)
    conn.execute("INSERT INTO items (cve_id, first_seen, origins, last_activity) "
                 "VALUES (?,?,?,?)", (CVE, db.utcnow(), '["f"]', db.utcnow()))
    a = score_item(build_inputs(conn, cfg, CVE), cfg.rubric)
    a["scored_at"] = db.utcnow(precise=True)
    a["facts"] = {"title": "Test CVE"}
    db.save_assessment(conn, a)
    aid = db.insert_article(conn, source_id="f", url="u/a", title="Breach", published="raw",
                            published_iso=db.utcnow(), summary="s", full_text="b",
                            content_hash="ha", kind="feed")
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="", data_sensitivity="",
               category_rationale="", facts=[StoryFact(kind=FactKind.DATA_EXPOSED,
               value="names", supporting_sentence="Acme exposed names.")])
    db.save_triage(conn, aid, process_triage(t, "Acme exposed names."), content_hash="ha",
                   source="model")
    conn.commit()
    conn.close()
    return path, aid


def _client(path):
    # base_url host is loopback, so the Host guard passes; add HX per write.
    return TestClient(create_app(path, config_dir=CONFIG, default_days=0),
                      base_url="http://localhost")


def _dim(path, cve, name):
    conn = db.connect(path)
    try:
        return next(d for d in db.latest_assessment(conn, cve)["dimensions"]
                    if d["dimension"] == name)
    finally:
        conn.close()


# ---- CSRF / guard ----

def test_post_without_hx_header_is_refused_and_writes_nothing(tmp_path):
    path, _ = _seed(tmp_path)
    c = _client(path)
    r = c.post(f"/cve/{CVE}/dimension", data={"dimension": "Effect", "score": "9",
                                              "reason": "x"})  # no HX header
    assert r.status_code == 403
    conn = db.connect(path)
    assert db.get_overrides(conn, "cve", CVE) == []
    conn.close()


def test_post_from_nonloopback_host_is_refused(tmp_path):
    path, _ = _seed(tmp_path)
    c = _client(path)
    r = c.post(f"/cve/{CVE}/dimension", headers={**HX, "Host": "evil.example"},
               data={"dimension": "Effect", "score": "9", "reason": "x"})
    assert r.status_code == 403


# ---- CVE actions ----

def test_dimension_override_persists_and_rerenders(tmp_path):
    path, _ = _seed(tmp_path)
    c = _client(path)
    r = c.post(f"/cve/{CVE}/dimension", headers=HX,
               data={"dimension": "Effect", "score": "5", "reason": "mass data loss"})
    assert r.status_code == 200
    assert "mass data loss" in r.text
    assert _dim(path, CVE, "Effect")["score"] == 5


def test_dimension_validation(tmp_path):
    path, _ = _seed(tmp_path)
    c = _client(path)
    assert c.post(f"/cve/{CVE}/dimension", headers=HX,
                  data={"dimension": "Nope", "score": "9", "reason": "x"}).status_code == 422
    assert c.post(f"/cve/{CVE}/dimension", headers=HX,
                  data={"dimension": "Effect", "score": "99", "reason": "x"}).status_code == 422
    # v2 scores are 1 to 5, so 6 is out of range.
    assert c.post(f"/cve/{CVE}/dimension", headers=HX,
                  data={"dimension": "Effect", "score": "6", "reason": "x"}).status_code == 422
    # A blank reason is rejected on its own (score is in range here).
    assert c.post(f"/cve/{CVE}/dimension", headers=HX,
                  data={"dimension": "Effect", "score": "3", "reason": "   "}).status_code == 422


def test_category_override_clears_a_criticality_dim_override(tmp_path):
    path, _ = _seed(tmp_path)
    cats = load_config(CONFIG).criticality["categories"]
    c = _client(path)
    c.post(f"/cve/{CVE}/dimension", headers=HX,
           data={"dimension": "Criticality", "score": "3", "reason": "low"})
    c.post(f"/cve/{CVE}/category", headers=HX,
           data={"category": cats[0]["name"], "reason": "edge device"})
    conn = db.connect(path)
    fields = {o["field"] for o in db.get_overrides(conn, "cve", CVE)}
    conn.close()
    assert "criticality_category" in fields and "dim:Criticality" not in fields


def test_category_rejects_unknown(tmp_path):
    path, _ = _seed(tmp_path)
    c = _client(path)
    assert c.post(f"/cve/{CVE}/category", headers=HX,
                  data={"category": "not-a-real-category", "reason": "x"}).status_code == 422


def test_revert_restores_baseline(tmp_path):
    path, _ = _seed(tmp_path)
    base = _dim(path, CVE, "Vulnerability")["score"]
    c = _client(path)
    c.post(f"/cve/{CVE}/dimension", headers=HX,
           data={"dimension": "Vulnerability", "score": "5", "reason": "poc"})
    assert _dim(path, CVE, "Vulnerability")["score"] == 5
    c.post(f"/cve/{CVE}/revert", headers=HX, data={"field": "dim:Vulnerability"})
    assert _dim(path, CVE, "Vulnerability")["score"] == base


# ---- non-CVE actions ----

def test_not_relevant_hides_card(tmp_path):
    path, aid = _seed(tmp_path)
    c = _client(path)
    assert f"article:{aid}" in c.get("/?days=0").text
    r = c.post(f"/noncve/article:{aid}/not_relevant", headers=HX,
               data={"reason": "duplicate", "days": "0"})
    assert r.status_code == 200
    # The card's action form (keyed by card_id) is gone from the item list.
    assert f"/noncve/article:{aid}/not_relevant" not in r.text


def test_noncve_revert_from_panel(tmp_path):
    path, aid = _seed(tmp_path)
    c = _client(path)
    c.post(f"/noncve/article:{aid}/not_relevant", headers=HX,
           data={"reason": "dup", "days": "0"})
    conn = db.connect(path)
    assert db.get_overrides(conn, "non_cve", f"article:{aid}")
    conn.close()
    c.post(f"/noncve/article:{aid}/revert", headers=HX,
           data={"value": "not_relevant", "days": "0"})
    conn = db.connect(path)
    assert db.get_overrides(conn, "non_cve", f"article:{aid}") == []
    conn.close()


def test_noncve_validation(tmp_path):
    path, aid = _seed(tmp_path)
    c = _client(path)
    assert c.post(f"/noncve/article:{aid}/not_relevant", headers=HX,
                  data={"reason": "  ", "days": "0"}).status_code == 422
    assert c.post(f"/noncve/article:{aid}/category", headers=HX,
                  data={"value": "", "days": "0"}).status_code == 422
    # junk card ids and a merge into a missing / self article are refused.
    assert c.post("/noncve/garbage/ack", headers=HX, data={"days": "0"}).status_code == 422
    assert c.post("/noncve/article:999999/ack", headers=HX,
                  data={"days": "0"}).status_code == 404
    assert c.post(f"/noncve/article:{aid}/merge", headers=HX,
                  data={"value": f"article:{aid}", "days": "0"}).status_code == 422


def test_noncve_category_validated_against_item_type(tmp_path):
    path, aid = _seed(tmp_path)  # a vendor_breach card
    c = _client(path)
    # An unknown category is refused with the valid list in the message.
    bad = c.post(f"/noncve/article:{aid}/category", headers=HX,
                 data={"value": "not-a-breach-role", "days": "0"})
    assert bad.status_code == 422 and "vendor_breach" in bad.text
    # A real Criticality category is a valid vendor_breach role.
    good_cat = load_config(CONFIG).criticality["categories"][0]["name"]
    ok = c.post(f"/noncve/article:{aid}/category", headers=HX,
                data={"value": good_cat, "days": "0"})
    assert ok.status_code == 200
    conn = db.connect(path)
    assert any(o["field"] == "category" and o["value"] == good_cat
               for o in db.get_overrides(conn, "non_cve", f"article:{aid}"))
    conn.close()


def _seed_two_clustered(tmp_path):
    path = str(tmp_path / "valid.db")
    conn = db.connect(path)
    ids = []
    for u, text in (("u/a", "Acme breach one."), ("u/b", "Acme breach two.")):
        aid = db.insert_article(conn, source_id="f", url=u, title="Breach", published="raw",
                                published_iso=db.utcnow(), summary="s", full_text="b",
                                content_hash="h" + u, kind="feed")
        t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="", data_sensitivity="",
                   category_rationale="", facts=[StoryFact(kind=FactKind.DATA_EXPOSED,
                   value="names", supporting_sentence=text)])
        db.save_triage(conn, aid, process_triage(t, text), content_hash="h" + u, source="model")
        ids.append(aid)
    assign_non_cve_items(conn)
    conn.commit()
    conn.close()
    return path, ids


def test_detach_through_endpoint_splits_a_clustered_item(tmp_path):
    path, (a, b) = _seed_two_clustered(tmp_path)
    c = _client(path)
    before = c.get("/?days=0").text.count('/category"')  # one category form per card
    assert before == 1  # a and b are one clustered card
    r = c.post(f"/noncve/article:{b}/detach", headers=HX,
               data={"reason": "unrelated", "days": "0"})
    assert r.status_code == 200
    assert r.text.count('/category"') == 2  # now two cards


# ---- static assets + wiring ----

def test_htmx_is_vendored_and_served(tmp_path):
    path, _ = _seed(tmp_path)
    c = _client(path)
    assert '<script src="/static/htmx.min.js">' in c.get("/").text
    js = c.get("/static/htmx.min.js")
    assert js.status_code == 200 and b"htmx" in js.content


# ---- schema lag (Option A: pipeline owns migrations) ----

def test_actions_stay_enabled_when_db_is_one_migration_behind(tmp_path):
    # A later migration (alerts_sent, _m015) must not disable dashboard actions:
    # the gate checks for analyst_overrides, not the latest schema version.
    path, _ = _seed(tmp_path)
    conn = db.connect(path)
    conn.execute("DROP TABLE alerts_sent")
    conn.execute("DELETE FROM schema_version")
    conn.execute("INSERT INTO schema_version (version) VALUES (14)")  # has overrides, pre-_m015
    conn.commit()
    conn.close()
    c = _client(path)
    assert "Actions are disabled" not in c.get(f"/cve/{CVE}").text
    r = c.post(f"/cve/{CVE}/dimension", headers=HX,
               data={"dimension": "Effect", "score": "5", "reason": "still works"})
    assert r.status_code == 200


def test_actions_disabled_without_overrides_table(tmp_path):
    path, _ = _seed(tmp_path)
    conn = db.connect(path)
    conn.execute("DROP TABLE analyst_overrides")
    conn.execute("DELETE FROM schema_version")
    conn.execute("INSERT INTO schema_version (version) VALUES (13)")  # pre-_m014
    conn.commit()
    conn.close()
    before = hashlib.sha256(open(path, "rb").read()).digest()

    c = _client(path)
    idx = c.get("/?days=0")
    assert idx.status_code == 200 and "Actions are disabled" not in idx.text  # index has no banner
    detail = c.get(f"/cve/{CVE}")
    assert "Actions are disabled" in detail.text  # detail explains why
    r = c.post(f"/cve/{CVE}/dimension", headers=HX,
               data={"dimension": "Effect", "score": "9", "reason": "x"})
    assert r.status_code == 409
    after = hashlib.sha256(open(path, "rb").read()).digest()
    assert before == after  # a refused write never touched the file
