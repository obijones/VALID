"""PR 2 instrumentation: the source_fetch and pipeline_runs/pipeline_stages tables
and their writers. Covers the db helpers, run_collectors recording an outcome per
source (success and failure), and the PipelineTracker / NullTracker behavior,
including that bookkeeping is best-effort and never raises.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from valid import db
from valid.collectors import run_collectors
from valid.instrument import COLLECT_NEW_CVES_KEY, NullTracker, PipelineTracker

from .conftest import ROOT

CONFIG = str(ROOT / "config")


@pytest.fixture
def conn(tmp_path):
    c = db.connect(str(tmp_path / "valid.db"))
    yield c
    c.close()


# ---- migration + helpers ----

def test_migration_creates_tables(conn):
    for t in ("source_fetch", "pipeline_runs", "pipeline_stages"):
        assert db.has_table(conn, t)


def test_record_source_fetch_ok_and_error(conn):
    db.record_source_fetch(conn, source_id="feedA", started_at=db.utcnow(precise=True),
                           status="ok", items_seen=10, items_new=3,
                           stats_json=json.dumps({"seen": 10, "new": 3}))
    db.record_source_fetch(conn, source_id="feedB", started_at=db.utcnow(precise=True),
                           status="error", http_code=503, error="ServerError")
    rows = {r["source_id"]: r for r in conn.execute("SELECT * FROM source_fetch")}
    assert rows["feedA"]["status"] == "ok" and rows["feedA"]["items_new"] == 3
    assert rows["feedB"]["status"] == "error" and rows["feedB"]["http_code"] == 503


def test_run_and_stage_lifecycle(conn):
    run_id = db.start_run(conn, trigger="run")
    sid = db.start_stage(conn, run_id, "claims")
    row = conn.execute("SELECT * FROM pipeline_stages WHERE id=?", (sid,)).fetchone()
    assert row["finished_at"] is None  # in progress
    db.update_stage_counts(conn, sid, planned=92, done=0)
    db.update_stage_counts(conn, sid, done=92)  # COALESCE keeps planned
    db.finish_stage(conn, sid, status="ok")
    db.finish_run(conn, run_id, "success")
    s = conn.execute("SELECT * FROM pipeline_stages WHERE id=?", (sid,)).fetchone()
    r = conn.execute("SELECT * FROM pipeline_runs WHERE id=?", (run_id,)).fetchone()
    assert s["planned_count"] == 92 and s["done_count"] == 92 and s["status"] == "ok"
    assert s["finished_at"] is not None
    assert r["finished_at"] is not None and r["status"] == "success"


# ---- run_collectors records an outcome per source ----

def _ok_collector(src, conn, client, defaults):
    return {"seen": 5, "new": 2, "updated": 0}


def _bad_collector(src, conn, client, defaults):
    raise RuntimeError("boom")


def test_run_collectors_records_success_and_failure(conn, monkeypatch):
    from valid import collectors
    monkeypatch.setitem(collectors.COLLECTORS, "ok", _ok_collector)
    monkeypatch.setitem(collectors.COLLECTORS, "bad", _bad_collector)
    run_id = db.start_run(conn, trigger="run")
    sources = [{"id": "good", "type": "ok"}, {"id": "dead", "type": "bad"}]
    results = run_collectors(sources, conn, client=None, defaults={}, run_id=run_id)
    assert "error" in results["dead"] and "error" not in results["good"]
    rows = {r["source_id"]: r for r in conn.execute("SELECT * FROM source_fetch")}
    assert rows["good"]["status"] == "ok" and rows["good"]["items_new"] == 2
    assert rows["good"]["run_id"] == run_id
    assert rows["dead"]["status"] == "error"
    # stats_json round-trips the collector result
    assert json.loads(rows["good"]["stats_json"])["seen"] == 5


def test_run_collectors_without_table_does_not_raise(tmp_path, monkeypatch):
    """A database that predates source_fetch still collects; recording self-skips."""
    import sqlite3
    raw = sqlite3.connect(str(tmp_path / "bare.db"))
    raw.row_factory = sqlite3.Row
    raw.executescript(db.SCHEMA)  # base schema only, no migrations, no source_fetch
    from valid import collectors
    monkeypatch.setitem(collectors.COLLECTORS, "ok", _ok_collector)
    results = run_collectors([{"id": "good", "type": "ok"}], raw, client=None, defaults={})
    assert results["good"]["new"] == 2
    assert not db.has_table(raw, "source_fetch")
    raw.close()


# ---- tracker ----

def test_pipeline_tracker_begin_closes_previous(conn):
    run_id = db.start_run(conn, trigger="run")
    t = PipelineTracker(conn, run_id)
    t.begin("collect")
    t.counts(planned=3, done=3)
    t.begin("enrich")  # closes collect as ok
    t.fail()
    t.finish("error")  # closes enrich as error, finishes run
    stages = {r["stage"]: r for r in conn.execute("SELECT * FROM pipeline_stages ORDER BY id")}
    assert stages["collect"]["status"] == "ok" and stages["collect"]["done_count"] == 3
    assert stages["enrich"]["status"] == "error"
    assert all(s["finished_at"] is not None for s in stages.values())
    run = conn.execute("SELECT * FROM pipeline_runs WHERE id=?", (run_id,)).fetchone()
    assert run["status"] == "error"


def test_null_tracker_is_noop(conn):
    t = NullTracker()
    t.begin("x"); t.counts(1, 1); t.fail(); t.finish("success")
    assert conn.execute("SELECT COUNT(*) c FROM pipeline_stages").fetchone()["c"] == 0


def test_tracker_bookkeeping_is_best_effort(conn):
    run_id = db.start_run(conn, trigger="run")
    t = PipelineTracker(conn, run_id)
    t.begin("collect")
    conn.close()  # subsequent writes will fail
    t.counts(done=1)   # must not raise
    t.finish("success")  # must not raise


# ---- end-to-end: the `run` command drives the tracker in main() ----

from valid.instrument import STAGE_ORDER as _STAGE_ORDER  # the one source of truth


def _stub_pipeline(monkeypatch, *, claims_raises=False):
    """Replace the network/LLM stages in the valid.cli namespace with cheap stubs,
    so main(['run']) exercises the real tracker wiring without egress or spend."""
    import valid.cli as cli

    monkeypatch.setattr(cli, "run_collectors",
                        lambda sources, conn, client, defaults, run_id=None: {})
    monkeypatch.setattr(cli, "run_enrichment",
                        lambda conn, client, ids, key: {"nvd": {"fetched": 0}})
    monkeypatch.setattr(cli, "follow_stage",
                        lambda conn, days, **kw: SimpleNamespace(selected=0, fetched=0))

    def _claims(conn, days, **kw):
        if claims_raises:
            raise RuntimeError("claims boom")
        return SimpleNamespace(selected=0, extracted=0)
    monkeypatch.setattr(cli, "claims_stage", _claims)
    monkeypatch.setattr(cli, "triage_stage",
                        lambda conn, days, **kw: SimpleNamespace(selected=0, triaged=0))
    monkeypatch.setattr(cli, "eei_stage",
                        lambda conn, days, **kw: SimpleNamespace(selected=0, written=0))


def test_run_records_all_stages_in_order(tmp_path, monkeypatch):
    from valid.cli import main
    _stub_pipeline(monkeypatch)
    monkeypatch.delenv("TRIGGER_UNIT", raising=False)  # no triggering unit: a manual run
    dbp = tmp_path / "valid.db"
    rc = main(["--db", str(dbp), "--config-dir", CONFIG, "run",
               "--out", str(tmp_path / "reports")])
    assert rc == 0
    conn = db.connect(str(dbp))
    runs = conn.execute("SELECT * FROM pipeline_runs").fetchall()
    assert len(runs) == 1 and runs[0]["status"] == "success"
    assert runs[0]["finished_at"] is not None and runs[0]["pid"] > 0
    assert runs[0]["trigger"] == "manual"  # no TRIGGER_UNIT in the test env
    stages = conn.execute("SELECT * FROM pipeline_stages ORDER BY id").fetchall()
    assert [s["stage"] for s in stages] == _STAGE_ORDER
    assert all(s["finished_at"] is not None for s in stages)
    conn.close()


@pytest.mark.parametrize("unit,expected", [
    ("valid-run.timer", "timer"),
    ("valid-ondemand.path", "ondemand"),
])
def test_run_trigger_from_trigger_unit(tmp_path, monkeypatch, unit, expected):
    """systemd names the activating unit in TRIGGER_UNIT, so a scheduled run and
    the dashboard's on-demand run are recorded distinctly through the real run
    path (not just the unit-tested helper)."""
    from valid.cli import main
    _stub_pipeline(monkeypatch)
    monkeypatch.setenv("TRIGGER_UNIT", unit)
    dbp = tmp_path / "valid.db"
    main(["--db", str(dbp), "--config-dir", CONFIG, "run", "--out", str(tmp_path / "r")])
    conn = db.connect(str(dbp))
    assert conn.execute("SELECT trigger FROM pipeline_runs").fetchone()["trigger"] == expected
    conn.close()


def test_run_freezes_new_article_cve_count_excluding_revisions(tmp_path, monkeypatch):
    """The collect stage freezes a count of distinct CVEs on articles FIRST collected
    this run (the Stats tab reads it). An article revised this run was first seen
    earlier, so it is excluded; and a later revision never changes the stored count.
    Drives the real main() run path with a collect stub that inserts and revises."""
    import valid.cli as cli
    from valid.cli import main
    _stub_pipeline(monkeypatch)
    dbp = tmp_path / "valid.db"
    # Pre-seed an older article (first collected well before this run) with its CVEs.
    pre = db.connect(str(dbp))
    old = db.insert_article(pre, source_id="thehackernews", url="old", title="old",
                            content_hash="h-old", fetched_at="2020-01-01T00:00:00+00:00",
                            kind="feed")
    db.set_article_cves(pre, old, ["CVE-2020-1111", "CVE-2020-2222"])
    pre.commit(); pre.close()

    def _collect_stub(sources, conn, client, defaults, run_id=None):
        new = db.insert_article(conn, source_id="thehackernews", url="new", title="new",
                                content_hash="h-new", kind="feed")  # first seen this run
        db.set_article_cves(conn, new, ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])
        changed = conn.execute("SELECT * FROM articles WHERE url='old'").fetchone()
        db.revise_article(conn, changed, title="old v2", content_hash="h-old2")
        return {"thehackernews": {"new": 1, "updated": 1}}
    monkeypatch.setattr(cli, "run_collectors", _collect_stub)

    rc = main(["--db", str(dbp), "--config-dir", CONFIG, "run", "--out", str(tmp_path / "r")])
    assert rc == 0

    conn = db.connect(str(dbp))
    frozen = json.loads(conn.execute(
        "SELECT stats_json FROM pipeline_stages WHERE stage='collect'").fetchone()["stats_json"])
    assert frozen[COLLECT_NEW_CVES_KEY] == 3   # only the new article; revised one excluded

    # A later revision of the new article must not change the already-frozen count.
    again = conn.execute("SELECT * FROM articles WHERE url='new'").fetchone()
    db.revise_article(conn, again, title="new v2", content_hash="h-new2")
    conn.commit()
    after = json.loads(conn.execute(
        "SELECT stats_json FROM pipeline_stages WHERE stage='collect'").fetchone()["stats_json"])
    assert after[COLLECT_NEW_CVES_KEY] == 3
    conn.close()


def test_run_survives_a_failing_stage(tmp_path, monkeypatch):
    from valid.cli import main
    _stub_pipeline(monkeypatch, claims_raises=True)
    dbp = tmp_path / "valid.db"
    rc = main(["--db", str(dbp), "--config-dir", CONFIG, "run", "--out", str(tmp_path / "r")])
    assert rc == 0  # a stage failure never fails the run
    conn = db.connect(str(dbp))
    stages = {s["stage"]: s for s in conn.execute("SELECT * FROM pipeline_stages")}
    assert stages["claims"]["status"] == "error"
    assert stages["eei"]["status"] == "ok"  # later stages still ran
    assert conn.execute("SELECT status FROM pipeline_runs").fetchone()["status"] == "success"
    conn.close()


def test_standalone_collect_records_no_run(tmp_path, monkeypatch):
    from valid.cli import main
    _stub_pipeline(monkeypatch)
    dbp = tmp_path / "valid.db"
    main(["--db", str(dbp), "--config-dir", CONFIG, "collect"])
    conn = db.connect(str(dbp))
    assert conn.execute("SELECT COUNT(*) c FROM pipeline_runs").fetchone()["c"] == 0
    assert conn.execute("SELECT COUNT(*) c FROM pipeline_stages").fetchone()["c"] == 0
    conn.close()
