"""PR 6 Stats tab: the pure run-history view, the frozen distinct-new-CVE count, and
the /stats route (populated table, empty state, and a pre-instrumentation database).

The three per-run CVE counts are deliberately distinct: CVEs newly scored this run,
distinct CVE identifiers on articles first collected this run, and CVEs in the run's
report. A count must read "not recorded" when the run never recorded it, and "0" only
when the run recorded none.

The new-article count is frozen into the collect stage's stats at run time, not
recomputed at read time: revise_article resets an article's fetched_at, so a window
join would move its CVEs into a later run and rewrite history (proven below).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from valid import db
from valid.instrument import COLLECT_NEW_CVES_KEY
from valid.dashboard.stats import build_run_row, build_runs_view
from valid.dashboard.today import FAILED, INTERRUPTED, RUNNING, SUCCEEDED

NOW = datetime(2026, 12, 29, 18, 20, tzinfo=timezone.utc)


def _iso(dt):
    return dt.isoformat() if dt else None


def _run(*, started_min_ago=10, finished_min_ago=2, status="success",
         trigger="timer", pid=4242):
    return {"id": 1, "trigger": trigger, "status": status, "pid": pid,
            "started_at": _iso(NOW - timedelta(minutes=started_min_ago)),
            "finished_at": _iso(NOW - timedelta(minutes=finished_min_ago))
            if finished_min_ago is not None else None}


def _stage(name, *, done=None, planned=None, stats_json=None, status="ok"):
    return {"stage": name, "started_at": _iso(NOW - timedelta(minutes=9)),
            "finished_at": _iso(NOW - timedelta(minutes=8)), "status": status,
            "planned_count": planned, "done_count": done, "stats_json": stats_json}


def _collect(new_cves=None, **extra):
    """A collect stage whose stats carry the frozen new-CVE count when given."""
    data = dict(extra)
    if new_cves is not None:
        data[COLLECT_NEW_CVES_KEY] = new_cves
    return _stage("collect", stats_json=json.dumps(data) if data else None)


def _record(run, stages, *, alive=None):
    return {"run": run, "stages": stages, "alive": alive}


# ---- pure view ----

def test_finished_run_has_duration_and_all_counts():
    row = build_run_row(_record(
        _run(trigger="ondemand"),
        [_collect(new_cves=116, thehackernews={"new": 3}),
         _stage("score", done=17), _stage("report", stats_json='{"assessments": 120}')]), NOW)
    assert row["state"] == SUCCEEDED
    assert row["duration"] == "8m"          # 10 to 2 minutes ago
    assert row["trigger"] == "on-demand"    # stored "ondemand"
    assert row["cves_scored"] == 17
    assert row["new_article_cves"] == 116
    assert row["cves_in_report"] == 120


def test_running_run_has_no_duration():
    row = build_run_row(_record(
        _run(finished_min_ago=None, status=None), [_collect()], alive=True), NOW)
    assert row["state"] == RUNNING
    assert row["duration"] is None          # no end: elapsed would grow forever


def test_interrupted_run_has_no_duration():
    row = build_run_row(_record(
        _run(finished_min_ago=None, status=None), [_collect()], alive=False), NOW)
    assert row["state"] == INTERRUPTED
    assert row["duration"] is None


def test_failed_run_still_has_duration():
    row = build_run_row(_record(_run(status="error"), [_stage("score", done=3)]), NOW)
    assert row["state"] == FAILED
    assert row["duration"] == "8m"


def test_missing_stages_are_not_recorded_not_zero():
    row = build_run_row(_record(_run(), [_stage("report", stats_json='{"assessments": 5}')]), NOW)
    assert row["cves_scored"] is None       # score stage absent
    assert row["new_article_cves"] is None  # collect stage absent
    assert row["cves_in_report"] == 5


def test_recorded_zero_is_zero_not_none():
    row = build_run_row(_record(
        _run(), [_collect(new_cves=0), _stage("score", done=0),
                 _stage("report", stats_json='{"assessments": 0}')]), NOW)
    assert row["cves_scored"] == 0
    assert row["new_article_cves"] == 0
    assert row["cves_in_report"] == 0


def test_new_article_cves_missing_key_is_not_recorded():
    # A collect stage that ran before the metric existed: stats present, key absent.
    row = build_run_row(_record(_run(), [_collect(bleepingcomputer={"new": 1})]), NOW)
    assert row["new_article_cves"] is None


def test_report_json_malformed_or_missing_key_is_not_recorded():
    assert build_run_row(_record(_run(), [_stage("report", stats_json="{not json")]), NOW)[
        "cves_in_report"] is None
    assert build_run_row(_record(_run(), [_stage("report", stats_json='{"other": 1}')]), NOW)[
        "cves_in_report"] is None
    assert build_run_row(_record(_run(), [_stage("report", stats_json=None)]), NOW)[
        "cves_in_report"] is None


def test_last_score_stage_wins_when_rerun():
    row = build_run_row(_record(
        _run(), [_stage("score", done=2), _stage("score", done=9)]), NOW)
    assert row["cves_scored"] == 9


def test_build_runs_view_preserves_order():
    rows = build_runs_view([
        _record(_run(trigger="manual"), []),
        _record(_run(trigger="ondemand"), []),
    ], NOW)
    assert [r["trigger"] for r in rows] == ["manual", "on-demand"]


# ---- read helper and the reason the count is frozen, not re-queried ----

def _article(conn, url, cves, fetched_at):
    aid = db.insert_article(conn, source_id="thehackernews", url=url, title="t",
                            content_hash=url, fetched_at=fetched_at, kind="feed")
    db.set_article_cves(conn, aid, cves)
    return aid


def test_distinct_article_cves_in_window(tmp_path):
    """Distinct CVE identifiers, not articles: one article with many CVEs counts them
    all; two articles sharing a CVE count it once; an article outside the window is
    excluded."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    start, end = "2026-12-29T14:00:00+00:00", "2026-12-29T14:05:00+00:00"
    _article(conn, "u1", ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"],
             "2026-12-29T14:01:00+00:00")           # 3 CVEs, in window
    _article(conn, "u2", ["CVE-2026-0001"], "2026-12-29T14:02:00+00:00")  # shared, in window
    _article(conn, "u3", ["CVE-2026-9999"], "2026-12-29T13:00:00+00:00")  # before window
    conn.commit()
    assert db.distinct_article_cves_in_window(conn, start, end) == 3
    conn.close()


def test_distinct_cves_excludes_articles_first_seen_before_window(tmp_path):
    """An article revised in the window but first collected earlier is excluded: it
    has an article_revisions row dated before the window start."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    start, end = "2026-12-29T14:00:00+00:00", "2026-12-29T14:05:00+00:00"
    x = _article(conn, "x", ["CVE-2026-0001", "CVE-2026-0002"], "2026-12-29T14:01:00+00:00")
    conn.execute(
        "INSERT INTO article_revisions (article_id, content_hash, title, summary, "
        "full_text, published, published_iso, fetched_at, superseded_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (x, "old", None, None, None, None, None,
         "2026-12-29T13:00:00+00:00", "2026-12-29T14:01:00+00:00"))  # first seen before window
    _article(conn, "y", ["CVE-2026-0003"], "2026-12-29T14:02:00+00:00")  # genuinely new
    conn.commit()
    assert db.distinct_article_cves_in_window(conn, start, end) == 1  # only y's CVE
    conn.close()


def test_revision_moves_article_out_of_its_window_so_count_is_frozen(tmp_path):
    """A revision resets fetched_at, so the first run's window no longer sees the
    article (why a read-time join is unsafe). The frozen snapshot the collect stage
    stored is what the Stats row shows, and it does not change."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    w1_start, w1_end = "2026-12-29T14:00:00+00:00", "2026-12-29T14:05:00+00:00"
    _article(conn, "u1", ["CVE-2026-0001", "CVE-2026-0002"], "2026-12-29T14:01:00+00:00")
    conn.commit()
    frozen = db.distinct_article_cves_in_window(conn, w1_start, w1_end)
    assert frozen == 2
    # Later run revises the same URL: revise_article resets fetched_at to now.
    current = conn.execute("SELECT * FROM articles WHERE url = 'u1'").fetchone()
    db.revise_article(conn, current, title="updated", content_hash="h2")
    conn.commit()
    assert db.distinct_article_cves_in_window(conn, w1_start, w1_end) == 0  # left window 1
    conn.close()
    # The Stats row reads the frozen value from the collect stage, so it is unchanged.
    row = build_run_row(_record(_run(), [_collect(new_cves=frozen)]), NOW)
    assert row["new_article_cves"] == 2


# ---- route ----

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from valid.dashboard import create_app  # noqa: E402
from valid.dashboard import today as T  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")


def _client(path):
    return TestClient(create_app(path, config_dir=CONFIG, default_days=7))


def test_stats_empty_state_when_no_runs(tmp_path):
    path = str(tmp_path / "v.db")
    db.connect(path).close()  # migrated, but no runs recorded
    r = _client(path).get("/stats")
    assert r.status_code == 200
    assert "No pipeline runs in the last 7 days" in r.text


def test_stats_empty_state_without_pipeline_tables(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    conn.executescript("DROP TABLE source_fetch; DROP TABLE pipeline_stages; DROP TABLE pipeline_runs;")
    conn.commit(); conn.close()
    r = _client(path).get("/stats")
    assert r.status_code == 200
    assert "not in this database yet" in r.text


def test_stats_populated_run_shows_counts_and_trigger(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    now = datetime.now(timezone.utc)
    start = (now - timedelta(minutes=10)).isoformat()
    finish = (now - timedelta(minutes=2)).isoformat()  # 8-minute run
    cur = conn.execute(
        "INSERT INTO pipeline_runs (started_at, finished_at, trigger, status, pid) VALUES (?,?,?,?,?)",
        (start, finish, "ondemand", "success", 4242))
    rid = cur.lastrowid
    conn.execute(
        "INSERT INTO pipeline_stages (run_id, stage, started_at, finished_at, stats_json, status) VALUES (?,?,?,?,?,?)",
        (rid, "collect", start, start, json.dumps({"__new_cves__": 3}), "ok"))
    conn.execute(
        "INSERT INTO pipeline_stages (run_id, stage, started_at, finished_at, done_count, status) VALUES (?,?,?,?,?,?)",
        (rid, "score", start, finish, 17, "ok"))
    conn.execute(
        "INSERT INTO pipeline_stages (run_id, stage, started_at, finished_at, stats_json, status) VALUES (?,?,?,?,?,?)",
        (rid, "report", start, finish, '{"assessments": 120}', "ok"))
    conn.commit(); conn.close()
    r = _client(path).get("/stats")
    assert r.status_code == 200
    assert "Succeeded" in r.text
    assert "on-demand" in r.text
    assert "8m" in r.text
    assert "<td>17</td>" in r.text    # CVEs scored
    assert "<td>3</td>" in r.text     # frozen distinct new-article CVEs
    assert "<td>120</td>" in r.text   # CVEs in report


def test_stats_running_run_shows_not_recorded(tmp_path, monkeypatch):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    start = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat()
    cur = conn.execute(
        "INSERT INTO pipeline_runs (started_at, finished_at, trigger, status, pid) VALUES (?,?,?,?,?)",
        (start, None, "timer", None, 4242))
    conn.execute(
        "INSERT INTO pipeline_stages (run_id, stage, started_at, finished_at, status) VALUES (?,?,?,?,?)",
        (cur.lastrowid, "collect", start, None, "ok"))
    conn.commit(); conn.close()
    monkeypatch.setattr(T, "read_proc_cmdline", lambda p: "/x/valid run" if p == 4242 else None)
    r = _client(path).get("/stats")
    assert r.status_code == 200
    assert "Running" in r.text
    assert "not recorded" in r.text   # no score/report yet, collect has no frozen count
