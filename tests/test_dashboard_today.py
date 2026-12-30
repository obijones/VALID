"""PR 4 Today tab: the pure run/stage view, the pid liveness check, and the /today
and /today/status routes (run states, polling only while active, local-day item
lists, and the empty state on a pre-instrumentation database).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from valid.dashboard import today as T
from valid.dashboard.today import (
    DONE, FAILED, INTERRUPTED, NONE, NOT_RUN, RUNNING, SUCCEEDED, UNKNOWN, WAITING,
    build_today_view, run_is_alive,
)

NOW = datetime(2026, 12, 27, 8, 20, tzinfo=timezone.utc)


def _iso(dt):
    return dt.isoformat() if dt else None


def _run(started_min_ago=20, finished=None, status=None, pid=4242):
    return {"id": 1, "started_at": _iso(NOW - timedelta(minutes=started_min_ago)),
            "finished_at": _iso(finished), "status": status, "trigger": "timer", "pid": pid}


def _stage(name, start_min_ago, finish_min_ago=None, status="ok", planned=None, done=None):
    return {"stage": name,
            "started_at": _iso(NOW - timedelta(minutes=start_min_ago)),
            "finished_at": _iso(NOW - timedelta(minutes=finish_min_ago)) if finish_min_ago is not None else None,
            "status": status, "planned_count": planned, "done_count": done}


# ---- pure view ----

def test_no_run():
    v = build_today_view(None, [], NOW, alive=None)
    assert v["has_run"] is False and v["running"] is False and v["run"] is None


def test_running_run_marks_active_and_waiting_stages():
    run = _run(finished=None, pid=4242)
    stages = [_stage("collect", 20, 18, done=120), _stage("enrich", 18)]  # enrich open
    v = build_today_view(run, stages, NOW, alive=True)
    assert v["run"]["state"] == RUNNING and v["running"] is True
    by = {s["name"]: s for s in v["stages"]}
    assert by["collect"]["state"] == DONE
    assert by["enrich"]["state"] == RUNNING
    assert by["score"]["state"] == WAITING          # not reached yet
    assert by["alert"]["state"] == WAITING


def test_succeeded_run_missing_stage_is_not_run():
    run = _run(finished=NOW, status="success")
    stages = [_stage("collect", 20, 18), _stage("score", 18, 15)]  # no alert row
    v = build_today_view(run, stages, NOW, alive=None)
    assert v["run"]["state"] == SUCCEEDED
    by = {s["name"]: s for s in v["stages"]}
    assert by["collect"]["state"] == DONE
    assert by["alert"]["state"] == NOT_RUN          # finished run never recorded it


def test_failed_stage_shown_even_in_succeeded_run():
    run = _run(finished=NOW, status="success")
    stages = [_stage("collect", 20, 18), _stage("triage", 18, 15, status="error")]
    v = build_today_view(run, stages, NOW, alive=None)
    by = {s["name"]: s for s in v["stages"]}
    assert by["triage"]["state"] == FAILED


def test_interrupted_run_when_process_dead():
    run = _run(finished=None, pid=4242)
    stages = [_stage("collect", 20, 18), _stage("enrich", 18)]  # enrich open
    v = build_today_view(run, stages, NOW, alive=False)
    assert v["run"]["state"] == INTERRUPTED
    by = {s["name"]: s for s in v["stages"]}
    assert by["enrich"]["state"] == INTERRUPTED


def test_unknown_when_no_pid():
    run = _run(finished=None, pid=None)
    v = build_today_view(run, [_stage("collect", 5)], NOW, alive=None)
    assert v["run"]["state"] == UNKNOWN and v["running"] is True


def test_live_counts_fill_active_stage():
    run = _run(finished=None, pid=4242)
    stages = [_stage("collect", 5)]  # open, no recorded counts yet
    v = build_today_view(run, stages, NOW, alive=True,
                         live={"stage": "collect", "done": 3, "total": 10, "unit": "sources"})
    coll = next(s for s in v["stages"] if s["name"] == "collect")
    assert coll["state"] == RUNNING and coll["done"] == 3 and coll["total"] == 10


# ---- pid liveness ----

def test_run_is_alive_rules():
    assert run_is_alive(None) is None                              # no pid
    assert run_is_alive(7, reader=lambda p: None) is False         # no such process
    assert run_is_alive(7, reader=lambda p: "/x/valid run --out y") is True
    assert run_is_alive(7, reader=lambda p: "/usr/bin/vim notes") is False  # not valid
    assert run_is_alive(7, reader=lambda p: "/x/valid dashboard") is False  # valid, not a run (pid reuse)


# ---- routes ----

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from valid import db  # noqa: E402
from valid.dashboard import create_app  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")


def _client(path):
    return TestClient(create_app(path, config_dir=CONFIG, default_days=7))


def _mid():
    """(now_utc, local-midnight-utc) for building timestamps either side of today."""
    now = datetime.now(timezone.utc)
    midnight = now.astimezone().replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    return now, midnight


def _insert_run(conn, *, finished, status, pid, started_min_ago=20,
                started_at=None, open_stage="enrich"):
    now = datetime.now(timezone.utc)
    if started_at is not None:
        start = started_at
    else:
        # Anchor a default "recent run" inside the local day the Today view scopes to
        # (app.py filters runs since local midnight). Without this clamp the test is
        # flaky in the minutes just after local midnight, where "N minutes ago" falls
        # on the previous local day: CI runs in UTC and hit exactly that window.
        local_midnight = (now.astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
                          .astimezone(timezone.utc))
        start = max(now - timedelta(minutes=started_min_ago), local_midnight).isoformat()
    cur = conn.execute(
        "INSERT INTO pipeline_runs (started_at, finished_at, trigger, status, pid) VALUES (?,?,?,?,?)",
        (start, now.isoformat() if finished else None, "timer", status, pid))
    rid = cur.lastrowid
    if open_stage == "collect" and not finished:
        # collect itself open: exercises the live sources-fetched branch
        conn.execute(
            "INSERT INTO pipeline_stages (run_id, stage, started_at, finished_at, status) VALUES (?,?,?,?,?)",
            (rid, "collect", start, None, "ok"))
    else:
        conn.execute(
            "INSERT INTO pipeline_stages (run_id, stage, started_at, finished_at, done_count, status) VALUES (?,?,?,?,?,?)",
            (rid, "collect", start, (now - timedelta(minutes=2)).isoformat(), 100, "ok"))
        if not finished:  # an open later stage makes the run in-flight
            conn.execute(
                "INSERT INTO pipeline_stages (run_id, stage, started_at, finished_at, status) VALUES (?,?,?,?,?)",
                (rid, open_stage, (now - timedelta(minutes=2)).isoformat(), None, "ok"))
    conn.commit()
    return rid


def _add_noncve(conn, *, aid_url, title, chash, decided_at, published_iso=None,
                typ="vendor_breach", target="AcmeCorp"):
    aid = db.insert_article(conn, source_id="beaumont", url=aid_url, title=title,
                            content_hash=chash, fetched_at=decided_at,
                            published_iso=published_iso, kind="feed")
    conn.execute(
        "INSERT INTO article_triage (article_id, content_hash, status, type, target, decided_at, source) "
        "VALUES (?,?,?,?,?,?,?)",
        (aid, chash, "ok", typ, target, decided_at, "model"))
    return aid


def test_today_empty_without_pipeline_tables(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    conn.executescript("DROP TABLE source_fetch; DROP TABLE pipeline_stages; DROP TABLE pipeline_runs;")
    conn.commit(); conn.close()
    r = _client(path).get("/today")
    assert r.status_code == 200
    assert "not in this database yet" in r.text


def test_running_run_polls_and_status_has_no_refresh(tmp_path, monkeypatch):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _insert_run(conn, finished=False, status=None, pid=4242)
    conn.close()
    monkeypatch.setattr(T, "read_proc_cmdline", lambda p: "/x/valid run" if p == 4242 else None)
    r = _client(path).get("/today")
    assert "Running" in r.text
    assert 'hx-trigger="every 8s"' in r.text        # polling is on
    s = _client(path).get("/today/status")
    assert s.headers.get("HX-Refresh") is None      # still active: no forced reload


def test_running_collect_stage_shows_sources(tmp_path, monkeypatch):
    """The live collect branch calls cfg.enabled_sources(): make sure it runs."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _insert_run(conn, finished=False, status=None, pid=4242, open_stage="collect")
    conn.close()
    monkeypatch.setattr(T, "read_proc_cmdline", lambda p: "/x/valid run" if p == 4242 else None)
    r = _client(path).get("/today")
    assert r.status_code == 200
    assert "Running" in r.text and "sources" in r.text


def test_completed_run_no_poll_and_status_refreshes(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _insert_run(conn, finished=True, status="success", pid=4242)
    conn.close()
    r = _client(path).get("/today")
    assert "Succeeded" in r.text
    assert "hx-trigger" not in r.text               # no polling when done
    s = _client(path).get("/today/status")
    assert s.headers.get("HX-Refresh") == "true"    # one reload to refresh items


def test_interrupted_run_when_pid_dead(tmp_path, monkeypatch):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _insert_run(conn, finished=False, status=None, pid=4242)
    conn.close()
    monkeypatch.setattr(T, "read_proc_cmdline", lambda p: None)  # process gone
    r = _client(path).get("/today")
    assert "Interrupted" in r.text


def test_yesterdays_run_is_not_shown_as_today(tmp_path):
    """A finished run from before local midnight must read as 'No run yet today',
    not a green banner above empty item lists."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _, midnight = _mid()
    yesterday = (midnight - timedelta(hours=3)).isoformat()
    conn.execute(
        "INSERT INTO pipeline_runs (started_at, finished_at, trigger, status, pid) VALUES (?,?,?,?,?)",
        (yesterday, (midnight - timedelta(hours=2)).isoformat(), "timer", "success", 4242))
    conn.commit(); conn.close()
    r = _client(path).get("/today")
    assert "No run yet today" in r.text
    assert "last run" in r.text and "succeeded" in r.text


def test_today_item_lists_scoped_to_local_day(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _, midnight = _mid()
    today_ts = (midnight + timedelta(hours=1)).isoformat()
    yday_ts = (midnight - timedelta(minutes=1)).isoformat()
    # a CVE scored today and one scored yesterday
    for cve, ts in (("CVE-2026-10001", today_ts), ("CVE-2026-20002", yday_ts)):
        conn.execute(
            "INSERT INTO assessments (cve_id, scored_at, total, tier, data_json) VALUES (?,?,?,?,?)",
            (cve, ts, 50, "Prioritize",
             json.dumps({"cve_id": cve, "tier": "Prioritize", "total": 50,
                         "max_total": 100, "facts": {"title": f"title {cve}"}})))
    # a non-CVE item published 5 days ago but triaged today: the publish-based
    # report window would miss it; decided_at catches it.
    old_pub = (midnight - timedelta(days=5)).isoformat()
    aid = _add_noncve(conn, aid_url="https://m/1", title="A breach today",
                      chash="h1", decided_at=today_ts, published_iso=old_pub)
    conn.commit(); conn.close()
    r = _client(path).get("/today")
    assert r.status_code == 200
    assert "CVE-2026-10001" in r.text and 'href="/cve/CVE-2026-10001"' in r.text
    assert "50 / 100" in r.text                           # board score shape
    assert "CVE-2026-20002" not in r.text                 # yesterday is excluded
    # the non-CVE row links to its card on the all-days board, and that card exists
    assert f'href="/?days=0#card-article:{aid}"' in r.text
    board = _client(path).get("/?days=0")
    assert f'id="card-article:{aid}"' in board.text


def test_today_merges_same_title_cves_into_multiple_row(tmp_path):
    """Same-title, same-tier CVEs scored today collapse into one expandable
    'multiple' row that keeps every CVE's link and score; a distinct CVE does not."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _, midnight = _mid()
    ts = (midnight + timedelta(hours=1)).isoformat()
    rows = [("CVE-2026-30001", 35, "Routine", "Vim is a text editor"),
            ("CVE-2026-30002", 32, "Routine", "Vim is a text editor"),
            ("CVE-2026-30003", 50, "Act now", "A unique flaw")]
    for cve, total, tier, title in rows:
        conn.execute(
            "INSERT INTO assessments (cve_id, scored_at, total, tier, data_json) VALUES (?,?,?,?,?)",
            (cve, ts, total, tier,
             json.dumps({"cve_id": cve, "tier": tier, "total": total,
                         "max_total": 60, "facts": {"title": title}})))
    conn.commit(); conn.close()
    r = _client(path).get("/today")
    assert r.status_code == 200
    assert "<summary>multiple</summary>" in r.text
    assert 'href="/cve/CVE-2026-30001"' in r.text
    assert 'href="/cve/CVE-2026-30002"' in r.text
    assert "32 to 35 / 60" in r.text                    # range label
    assert 'href="/cve/CVE-2026-30003"' in r.text       # distinct CVE, ordinary row
    assert "CVEs scored today (3)" in r.text            # counts CVEs, not rows
    # each CVE is reachable exactly once
    for cve in ("CVE-2026-30001", "CVE-2026-30002", "CVE-2026-30003"):
        assert r.text.count(f'href="/cve/{cve}"') == 1


def test_noncve_not_relevant_override_drops_from_today(tmp_path):
    """An item the analyst marked not relevant must not appear on Today."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _, midnight = _mid()
    today_ts = (midnight + timedelta(hours=1)).isoformat()
    aid = _add_noncve(conn, aid_url="https://m/2", title="Marketing fluff",
                      chash="h2", decided_at=today_ts, published_iso=today_ts)
    db.save_override(conn, target_kind="non_cve", target_id=f"article:{aid}",
                     field="not_relevant", value="", reason="chatter", actor="analyst")
    conn.commit(); conn.close()
    r = _client(path).get("/today")
    assert r.status_code == 200
    assert "No non-CVE items processed today yet." in r.text
    assert "Marketing fluff" not in r.text
