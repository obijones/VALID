"""PR B on-demand scan button: the pure request-state logic, the run-trigger
label derived from systemd's TRIGGER_UNIT, and the /run route (guards, request
file written beside the DB, refused while a run is active, allowed after an
interrupted run, and the pending and did-not-start states).
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from valid.cli import _run_trigger
from valid.dashboard import ondemand

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


# ---- pure request_state ----

def test_no_request_is_not_requested():
    assert ondemand.request_state(None, NOW - timedelta(hours=1), NOW) == {
        "requested": False, "requested_stale": False}


def test_request_newer_than_last_run_is_pending():
    st = ondemand.request_state(NOW - timedelta(seconds=5), NOW - timedelta(hours=2), NOW)
    assert st == {"requested": True, "requested_stale": False}


def test_request_before_a_later_run_start_is_cleared():
    # A run started after the request: its row supersedes the pending request.
    st = ondemand.request_state(NOW - timedelta(minutes=5), NOW - timedelta(minutes=4), NOW)
    assert st["requested"] is False


def test_request_with_no_runs_yet_is_pending():
    assert ondemand.request_state(NOW - timedelta(seconds=3), None, NOW)["requested"] is True


def test_pending_request_goes_stale_after_window():
    st = ondemand.request_state(NOW - timedelta(seconds=90), None, NOW, stale_after_s=60)
    assert st == {"requested": True, "requested_stale": True}


def test_request_path_is_beside_the_db(tmp_path):
    assert ondemand.request_path(tmp_path / "sub" / "v.db") == tmp_path / "sub" / "ondemand.request"


def test_write_then_read_request_roundtrip(tmp_path):
    db_path = tmp_path / "v.db"
    assert ondemand.read_request_mtime(db_path) is None
    ondemand.write_request(db_path)
    assert ondemand.request_path(db_path).exists()
    assert ondemand.read_request_mtime(db_path) is not None


# ---- trigger label from TRIGGER_UNIT ----

@pytest.mark.parametrize("unit,expected", [
    ("valid-run.timer", "timer"),
    ("valid-ondemand.path", "ondemand"),
    ("", "manual"),                     # direct systemctl start or a shell run
])
def test_run_trigger_from_trigger_unit(monkeypatch, unit, expected):
    monkeypatch.setenv("INVOCATION_ID", "x")   # systemd-activated eitherway
    if unit:
        monkeypatch.setenv("TRIGGER_UNIT", unit)
    else:
        monkeypatch.delenv("TRIGGER_UNIT", raising=False)
    assert _run_trigger() == expected


# ---- routes ----

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from valid import db  # noqa: E402
from valid.dashboard import create_app  # noqa: E402
from valid.dashboard import today as T  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")
HX = {"HX-Request": "true"}


def _client(path):
    # base_url host is loopback, so the Host guard passes; add HX per request.
    return TestClient(create_app(path, config_dir=CONFIG, default_days=7),
                      base_url="http://localhost")


def _req_file(tmp_path):
    return tmp_path / "ondemand.request"


def _insert_active_run(conn, *, pid, started_min_ago=10):
    start = (datetime.now(timezone.utc) - timedelta(minutes=started_min_ago)).isoformat()
    conn.execute(
        "INSERT INTO pipeline_runs (started_at, finished_at, trigger, status, pid) VALUES (?,?,?,?,?)",
        (start, None, "timer", None, pid))
    conn.commit()


def test_run_requires_hx_header(tmp_path):
    path = str(tmp_path / "v.db")
    db.connect(path).close()
    r = _client(path).post("/run")  # no HX-Request header
    assert r.status_code == 403
    assert not _req_file(tmp_path).exists()


def test_run_writes_request_and_shows_pending(tmp_path):
    path = str(tmp_path / "v.db")
    db.connect(path).close()
    r = _client(path).post("/run", headers=HX)
    assert r.status_code == 200
    assert _req_file(tmp_path).exists()
    assert "Scan requested" in r.text
    assert 'hx-trigger="every 2s"' in r.text        # keeps polling while pending


def test_run_refused_while_active(tmp_path, monkeypatch):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _insert_active_run(conn, pid=4242)
    conn.close()
    monkeypatch.setattr(T, "read_proc_cmdline", lambda p: "/x/valid run" if p == 4242 else None)
    r = _client(path).post("/run", headers=HX)
    assert r.status_code == 200
    assert "already in progress" in r.text
    assert not _req_file(tmp_path).exists()         # not written while a run is active


def test_run_allowed_after_interrupted_run(tmp_path, monkeypatch):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _insert_active_run(conn, pid=4242)              # started, never finished
    conn.close()
    monkeypatch.setattr(T, "read_proc_cmdline", lambda p: None)  # pid dead: interrupted
    r = _client(path).post("/run", headers=HX)
    assert r.status_code == 200
    assert _req_file(tmp_path).exists()             # an interrupted run never blocks


def test_today_shows_did_not_start_when_request_goes_stale(tmp_path):
    path = str(tmp_path / "v.db")
    db.connect(path).close()
    ondemand.write_request(path)                    # a request with no run after it
    old = (datetime.now(timezone.utc) - timedelta(seconds=120)).timestamp()
    os.utime(_req_file(tmp_path), (old, old))
    r = _client(path).get("/today")
    assert r.status_code == 200
    assert "did not start" in r.text
    assert 'hx-post="/run"' in r.text               # button offered again for a retry


def test_status_keeps_polling_while_request_pending(tmp_path):
    path = str(tmp_path / "v.db")
    db.connect(path).close()
    ondemand.write_request(path)                    # fresh request, no run yet
    s = _client(path).get("/today/status")
    assert "Scan requested" in s.text
    assert s.headers.get("HX-Refresh") is None      # must not reload out of the pending state


def test_status_refreshes_once_request_goes_stale(tmp_path):
    path = str(tmp_path / "v.db")
    db.connect(path).close()
    ondemand.write_request(path)
    old = (datetime.now(timezone.utc) - timedelta(seconds=120)).timestamp()
    os.utime(_req_file(tmp_path), (old, old))
    s = _client(path).get("/today/status")
    assert s.headers.get("HX-Refresh") == "true"    # stale: stop polling, reload once


def test_run_started_after_request_clears_pending(tmp_path):
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    ondemand.write_request(path)
    old = (datetime.now(timezone.utc) - timedelta(seconds=30)).timestamp()
    os.utime(_req_file(tmp_path), (old, old))       # request 30s ago
    _insert_active_run(conn, pid=4242, started_min_ago=0)  # a run started just now
    conn.execute("UPDATE pipeline_runs SET finished_at=?, status='success'",
                 (datetime.now(timezone.utc).isoformat(),))
    conn.commit(); conn.close()
    s = _client(path).get("/today/status")
    assert "Scan requested" not in s.text           # a later run supersedes the request
    assert s.headers.get("HX-Refresh") == "true"
