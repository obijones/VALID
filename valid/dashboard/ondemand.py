"""On-demand run requests for the dashboard.

The dashboard is read-only and unprivileged: it cannot start a systemd service.
Instead it writes a small request file beside the database, and a systemd path
unit (deploy/valid-ondemand.path) watches that file and starts the SAME
valid-run.service the timer uses. Reusing one service lets systemd serialize
runs: a request made while a run is active is ignored (systemd coalesces the
start) rather than starting a second pipeline. It is NOT queued, so if the
active run has already passed collect it will not pick up whatever prompted the
request; the route refuses while a run is active and tells the analyst to run
again once it finishes.

Kept free of FastAPI and SQLite so the request-state logic can be unit-tested.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

REQUEST_NAME = "ondemand.request"
# How long to wait for the path unit to start a run before telling the analyst
# the request did not take effect (path unit not installed or not enabled).
DID_NOT_START_AFTER_S = 60.0


def request_path(db_path: str | Path) -> Path:
    """The request file, beside the database. Deriving it from the dashboard's
    own --db means a dev dashboard pointed at a copy writes beside that copy and
    cannot trigger the production path unit, which watches the production path."""
    return Path(db_path).resolve().parent / REQUEST_NAME


def write_request(db_path: str | Path, now: datetime | None = None) -> None:
    """Record a run request by writing the current time to the request file and
    closing it. The write-then-close is what systemd's PathChanged= observes."""
    now = now or datetime.now(timezone.utc)
    request_path(db_path).write_text(now.isoformat() + "\n", encoding="utf-8")


def read_request_mtime(db_path: str | Path) -> datetime | None:
    """Modification time of the request file as an aware UTC datetime, or None if
    no request has ever been written."""
    try:
        ts = request_path(db_path).stat().st_mtime
    except FileNotFoundError:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def request_state(
    req_mtime: datetime | None,
    latest_started: datetime | None,
    now: datetime,
    stale_after_s: float = DID_NOT_START_AFTER_S,
) -> dict:
    """Pure: whether a run has been requested but not yet started, and whether
    that request has gone stale (nothing picked it up).

    `req_mtime` is the request file's mtime; `latest_started` is the newest
    pipeline run's start time; both aware UTC, or None. A request counts as
    pending only while it is newer than the newest run start: once a run starts
    after the request, its row supersedes the request and `requested` clears."""
    requested = req_mtime is not None and (
        latest_started is None or req_mtime > latest_started)
    stale = bool(requested and (now - req_mtime).total_seconds() > stale_after_s)
    return {"requested": requested, "requested_stale": stale}
