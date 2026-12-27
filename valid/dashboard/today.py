"""Pure view logic for the Today tab: turn a pipeline run, its stages, the clock,
and a liveness check into a render-ready structure. Kept free of FastAPI and SQLite
so it can be unit-tested against synthetic runs.

A run in flight has no finished_at. We decide running vs interrupted by whether the
recording process is still alive (its pid is stored on the run), not by a stall
timer: a slow stage (enrichment has taken ~20 minutes) writes nothing for a long
time and must not be mistaken for a crash.
"""
from __future__ import annotations

from datetime import datetime

from ..instrument import STAGE_LABELS, STAGE_ORDER
from .health import parse_ts

# Run states.
NONE = "none"            # no run recorded
RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"
INTERRUPTED = "interrupted"
UNKNOWN = "unknown"      # in flight but liveness cannot be determined

# Stage states.
WAITING = "waiting"      # not yet reached in a running run
S_RUNNING = "running"
DONE = "done"
S_FAILED = "failed"
S_INTERRUPTED = "interrupted"
NOT_RUN = "not_run"      # a finished run never recorded this stage (for example alert)

RUN_LABELS = {
    NONE: "No run recorded", RUNNING: "Running", SUCCEEDED: "Succeeded",
    FAILED: "Failed", INTERRUPTED: "Interrupted", UNKNOWN: "In progress (status unknown)",
}


def read_proc_cmdline(pid: int) -> str | None:
    """The command line of a live local process as a space-joined string, or None if
    there is no such process. Default liveness reader; injected in tests."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read()
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return None
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()


def run_is_alive(pid: int | None, reader=None) -> bool | None:
    """Whether the recorded run process is still alive. Returns None when it cannot
    be told (no pid). A matching process must name the `valid` program and a `run`
    argument, which guards against an unrelated process that reused the pid. The
    reader is resolved at call time so tests can monkeypatch read_proc_cmdline."""
    if not pid:
        return None
    if reader is None:
        reader = read_proc_cmdline
    cmd = reader(pid)
    if not cmd:
        return False
    tokens = cmd.split()
    has_valid = any(t == "valid" or t.endswith("/valid") or t.endswith("valid") for t in tokens)
    return has_valid and "run" in tokens


def _humanize_elapsed(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m}m {s}s" if s else f"{m}m"
    h, m = divmod(m, 60)
    return f"{h}h {m}m" if m else f"{h}h"


def run_state(run, now: datetime, alive: bool | None) -> str:
    if run is None:
        return NONE
    if run["finished_at"]:
        return SUCCEEDED if run["status"] == "success" else FAILED
    if alive is True:
        return RUNNING
    if alive is False:
        return INTERRUPTED
    return UNKNOWN


def build_today_view(run, stages, now: datetime, *, alive: bool | None,
                     live: dict | None = None) -> dict:
    """`run` is a mapping (pipeline_runs row) or None; `stages` is its pipeline_stages
    rows (mappings). `live` optionally carries live counts for the active stage:
    {"stage": name, "done": int, "total": int|None, "unit": str}."""
    state = run_state(run, now, alive)
    in_flight = state in (RUNNING, UNKNOWN)

    run_view = None
    if run is not None:
        started = parse_ts(run["started_at"])
        finished = parse_ts(run["finished_at"]) if run["finished_at"] else None
        end = finished or now
        run_view = {
            "state": state,
            "state_label": RUN_LABELS[state],
            "trigger": run["trigger"],
            # Displayed in local time: "today" is the analyst's local day.
            "started": started.astimezone() if started else None,
            "finished": finished.astimezone() if finished else None,
            "elapsed": _humanize_elapsed((end - started).total_seconds()) if started else None,
        }

    by_name = {s["stage"]: s for s in stages}  # last row per stage name wins
    extra = [name for name in by_name if name not in STAGE_ORDER]
    order = STAGE_ORDER + extra
    live = live or {}

    stage_views = []
    for name in order:
        row = by_name.get(name)
        if row is None:
            st = WAITING if in_flight else NOT_RUN
            stage_views.append({"name": name, "label": STAGE_LABELS.get(name, name),
                                "state": st, "done": None, "total": None,
                                "unit": None, "elapsed": None})
            continue
        started = parse_ts(row["started_at"])
        finished = parse_ts(row["finished_at"]) if row["finished_at"] else None
        if finished is not None:
            st = DONE if row["status"] == "ok" else S_FAILED
            elapsed = _humanize_elapsed((finished - started).total_seconds()) if started else None
        elif state == INTERRUPTED:
            st = S_INTERRUPTED
            elapsed = None
        else:  # open stage in a running (or unknown) run: this is the active one
            st = S_RUNNING
            elapsed = _humanize_elapsed((now - started).total_seconds()) if started else None
        done, total, unit = row["done_count"], row["planned_count"], None
        if st == S_RUNNING and live.get("stage") == name:
            done, total, unit = live.get("done"), live.get("total"), live.get("unit")
        stage_views.append({"name": name, "label": STAGE_LABELS.get(name, name),
                            "state": st, "done": done, "total": total,
                            "unit": unit, "elapsed": elapsed})

    return {
        "has_run": run is not None,
        "running": in_flight,
        "run": run_view,
        "stages": stage_views,
    }


def active_stage(run, stages) -> tuple[str, str] | None:
    """(stage_name, started_at_iso) of the one open stage in an in-flight run, or
    None. Used to compute live counts for just that stage."""
    if run is None or run["finished_at"]:
        return None
    for s in stages:
        if not s["finished_at"]:
            return s["stage"], s["started_at"]
    return None
