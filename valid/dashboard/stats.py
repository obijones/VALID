"""Pure view logic for the Stats tab: turn pipeline runs and their stages into a
render-ready run-history table. Kept free of FastAPI and SQLite so it can be
unit-tested against synthetic runs.

Each run carries three CVE (Common Vulnerabilities and Exposures) counts:

- cves_scored: CVEs scored during the run's score stage (its done count). Scoring
  is score-once, so this is the CVEs newly scored this run. A later KEV or vendor
  exploited re-tier runs after this count is recorded and is not included.
- new_article_cves: distinct CVE identifiers on articles FIRST collected during the
  run (articles revised this run are excluded; they were first seen earlier). One
  roundup article can list many, and a CVE counted here may already be known to
  VALID. The collect stage freezes this into its stats at run time (see
  instrument.COLLECT_NEW_CVES_KEY): a read-time join cannot be used, because a later
  revision resets an article's fetched_at and would move its CVEs out of this run.
  Runs from before the stage recorded it read "not recorded".
- cves_in_report: CVEs in the run's report (the report stage's assessment count).

A count is None ("not recorded") when the stage did not run, did not record the
number, or its stored JSON is unreadable. It is 0 only when the run recorded 0, so
a missing count is never shown as zero.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from ..instrument import COLLECT_NEW_CVES_KEY
from .health import parse_ts
from .today import RUN_LABELS, _humanize_elapsed, run_state
from .view import trigger_label


def _stage_stats(stage) -> dict | None:
    """The parsed stats_json of a stage row, or None when absent or unreadable."""
    raw = stage["stats_json"]
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _last_stage(stages: list, name: str):
    """The last recorded row for a stage name (a stage can be rerun), or None."""
    found = None
    for s in stages:
        if s["stage"] == name:
            found = s
    return found


def _int_or_none(value: Any) -> int | None:
    """An integer count, or None when the value is absent or not a number. A bool
    is rejected (True is not a count)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    return None


def _scored_count(stages: list) -> int | None:
    stage = _last_stage(stages, "score")
    if stage is None:
        return None
    return _int_or_none(stage["done_count"])


def _report_count(stages: list) -> int | None:
    stage = _last_stage(stages, "report")
    if stage is None:
        return None
    data = _stage_stats(stage)
    return _int_or_none(data.get("assessments")) if data else None


def _new_article_cves(stages: list) -> int | None:
    """The collect stage's frozen distinct-CVE count, or None when the stage did
    not run or predates the recorded count."""
    stage = _last_stage(stages, "collect")
    if stage is None:
        return None
    data = _stage_stats(stage)
    return _int_or_none(data.get(COLLECT_NEW_CVES_KEY)) if data else None


def build_run_row(record: dict, now: datetime) -> dict[str, Any]:
    """`record` is {run, stages, alive}: `run` is a pipeline_runs mapping, `stages`
    its pipeline_stages rows, `alive` the liveness of an unfinished run (None when
    finished). All three CVE counts are read from the stages."""
    run = record["run"]
    stages = record.get("stages") or []
    state = run_state(run, now, record.get("alive"))
    started = parse_ts(run["started_at"])
    finished = parse_ts(run["finished_at"]) if run["finished_at"] else None
    local = started.astimezone() if started else None
    # Duration only for a run that actually finished: an unfinished or interrupted
    # run has no end, and (now - started) would grow without bound.
    duration = None
    if started and finished:
        duration = _humanize_elapsed((finished - started).total_seconds())
    return {
        "state": state,
        "state_label": RUN_LABELS[state],
        "trigger": trigger_label(run["trigger"]),
        "when": local.strftime("%b %d %H:%M") if local else "",
        "date": local.strftime("%b %d") if local else "",
        "time": local.strftime("%H:%M") if local else "",
        "duration": duration,
        "cves_scored": _scored_count(stages),
        "new_article_cves": _new_article_cves(stages),
        "cves_in_report": _report_count(stages),
    }


def build_runs_view(records: list[dict], now: datetime) -> list[dict[str, Any]]:
    """Render-ready rows for the run-history table, in the order given (newest
    first from the read layer)."""
    return [build_run_row(r, now) for r in records]
