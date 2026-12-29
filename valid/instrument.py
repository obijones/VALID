"""Pipeline run/stage tracking for the operations GUI.

The `run` command drives a PipelineTracker; every other command (and the test
suite) uses NullTracker, so the stage blocks in cli.py call the same methods
unconditionally. begin() closes the previous stage, so one begin() per stage is
enough; counts() and fail() annotate the current stage when the caller has the
numbers. Every database write is best-effort: bookkeeping must never break the
pipeline, so a failure is logged and swallowed.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from typing import Any

from . import db

log = logging.getLogger(__name__)

# The pipeline stages, in the order the `run` command executes them (see cli.py).
# The Today tab renders this order so stages not yet reached show as waiting.
STAGE_ORDER = [
    "collect", "enrich", "score", "follow", "claims", "triage",
    "cluster", "eei", "report", "alert",
]

# Key under which the collect stage stores its frozen count of distinct CVEs on
# articles FIRST collected during the run (articles revised this run are excluded;
# they were first seen earlier). Frozen at collect time because a later revision
# resets an article's fetched_at, so a read-time window join would move that
# article's CVEs out of this run and rewrite its history. The leading underscores
# keep it clear of the per-source keys in the same stats dict.
COLLECT_NEW_CVES_KEY = "__new_cves__"

# Stages that call the model and log to llm_usage: their live progress is the
# count of calls logged since the stage began. Other stages log nothing per item,
# so the Today tab shows them with elapsed time only, never a misleading "0".
MODEL_STAGES = {"claims", "triage", "eei"}

# Plain-language labels for the dashboard (no unexplained acronyms).
STAGE_LABELS = {
    "collect": "Collect",
    "enrich": "Enrich (NVD, EPSS)",
    "score": "Score (CARVER)",
    "follow": "Follow-up fetches",
    "claims": "Claims",
    "triage": "Triage",
    "cluster": "Cluster non-CVE",
    "eei": "Analyst briefing",
    "report": "Report",
    "alert": "Alerts",
}


class NullTracker:
    """No-op tracker used outside the `run` command."""

    def begin(self, stage: str) -> None: ...
    def counts(self, planned: int | None = None, done: int | None = None,
               stats: Any = None) -> None: ...
    def fail(self) -> None: ...
    def finish(self, status: str) -> None: ...


class PipelineTracker:
    def __init__(self, conn: sqlite3.Connection, run_id: int) -> None:
        self._conn = conn
        self._run_id = run_id
        self._stage_id: int | None = None
        self._failed = False

    def begin(self, stage: str) -> None:
        self._close("ok")
        self._failed = False
        try:
            self._stage_id = db.start_stage(self._conn, self._run_id, stage)
        except Exception as exc:  # noqa: BLE001 - tracking must not break the run
            log.warning("stage tracking (start %s) failed: %s", stage, exc)
            self._stage_id = None

    def counts(self, planned: int | None = None, done: int | None = None,
               stats: Any = None) -> None:
        if self._stage_id is None:
            return
        try:
            stats_json = json.dumps(stats, default=str) if stats is not None else None
            db.update_stage_counts(self._conn, self._stage_id, planned, done, stats_json)
        except Exception as exc:  # noqa: BLE001
            log.warning("stage tracking (counts) failed: %s", exc)

    def fail(self) -> None:
        self._failed = True

    def finish(self, status: str) -> None:
        self._close("ok")
        try:
            db.finish_run(self._conn, self._run_id, status)
        except Exception as exc:  # noqa: BLE001
            log.warning("run tracking (finish) failed: %s", exc)

    def _close(self, default_status: str) -> None:
        if self._stage_id is None:
            return
        status = "error" if self._failed else default_status
        try:
            db.finish_stage(self._conn, self._stage_id, status=status)
        except Exception as exc:  # noqa: BLE001
            log.warning("stage tracking (finish) failed: %s", exc)
        self._stage_id = None
