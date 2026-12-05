from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from valid import db
from valid.llm.budget import BudgetGuard, BudgetState, cycle_start_dt
from valid.llm.config import load_llm_config

ROOT = Path(__file__).resolve().parents[1]
CYCLE = "2026-11-23T00:00:00+00:00"  # the cycle start when "now" is early December


@pytest.fixture
def cfg():
    return load_llm_config(ROOT / "config")


def _guard(cfg, conn, now=datetime(2026, 12, 5, tzinfo=timezone.utc)):
    return BudgetGuard(cfg, conn, now_fn=lambda: now)


def _spend(conn, cost, ts="2026-12-01T00:00:00+00:00"):
    conn.execute(
        "INSERT INTO llm_usage (ts, cycle_start, task, model, lane, cost_usd) "
        "VALUES (?, ?, 'triage', 'claude-haiku-5-5', 'fast', ?)",
        (ts, CYCLE, cost),
    )
    conn.commit()


# ---- cycle boundary ----

@pytest.mark.parametrize("now, expected_day, expected_month, expected_year", [
    (datetime(2026, 12, 5, tzinfo=timezone.utc), 23, 11, 2026),   # before the 23rd -> last month
    (datetime(2026, 12, 23, tzinfo=timezone.utc), 23, 12, 2026),  # on the 23rd -> this month
    (datetime(2026, 12, 24, tzinfo=timezone.utc), 23, 12, 2026),  # after -> this month
    (datetime(2027, 1, 10, tzinfo=timezone.utc), 23, 12, 2026),   # January before 23rd -> December
])
def test_cycle_start_boundary(now, expected_day, expected_month, expected_year):
    start = cycle_start_dt(now, 23)
    assert (start.day, start.month, start.year) == (expected_day, expected_month, expected_year)
    assert (start.hour, start.minute, start.second) == (0, 0, 0)


def test_cycle_start_handles_year_rollover():
    assert cycle_start_dt(datetime(2027, 1, 1, tzinfo=timezone.utc), 23).year == 2026


# ---- three states ----

def test_normal_below_pause_threshold(cfg, conn):
    _spend(conn, 50.0)  # 50% of $100
    g = _guard(cfg, conn)
    assert g.state() is BudgetState.NORMAL
    assert g.allows("fast") and g.allows("bulk")


def test_bulk_paused_between_thresholds(cfg, conn):
    _spend(conn, 75.0)  # 75%
    g = _guard(cfg, conn)
    assert g.state() is BudgetState.BULK_PAUSED
    assert g.allows("fast") and not g.allows("bulk")


def test_fast_only_above_95(cfg, conn):
    _spend(conn, 96.0)  # 96%
    g = _guard(cfg, conn)
    assert g.state() is BudgetState.FAST_ONLY
    # Same gating as the paused state: fast runs, bulk does not.
    assert g.allows("fast") and not g.allows("bulk")


def test_reserved_batch_cost_counts_toward_the_budget(cfg, conn):
    _spend(conn, 40.0)
    db.record_batch(
        conn, batch_id="b1", task="claim_extract", lane="bulk",
        request_count=1, reserved_cost_usd=40.0, items=[("c1", "CVE-2026-0001")],
    )
    g = _guard(cfg, conn)
    # 40 logged + 40 reserved = 80 -> bulk paused, even though logged spend alone is only 40%.
    assert g.state() is BudgetState.BULK_PAUSED


def test_spend_outside_the_cycle_is_not_counted(cfg, conn):
    _spend(conn, 90.0, ts="2026-11-01T00:00:00+00:00")  # before the cycle start
    g = _guard(cfg, conn)
    assert g.state() is BudgetState.NORMAL
