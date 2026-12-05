"""Phase 1 acceptance test: usage logging, the budget guard switching lanes, and
batch submission and collection, all wired together with a faked Anthropic
client. No network, no credentials, no credit spent.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import BaseModel

from valid import db
from valid.llm.batch import BatchLane, BatchRequestSpec
from valid.llm.budget import BudgetGuard, BudgetState
from valid.llm.client import Client
from valid.llm.config import load_llm_config
from tests.llm_fakes import FakeAnthropic, make_batch_result, response

ROOT = Path(__file__).resolve().parents[1]


class Triage(BaseModel):
    relevant: bool
    reason: str


class Claim(BaseModel):
    grounded: bool
    text: str


@pytest.fixture
def cfg():
    return load_llm_config(ROOT / "config")


def _add_spend(conn, guard, cost):
    conn.execute(
        "INSERT INTO llm_usage (ts, cycle_start, task, model, lane, cost_usd) "
        "VALUES (?, ?, 'other', 'claude-sonnet-5-5', 'fast', ?)",
        ("2026-12-02T00:00:00+00:00", guard.cycle_start(), cost),
    )
    conn.commit()


def test_end_to_end_usage_budget_and_batch(cfg, conn):
    fake = FakeAnthropic([response(text='{"relevant": true, "reason": "KEV listed"}')])
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    guard = BudgetGuard(cfg, conn, now_fn=lambda: now)
    client = Client(cfg, conn, guard, anthropic_client=fake)
    batch = BatchLane(cfg, conn, guard, anthropic_client=fake)

    # 1. Fast lane runs and logs usage.
    r = client.run("triage", schema=Triage, system="S", instructions="judge", untrusted="article")
    assert r.ok and r.parsed.relevant is True
    assert conn.execute("SELECT COUNT(*) FROM llm_usage WHERE task='triage'").fetchone()[0] == 1

    # 2. Under budget: the bulk lane accepts a batch.
    assert guard.state() is BudgetState.NORMAL
    bid = batch.submit(
        "claim_extract", Claim,
        [BatchRequestSpec(item_ref="CVE-2026-0001", system="S", instructions="extract",
                          untrusted="body", est_input_tokens=1000)],
    )
    assert bid is not None

    # 3. Spend crosses 70%: the guard switches. Bulk now queues; the fast lane still runs.
    _add_spend(conn, guard, 75.0)
    assert guard.state() is BudgetState.BULK_PAUSED
    assert guard.allows("fast") and not guard.allows("bulk")

    queued = batch.submit(
        "claim_extract", Claim,
        [BatchRequestSpec(item_ref="CVE-2026-0002", system="S", instructions="extract")],
    )
    assert queued is None
    assert any(p["item_ref"] == "CVE-2026-0002" for p in db.list_pending(conn))

    # Fast lane keeps working under the pause.
    fake.messages._script.append(response(text='{"relevant": false, "reason": "no CVE"}'))
    r2 = client.run("triage", schema=Triage, system="S", instructions="judge", untrusted="x")
    assert r2.ok and r2.parsed.relevant is False

    # 4. Collect the batch from step 2 on a later pass.
    fake.messages.batches.set_results(
        bid, [make_batch_result("req000000", text='{"grounded": true, "text": "a claim"}')]
    )
    report = batch.collect({"claim_extract": Claim})
    assert report.collected_batches == [bid]
    assert report.results[0].item_ref == "CVE-2026-0001"
    assert report.results[0].parsed.text == "a claim"

    # Usage is recorded for both lanes, and the batch reservation is released.
    lanes = {r["lane"] for r in conn.execute("SELECT DISTINCT lane FROM llm_usage").fetchall()}
    assert {"fast", "bulk"} <= lanes
    assert db.llm_reserved_spend(conn) == 0.0
