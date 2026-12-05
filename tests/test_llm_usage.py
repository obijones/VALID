from __future__ import annotations

from types import SimpleNamespace

from valid import db
from valid.llm.config import ModelPrices
from valid.llm import usage

HAIKU = ModelPrices(
    input=0.10, output=0.50, cache_write=0.125, cache_read=0.01,
    input_over_100k=0.50, output_over_100k=2.50, fallback="claude-sonnet-5-5",
)


def test_migration_004_created_the_llm_tables(conn):
    names = {
        r["name"]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    assert {"llm_usage", "llm_batches", "llm_batch_items", "llm_pending"} <= names
    assert db._schema_version(conn) == len(db.MIGRATIONS)


def test_tokens_from_usage_reads_sdk_fields():
    u = SimpleNamespace(
        input_tokens=120, output_tokens=40,
        cache_creation_input_tokens=10, cache_read_input_tokens=200,
    )
    t = usage.tokens_from_usage(u)
    assert (t.input_tokens, t.output_tokens, t.cache_write_tokens, t.cache_read_tokens) == (
        120, 40, 10, 200
    )
    assert t.prompt_tokens == 330  # input + cache_read + cache_write, no overlap


def test_tokens_from_usage_tolerates_missing_fields():
    t = usage.tokens_from_usage(SimpleNamespace(input_tokens=5))
    assert t.output_tokens == 0 and t.cache_read_tokens == 0


def test_estimate_cost_prices_each_token_kind():
    # 50k each stays in the base tier (prompt under 100k).
    t = usage.UsageTokens(input_tokens=50_000, output_tokens=50_000,
                          cache_write_tokens=0, cache_read_tokens=0)
    expected = (50_000 * 0.10 + 50_000 * 0.50) / 1_000_000
    assert usage.estimate_cost(HAIKU, t) == expected


def test_estimate_cost_applies_batch_discount():
    t = usage.UsageTokens(input_tokens=50_000)
    full = usage.estimate_cost(HAIKU, t)
    assert usage.estimate_cost(HAIKU, t, lane_discount=0.5) == full * 0.5


def test_estimate_cost_uses_over_100k_tier_when_prompt_is_large():
    # 200k input tokens crosses the Haiku threshold, so the higher input price applies.
    t = usage.UsageTokens(input_tokens=200_000)
    assert usage.estimate_cost(HAIKU, t) == 200_000 * 0.50 / 1_000_000


def test_log_and_actual_spend_roundtrip(conn):
    t = usage.UsageTokens(input_tokens=50_000, output_tokens=50_000)
    cost = usage.estimate_cost(HAIKU, t)
    # cycle_start must be on or before the row's timestamp (now), so use a past date.
    usage.log(
        conn, cycle_start="2026-11-23T00:00:00+00:00", task="triage",
        model="claude-haiku-5-5", lane="fast", tokens=t, cost_usd=cost,
        stop_reason="end_turn", request_id="req_1",
    )
    assert abs(db.llm_actual_spend(conn, "2026-11-23T00:00:00+00:00") - cost) < 1e-9
    # A spend window that starts in the future excludes the row.
    assert db.llm_actual_spend(conn, "2099-01-01T00:00:00+00:00") == 0.0


def test_batch_and_reservation_helpers(conn):
    db.record_batch(
        conn, batch_id="b1", task="claim_extract", lane="bulk",
        request_count=2, reserved_cost_usd=3.0,
        items=[("c1", "CVE-2026-0001"), ("c2", "CVE-2026-0002")],
    )
    assert db.llm_reserved_spend(conn) == 3.0
    assert [r["batch_id"] for r in db.open_batches(conn)] == ["b1"]
    assert db.batch_item_refs(conn, "b1") == {"c1": "CVE-2026-0001", "c2": "CVE-2026-0002"}
    db.mark_batch_collected(conn, "b1")
    assert db.open_batches(conn) == []
    assert db.llm_reserved_spend(conn) == 0.0


def test_pending_queue_roundtrip(conn):
    db.enqueue_pending(conn, task="triage", lane="fast", item_ref="CVE-2026-0001", reason="budget")
    rows = db.list_pending(conn)
    assert len(rows) == 1 and rows[0]["reason"] == "budget"
    db.clear_pending(conn, rows[0]["id"])
    assert db.list_pending(conn) == []
