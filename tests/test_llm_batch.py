from __future__ import annotations

from pathlib import Path

import anthropic
import pytest
from pydantic import BaseModel

from valid import db
from valid.llm.batch import BatchLane, BatchRequestSpec
from valid.llm.config import load_llm_config
from tests.llm_fakes import FakeAnthropic, StubGuard, make_batch_result

ROOT = Path(__file__).resolve().parents[1]


class Claim(BaseModel):
    grounded: bool
    text: str


@pytest.fixture
def cfg():
    return load_llm_config(ROOT / "config")


def _specs():
    return [
        BatchRequestSpec(item_ref="CVE-2026-0001", system="S", instructions="extract",
                         untrusted="article one", est_input_tokens=2000),
        BatchRequestSpec(item_ref="CVE-2026-0002", system="S", instructions="extract",
                         untrusted="article two", est_input_tokens=2000),
    ]


def test_submit_persists_batch_mapping_and_reservation(cfg, conn):
    fake = FakeAnthropic()
    lane = BatchLane(cfg, conn, StubGuard(), anthropic_client=fake)
    bid = lane.submit("claim_extract", Claim, _specs())
    assert bid is not None
    # The SDK received two requests, each with a wrapped untrusted block and no tools.
    sent = fake.messages.batches.created[0]
    assert len(sent) == 2
    assert "<untrusted_source_text>" in sent[0]["params"]["messages"][0]["content"]
    assert "tools" not in sent[0]["params"]
    # Persisted mapping and a positive reservation that the guard will count.
    assert db.batch_item_refs(conn, bid) == {"req000000": "CVE-2026-0001", "req000001": "CVE-2026-0002"}
    assert db.llm_reserved_spend(conn) > 0


def test_submit_while_paused_queues_and_does_not_call_the_api(cfg, conn):
    fake = FakeAnthropic()
    lane = BatchLane(cfg, conn, StubGuard(allow=False), anthropic_client=fake)
    assert lane.submit("claim_extract", Claim, _specs()) is None
    assert fake.messages.batches.created == []
    assert len(db.list_pending(conn)) == 2


def test_collect_matches_shuffled_results_validates_and_logs(cfg, conn):
    fake = FakeAnthropic()
    lane = BatchLane(cfg, conn, StubGuard(), anthropic_client=fake)
    bid = lane.submit("claim_extract", Claim, _specs())
    # Results arrive in a different order than submitted; key by custom_id.
    fake.messages.batches.set_results(bid, [
        make_batch_result("req000001", text='{"grounded": true, "text": "two"}'),
        make_batch_result("req000000", text='{"grounded": false, "text": "one"}'),
    ])
    report = lane.collect({"claim_extract": Claim})
    assert report.collected_batches == [bid]
    by_ref = {r.item_ref: r for r in report.results}
    assert by_ref["CVE-2026-0001"].parsed.text == "one"
    assert by_ref["CVE-2026-0002"].parsed.grounded is True
    # Both items marked done, batch closed, reservation released, spend logged as bulk.
    assert db.open_batches(conn) == []
    assert db.llm_reserved_spend(conn) == 0.0
    lanes = {r["lane"] for r in conn.execute("SELECT lane FROM llm_usage").fetchall()}
    assert lanes == {"bulk"}


def test_collect_requeues_errored_results(cfg, conn):
    fake = FakeAnthropic()
    lane = BatchLane(cfg, conn, StubGuard(), anthropic_client=fake)
    bid = lane.submit("claim_extract", Claim, _specs())
    fake.messages.batches.set_results(bid, [
        make_batch_result("req000000", text='{"grounded": true, "text": "ok"}'),
        make_batch_result("req000001", kind="errored"),
    ])
    report = lane.collect({"claim_extract": Claim})
    failed = [r for r in report.results if not r.ok]
    assert len(failed) == 1 and failed[0].review_reason == "errored"
    pending = db.list_pending(conn)
    assert len(pending) == 1 and pending[0]["item_ref"] == "CVE-2026-0002"


def test_collect_refusal_requeues_to_fast_lane(cfg, conn):
    fake = FakeAnthropic()
    lane = BatchLane(cfg, conn, StubGuard(), anthropic_client=fake)
    bid = lane.submit("claim_extract", Claim, _specs())
    r0 = make_batch_result("req000000", text='{"grounded": true, "text": "ok"}')
    r1 = make_batch_result("req000001")
    r1.result.message.stop_reason = "refusal"
    fake.messages.batches.set_results(bid, [r0, r1])
    report = lane.collect({"claim_extract": Claim})
    refused = [r for r in report.results if r.review_reason == "refusal"]
    assert len(refused) == 1 and refused[0].needs_review
    # Requeued to the fast lane, where the fallback chain can run.
    pending = db.list_pending(conn)
    assert pending[0]["lane"] == "fast" and pending[0]["reason"] == "refusal"


def test_collect_leaves_unfinished_batch_open(cfg, conn):
    fake = FakeAnthropic()
    lane = BatchLane(cfg, conn, StubGuard(), anthropic_client=fake)
    bid = lane.submit("claim_extract", Claim, _specs())
    fake.messages.batches._status[bid] = "in_progress"
    report = lane.collect({"claim_extract": Claim})
    assert report.collected_batches == []
    assert [b["batch_id"] for b in db.open_batches(conn)] == [bid]


def test_submit_when_api_unavailable_queues_and_leaves_no_batch(cfg, conn):
    fake = FakeAnthropic()
    fake.messages.batches.raise_on_create = anthropic.APIConnectionError(request=None)  # type: ignore[arg-type]
    lane = BatchLane(cfg, conn, StubGuard(), anthropic_client=fake)
    assert lane.submit("claim_extract", Claim, _specs()) is None
    # No batch row, no orphan reservation, both items queued with the error text.
    assert db.open_batches(conn) == []
    assert db.llm_reserved_spend(conn) == 0.0
    pending = db.list_pending(conn)
    assert len(pending) == 2 and all(p["reason"] == "unavailable" for p in pending)
    assert all(p["payload_json"] for p in pending)


def test_collect_when_api_unavailable_leaves_batch_open(cfg, conn):
    fake = FakeAnthropic()
    lane = BatchLane(cfg, conn, StubGuard(), anthropic_client=fake)
    bid = lane.submit("claim_extract", Claim, _specs())
    fake.messages.batches.raise_on_retrieve = anthropic.APIConnectionError(request=None)  # type: ignore[arg-type]
    report = lane.collect({"claim_extract": Claim})
    assert report.collected_batches == [] and report.results == []
    # Still open, reservation intact, so a later pass retries it.
    assert [b["batch_id"] for b in db.open_batches(conn)] == [bid]
    assert db.llm_reserved_spend(conn) > 0
