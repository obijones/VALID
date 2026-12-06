"""Opt-in live claim-extraction smoke test. Hits the real Anthropic API and
spends a few cents, so it is gated behind the `live` marker (run with -m live)
and never runs in CI or by default.

The article is synthetic (the repository is public), but it is written to look
like a real vendor advisory so the extraction exercises the real model.
"""

from __future__ import annotations

import pytest

from valid import db
from valid.claim_extract import run_claims
from valid.llm.budget import BudgetGuard
from valid.llm.client import Client, credentials_available
from valid.llm.config import load_llm_config
from valid.llm.prompts import load_prompt

pytestmark = pytest.mark.live

ARTICLE = (
    "Acme today released a security update for Acme Router OS addressing a "
    "critical authentication bypass, tracked as CVE-2026-90001. Acme said the "
    "flaw affects Acme Router OS 3.2 and earlier, and that it has not observed "
    "exploitation in the wild. Administrators should update to version 3.3 "
    "immediately."
)


def test_live_claim_extraction(conn):
    if not credentials_available():
        pytest.skip("set ANTHROPIC_API_KEY_VALID to run the live claims test")

    llm_cfg = load_llm_config("config")
    client = Client(llm_cfg, conn, BudgetGuard(llm_cfg, conn))
    system = load_prompt("claim_extract", "config")

    aid = db.insert_article(
        conn, source_id="testfeed", url="https://example.test/acme-advisory",
        title="Acme Router OS patches critical authentication bypass",
        published="raw", published_iso="2026-12-05T00:00:00+00:00",
        summary="", full_text=ARTICLE, content_hash="live-1",
    )
    db.link_article_cves(conn, aid, ["CVE-2026-90001"])
    row = db.get_article_by_url(conn, "https://example.test/acme-advisory")

    stats = run_claims(
        conn, client, [row], system=system, max_claims=15, max_chars=20000, sleep=False
    )

    # sdk_unavailable maps every 400 to "unavailable", so a bad model id or a
    # rejected schema also lands here: read the captured WARNING log (its class,
    # status and message) if this fails, not just this line.
    assert stats.stopped is None, (
        "extraction did not run (unavailable or budget); see the captured "
        "'Model API unavailable' WARNING for the real class, status and message"
    )
    assert stats.extracted == 1
    assert stats.kept >= 1, "the model should produce at least one grounded claim"
    assert db.list_pending(conn) == [], "no work should have been queued"

    rec = db.get_extraction(conn, aid)
    assert rec["status"] == "ok"
    last = conn.execute("SELECT stop_reason FROM llm_usage ORDER BY id DESC LIMIT 1").fetchone()
    assert last["stop_reason"] == "end_turn"

    # Show what came back, for a human running this by hand.
    for r in db.claims_for_cve(conn, "CVE-2026-90001", "kept"):
        print(f"KEPT [{r['field']}/{r['label']}] {r['value']}  <- {r['supporting_sentence']!r}")
    for r in db.claims_for_cve(conn, "CVE-2026-90001", "dropped"):
        print(f"DROPPED [{r['drop_reason']}] {r['value']}")
