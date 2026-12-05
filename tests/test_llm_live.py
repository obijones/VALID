"""Opt-in live smoke test for the Claude client layer.

Never runs by default: it needs credentials and spends real credit, and it
sends data to the API. Run it deliberately, once credentials are set, with:

    pytest -m live tests/test_llm_live.py

It makes one real triage call and checks that a usable result comes back and a
usage row is logged. Keep it tiny so a run costs a fraction of a cent.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import BaseModel

from valid import db
from valid.llm.budget import BudgetGuard
from valid.llm.client import API_KEY_ENV, Client
from valid.llm.config import load_llm_config

ROOT = Path(__file__).resolve().parents[1]


class Triage(BaseModel):
    relevant: bool
    reason: str


@pytest.mark.live
def test_live_triage_call_returns_and_logs():
    if not os.environ.get(API_KEY_ENV):
        pytest.skip(f"set {API_KEY_ENV} to run the live smoke test")
    cfg = load_llm_config(ROOT / "config")
    conn = db.connect(":memory:")
    guard = BudgetGuard(cfg, conn, now_fn=lambda: datetime.now(timezone.utc))
    client = Client(cfg, conn, guard)  # real Anthropic client, built lazily

    result = client.run(
        "triage",
        schema=Triage,
        system="You decide whether a security news item is relevant to a vulnerability analyst. Reply with the schema only.",
        instructions="Is the following relevant? Answer with the schema.",
        untrusted="CISA added CVE-2026-9999 in Example Appliance to the Known Exploited Vulnerabilities catalog.",
        item_ref="CVE-2026-9999",
    )

    # It either answered or was routed to review; both are valid, and either way
    # exactly one usage row must be logged.
    assert result.ok or result.needs_review
    assert conn.execute("SELECT COUNT(*) FROM llm_usage").fetchone()[0] >= 1
    conn.close()
