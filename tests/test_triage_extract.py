"""Phase 3 wiring: the triage worker, the stage orchestration (skip paths,
selection, idempotency, circuit breaker) and the config. No real API: a fake
client returns canned ModelResults, and the autouse fixture in conftest strips
any real credential from the environment.

Mirrors test_claim_extract. The grounding rules themselves live in test_triage.
"""

from __future__ import annotations

import pytest

from valid import db
from valid.llm.client import ModelResult
from valid.llm.config import load_llm_config
from valid.triage import FactKind, ItemType, StoryFact, Triage
from valid.triage_extract import run_triage, triage_stage

from .conftest import ROOT

# Canonical article text is "<title>\n<full_text>"; both sentences below are
# verbatim in BODY, so a fact quoting one of them grounds.
BODY = (
    "Woolworths disclosed a data breach affecting up to 14 million Australians. "
    "The incident exposed customer names and email addresses."
)


def _mr(**over):
    base = dict(
        ok=True, task="triage", lane="fast", model="claude-haiku-5-5",
        parsed=None, stop_reason="end_turn", needs_review=False,
        review_reason=None, request_id=None,
    )
    base.update(over)
    return ModelResult(**base)


def _deferred(reason):
    # What Client._deferred returns for a budget pause or an unavailable API:
    # model is None, which the worker must tolerate (source is NOT NULL).
    return _mr(ok=False, model=None, stop_reason=None, review_reason=reason)


class FakeClient:
    """Stands in for valid.llm.client.Client: returns prepared ModelResults and
    counts calls, so a test can prove the model was or was not asked."""

    def __init__(self, results):
        self._results = list(results)
        self.calls = 0
        self.last_system = None

    def run(self, task, *, schema, system, instructions, untrusted=None, item_ref="", lane="fast"):
        self.last_system = system
        result = self._results[self.calls]
        self.calls += 1
        return result


def _non_cve_article(conn, url, *, title="t", full_text=BODY, content_hash="h"):
    # A feed article with no linked CVE: exactly what triage selects.
    return db.insert_article(
        conn, source_id="testfeed", url=url, title=title, published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s",
        full_text=full_text, content_hash=content_hash,
    )


def _breach_triage():
    good = StoryFact(
        kind=FactKind.DATA_EXPOSED, value="customer names and email addresses",
        supporting_sentence="The incident exposed customer names and email addresses.",
    )
    bogus = StoryFact(
        kind=FactKind.AFFECTED_COUNT, value="40 million records",
        supporting_sentence="A sentence that is nowhere in the article.",
    )
    return Triage(type=ItemType.VENDOR_BREACH, target="Woolworths", category="", data_sensitivity="", category_rationale="", facts=[good, bogus])


# ---- the worker ----


def test_run_triage_keeps_grounds_and_records(conn):
    aid = _non_cve_article(conn, "https://x/1")
    row = db.get_article_by_url(conn, "https://x/1")
    client = FakeClient([_mr(parsed=_breach_triage())])

    stats = run_triage(conn, client, [row], system="sys", max_facts=12, max_chars=20000, sleep=False)

    assert (stats.triaged, stats.kept, stats.dropped) == (1, 1, 1)
    rec = db.get_triage(conn, aid)
    assert rec["status"] == "ok"
    assert rec["type"] == "vendor_breach"
    assert rec["target"] == "Woolworths"
    assert rec["target_grounded"] == 1
    assert rec["source"] == "claude-haiku-5-5"


def test_run_triage_circuit_breaker_stops_on_unavailable(conn):
    _non_cve_article(conn, "https://x/a", content_hash="ha")
    _non_cve_article(conn, "https://x/b", content_hash="hb")
    rows = [db.get_article_by_url(conn, "https://x/a"), db.get_article_by_url(conn, "https://x/b")]
    client = FakeClient([_deferred("unavailable")])

    stats = run_triage(conn, client, rows, system="s", max_facts=12, max_chars=20000, sleep=False)

    assert stats.stopped == "unavailable"
    assert client.calls == 1  # stopped, did not try the second article
    first = db.get_triage(conn, rows[0]["id"])
    assert first["status"] == "unavailable"
    assert first["type"] is None
    assert first["source"] == "model"  # model was None on the deferred result; did not crash
    assert db.get_triage(conn, rows[1]["id"]) is None


def test_run_triage_per_article_review_continues(conn):
    _non_cve_article(conn, "https://x/r", content_hash="hr")
    _non_cve_article(conn, "https://x/ok", content_hash="hk")
    rows = [db.get_article_by_url(conn, "https://x/r"), db.get_article_by_url(conn, "https://x/ok")]
    client = FakeClient([
        _mr(ok=False, needs_review=True, stop_reason="refusal", review_reason="refusal"),
        _mr(parsed=_breach_triage()),
    ])

    stats = run_triage(conn, client, rows, system="s", max_facts=12, max_chars=20000, sleep=False)

    assert client.calls == 2  # a refusal is per-article, not a circuit break
    assert stats.review == 1 and stats.triaged == 1
    rec = db.get_triage(conn, rows[0]["id"])
    assert rec["status"] == "review" and rec["review_reason"] == "refusal"


def test_run_triage_truncation_is_terminal_review(conn):
    # A max_tokens cut-off is the item we would most want: a full breach sheet. It
    # must be a terminal review row (status review), not a retryable stop.
    _non_cve_article(conn, "https://x/trunc", content_hash="ht")
    rows = [db.get_article_by_url(conn, "https://x/trunc")]
    client = FakeClient([_mr(ok=False, needs_review=True, stop_reason="max_tokens", review_reason="max_tokens")])

    stats = run_triage(conn, client, rows, system="s", max_facts=12, max_chars=20000, sleep=False)

    assert stats.review == 1 and stats.stopped is None
    rec = db.get_triage(conn, rows[0]["id"])
    assert rec["status"] == "review" and rec["review_reason"] == "max_tokens"


# ---- stage orchestration ----


def _config_with(tmp_path, *, enabled: bool):
    # A copy of the real config with the enable flags forced either way, so a test
    # does not depend on whichever default the repo ships. The global replace
    # flips both the claims and triage blocks; harmless here, as only the triage
    # stage is driven and only triage.md is needed.
    cfgdir = tmp_path / "config"
    (cfgdir / "prompts").mkdir(parents=True)
    llm = (ROOT / "config" / "llm.yaml").read_text()
    want = f"enabled: {str(enabled).lower()}"
    llm = llm.replace("enabled: true", want).replace("enabled: false", want)
    (cfgdir / "llm.yaml").write_text(llm)
    (cfgdir / "prompts" / "triage.md").write_text(
        (ROOT / "config" / "prompts" / "triage.md").read_text()
    )
    # The category guide is built from these, so the stage needs them present.
    for name in ("criticality.yaml", "item_rubrics.yaml"):
        (cfgdir / name).write_text((ROOT / "config" / name).read_text())
    return str(cfgdir)


def test_shipped_config_has_triage_enabled_on_fast_lane():
    # The stage was turned on after the 2026-12-08 live smoke. It still runs the
    # fast lane only (no bulk), and still skips cleanly with no credential.
    cfg = load_llm_config(str(ROOT / "config"))
    assert cfg.triage.enabled is True
    assert cfg.triage.lane == "fast"


def test_triage_stage_skips_when_disabled(conn, tmp_path):
    stats = triage_stage(conn, None, config_dir=_config_with(tmp_path, enabled=False), sleep=False)
    assert stats.skipped == "disabled"


def test_triage_stage_skips_with_no_credentials(conn, tmp_path):
    # Enabled, but the autouse fixture has stripped every credential: skip, do not
    # crash, and never reach the API (client is None and stays None).
    stats = triage_stage(conn, None, config_dir=_config_with(tmp_path, enabled=True), sleep=False)
    assert stats.skipped == "no_credentials"


def test_triage_stage_skips_when_item_rubric_is_broken(conn, tmp_path):
    # The category guide is built from the rubric, so a tuning typo in it must skip
    # triage cleanly (never a raw YAMLError) and never reach the model.
    from pathlib import Path
    _non_cve_article(conn, "https://x/badrubric")
    client = FakeClient([_mr(parsed=_breach_triage())])
    cfgdir = _config_with(tmp_path, enabled=True)
    (Path(cfgdir) / "item_rubrics.yaml").write_text("vendor_breach:\n  bad: [\n")
    stats = triage_stage(conn, None, client=client, config_dir=cfgdir, sleep=False)
    assert stats.skipped == "rubrics" and client.calls == 0


def test_triage_stage_runs_once_then_is_idempotent(conn, tmp_path):
    _non_cve_article(conn, "https://x/stage")
    client = FakeClient([_mr(parsed=_breach_triage())])
    cfgdir = _config_with(tmp_path, enabled=True)

    first = triage_stage(conn, None, client=client, config_dir=cfgdir, sleep=False)
    assert first.triaged == 1 and client.calls == 1
    # The category guide from the rubric is appended to the system prompt the
    # model actually receives, so its category picks have the list to copy from.
    assert "Copy a category name exactly" in client.last_system
    assert "Developer supply chain" in client.last_system

    # Second run: the article is already triaged at its current hash with a
    # non-retryable outcome, so the model is not called again.
    second = triage_stage(conn, None, client=client, config_dir=cfgdir, sleep=False)
    assert second.selected == 0 and client.calls == 1
