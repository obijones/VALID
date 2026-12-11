"""Phase 2a wiring: the extraction worker, the stage orchestration (skip paths,
selection, idempotency, circuit breaker) and the report section. No real API:
a fake client returns canned ModelResults, and the autouse fixture in conftest
strips any real credential from the environment.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from valid import db
from valid.claim_extract import canonical_article_text, claims_stage, refilter_claims, run_claims
from valid.claims import Claim, ClaimExtraction, ClaimLabel, ProcessedClaim, process_claims
from valid.llm.client import ModelResult, credentials_available, sdk_unavailable

from .conftest import ROOT


# ---- helpers ----


def _mr(**over):
    base = dict(
        ok=True, task="claim_extract", lane="fast", model="claude-sonnet-5-5",
        parsed=None, stop_reason="end_turn", needs_review=False,
        review_reason=None, request_id=None,
    )
    base.update(over)
    return ModelResult(**base)


class FakeClient:
    """Stands in for valid.llm.client.Client. Returns prepared ModelResults and
    counts calls, so a test can prove the model was or was not asked."""

    def __init__(self, results):
        self._results = list(results)
        self.calls = 0

    def run(self, task, *, schema, system, instructions, untrusted=None, item_ref="", lane="fast"):
        result = self._results[self.calls]
        self.calls += 1
        return result


def _article(conn, url, cves, *, title="t", full_text="x", content_hash="h"):
    aid = db.insert_article(
        conn, source_id="testfeed", url=url, title=title, published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s",
        full_text=full_text, content_hash=content_hash,
    )
    db.link_article_cves(conn, aid, cves)
    return aid


def _assess(conn, cve):
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (cve, db.utcnow(), '["testfeed"]', db.utcnow()),
    )
    conn.execute(
        "INSERT OR REPLACE INTO assessments (cve_id, scored_at, total, tier, data_json) "
        "VALUES (?,?,?,?,?)",
        (cve, db.utcnow(precise=True), 40, "Prioritize", "{}"),
    )
    conn.commit()


def _extraction(grounded_text, cves):
    kept = Claim(
        field="impact", value="remote code execution",
        supporting_sentence=grounded_text, label=ClaimLabel.FACT_UNATTRIBUTED,
        attributed_to=None,
    )
    bogus = Claim(
        field="impact", value="the sky is falling",
        supporting_sentence="A sentence that is nowhere in the article.",
        label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None,
    )
    return ClaimExtraction(claims=[kept, bogus])


# ---- credential handling ----


def test_credentials_available_reflects_env(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY_VALID", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    assert credentials_available() is False
    monkeypatch.setenv("ANTHROPIC_API_KEY_VALID", "sk-test")
    assert credentials_available() is True


def test_prompt_files_have_no_em_dash():
    # The output standards ban em-dashes and en-dashes in prompts that produce
    # analyst text.
    for path in (ROOT / "config" / "prompts").glob("*.md"):
        text = path.read_text()
        assert "—" not in text, path
        assert "–" not in text, path


def test_auth_typeerror_maps_to_unavailable():
    # The SDK raises a plain TypeError at request time when no credential resolves.
    exc = TypeError("Could not resolve authentication method. Expected one of ...")
    assert sdk_unavailable(exc) is not None
    assert sdk_unavailable(TypeError("some other type error")) is None


# ---- the worker ----


def test_run_claims_keeps_grounds_and_records(conn):
    text = "Tracked as CVE-2026-80001, remote code execution."
    aid = _article(conn, "https://x/1", ["CVE-2026-80001"], full_text=text)
    row = db.get_article_by_url(conn, "https://x/1")
    client = FakeClient([_mr(parsed=_extraction(text, ["CVE-2026-80001"]))])

    stats = run_claims(conn, client, [row], system="sys", max_claims=15, max_chars=20000, sleep=False)

    assert (stats.extracted, stats.kept, stats.dropped) == (1, 1, 1)
    assert [r["value"] for r in db.claims_for_cve(conn, "CVE-2026-80001", "kept")] == [
        "remote code execution"
    ]
    assert len(db.claims_for_cve(conn, "CVE-2026-80001", "dropped")) == 1
    rec = db.get_extraction(conn, aid)
    assert rec["status"] == "ok" and rec["kept_count"] == 1 and rec["dropped_count"] == 1


def test_run_claims_circuit_breaker_stops_on_unavailable(conn):
    _article(conn, "https://x/a", ["CVE-2026-80002"], content_hash="ha")
    _article(conn, "https://x/b", ["CVE-2026-80003"], content_hash="hb")
    rows = [db.get_article_by_url(conn, "https://x/a"), db.get_article_by_url(conn, "https://x/b")]
    client = FakeClient([_mr(ok=False, parsed=None, review_reason="unavailable")])

    stats = run_claims(conn, client, rows, system="s", max_claims=15, max_chars=20000, sleep=False)

    assert stats.stopped == "unavailable"
    assert client.calls == 1  # stopped, did not try the second article
    assert db.get_extraction(conn, rows[0]["id"])["status"] == "unavailable"
    assert db.get_extraction(conn, rows[1]["id"]) is None


def test_run_claims_per_article_review_continues(conn):
    text = "Tracked as CVE-2026-80005, remote code execution."
    _article(conn, "https://x/r", ["CVE-2026-80004"], content_hash="hr")
    _article(conn, "https://x/ok", ["CVE-2026-80005"], full_text=text, content_hash="hk")
    rows = [db.get_article_by_url(conn, "https://x/r"), db.get_article_by_url(conn, "https://x/ok")]
    client = FakeClient([
        _mr(ok=False, parsed=None, needs_review=True, review_reason="refusal"),
        _mr(parsed=_extraction(text, ["CVE-2026-80005"])),
    ])

    stats = run_claims(conn, client, rows, system="s", max_claims=15, max_chars=20000, sleep=False)

    assert client.calls == 2  # a refusal is per-article, not a circuit break
    assert stats.review == 1 and stats.extracted == 1
    assert db.get_extraction(conn, rows[0]["id"])["status"] == "refusal"


# ---- selection and idempotency ----


def test_articles_needing_claims_selection(conn):
    cve = "CVE-2026-81000"
    _assess(conn, cve)
    aid = _article(conn, "https://x/sel", [cve], content_hash="v1")

    assert [r["id"] for r in db.articles_needing_claims(conn, None, 50)] == [aid]
    # A done extraction at the current hash removes it.
    db.record_extraction(conn, aid, content_hash="v1", model="m", status="ok")
    assert db.articles_needing_claims(conn, None, 50) == []
    # A retryable outcome (budget) brings it back.
    db.record_extraction(conn, aid, content_hash="v1", model="m", status="budget")
    assert [r["id"] for r in db.articles_needing_claims(conn, None, 50)] == [aid]
    # A deterministic failure (refusal) at the same hash does not auto-retry.
    db.record_extraction(conn, aid, content_hash="v1", model="m", status="refusal")
    assert db.articles_needing_claims(conn, None, 50) == []
    # Changed content hash reopens it even after a deterministic failure.
    conn.execute("UPDATE articles SET content_hash='v2' WHERE id=?", (aid,))
    conn.commit()
    assert [r["id"] for r in db.articles_needing_claims(conn, None, 50)] == [aid]


def _assess_at(conn, cve, when):
    # Like _assess but with an explicit (old) activity date, so a window excludes it.
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (cve, when, '["testfeed"]', when),
    )
    conn.execute(
        "INSERT OR REPLACE INTO assessments (cve_id, scored_at, total, tier, data_json) "
        "VALUES (?,?,?,?,?)",
        (cve, db.utcnow(precise=True), 40, "Prioritize", "{}"),
    )
    conn.commit()


def test_needing_claims_window_never_strands_unextracted(conn):
    # The window filters on the CVE's activity date. A never-extracted article
    # whose CVE activity predates the window must still be selected, or an article
    # one run left behind (cap, newest-first, or a budget halt) is stranded forever.
    OLD = "2026-11-01T00:00:00+00:00"
    SINCE = "2026-12-10T00:00:00+00:00"  # a daily-run window; OLD is well before it
    cve = "CVE-2026-82000"
    _assess_at(conn, cve, OLD)
    aid = _article(conn, "https://x/old", [cve], content_hash="v1")

    # Never extracted, activity before the window: selected anyway.
    assert [r["id"] for r in db.articles_needing_claims(conn, SINCE, 50)] == [aid]
    # A retryable (budget) outcome still counts as not-yet-done: still selected.
    db.record_extraction(conn, aid, content_hash="v1", model="m", status="budget")
    assert [r["id"] for r in db.articles_needing_claims(conn, SINCE, 50)] == [aid]
    # A deterministic failure (refusal) at the current hash is a final outcome:
    # the window now applies, and the old article drops out (no infinite retry).
    db.record_extraction(conn, aid, content_hash="v1", model="m", status="refusal")
    assert db.articles_needing_claims(conn, SINCE, 50) == []
    # Content changes (re-fetch) after that final outcome: the article was already
    # processed once, so the window applies and an old, long-settled page is NOT
    # re-extracted forever. (Intentional: the bypass is only for never-done ones.)
    conn.execute("UPDATE articles SET content_hash='v2' WHERE id=?", (aid,))
    conn.commit()
    assert db.articles_needing_claims(conn, SINCE, 50) == []


def test_needing_claims_window_still_selects_in_window(conn):
    # A fresh, in-window article is selected as before; the window still works.
    cve = "CVE-2026-82001"
    _assess(conn, cve)  # activity = now, inside the window
    aid = _article(conn, "https://x/fresh", [cve], content_hash="v1")
    SINCE = "2026-12-10T00:00:00+00:00"
    assert [r["id"] for r in db.articles_needing_claims(conn, SINCE, 50)] == [aid]


def test_needing_claims_limit_bounds_stranded_backlog(conn):
    # Two never-extracted old articles; the cap still bounds a single run, so a
    # backlog is worked off over runs rather than all at once.
    OLD = "2026-11-01T00:00:00+00:00"
    SINCE = "2026-12-10T00:00:00+00:00"
    for i in range(2):
        cve = f"CVE-2026-8201{i}"
        _assess_at(conn, cve, OLD)
        _article(conn, f"https://x/old{i}", [cve], content_hash="v1")
    assert len(db.articles_needing_claims(conn, SINCE, 1)) == 1


def test_needing_triage_window_never_strands_untriaged(conn):
    # Triage windows on published_iso and has the same gap; a never-triaged
    # non-CVE feed article from before the window must still be selected.
    OLD = "2026-11-01T00:00:00+00:00"
    SINCE = "2026-12-10T00:00:00+00:00"
    aid = db.insert_article(
        conn, source_id="testfeed", url="https://x/triage-old", title="t",
        published="raw", published_iso=OLD, summary="s", full_text="x",
        content_hash="v1",
    )
    assert [r["id"] for r in db.articles_needing_triage(conn, SINCE, 50)] == [aid]
    # Retryable: still selected.
    db.record_triage_incomplete(conn, aid, content_hash="v1", status="budget", source="model")
    assert [r["id"] for r in db.articles_needing_triage(conn, SINCE, 50)] == [aid]
    # Final outcome at the current hash: the window applies, old article drops out.
    db.record_triage_incomplete(conn, aid, content_hash="v1", status="ok", source="model")
    assert db.articles_needing_triage(conn, SINCE, 50) == []


def test_unassessed_cve_article_is_not_selected(conn):
    # An article whose only CVE has no assessment (rejected, or not yet scored).
    _article(conn, "https://x/noassess", ["CVE-2026-81999"])
    assert db.articles_needing_claims(conn, None, 50) == []


# ---- stage orchestration ----


def _config_with(tmp_path, *, enabled: bool):
    # A copy of the real config with the claims flag forced either way, so a test
    # does not depend on whichever default the repo currently ships.
    cfgdir = tmp_path / "config"
    (cfgdir / "prompts").mkdir(parents=True)
    llm = (ROOT / "config" / "llm.yaml").read_text()
    want = f"enabled: {str(enabled).lower()}"
    llm = llm.replace("enabled: true", want).replace("enabled: false", want)
    (cfgdir / "llm.yaml").write_text(llm)
    (cfgdir / "prompts" / "claim_extract.md").write_text(
        (ROOT / "config" / "prompts" / "claim_extract.md").read_text()
    )
    return str(cfgdir)


def _enabled_config(tmp_path):
    return _config_with(tmp_path, enabled=True)


def test_claims_stage_skips_when_disabled(conn, tmp_path):
    # enabled: false means no client is built and nothing is spent.
    stats = claims_stage(conn, None, config_dir=_config_with(tmp_path, enabled=False), sleep=False)
    assert stats.skipped == "disabled"


def test_claims_stage_skips_with_no_credentials(conn, tmp_path):
    # Enabled, but the autouse fixture has stripped every credential: skip, do
    # not crash, and never reach the API (client is None and stays None).
    stats = claims_stage(conn, None, config_dir=_enabled_config(tmp_path), sleep=False)
    assert stats.skipped == "no_credentials"


def test_claims_stage_runs_once_then_is_idempotent(conn, tmp_path):
    cve = "CVE-2026-82000"
    _assess(conn, cve)
    text = "Tracked as CVE-2026-82000, remote code execution."
    _article(conn, "https://x/stage", [cve], full_text=text)
    client = FakeClient([_mr(parsed=_extraction(text, [cve]))])
    cfgdir = _enabled_config(tmp_path)

    first = claims_stage(conn, None, client=client, config_dir=cfgdir, sleep=False)
    assert first.extracted == 1 and client.calls == 1
    assert len(db.claims_for_cve(conn, cve, "kept")) == 1

    # Second run: the article is already extracted at its current hash, so the
    # model is not called again.
    second = claims_stage(conn, None, client=client, config_dir=cfgdir, sleep=False)
    assert second.selected == 0 and client.calls == 1


# ---- canonical text ----


def test_refilter_reapplies_grounding_without_a_model_call(conn):
    # A grounded, attributed claim stored as a stale drop (as an older, stricter
    # filter might have left it). Refilter recomputes it to kept, with no client.
    text = "Acme Labs said the flaw allows remote code execution."
    aid = _article(conn, "https://x/refilter", ["CVE-2026-86000"], full_text=text, content_hash="rh")
    claim = Claim(
        field="impact", value="remote code execution",
        supporting_sentence=text, label=ClaimLabel.FACT_ATTRIBUTED, attributed_to="Acme Labs",
    )
    db.save_claims(conn, aid, [ProcessedClaim(claim, "dropped", "attribution_ungrounded")])
    db.record_extraction(
        conn, aid, content_hash="rh", model="claude-sonnet-5-5",
        status="ok", kept_count=0, dropped_count=1,
    )
    before = db.get_extraction(conn, aid)["extracted_at"]

    stats = refilter_claims(conn, config_dir=str(ROOT / "config"))

    assert stats["articles"] == 1 and stats["changed"] == 1
    assert [r["value"] for r in db.claims_for_cve(conn, "CVE-2026-86000", "kept")] == [
        "remote code execution"
    ]
    rec = db.get_extraction(conn, aid)
    assert rec["kept_count"] == 1 and rec["model"] == "claude-sonnet-5-5"  # preserved
    assert rec["extracted_at"] == before  # refilter is not a new extraction


def test_canonical_text_joins_title_and_truncates(conn):
    _article(conn, "https://x/c", ["CVE-2026-83000"], title="Title", full_text="Body text here")
    row = db.get_article_by_url(conn, "https://x/c")
    assert canonical_article_text(row, 100) == "Title\nBody text here"
    assert canonical_article_text(row, 8) == "Title\nBo"  # truncated, grounded against this


# ---- report rendering ----


def test_report_renders_claims_and_normalizes_dashes(conn):
    from valid.report import render_item, with_claims

    cve = "CVE-2026-84000"
    aid = _article(conn, "https://x/rep", [cve])
    # A kept claim whose quote carries an em-dash and curly quotes, verbatim.
    quote = "The vendor — citing “active” attacks — urged patching."
    processed = process_claims(
        ClaimExtraction(claims=[Claim(
            field="exploitation_status", value="active attacks reported",
            supporting_sentence=quote, label=ClaimLabel.FACT_ATTRIBUTED,
            attributed_to="the vendor")]),
        quote, {cve},
    )
    db.save_claims(conn, aid, processed)

    assessment = {"cve_id": cve, "facts": {"title": "t", "articles": []},
                  "tier": "Prioritize", "tier_meaning": "x", "total": 40,
                  "max_total": 60, "scored_at": "2026-12-05T00:00:00", "flags": [],
                  "dimensions": [{"dimension": "Criticality", "score": 5, "rule": "r",
                                  "evidence": [], "confidence": "high"}]}
    with_claims(conn, [assessment])
    md = render_item(assessment)

    assert "## Claims" in md
    assert "—" not in md  # em-dash normalized at render
    assert "active attacks reported" in md
    assert "needs corroboration" not in md  # this one is attributed, not unattributed


def test_dropped_invented_cve_reaches_the_audit(conn):
    # A claim naming a CVE not linked to the article is a cve_unverified drop.
    # The different-CVE filter must not hide it: the analyst needs to see the
    # invented identifier. This is the case the kept-only filter would swallow.
    from valid.report import render_item, with_claims

    cve = "CVE-2026-40001"
    aid = _article(conn, "https://x/audit", [cve])
    quote = "The advisory also references CVE-2026-40099 for background context."
    processed = process_claims(
        ClaimExtraction(claims=[Claim(
            field="cve_id", value="CVE-2026-40099", supporting_sentence=quote,
            label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None)]),
        quote, {cve},
    )
    assert processed[0].reason == "cve_unverified"
    db.save_claims(conn, aid, processed)

    assessment = {"cve_id": cve, "facts": {"title": "t", "articles": []},
                  "tier": "Prioritize", "tier_meaning": "x", "total": 40,
                  "max_total": 60, "scored_at": "2026-12-05T00:00:00", "flags": [],
                  "dimensions": [{"dimension": "Criticality", "score": 5, "rule": "r",
                                  "evidence": [], "confidence": "high"}]}
    with_claims(conn, [assessment])
    assert any(c["value"] == "CVE-2026-40099" for c in assessment["claims"]["dropped"])
    assert "CVE-2026-40099" in render_item(assessment)


def test_run_claims_transaction_is_atomic(conn, monkeypatch):
    text = "Tracked as CVE-2026-85000, remote code execution."
    aid = _article(conn, "https://x/atomic", ["CVE-2026-85000"], full_text=text)
    row = db.get_article_by_url(conn, "https://x/atomic")
    client = FakeClient([_mr(parsed=_extraction(text, ["CVE-2026-85000"]))])

    def _boom(*a, **k):
        raise RuntimeError("storage failed mid-transaction")

    monkeypatch.setattr(db, "record_extraction", _boom)
    with pytest.raises(RuntimeError):
        run_claims(conn, client, [row], system="s", max_claims=15, max_chars=20000, sleep=False)
    # The claims DELETE and INSERTs rolled back with the failed extraction record.
    assert conn.execute(
        "SELECT COUNT(*) FROM claims WHERE article_id = ?", (aid,)
    ).fetchone()[0] == 0
