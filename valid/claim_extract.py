"""Phase 2a wiring: run claim extraction through the Claude client and store the
grounded result.

This module bridges the deterministic pipeline and the model layer. The pipeline
itself stays free of any model import; the command line calls claims_stage here,
which skips cleanly (never crashes a run) when the stage is disabled, no
credential is set, or the model configuration is missing.

The model only proposes claims. valid.claims decides which survive, in code.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import dataclass
from typing import Any

from . import db
from .claims import Claim, ClaimExtraction, process_claims
from .llm.client import Client, credentials_available
from .llm.config import ClaimsSettings, ConfigError, LLMConfig, load_llm_config
from .llm.prompts import load_prompt
from .pipeline import since_iso

log = logging.getLogger(__name__)

TASK = "claim_extract"
PROMPT = "claim_extract"
DELAY_SECONDS = 0.5  # polite spacing between fast-lane calls


@dataclass
class ClaimsStats:
    selected: int = 0
    extracted: int = 0  # articles the model answered and we stored
    kept: int = 0
    dropped: int = 0
    review: int = 0  # per-article failures (refusal, truncation, invalid output)
    stopped: str | None = None  # set when the circuit breaker halts the run
    skipped: str | None = None  # set when the whole stage was skipped


def canonical_article_text(row: sqlite3.Row, max_chars: int) -> str:
    """The exact text sent to the model and grounded against: the title, then the
    full text if we fetched it, else the (tag-stripped) RSS summary. Truncated to
    max_chars so a very long page cannot blow the token budget, and the truncated
    string is what grounding uses."""
    title = (row["title"] or "").strip()
    body = (row["full_text"] or row["summary"] or "").strip()
    text = f"{title}\n{body}".strip() if title else body
    return text[:max_chars]


def _article_cves(conn: sqlite3.Connection, article_id: int) -> set[str]:
    rows = conn.execute(
        "SELECT cve_id FROM article_cves WHERE article_id = ?", (article_id,)
    ).fetchall()
    return {r["cve_id"] for r in rows}


def run_claims(
    conn: sqlite3.Connection,
    client: Client,
    articles: list[sqlite3.Row],
    *,
    system: str,
    max_claims: int,
    max_chars: int,
    lane: str = "fast",
    sleep: bool = True,
) -> ClaimsStats:
    """Extract and store claims for each article. A budget pause or an
    unavailable API stops the whole run once (the circuit breaker), because both
    mean no further call will succeed this run. A per-article failure (a refusal,
    a truncated response, invalid output) is recorded and the run continues."""
    stats = ClaimsStats(selected=len(articles))
    instructions = (
        f"Extract the claims this article supports, at most {max_claims}. "
        "Follow every rule in your instructions, especially quoting each "
        "supporting sentence verbatim."
    )
    for i, row in enumerate(articles):
        aid = row["id"]
        text = canonical_article_text(row, max_chars)
        result = client.run(
            TASK, schema=ClaimExtraction, system=system, instructions=instructions,
            untrusted=text, item_ref=f"article:{aid}", lane=lane,
        )

        if result.review_reason in db.RETRYABLE_EXTRACTION:  # budget or unavailable
            db.record_extraction(
                conn, aid, content_hash=row["content_hash"], model=result.model,
                status=result.review_reason, review_reason=result.review_reason,
            )
            stats.stopped = result.review_reason
            log.warning(
                "Claim extraction halted after %d of %d articles: %s",
                i, len(articles), result.review_reason,
            )
            break

        if not result.ok:  # refusal, max_tokens, invalid_json: per-article, carry on
            db.record_extraction(
                conn, aid, content_hash=row["content_hash"], model=result.model,
                status=result.review_reason or "review", review_reason=result.review_reason,
            )
            stats.review += 1
            continue

        processed = process_claims(result.parsed, text, _article_cves(conn, aid))
        kept = sum(p.status == "kept" for p in processed)
        with conn:  # claims and the extraction record in one transaction
            db.save_claims(conn, aid, processed, commit=False)
            db.record_extraction(
                conn, aid, content_hash=row["content_hash"], model=result.model,
                status="ok", kept_count=kept, dropped_count=len(processed) - kept, commit=False,
            )
        stats.extracted += 1
        stats.kept += kept
        stats.dropped += len(processed) - kept

        if sleep and i + 1 < len(articles):
            time.sleep(DELAY_SECONDS)
    return stats


def _build_client(conn: sqlite3.Connection, llm_cfg: LLMConfig) -> Client:
    from .llm.budget import BudgetGuard

    return Client(llm_cfg, conn, BudgetGuard(llm_cfg, conn))


def claims_stage(
    conn: sqlite3.Connection,
    days: int | None,
    *,
    client: Client | None = None,
    config_dir: str = "config",
    sleep: bool = True,
    announce: Any = None,
) -> ClaimsStats:
    """Orchestrate the claim-extraction stage: honor the enable flag, skip
    cleanly when no credential or configuration is present, select a bounded set
    of articles, and run them. `client` is injected in tests; in production it is
    built here only after the credential pre-flight passes. `announce` is an
    optional callback (message) for a human-readable line about selection and
    estimated cost."""
    try:
        llm_cfg = load_llm_config(config_dir)
    except ConfigError as exc:
        log.warning("Claim extraction skipped: %s", exc)
        return ClaimsStats(skipped="config")

    if not llm_cfg.claims.enabled:
        return ClaimsStats(skipped="disabled")

    try:
        system = load_prompt(PROMPT, config_dir)
    except ConfigError as exc:
        log.warning("Claim extraction skipped: %s", exc)
        return ClaimsStats(skipped="prompt")

    if client is None:
        if not credentials_available():
            log.warning(
                "Claim extraction skipped: no API credential set "
                "(export ANTHROPIC_API_KEY_VALID)."
            )
            return ClaimsStats(skipped="no_credentials")
        client = _build_client(conn, llm_cfg)

    articles = db.articles_needing_claims(
        conn, since_iso(days), llm_cfg.claims.max_articles_per_run
    )
    if not articles:
        return ClaimsStats(selected=0)

    if announce:
        est = len(articles) * llm_cfg.claims.est_cost_per_article_usd
        announce(
            f"Claims: extracting from {len(articles)} article(s), "
            f"estimated cost about ${est:.2f} on Claude Sonnet."
        )

    return run_claims(
        conn, client, articles,
        system=system, max_claims=llm_cfg.claims.max_claims,
        max_chars=llm_cfg.claims.max_chars, lane=llm_cfg.claims.lane, sleep=sleep,
    )


def refilter_claims(conn: sqlite3.Connection, *, config_dir: str = "config") -> dict[str, int]:
    """Re-run the deterministic filter over already-extracted claims, with no
    model call, so a filter change takes effect on stored data without paying to
    re-extract. Only articles whose extraction content hash still matches the
    article are touched, so the stored claims are exactly the model's original
    proposals. Each article's claims and counts are rewritten in one
    transaction."""
    try:
        max_chars = load_llm_config(config_dir).claims.max_chars
    except ConfigError:
        max_chars = ClaimsSettings().max_chars

    rows = conn.execute(
        """SELECT e.article_id FROM article_extractions e
           JOIN articles a ON a.id = e.article_id
           WHERE e.status = 'ok' AND e.content_hash IS a.content_hash"""
    ).fetchall()

    stats = {"articles": 0, "kept": 0, "dropped": 0, "changed": 0}
    for er in rows:
        aid = er["article_id"]
        stored = conn.execute(
            "SELECT * FROM claims WHERE article_id = ? ORDER BY id", (aid,)
        ).fetchall()
        if not stored:
            continue
        art = conn.execute("SELECT * FROM articles WHERE id = ?", (aid,)).fetchone()
        claims = [
            Claim(field=r["field"], value=r["value"],
                  supporting_sentence=r["supporting_sentence"],
                  label=r["label"], attributed_to=r["attributed_to"])
            for r in stored
        ]
        text = canonical_article_text(art, max_chars)
        processed = process_claims(ClaimExtraction(claims=claims), text, _article_cves(conn, aid))
        kept = sum(p.status == "kept" for p in processed)
        before_kept = sum(1 for r in stored if r["status"] == "kept")
        with conn:
            db.save_claims(conn, aid, processed, commit=False)
            # Update only the counts: refiltering is not a new extraction, so
            # extracted_at, model and status (the latency and provenance record)
            # must not be rewritten.
            conn.execute(
                "UPDATE article_extractions SET kept_count=?, dropped_count=? WHERE article_id=?",
                (kept, len(processed) - kept, aid),
            )
        stats["articles"] += 1
        stats["kept"] += kept
        stats["dropped"] += len(processed) - kept
        if kept != before_kept:
            stats["changed"] += 1
    return stats
