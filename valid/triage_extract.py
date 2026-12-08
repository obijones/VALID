"""Phase 3 wiring: run triage of a non-CVE article through the Claude client and
store the grounded result.

This mirrors claim_extract exactly. The pipeline itself stays free of any model
import; the command line calls triage_stage here, which skips cleanly (never
crashes a run) when the stage is disabled, no credential is set, or the model
configuration is missing.

The model only proposes a type, a target, and facts. valid.triage decides which
facts survive, in code. A non-CVE article has no CVE and no item, so if this
stage fails for one it records the outcome (valid.db.article_triage) rather than
letting the work be re-billed every run or vanish silently.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import dataclass
from typing import Any

from . import db
from .claim_extract import canonical_article_text
from .config import ConfigError as CoreConfigError
from .config import load_criticality, load_item_rubrics
from .llm.client import Client, credentials_available
from .llm.config import ConfigError, LLMConfig, load_llm_config
from .llm.prompts import load_prompt
from .pipeline import since_iso
from .triage import Triage, process_triage

log = logging.getLogger(__name__)

TASK = "triage"
PROMPT = "triage"
DELAY_SECONDS = 0.5  # polite spacing between fast-lane calls


def _rows(name: str, rows: list[dict[str, Any]]) -> str:
    lines = [f"For a {name}:"]
    for r in rows:
        ex = f" (examples: {r['examples']})" if r.get("examples") else ""
        lines.append(f"  - {r['name']}{ex}")
    return "\n".join(lines)


def build_category_guide(rubrics: dict[str, Any], criticality: dict[str, Any]) -> str:
    """The category lists appended to the triage system prompt, built from the
    rubric and the Criticality table so the prompt can never drift from the YAML.
    Identical across calls in a run, so prompt caching still holds."""
    vb = rubrics.get("vendor_breach") or {}
    role_rows = [{"name": c["name"], "examples": c.get("examples")} for c in criticality.get("categories", [])]
    role_rows += vb.get("role_extra") or []
    parts = [
        "Category lists. Copy a category name exactly: only the name, not the "
        "\"(examples: ...)\" that follows it. If none fits, return \"none fits\".",
        "",
        _rows("vendor_breach the breached organization's role, category is one of", role_rows),
        "",
        _rows("vendor_breach the data exposed, data_sensitivity is one of", vb.get("data_sensitivity") or []),
        "  - not disclosed (when the article does not say what data was exposed)",
        "",
        _rows("malware_campaign what the campaign targets, category is one of",
              (rubrics.get("malware_campaign") or {}).get("targets") or []),
        "",
        _rows("social_engineering the business function targeted, category is one of",
              (rubrics.get("social_engineering") or {}).get("functions") or []),
    ]
    return "\n".join(parts)


@dataclass
class TriageStats:
    selected: int = 0
    triaged: int = 0  # articles the model answered and we stored
    kept: int = 0  # facts kept across all articles
    dropped: int = 0  # facts dropped across all articles
    review: int = 0  # per-article failures (refusal, truncation, invalid output)
    stopped: str | None = None  # set when the circuit breaker halts the run
    skipped: str | None = None  # set when the whole stage was skipped


def run_triage(
    conn: sqlite3.Connection,
    client: Client,
    articles: list[sqlite3.Row],
    *,
    system: str,
    max_facts: int,
    max_chars: int,
    lane: str = "fast",
    sleep: bool = True,
) -> TriageStats:
    """Triage and store each article. A budget pause or an unavailable API stops
    the whole run once (the circuit breaker), because both mean no further call
    will succeed this run. A per-article failure (a refusal, a truncated
    response, invalid output) is recorded as a review row and the run continues.
    Either way the outcome is written to article_triage, so a failed article is
    not silently lost and not re-billed at the same content hash next run."""
    stats = TriageStats(selected=len(articles))
    instructions = (
        f"Triage this article: give it a type, a target, and at most {max_facts} "
        "facts. Follow every rule in your instructions, especially quoting each "
        "supporting sentence verbatim."
    )
    for i, row in enumerate(articles):
        aid = row["id"]
        text = canonical_article_text(row, max_chars)
        result = client.run(
            TASK, schema=Triage, system=system, instructions=instructions,
            untrusted=text, item_ref=f"article:{aid}", lane=lane,
        )
        source = result.model or "model"

        if result.review_reason in db.RETRYABLE_EXTRACTION:  # budget or unavailable
            db.record_triage_incomplete(
                conn, aid, content_hash=row["content_hash"],
                status=result.review_reason, source=source,
                review_reason=result.review_reason,
            )
            stats.stopped = result.review_reason
            log.warning(
                "Triage halted after %d of %d articles: %s",
                i, len(articles), result.review_reason,
            )
            break

        if not result.ok:  # refusal, max_tokens, invalid_json: per-article, carry on
            db.record_triage_incomplete(
                conn, aid, content_hash=row["content_hash"],
                status="review", source=source, review_reason=result.review_reason,
            )
            stats.review += 1
            continue

        processed = process_triage(result.parsed, text)
        kept = sum(pf.status == "kept" for pf in processed.facts)
        db.save_triage(
            conn, aid, processed, content_hash=row["content_hash"], source=source,
        )
        stats.triaged += 1
        stats.kept += kept
        stats.dropped += len(processed.facts) - kept

        if sleep and i + 1 < len(articles):
            time.sleep(DELAY_SECONDS)
    return stats


def _build_client(conn: sqlite3.Connection, llm_cfg: LLMConfig) -> Client:
    from .llm.budget import BudgetGuard

    return Client(llm_cfg, conn, BudgetGuard(llm_cfg, conn))


def triage_stage(
    conn: sqlite3.Connection,
    days: int | None,
    *,
    client: Client | None = None,
    config_dir: str = "config",
    sleep: bool = True,
    announce: Any = None,
) -> TriageStats:
    """Orchestrate the triage stage: honor the enable flag, skip cleanly when no
    credential or configuration is present, select a bounded set of non-CVE
    articles, and run them. `client` is injected in tests; in production it is
    built here only after the credential pre-flight passes. `announce` is an
    optional callback (message) for a human-readable line about selection and
    estimated cost."""
    try:
        llm_cfg = load_llm_config(config_dir)
    except ConfigError as exc:
        log.warning("Triage skipped: %s", exc)
        return TriageStats(skipped="config")

    if not llm_cfg.triage.enabled:
        return TriageStats(skipped="disabled")

    try:
        system = load_prompt(PROMPT, config_dir)
    except ConfigError as exc:
        log.warning("Triage skipped: %s", exc)
        return TriageStats(skipped="prompt")

    # The category lists are appended to the system prompt from the rubric, so the
    # prompt cannot drift from item_rubrics.yaml. A broken rubric skips the stage
    # (the articles retry next run) rather than sending a prompt with no lists.
    try:
        criticality = load_criticality(config_dir)
        system = system + "\n\n" + build_category_guide(load_item_rubrics(config_dir, criticality), criticality)
    except CoreConfigError as exc:
        log.warning("Triage skipped: item rubric did not load: %s", exc)
        if announce:
            announce(f"Triage skipped: item rubric did not load: {exc}")
        return TriageStats(skipped="rubrics")

    if client is None:
        if not credentials_available():
            log.warning(
                "Triage skipped: no API credential set "
                "(export ANTHROPIC_API_KEY_VALID)."
            )
            return TriageStats(skipped="no_credentials")
        client = _build_client(conn, llm_cfg)

    articles = db.articles_needing_triage(
        conn, since_iso(days), llm_cfg.triage.max_articles_per_run
    )
    if not articles:
        return TriageStats(selected=0)

    if announce:
        est = len(articles) * llm_cfg.triage.est_cost_per_article_usd
        announce(
            f"Triage: classifying {len(articles)} non-CVE article(s), "
            f"estimated cost about ${est:.2f} on Claude Haiku."
        )

    return run_triage(
        conn, client, articles,
        system=system, max_facts=llm_cfg.triage.max_facts,
        max_chars=llm_cfg.triage.max_chars, lane=llm_cfg.triage.lane, sleep=sleep,
    )
