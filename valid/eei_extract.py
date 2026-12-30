"""Phase 4 EEI stage wiring. Mirrors claim_extract.py: a preflight + selection
`eei_stage`, and a per-CVE `run_eei` loop with the same circuit breaker (budget
or unavailable stops the whole run) and per-item handling. The one addition is
the spec's regenerate-once rule: when the deterministic checks fail, the draft is
re-requested once with the failures named; a second failure is stored for analyst
review and the report shows a flag instead of unverified prose.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import dataclass
from typing import Any

from . import db
from .carver import is_confirmed_exploited
from .eei import EEIDraft, build_brief, check_eei
from .report import tier_sort_key
from .llm.client import Client, credentials_available
from .llm.config import ConfigError, EEISettings, LLMConfig, load_llm_config
from .llm.prompts import load_prompt
from .pipeline import since_iso

log = logging.getLogger(__name__)

TASK = "eei_writer"
PROMPT = "eei"
DELAY_SECONDS = 0.5

_BASE_INSTRUCTIONS = (
    "Write the EEI for this CVE from the brief only. Two short paragraphs: "
    "`summary` is what happened and what is affected; `assessment` is exploitation "
    "status, patch status, and the recommended action, answer first. Copy every "
    "number, date and CVE identifier exactly as the brief gives it and never add "
    "one that is not in the brief. Expand each acronym on first use. Use no em or "
    "en dashes."
)


@dataclass
class EEIStats:
    selected: int = 0
    written: int = 0          # passed the checks and stored as publishable
    review: int = 0           # failed twice (or refused): stored for analyst review
    skipped_fresh: int = 0    # brief unchanged since the stored narrative
    stopped: str | None = None
    skipped: str | None = None


def _in_scope(assessments: list[dict[str, Any]], tiers: tuple[str, ...], limit: int,
              include_exploited: bool = True) -> list[dict[str, Any]]:
    # In scope = tier is a scope tier, OR (by default) the CVE is confirmed
    # exploited, so an exploited CVE whose category caps its total below the scope
    # tier still gets a narrative.
    chosen = [a for a in assessments
              if a.get("tier") in tiers or (include_exploited and is_confirmed_exploited(a))]
    # Most urgent first, so a run that hits the cap does the most urgent items.
    # Sort by severity then total-as-a-fraction, not raw total, or an exploited v1
    # row (/60) would outrank a v2 EMERGENCY (/30) and fill the cap first.
    chosen.sort(key=lambda a: tier_sort_key(
        a.get("tier"), a.get("total"), a.get("max_total"), a.get("cve_id", "")))
    return chosen[:limit]


def eei_stage(
    conn: sqlite3.Connection,
    days: int | None,
    *,
    client: Client | None = None,
    config_dir: str = "config",
    sleep: bool = True,
    announce: Any = None,
) -> EEIStats:
    """Select scored CVEs in the configured tiers (within the window), then write
    an EEI for each. Skips cleanly, spending nothing, when the stage is disabled,
    the prompt or config is missing, or no credential is set."""
    try:
        llm_cfg = load_llm_config(config_dir)
    except ConfigError as exc:
        log.warning("EEI stage skipped: %s", exc)
        return EEIStats(skipped="config")

    settings = llm_cfg.eei
    if not settings.enabled:
        return EEIStats(skipped="disabled")

    try:
        system = load_prompt(PROMPT, config_dir)
    except ConfigError as exc:
        log.warning("EEI stage skipped: %s", exc)
        return EEIStats(skipped="prompt")

    if client is None:
        if not credentials_available():
            log.warning(
                "EEI stage skipped: no API credential set (export ANTHROPIC_API_KEY_VALID)."
            )
            return EEIStats(skipped="no_credentials")
        client = _build_client(conn, llm_cfg)

    assessments = _in_scope(
        db.latest_assessments(conn, since_iso(days)),
        settings.scope_tiers,
        settings.max_cves_per_run,
        settings.scope_exploited,
    )
    if not assessments:
        return EEIStats(selected=0)

    if announce:
        est = len(assessments) * settings.est_cost_per_cve_usd
        scope = list(settings.scope_tiers) + (["confirmed exploited"] if settings.scope_exploited else [])
        announce(
            f"EEI: writing for up to {len(assessments)} CVE(s) in {scope}, "
            f"estimated cost about ${est:.2f} on Claude Sonnet."
        )

    return run_eei(conn, client, assessments, system=system, settings=settings, sleep=sleep)


def _build_client(conn: sqlite3.Connection, llm_cfg: LLMConfig) -> Client:
    from .llm.budget import BudgetGuard

    return Client(llm_cfg, conn, BudgetGuard(llm_cfg, conn))


def run_eei(
    conn: sqlite3.Connection,
    client: Client,
    assessments: list[dict[str, Any]],
    *,
    system: str,
    settings: EEISettings,
    sleep: bool = True,
) -> EEIStats:
    stats = EEIStats(selected=len(assessments))
    for i, assessment in enumerate(assessments):
        cve = assessment["cve_id"]
        brief = build_brief(conn, assessment, settings.max_chars)

        existing = db.get_eei(conn, cve)
        if (
            existing is not None
            and existing["source_hash"] == brief.source_hash
            and existing["status"] not in db.RETRYABLE_EXTRACTION
        ):
            stats.skipped_fresh += 1
            continue

        instructions = _BASE_INSTRUCTIONS
        reasons: list[str] = []
        for attempt in (1, 2):
            result = client.run(
                TASK, schema=EEIDraft, system=system, instructions=instructions,
                untrusted=brief.text, item_ref=f"cve:{cve}", lane=settings.lane,
            )

            if result.review_reason in db.RETRYABLE_EXTRACTION:  # budget or unavailable
                db.save_eei(
                    conn, cve, source_hash=brief.source_hash, model=result.model,
                    status=result.review_reason, summary=None, assessment=None,
                    review_reason=result.review_reason,
                )
                stats.stopped = result.review_reason
                log.warning(
                    "EEI halted after %d of %d CVEs: %s", i, len(assessments), result.review_reason,
                )
                return stats

            if not result.ok:  # refusal, max_tokens, invalid_json: no retry helps
                db.save_eei(
                    conn, cve, source_hash=brief.source_hash, model=result.model,
                    status="review", summary=None, assessment=None,
                    review_reason=result.review_reason or "review",
                )
                stats.review += 1
                break

            draft: EEIDraft = result.parsed
            reasons = check_eei(
                draft, brief,
                acronyms=settings.acronyms, banned_phrases=settings.banned_phrases,
            )
            if not reasons:
                db.save_eei(
                    conn, cve, source_hash=brief.source_hash, model=result.model,
                    status="ok", summary=draft.summary, assessment=draft.assessment,
                )
                stats.written += 1
                break

            if attempt == 1:
                instructions = (
                    _BASE_INSTRUCTIONS
                    + " Your previous draft failed these checks: "
                    + "; ".join(reasons)
                    + ". Fix every one."
                )
                continue

            # Second failure: keep the draft but mark it for analyst review.
            db.save_eei(
                conn, cve, source_hash=brief.source_hash, model=result.model,
                status="review", summary=draft.summary, assessment=draft.assessment,
                review_reason="; ".join(reasons),
            )
            stats.review += 1

        if sleep and i + 1 < len(assessments):
            time.sleep(DELAY_SECONDS)
    return stats
