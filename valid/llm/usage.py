"""Token accounting: turn an SDK usage object into a cost in dollars and log it.

Prices come from config/llm.yaml (ModelPrices), never from code.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any

from .. import db
from .config import ModelPrices

# Claude Haiku 5.5 switches to a higher price tier above this prompt size.
HAIKU_TIER_TOKENS = 100_000


@dataclass(frozen=True)
class UsageTokens:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0

    @property
    def prompt_tokens(self) -> int:
        """Tokens the model read for the prompt. input_tokens already excludes
        cached tokens, so the three parts do not overlap."""
        return self.input_tokens + self.cache_read_tokens + self.cache_write_tokens


def tokens_from_usage(usage: Any) -> UsageTokens:
    """Read token counts from an SDK usage object (or anything with the same
    attribute names). Missing or null fields count as zero."""
    def g(name: str) -> int:
        return int(getattr(usage, name, 0) or 0)

    return UsageTokens(
        input_tokens=g("input_tokens"),
        output_tokens=g("output_tokens"),
        cache_write_tokens=g("cache_creation_input_tokens"),
        cache_read_tokens=g("cache_read_input_tokens"),
    )


def estimate_cost(
    prices: ModelPrices, tokens: UsageTokens, *, lane_discount: float = 1.0
) -> float:
    """Dollars for one call. Each token kind is priced separately; the bulk lane
    applies its discount to the whole total. The over-100k tier (Haiku) applies
    to base input and output only when the prompt crosses the threshold."""
    over = tokens.prompt_tokens > HAIKU_TIER_TOKENS
    input_price = (
        prices.input_over_100k if over and prices.input_over_100k is not None else prices.input
    )
    output_price = (
        prices.output_over_100k if over and prices.output_over_100k is not None else prices.output
    )
    raw = (
        tokens.input_tokens * input_price
        + tokens.output_tokens * output_price
        + tokens.cache_write_tokens * prices.cache_write
        + tokens.cache_read_tokens * prices.cache_read
    ) / 1_000_000
    return raw * lane_discount


def log(
    conn: sqlite3.Connection,
    *,
    cycle_start: str,
    task: str,
    model: str,
    lane: str,
    tokens: UsageTokens,
    cost_usd: float,
    stop_reason: str | None,
    request_id: str | None,
) -> None:
    db.log_llm_usage(
        conn,
        cycle_start=cycle_start,
        task=task,
        model=model,
        lane=lane,
        input_tokens=tokens.input_tokens,
        output_tokens=tokens.output_tokens,
        cache_write_tokens=tokens.cache_write_tokens,
        cache_read_tokens=tokens.cache_read_tokens,
        cost_usd=cost_usd,
        stop_reason=stop_reason,
        request_id=request_id,
    )
