"""The monthly-credit budget guard (HANDOFF Phase 1).

Spend is measured per cycle. The cycle starts on the most recent reset day (the
day the Claude Console credit refreshes) at 00:00 UTC. Actual logged spend plus
the cost reserved for batches still in flight is compared against the credit.

Three states, so the transitions are visible in logs and tests. Per the owner's
decision, the 70 percent and 95 percent thresholds gate the lanes the same way
(bulk paused, fast running); 95 percent is a louder alert state, not a tighter
gate.
"""

from __future__ import annotations

import enum
import logging
import sqlite3
from datetime import datetime, timezone
from typing import Callable

from .. import db
from .config import LLMConfig

log = logging.getLogger(__name__)


class BudgetState(enum.Enum):
    NORMAL = "normal"            # below pause_bulk_at: both lanes run
    BULK_PAUSED = "bulk_paused"  # at or above pause_bulk_at: bulk paused, fast runs
    FAST_ONLY = "fast_only"      # at or above fast_only_at: same gating, alert state


def cycle_start_dt(now: datetime, reset_day: int) -> datetime:
    """The start of the credit cycle containing `now`: the most recent reset_day
    at midnight UTC, this month if `now` is on or past it, else last month.
    reset_day is validated to 1..28, so the day exists in every month."""
    midnight = now.astimezone(timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    if now.day >= reset_day:
        return midnight.replace(day=reset_day)
    month, year = now.month - 1, now.year
    if month == 0:
        month, year = 12, year - 1
    return midnight.replace(year=year, month=month, day=reset_day)


class BudgetGuard:
    def __init__(
        self,
        cfg: LLMConfig,
        conn: sqlite3.Connection,
        *,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._cfg = cfg
        self._conn = conn
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))

    def cycle_start(self) -> str:
        return cycle_start_dt(self._now_fn(), self._cfg.budget.reset_day).isoformat()

    def spent(self) -> float:
        """Dollars committed this cycle: logged spend plus in-flight reservations."""
        return db.llm_actual_spend(self._conn, self.cycle_start()) + db.llm_reserved_spend(
            self._conn
        )

    def fraction(self) -> float:
        return self.spent() / self._cfg.budget.amount_usd

    def state(self) -> BudgetState:
        frac = self.fraction()
        if frac >= self._cfg.budget.fast_only_at:
            return BudgetState.FAST_ONLY
        if frac >= self._cfg.budget.pause_bulk_at:
            return BudgetState.BULK_PAUSED
        return BudgetState.NORMAL

    def allows(self, lane: str) -> bool:
        """The fast lane always runs (it stops only when the credit is gone and
        the API errors). The bulk lane runs only while under the pause threshold."""
        if lane == "fast":
            return True
        return self.state() is BudgetState.NORMAL

    def log_state(self) -> BudgetState:
        """Report the state at a level matched to its seriousness; return it too."""
        state = self.state()
        pct = self.fraction() * 100
        if state is BudgetState.FAST_ONLY:
            log.warning("Budget at %.0f%% of the cycle credit: fast lane only.", pct)
        elif state is BudgetState.BULK_PAUSED:
            log.info("Budget at %.0f%% of the cycle credit: bulk lane paused.", pct)
        return state
