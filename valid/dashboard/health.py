"""Per-source collection health for the Sources tab.

The classification is a pure function so it can be unit-tested against synthetic
histories. Each source is judged against its OWN learned cadence, not a single
threshold for all: a feed that normally posts hourly and a blog that posts monthly
are both green when quiet is normal for them.

Design points (see the GUI plan):
- Baseline is a robust high quantile (p90 by default) of the gaps between a feed's
  active DAYS (items collapsed to one representative per calendar day first), so a
  feed that posts a burst of items in one hour is not read as posting every few
  seconds. This gives a natural ~24h floor and lets a weekday feed learn its
  weekend gap.
- Outages are excluded carefully. VALID's global collection timeline (every article
  fetched_at plus every successful source_fetch, across all sources) shows when
  VALID itself was not collecting. But an RSS fetch returns a contiguous backlog, so
  two items that arrived in the same post-outage fetch have a real gap even if it
  falls inside the hole. Only the single gap between the last item fetched before an
  outage and the first item fetched after it is unreliable, so only that one is
  dropped.
- Publish dates are sanitized against each item's fetched_at: a date more than a day
  in the future (an event or webinar listing, not a publication) is dropped, and a
  mild future skew is clamped to fetched_at. Otherwise a future-dated item would peg
  a feed's silence at zero and hide a dead feed.
- Silence is measured as of the last time the source itself was collected (falling
  back to the global timeline), not "now", so a feed does not drift to yellow in the
  hours before the next daily run.
- A feed whose most recent collection errored is a distinct "failed" state (a dead
  feed and a quiet feed are otherwise indistinguishable).
- A source with too little usable history to baseline is "learning" (shown gray).
- Catalog sources (CISA KEV, Microsoft) do not post a stream of items; a sporadic
  day with no new entries is not unhealthy, so they are judged on whether their
  collection is succeeding, not on an item cadence.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

GREEN, YELLOW, RED, LEARNING = "green", "yellow", "red", "learning"


@dataclass(frozen=True)
class Thresholds:
    quantile: float = 0.90          # robust "normal upper" gap
    yellow_multiplier: float = 1.5  # green up to baseline * this
    red_multiplier: float = 3.0     # yellow up to baseline * this, red beyond
    min_samples: int = 5            # usable gaps needed before a baseline is trusted
    outage_hours: float = 48.0      # a collection-timeline gap longer than this is an outage
    stale_collection_hours: float = 36.0  # page banner if VALID has not collected since

    @classmethod
    def from_config(cls, cfg_health: dict | None) -> "Thresholds":
        h = cfg_health or {}
        base = cls()
        return cls(
            quantile=float(h.get("quantile", base.quantile)),
            yellow_multiplier=float(h.get("yellow_multiplier", base.yellow_multiplier)),
            red_multiplier=float(h.get("red_multiplier", base.red_multiplier)),
            min_samples=int(h.get("min_samples", base.min_samples)),
            outage_hours=float(h.get("outage_hours", base.outage_hours)),
            stale_collection_hours=float(
                h.get("stale_collection_hours", base.stale_collection_hours)),
        )


@dataclass(frozen=True)
class Health:
    status: str
    reason: str
    baseline_hours: float | None = None
    age_hours: float | None = None
    last_item_at: datetime | None = None
    last_fetch_at: datetime | None = None
    last_fetch_status: str | None = None


def parse_ts(value: str | None) -> datetime | None:
    """Parse an ISO timestamp to an aware UTC datetime, tolerating a trailing Z and
    a naive value (assumed UTC). Returns None on anything unparseable."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def quantile(sorted_vals: list[float], q: float) -> float:
    """Linear-interpolated quantile of an already-sorted non-empty list."""
    if not sorted_vals:
        raise ValueError("quantile of empty list")
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = q * (len(sorted_vals) - 1)
    lo = int(pos)
    frac = pos - lo
    if lo + 1 >= len(sorted_vals):
        return sorted_vals[-1]
    return sorted_vals[lo] + frac * (sorted_vals[lo + 1] - sorted_vals[lo])


def _outage_windows(
    collections: list[datetime], outage_hours: float
) -> list[tuple[datetime, datetime]]:
    """Stretches when VALID itself was not collecting, inferred from gaps in the
    collection timeline longer than outage_hours (a daily run that missed more than
    outage_hours). An item gap overlapping one of these is not the source going
    quiet, so it is dropped from the cadence."""
    windows = []
    for a, b in zip(collections, collections[1:]):
        if (b - a).total_seconds() / 3600.0 > outage_hours:
            windows.append((a, b))
    return windows


def effective_publish(published: datetime | None, fetched: datetime) -> datetime | None:
    """A trustworthy publish time for one item, or None to drop it. A date more than
    a day ahead of when the item was fetched is an event or webinar listing, not a
    publication, so it is dropped; a mild future skew is clamped to fetched_at."""
    if published is None:
        return fetched
    if published > fetched + timedelta(days=1):
        return None
    if published > fetched:
        return fetched
    return published


class _Day:
    """One active calendar day for a source: its representative (earliest) publish
    time, and the span of fetched_at times for that day's items. The fetched span
    tells us whether two days' items arrived in the same post-outage backlog."""
    __slots__ = ("pub", "fetched_min", "fetched_max")

    def __init__(self, pub: datetime, fetched: datetime):
        self.pub = pub
        self.fetched_min = fetched
        self.fetched_max = fetched

    def add(self, pub: datetime, fetched: datetime) -> None:
        self.pub = min(self.pub, pub)
        self.fetched_min = min(self.fetched_min, fetched)
        self.fetched_max = max(self.fetched_max, fetched)


def _active_days(articles: list[tuple[datetime | None, datetime]]) -> list[_Day]:
    """Collapse (published, fetched_at) pairs to one _Day per calendar day of the
    sanitized publish time, oldest first. Future-dated junk is dropped."""
    days: dict[date, _Day] = {}
    for published, fetched in articles:
        eff = effective_publish(published, fetched)
        if eff is None:
            continue
        d = eff.date()
        if d in days:
            days[d].add(eff, fetched)
        else:
            days[d] = _Day(eff, fetched)
    return [days[d] for d in sorted(days)]


def _day_gaps(
    days: list[_Day], outage_windows: list[tuple[datetime, datetime]]
) -> list[float]:
    """Gaps (in hours) between consecutive active days. A gap is dropped only when it
    truly straddles an outage: the earlier day's items were all fetched before the
    hole and the later day's items were all fetched after it. Items that arrived in
    the same post-outage backlog keep their real gap even if it falls in the hole."""
    gaps: list[float] = []
    for a, b in zip(days, days[1:]):
        straddles = any(a.fetched_max <= w_start and b.fetched_min >= w_end
                        for w_start, w_end in outage_windows)
        if straddles:
            continue
        gaps.append((b.pub - a.pub).total_seconds() / 3600.0)
    return gaps


def classify_source(
    *,
    produces_articles: bool,
    articles: list[tuple[datetime | None, datetime]],
    fetches: list[dict],
    collection_timeline: list[datetime],
    now: datetime,
    thr: Thresholds,
) -> Health:
    """Classify one source.

    `articles` is this source's items as (published, fetched_at) pairs (published may
    be None). `fetches` is this source's own source_fetch rows (each a dict with
    started_at, status 'ok'/'error' and items_new, oldest first), used for the error
    state, the silence reference, and the last-collection display.

    `collection_timeline` is VALID's global collection activity (every successful
    source_fetch time plus every article fetched_at, across all sources, sorted). It
    is the only honest signal for when VALID itself was not collecting, so it drives
    the outage windows and the silence-reference fallback.
    """
    last_fetch = fetches[-1] if fetches else None
    last_fetch_at = last_fetch["started_at"] if last_fetch else None
    last_fetch_status = last_fetch["status"] if last_fetch else None

    # A failed most-recent collection is a distinct state (a dead feed, not a quiet
    # one) and is flagged for any source type.
    if last_fetch is not None and last_fetch_status == "error":
        return Health(RED, "last collection failed",
                      last_fetch_at=last_fetch_at, last_fetch_status="error")

    # Catalog sources (KEV, Microsoft): judged on collection succeeding, not cadence.
    if not produces_articles:
        if last_fetch is None:
            return Health(LEARNING, "no collection recorded yet")
        return Health(GREEN, "collection succeeding",
                      last_fetch_at=last_fetch_at, last_fetch_status="ok")

    days = _active_days(articles)
    last_item_at = max((d.pub for d in days), default=None)
    timeline = sorted(collection_timeline)
    outages = _outage_windows(timeline, thr.outage_hours)
    gaps = sorted(_day_gaps(days, outages))

    if len(gaps) < thr.min_samples:
        return Health(LEARNING, "not enough history to set a baseline",
                      last_item_at=last_item_at, last_fetch_at=last_fetch_at,
                      last_fetch_status=last_fetch_status)

    baseline = quantile(gaps, thr.quantile)
    # Measure silence as of the last time this source was collected, falling back to
    # the global timeline, so a feed does not drift to yellow before the next run and
    # a single-source collect does not age every other feed.
    own_ok = [f["started_at"] for f in fetches if f["status"] == "ok"]
    reference = max(own_ok) if own_ok else (timeline[-1] if timeline else now)
    age = max(0.0, (reference - last_item_at).total_seconds() / 3600.0)

    if age <= baseline * thr.yellow_multiplier:
        status, reason = GREEN, "producing on its normal cadence"
    elif age <= baseline * thr.red_multiplier:
        status, reason = YELLOW, "quiet longer than usual"
    else:
        status, reason = RED, "silent well beyond its normal cadence"
    return Health(status, reason, baseline_hours=baseline, age_hours=age,
                  last_item_at=last_item_at, last_fetch_at=last_fetch_at,
                  last_fetch_status=last_fetch_status)
