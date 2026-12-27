"""PR 3 Sources health: the pure classifier. Each source is judged against its own
learned cadence, computed from active-DAY gaps (so a batch feed is not read as
posting every few seconds), with collection outages excluded via the global
collection timeline, silence measured as of the last collection, erroring feeds
flagged, catalog sources judged on collection success, and too-little-history shown
as learning.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from valid.dashboard.health import (
    GREEN, LEARNING, RED, YELLOW, Thresholds, _active_days, _day_gaps,
    _outage_windows, classify_source, effective_publish, parse_ts, quantile,
)

THR = Thresholds()
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def _h(hours_ago: float) -> datetime:
    return NOW - timedelta(hours=hours_ago)


def _fetch(hours_ago: float, status: str = "ok") -> dict:
    return {"started_at": _h(hours_ago), "status": status, "items_new": 1}


def _pairs(times, fetched_ago=None):
    """Build (published, fetched_at) pairs. By default each item is fetched at its
    own publish time (no outage effect)."""
    if fetched_ago is None:
        return [(t, t) for t in times]
    return [(t, f) for t, f in zip(times, fetched_ago)]


def _daily_timeline(span_hours: float, end_hours_ago: float = 0.0) -> list[datetime]:
    """A collection point every 24h from span_hours ago up to end_hours_ago ago. No
    gap exceeds 24h, so this produces no outage windows."""
    return [_h(h) for h in range(int(end_hours_ago), int(span_hours), 24)]


# ---- helpers ----

def test_parse_ts_variants():
    assert parse_ts("2026-12-27T00:00:00+00:00").year == 2026
    assert parse_ts("2026-12-27T00:00:00Z") is not None
    assert parse_ts("2026-12-27T00:00:00").tzinfo is timezone.utc  # naive assumed UTC
    assert parse_ts(None) is None and parse_ts("nonsense") is None


def test_quantile_interpolates():
    assert quantile([1.0], 0.9) == 1.0
    assert quantile([0.0, 10.0], 0.5) == 5.0
    assert quantile([1.0, 2.0, 3.0, 4.0], 0.0) == 1.0


def test_effective_publish_sanitizes_future_dates():
    fetched = _h(0)
    assert effective_publish(_h(5), fetched) == _h(5)              # normal, kept
    assert effective_publish(None, fetched) == fetched             # missing -> fetched
    assert effective_publish(fetched + timedelta(hours=3), fetched) == fetched  # mild skew clamped
    assert effective_publish(fetched + timedelta(days=40), fetched) is None     # event listing dropped


def test_day_gaps_collapse_bursts_and_exclude_only_straddling_outage():
    # Ten items in one hour (same fetch) count as one active day, not ten near-zero
    # gaps.
    burst = [(_h(240 + m / 60), _h(240)) for m in range(10)] + [(_h(216), _h(216)), (_h(192), _h(192))]
    gaps = _day_gaps(_active_days(burst), [])
    assert all(g >= 20 for g in gaps)  # ~24h day steps, no near-zero gaps
    # A gap whose two days were fetched on opposite sides of an outage is dropped.
    before = (_h(300), _h(300))   # fetched before the hole
    after = (_h(100), _h(100))    # fetched after it
    outage = [(_h(250), _h(150))]
    assert _day_gaps(_active_days([before, after]), outage) == []


def test_outage_windows_from_timeline():
    coll = sorted([_h(0), _h(24), _h(48), _h(48 + 13 * 24), _h(48 + 13 * 24 + 24)])
    windows = _outage_windows(coll, THR.outage_hours)
    assert len(windows) == 1  # the 13-day hole
    assert _outage_windows(sorted(_daily_timeline(240)), THR.outage_hours) == []


# ---- feeds ----

def test_high_volume_recent_is_green():
    items = [_h(i) for i in range(0, 240, 3)]  # every 3h over 10 days, newest at now
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=_daily_timeline(240), now=NOW, thr=THR)
    assert h.status == GREEN
    assert 18 <= h.baseline_hours <= 30  # ~daily cadence, not seconds


def test_batch_feed_weekly_is_green_not_red():
    # A feed that drops 10 items at the same instant, once a week, for 8 weeks.
    items = []
    for week in range(8):
        items += [_h(week * 168)] * 10
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=_daily_timeline(8 * 168), now=NOW, thr=THR)
    assert h.baseline_hours is not None and h.baseline_hours >= 120  # weekly, not near-zero
    assert h.status == GREEN


def test_weekday_only_feed_is_green_on_sunday():
    # A feed that posts Mon-Fri at 09:00. Evaluated on the Sunday after the last
    # Friday it must be green: the weekend gap is part of its learned cadence.
    sunday = NOW
    while sunday.weekday() != 6:  # 6 == Sunday
        sunday += timedelta(days=1)
    sunday = sunday.replace(hour=12)
    last_friday = sunday - timedelta(days=2)
    items = []
    day = last_friday.replace(hour=9)
    for _ in range(40):  # ~8 weeks back
        if day.weekday() < 5:  # Mon..Fri
            items.append(day)
        day -= timedelta(days=1)
    timeline = [sunday - timedelta(hours=h) for h in range(0, 60 * 24, 24)]
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=timeline, now=sunday, thr=THR)
    assert h.status == GREEN


def test_real_yellow_when_quiet_past_cadence():
    # Daily feed (baseline ~24h), last item ~50h before the last collection: beyond
    # yellow (1.5x = 36h) but within red (3x = 72h).
    items = [_h(50 + i * 24) for i in range(0, 12)]
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=_daily_timeline(360), now=NOW, thr=THR)
    assert h.status == YELLOW


def test_silent_well_past_cadence_is_red():
    items = [_h(400 + i * 24) for i in range(0, 12)]  # daily, but newest ~17 days old
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=_daily_timeline(800), now=NOW, thr=THR)
    assert h.status == RED


def test_dead_feed_with_one_future_dated_item_is_red():
    # A feed that stopped weeks ago but whose latest item is a future event listing.
    # The future date must not peg silence at zero.
    old = [_h(400 + i * 24) for i in range(0, 12)]       # daily until ~17 days ago
    future_event = (_h(-30 * 24), _h(0))                 # published 30 days ahead, fetched now
    articles = _pairs(old) + [future_event]
    h = classify_source(produces_articles=True, articles=articles, fetches=[],
                        collection_timeline=_daily_timeline(800), now=NOW, thr=THR)
    assert h.status == RED


def test_monthly_blog_is_green_when_on_cadence():
    items = [_h(i * 24 * 30) for i in range(0, 8)]  # every ~30 days, newest at now
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=_daily_timeline(24 * 250), now=NOW, thr=THR)
    assert h.status == GREEN
    assert h.baseline_hours > 24 * 20


def test_genuine_quiet_while_polling_counts():
    # Posts every ~5 days, polled daily throughout (no outage): the multi-day gaps
    # are its real cadence.
    items = [_h(i * 120) for i in range(0, 10)]
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=_daily_timeline(24 * 55), now=NOW, thr=THR)
    assert h.baseline_hours is not None and h.baseline_hours >= 120
    assert h.status == GREEN


def test_outage_straddling_gap_excluded():
    # Four daily items fetched before a ~12-day hole, four daily items fetched after.
    # Only the one gap that straddles the hole is dropped; the baseline stays ~daily.
    before = [(_h(20 * 24 + i * 24), _h(20 * 24 + i * 24)) for i in range(4)]  # fetched before
    after = [(_h(i * 24), _h(i * 24)) for i in range(4)]                        # fetched after
    articles = before + after
    timeline = [t for _, t in articles]  # hole between the two clusters
    h = classify_source(produces_articles=True, articles=articles, fetches=[],
                        collection_timeline=timeline, now=NOW, thr=THR)
    # Without exclusion the straddling ~12-day gap would sit at p90 (~380h); with it
    # the baseline is ~daily.
    assert h.baseline_hours is not None and h.baseline_hours < 48


def test_backlog_fetched_after_outage_keeps_its_gaps():
    # Items published across a hole but all fetched in one backlog AFTER the outage:
    # their gaps are real contiguous cadence and must be kept.
    now_fetch = _h(0)
    # six daily items published 4..9 days ago, all fetched just now (one backlog)
    articles = [(_h(d * 24), now_fetch) for d in range(4, 10)]
    timeline = [_h(200), now_fetch]  # one old point, then the backlog fetch; a hole between
    h = classify_source(produces_articles=True, articles=articles, fetches=[],
                        collection_timeline=timeline, now=NOW, thr=THR)
    # All five day-gaps survive -> baseline computed (~24h), not learning.
    assert h.status != LEARNING
    assert h.baseline_hours is not None and h.baseline_hours < 48


def test_thin_history_is_learning():
    items = [_h(24), _h(48), _h(72)]  # only 2 day-gaps, below min_samples
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=[],
                        collection_timeline=_daily_timeline(120), now=NOW, thr=THR)
    assert h.status == LEARNING


def test_erroring_feed_is_flagged_regardless_of_cadence():
    items = [_h(i) for i in range(0, 240, 3)]
    fetches = [_fetch(24), _fetch(0, status="error")]  # latest collection failed
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=fetches,
                        collection_timeline=_daily_timeline(240), now=NOW, thr=THR)
    assert h.status == RED and h.last_fetch_status == "error"


def test_silence_measured_as_of_last_collection_not_now():
    # The source's last successful collection was 10 days ago; the newest item was
    # right before it. Even though "now" is 10 days past the last item, health is
    # green because silence is measured as of that collection.
    last_coll = 10 * 24
    items = [_h(last_coll + i * 24) for i in range(0, 12)]
    fetches = [_fetch(last_coll)]  # this source's own last ok collection, 10 days ago
    h = classify_source(produces_articles=True, articles=_pairs(items), fetches=fetches,
                        collection_timeline=_daily_timeline(24 * 60), now=NOW, thr=THR)
    assert h.status == GREEN
    assert h.age_hours is not None and h.age_hours < 36


# ---- catalog sources (KEV, Microsoft) ----

def test_catalog_source_green_when_collection_succeeds():
    h = classify_source(produces_articles=False, articles=[],
                        fetches=[_fetch(48), _fetch(0)], collection_timeline=[],
                        now=NOW, thr=THR)
    assert h.status == GREEN


def test_catalog_source_red_when_collection_fails():
    h = classify_source(produces_articles=False, articles=[],
                        fetches=[_fetch(0, status="error")], collection_timeline=[],
                        now=NOW, thr=THR)
    assert h.status == RED


def test_catalog_source_learning_without_fetches():
    h = classify_source(produces_articles=False, articles=[], fetches=[],
                        collection_timeline=[], now=NOW, thr=THR)
    assert h.status == LEARNING
