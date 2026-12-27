"""PR 3 Sources tab route: renders health against seeded article/source_fetch
history, flags an erroring feed red, shows learning without history, and renders an
un-instrumented database (empty source_fetch) without error.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from valid import db  # noqa: E402
from valid.config import load_config  # noqa: E402
from valid.dashboard import create_app  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")


def _feed_and_catalog():
    cfg = load_config(CONFIG)
    feed = next(s for s in cfg.enabled_sources() if s["type"] == "rss")
    catalog = next(s for s in cfg.enabled_sources() if s["type"] in ("kev", "msrc"))
    return feed, catalog


def _iso(hours_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()


def _row(html: str, name: str) -> str:
    """The <tr> block of the table row for a given source name (empty if absent),
    so assertions bind to that source's cell, not the CSS or the summary chips."""
    for m in re.finditer(r"<tr>(.*?)</tr>", html, re.S):
        if name in m.group(1):
            return m.group(1)
    return ""


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "valid.db")


def _client(path):
    return TestClient(create_app(path, config_dir=CONFIG, default_days=1))


def test_sources_learning_without_history(path):
    feed, _ = _feed_and_catalog()
    db.connect(path).close()  # migrated, no data
    r = _client(path).get("/sources")
    assert r.status_code == 200
    assert "Collection sources" in r.text
    row = _row(r.text, feed["name"])
    assert "dot-learning" in row and "Learning" in row  # this feed has no history


def test_sources_flags_erroring_feed_red(path):
    feed, _ = _feed_and_catalog()
    conn = db.connect(path)
    db.record_source_fetch(conn, source_id=feed["id"], started_at=_iso(1),
                           status="error", http_code=503, error="ServerError")
    conn.close()
    r = _client(path).get("/sources")
    assert r.status_code == 200
    row = _row(r.text, feed["name"])
    assert "dot-red" in row
    assert "Failed" in row and "failed" in row  # dead feed is labeled distinctly


def test_sources_green_for_feed_on_cadence(path):
    feed, _ = _feed_and_catalog()
    conn = db.connect(path)
    for i in range(0, 240, 3):  # items over 10 days, newest ~now
        db.insert_article(conn, source_id=feed["id"], url=f"https://x/{i}",
                          title="t", published_iso=_iso(i), fetched_at=_iso(i),
                          content_hash=f"h{i}")
    for i in range(0, 240, 24):  # daily successful collections
        db.record_source_fetch(conn, source_id=feed["id"], started_at=_iso(i),
                               status="ok", items_new=1, commit=False)
    conn.commit()
    conn.close()
    r = _client(path).get("/sources")
    assert r.status_code == 200
    row = _row(r.text, feed["name"])
    assert "dot-green" in row and "Healthy" in row


def test_sources_renders_without_source_fetch_table(path):
    """A database from before PR 2 (has published_iso, lacks source_fetch) still
    renders: the Sources tab feature-detects the source_fetch table."""
    feed, _ = _feed_and_catalog()
    conn = db.connect(path)  # fully migrated
    conn.executescript(
        "DROP TABLE source_fetch; DROP TABLE pipeline_stages; DROP TABLE pipeline_runs;")
    conn.commit()
    conn.close()
    r = _client(path).get("/sources")
    assert r.status_code == 200
    assert "Collection sources" in r.text
    assert "dot-learning" in _row(r.text, feed["name"])  # no history, nothing baselined
