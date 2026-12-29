"""Operations GUI scaffold (PR 1): the four top-level tabs exist, render, and are
linked from the shared nav. Each tab is an empty-state placeholder here; later PRs
fill them in. A tab must render against a freshly migrated database with no data.
"""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from valid import db  # noqa: E402
from valid.dashboard import create_app  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")

TABS = {
    "/today": "Today",
    "/sources": "Collection sources",
    "/past": "Past days",
    "/stats": "Stats and metrics",
}


@pytest.fixture
def empty_db(tmp_path):
    path = tmp_path / "valid.db"
    db.connect(str(path)).close()  # create + migrate the schema, no data
    return str(path)


def _client(path):
    return TestClient(create_app(path, config_dir=CONFIG, default_days=1))


@pytest.mark.parametrize("route,heading", TABS.items())
def test_tab_renders_empty_state(empty_db, route, heading):
    r = _client(empty_db).get(route)
    assert r.status_code == 200
    assert heading in r.text


def test_nav_links_present_on_every_tab(empty_db):
    client = _client(empty_db)
    for route in TABS:
        r = client.get(route)
        for href in ("/today", "/sources", "/past", "/stats", "/"):
            assert f'href="{href}"' in r.text


def test_nav_marks_active_tab(empty_db):
    r = _client(empty_db).get("/sources")
    assert 'href="/sources" class="active"' in r.text
    assert 'href="/today" class=""' in r.text


def test_nav_marks_review_active_on_board(empty_db):
    r = _client(empty_db).get("/")
    assert 'href="/" class="active"' in r.text
    assert 'href="/today" class=""' in r.text


def test_nav_present_on_index(empty_db):
    r = _client(empty_db).get("/")
    assert r.status_code == 200
    for href in ("/today", "/sources", "/past", "/stats", "/"):
        assert f'href="{href}"' in r.text


def test_nav_order(empty_db):
    """The menu bar reads VALID, Sources, Today, Past days, Stats, Review, left to
    right. Using the anchor-close markers (>Label<) avoids matching the page title.
    """
    text = _client(empty_db).get("/").text
    labels = ["VALID", "Sources", "Today", "Past days", "Stats", "Review", "CVE Matrix 1"]
    positions = [text.index(f">{label}<") for label in labels]
    assert positions == sorted(positions), dict(zip(labels, positions))
