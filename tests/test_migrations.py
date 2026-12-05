"""Phase 0 step 1 (defect 5): schema migration scaffold."""

from __future__ import annotations

import sqlite3

from newscarver import db


def test_fresh_db_is_at_latest_version_with_new_columns(conn):
    assert db.migrate(conn) == len(db.MIGRATIONS)
    assert "published_iso" in db._columns(conn, "articles")
    assert "last_activity" in db._columns(conn, "items")


def test_migration_upgrades_a_pre_versioning_database(tmp_path):
    path = tmp_path / "old.db"
    raw = sqlite3.connect(str(path))
    # The version 0 shape: no schema_version table, no new columns.
    raw.executescript(
        """
        CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, source_id TEXT,
            url TEXT UNIQUE, title TEXT, published TEXT, summary TEXT, full_text TEXT,
            content_hash TEXT, fetched_at TEXT);
        CREATE TABLE items (cve_id TEXT PRIMARY KEY, first_seen TEXT, origins TEXT);
        """
    )
    raw.execute(
        "INSERT INTO articles (source_id, url, published, fetched_at) VALUES (?,?,?,?)",
        ("s", "https://x/a", "Wed, 02 Dec 2026 14:00:00 +0000", "2026-12-02T15:00:00+00:00"),
    )
    raw.execute(
        "INSERT INTO items (cve_id, first_seen, origins) VALUES (?,?,?)",
        ("CVE-2026-0001", "2026-01-01T00:00:00+00:00", '["kev"]'),
    )
    raw.commit()
    raw.close()

    conn = db.connect(path)  # runs migrations
    assert db._schema_version(conn) == len(db.MIGRATIONS)
    art = conn.execute("SELECT published_iso FROM articles").fetchone()
    assert art["published_iso"] == "2026-12-02T14:00:00+00:00"  # backfilled from raw
    item = conn.execute("SELECT first_seen, last_activity FROM items").fetchone()
    assert item["last_activity"] == item["first_seen"]  # backfilled

    # Re-connecting is a no-op, not an error.
    conn.close()
    conn2 = db.connect(path)
    assert db._schema_version(conn2) == len(db.MIGRATIONS)
    conn2.close()
