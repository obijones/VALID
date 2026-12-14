"""WAL mode and the busy timeout, so the daily run and the analyst dashboard can
share one SQLite file without a reader making the run's commit fail."""
from __future__ import annotations

import sqlite3

from valid import db
from valid.dashboard.app import _ro_connect, _rw_connect


def test_connect_sets_wal_and_busy_timeout_on_a_file_db(tmp_path):
    conn = db.connect(tmp_path / "valid.db")
    assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 30000


def test_memory_db_still_connects(tmp_path):
    # :memory: cannot use WAL; connect must not raise.
    conn = db.connect(":memory:")
    assert conn.execute("SELECT 1").fetchone()[0] == 1


def test_reader_and_writer_do_not_block_under_wal(tmp_path):
    path = tmp_path / "valid.db"
    db.connect(path)  # establishes WAL on the file
    # A dashboard read-only connection open at the same time as a pipeline write.
    reader = _ro_connect(path)
    writer = db.connect(path)
    db.upsert_item(writer, "CVE-2026-1", "msrc")
    writer.commit()
    # The reader (opened before the write) sees the committed row on a fresh read,
    # and never raised "database is locked".
    assert reader.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 1
    # A dashboard override write also goes through while the reader is open.
    rw = _rw_connect(path)
    rw.execute("UPDATE items SET origins = origins WHERE cve_id = 'CVE-2026-1'")
    rw.commit()
    reader.close(); writer.close(); rw.close()


def test_ro_connection_cannot_write(tmp_path):
    path = tmp_path / "valid.db"
    db.connect(path)
    ro = _ro_connect(path)
    try:
        ro.execute("INSERT INTO items (cve_id, first_seen, origins) VALUES ('x','x','[]')")
        raised = False
    except sqlite3.OperationalError:
        raised = True
    assert raised
    ro.close()
