"""SQLite storage. One file, no server."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from .extract import to_iso_utc

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS articles (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id     TEXT NOT NULL,
    url           TEXT NOT NULL UNIQUE,
    title         TEXT,
    published     TEXT,
    summary       TEXT,
    full_text     TEXT,
    content_hash  TEXT,
    fetched_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS article_cves (
    article_id  INTEGER NOT NULL REFERENCES articles(id),
    cve_id      TEXT NOT NULL,
    PRIMARY KEY (article_id, cve_id)
);

CREATE TABLE IF NOT EXISTS kev (
    cve_id                TEXT PRIMARY KEY,
    vendor_project        TEXT,
    product               TEXT,
    vulnerability_name    TEXT,
    date_added            TEXT,
    short_description     TEXT,
    required_action       TEXT,
    due_date              TEXT,
    known_ransomware_use  TEXT,
    raw_json              TEXT,
    updated_at            TEXT NOT NULL
);

-- One assessment item per CVE in this version.
CREATE TABLE IF NOT EXISTS items (
    cve_id      TEXT PRIMARY KEY,
    first_seen  TEXT NOT NULL,
    origins     TEXT NOT NULL   -- JSON list of source ids that surfaced it
);

CREATE TABLE IF NOT EXISTS nvd (
    cve_id      TEXT PRIMARY KEY,
    fetched_at  TEXT NOT NULL,
    found       INTEGER NOT NULL,
    raw_json    TEXT
);

CREATE TABLE IF NOT EXISTS epss (
    cve_id      TEXT PRIMARY KEY,
    fetched_at  TEXT NOT NULL,
    epss        REAL,
    percentile  REAL,
    score_date  TEXT
);

-- Every scoring run is kept, so score changes over time are visible.
CREATE TABLE IF NOT EXISTS assessments (
    cve_id     TEXT NOT NULL,
    scored_at  TEXT NOT NULL,
    total      INTEGER NOT NULL,
    tier       TEXT NOT NULL,
    data_json  TEXT NOT NULL,
    PRIMARY KEY (cve_id, scored_at)
);
"""


def utcnow(precise: bool = False) -> str:
    now = datetime.now(timezone.utc)
    return now.isoformat() if precise else now.replace(microsecond=0).isoformat()


def connect(path: str | Path) -> sqlite3.Connection:
    path = Path(path)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    migrate(conn)
    return conn


# ---- schema migrations ----
#
# The baseline SCHEMA above creates the version 1 table shapes. Every change
# after that is a numbered migration below, applied in order, so a fresh
# database and an upgraded one converge on the same schema. Append new
# migrations; never edit an applied one.

def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _m001_published_iso_and_last_activity(conn: sqlite3.Connection) -> None:
    """Defect 1: sortable publication dates. Defect 4: activity-based windows."""
    if "published_iso" not in _columns(conn, "articles"):
        conn.execute("ALTER TABLE articles ADD COLUMN published_iso TEXT")
        for row in conn.execute(
            "SELECT id, published FROM articles WHERE published IS NOT NULL"
        ).fetchall():
            iso = to_iso_utc(raw=row["published"])
            if iso:
                conn.execute(
                    "UPDATE articles SET published_iso = ? WHERE id = ?", (iso, row["id"])
                )
    if "last_activity" not in _columns(conn, "items"):
        conn.execute("ALTER TABLE items ADD COLUMN last_activity TEXT")
        conn.execute(
            "UPDATE items SET last_activity = first_seen WHERE last_activity IS NULL"
        )


def _m002_article_revisions(conn: sqlite3.Connection) -> None:
    """Defect 2: keep superseded versions of an article so a genuine update is
    captured and re-assessed, while an unchanged re-fetch is not."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS article_revisions (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            article_id    INTEGER NOT NULL REFERENCES articles(id),
            content_hash  TEXT,
            title         TEXT,
            summary       TEXT,
            full_text     TEXT,
            published     TEXT,
            published_iso TEXT,
            fetched_at    TEXT NOT NULL,
            superseded_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_article_revisions_article
            ON article_revisions(article_id);
        """
    )


def _m003_article_feed_hash(conn: sqlite3.Connection) -> None:
    """Defect 2 follow-up: a hash of the feed-visible fields (title, summary,
    date) so a known article can be judged unchanged without fetching its page."""
    if "feed_hash" not in _columns(conn, "articles"):
        conn.execute("ALTER TABLE articles ADD COLUMN feed_hash TEXT")


MIGRATIONS: list[Callable[[sqlite3.Connection], None]] = [
    _m001_published_iso_and_last_activity,
    _m002_article_revisions,
    _m003_article_feed_hash,
]


def _schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
    return int(row["version"]) if row else 0


def migrate(conn: sqlite3.Connection) -> int:
    """Apply any migrations the database has not seen. Returns the new version."""
    current = _schema_version(conn)
    for i, fn in enumerate(MIGRATIONS, start=1):
        if current < i:
            fn(conn)
            conn.execute("DELETE FROM schema_version")
            conn.execute("INSERT INTO schema_version (version) VALUES (?)", (i,))
            current = i
    conn.commit()
    return current


# ---- articles ----

def article_exists(conn: sqlite3.Connection, url: str) -> bool:
    return conn.execute("SELECT 1 FROM articles WHERE url = ?", (url,)).fetchone() is not None


def content_hash_exists(conn: sqlite3.Connection, content_hash: str) -> bool:
    return (
        conn.execute("SELECT 1 FROM articles WHERE content_hash = ?", (content_hash,)).fetchone()
        is not None
    )


def insert_article(conn: sqlite3.Connection, **fields: Any) -> int:
    fields.setdefault("fetched_at", utcnow())
    cols = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    cur = conn.execute(f"INSERT INTO articles ({cols}) VALUES ({marks})", tuple(fields.values()))
    return int(cur.lastrowid)


def link_article_cves(conn: sqlite3.Connection, article_id: int, cves: Iterable[str]) -> None:
    conn.executemany(
        "INSERT OR IGNORE INTO article_cves (article_id, cve_id) VALUES (?, ?)",
        [(article_id, c) for c in cves],
    )


def articles_for_cve(conn: sqlite3.Connection, cve_id: str) -> list[sqlite3.Row]:
    # Sort on the normalized ISO date, not the raw RFC 822 string. SQLite orders
    # NULL last under DESC, so undated articles fall to the bottom by id.
    return conn.execute(
        """SELECT a.* FROM articles a JOIN article_cves ac ON ac.article_id = a.id
           WHERE ac.cve_id = ? ORDER BY a.published_iso DESC, a.id DESC""",
        (cve_id,),
    ).fetchall()


def get_article_by_url(conn: sqlite3.Connection, url: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM articles WHERE url = ?", (url,)).fetchone()


_REVISION_FIELDS = (
    "content_hash", "title", "summary", "full_text", "published", "published_iso", "feed_hash",
)


def revise_article(conn: sqlite3.Connection, current: sqlite3.Row, **new_fields: Any) -> None:
    """Archive the current version of an article into article_revisions, then
    overwrite the articles row with the new content. Used when the same URL
    comes back with changed content (defect 2)."""
    now = utcnow()
    conn.execute(
        """INSERT INTO article_revisions
               (article_id, content_hash, title, summary, full_text, published,
                published_iso, fetched_at, superseded_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            current["id"], current["content_hash"], current["title"], current["summary"],
            current["full_text"], current["published"], current["published_iso"],
            current["fetched_at"], now,
        ),
    )
    fields = {k: new_fields[k] for k in _REVISION_FIELDS if k in new_fields}
    fields["fetched_at"] = now
    assignments = ", ".join(f"{k} = ?" for k in fields)
    conn.execute(
        f"UPDATE articles SET {assignments} WHERE id = ?",
        (*fields.values(), current["id"]),
    )


def set_article_feed_hash(conn: sqlite3.Connection, article_id: int, feed_hash: str) -> None:
    """Record the latest feed-entry hash without creating a revision. Used when
    the feed metadata changed but the fetched content did not."""
    conn.execute("UPDATE articles SET feed_hash = ? WHERE id = ?", (feed_hash, article_id))


def revision_count(conn: sqlite3.Connection, article_id: int) -> int:
    return int(
        conn.execute(
            "SELECT COUNT(*) FROM article_revisions WHERE article_id = ?", (article_id,)
        ).fetchone()[0]
    )


# ---- KEV ----

def upsert_kev(conn: sqlite3.Connection, entry: dict[str, Any]) -> bool:
    """Store (or refresh) a KEV entry. Returns True when the catalog content for
    this CVE is new or changed, so callers can treat it as fresh activity. The
    `updated_at` stamp is written every run and is deliberately not part of the
    comparison."""
    cve = entry["cveID"].upper()
    new_raw = json.dumps(entry)
    existing = conn.execute("SELECT raw_json FROM kev WHERE cve_id = ?", (cve,)).fetchone()
    changed = existing is None or existing["raw_json"] != new_raw
    conn.execute(
        """INSERT INTO kev (cve_id, vendor_project, product, vulnerability_name, date_added,
               short_description, required_action, due_date, known_ransomware_use, raw_json,
               updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(cve_id) DO UPDATE SET
               vendor_project = excluded.vendor_project,
               product = excluded.product,
               vulnerability_name = excluded.vulnerability_name,
               date_added = excluded.date_added,
               short_description = excluded.short_description,
               required_action = excluded.required_action,
               due_date = excluded.due_date,
               known_ransomware_use = excluded.known_ransomware_use,
               raw_json = excluded.raw_json,
               updated_at = excluded.updated_at""",
        (
            cve,
            entry.get("vendorProject"),
            entry.get("product"),
            entry.get("vulnerabilityName"),
            entry.get("dateAdded"),
            entry.get("shortDescription"),
            entry.get("requiredAction"),
            entry.get("dueDate"),
            entry.get("knownRansomwareCampaignUse"),
            new_raw,
            utcnow(),
        ),
    )
    return changed


def get_kev(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()


# ---- items ----

def upsert_item(conn: sqlite3.Connection, cve_id: str, origin: str) -> None:
    row = conn.execute("SELECT origins FROM items WHERE cve_id = ?", (cve_id,)).fetchone()
    if row is None:
        now = utcnow()
        conn.execute(
            "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?, ?, ?, ?)",
            (cve_id, now, json.dumps([origin]), now),
        )
        return
    origins = json.loads(row["origins"])
    if origin not in origins:
        origins.append(origin)
        conn.execute(
            "UPDATE items SET origins = ? WHERE cve_id = ?", (json.dumps(origins), cve_id)
        )


def bump_item_activity(conn: sqlite3.Connection, cve_id: str, when: str | None = None) -> None:
    """Mark fresh activity on an item (new article, KEV change, or score change).
    Only ever moves the stamp forward, so repeated no-op runs cannot keep an item
    permanently inside the window."""
    when = when or utcnow()
    conn.execute(
        "UPDATE items SET last_activity = ? "
        "WHERE cve_id = ? AND (last_activity IS NULL OR last_activity < ?)",
        (when, cve_id, when),
    )


def list_items(conn: sqlite3.Connection, since: str | None = None) -> list[sqlite3.Row]:
    # Filter on last_activity so a dormant CVE that newly lands in KEV or in the
    # news re-enters the window. COALESCE guards rows migrated before the column.
    if since:
        return conn.execute(
            "SELECT * FROM items WHERE COALESCE(last_activity, first_seen) >= ? ORDER BY cve_id",
            (since,),
        ).fetchall()
    return conn.execute("SELECT * FROM items ORDER BY cve_id").fetchall()


# ---- NVD / EPSS cache ----

def save_nvd(conn: sqlite3.Connection, cve_id: str, raw: dict[str, Any] | None) -> None:
    conn.execute(
        """INSERT INTO nvd (cve_id, fetched_at, found, raw_json) VALUES (?, ?, ?, ?)
           ON CONFLICT(cve_id) DO UPDATE SET fetched_at = excluded.fetched_at,
               found = excluded.found, raw_json = excluded.raw_json""",
        (cve_id, utcnow(), 1 if raw else 0, json.dumps(raw) if raw else None),
    )


def get_nvd(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM nvd WHERE cve_id = ?", (cve_id,)).fetchone()


def save_epss(
    conn: sqlite3.Connection,
    cve_id: str,
    epss: float | None,
    percentile: float | None,
    score_date: str | None,
) -> None:
    conn.execute(
        """INSERT INTO epss (cve_id, fetched_at, epss, percentile, score_date)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(cve_id) DO UPDATE SET fetched_at = excluded.fetched_at,
               epss = excluded.epss, percentile = excluded.percentile,
               score_date = excluded.score_date""",
        (cve_id, utcnow(), epss, percentile, score_date),
    )


def get_epss(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM epss WHERE cve_id = ?", (cve_id,)).fetchone()


# ---- assessments ----

def save_assessment(conn: sqlite3.Connection, assessment: dict[str, Any]) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO assessments (cve_id, scored_at, total, tier, data_json) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            assessment["cve_id"],
            assessment["scored_at"],
            assessment["total"],
            assessment["tier"],
            json.dumps(assessment),
        ),
    )


def latest_assessments(conn: sqlite3.Connection, since: str | None = None) -> list[dict[str, Any]]:
    # Drop any CVE the NVD has since withdrawn (vulnStatus 'Rejected'), unless KEV
    # still lists it, so a stale pre-rejection assessment never reaches the report.
    sql = """SELECT a.data_json FROM assessments a
             JOIN (SELECT cve_id, MAX(scored_at) AS m FROM assessments GROUP BY cve_id) l
               ON l.cve_id = a.cve_id AND l.m = a.scored_at
             JOIN items i ON i.cve_id = a.cve_id
             LEFT JOIN nvd n ON n.cve_id = a.cve_id
             LEFT JOIN kev k ON k.cve_id = a.cve_id
             WHERE (k.cve_id IS NOT NULL
                    OR COALESCE(json_extract(n.raw_json, '$.vulnStatus'), '') != 'Rejected')"""
    params: tuple[Any, ...] = ()
    if since:
        sql += " AND COALESCE(i.last_activity, i.first_seen) >= ?"
        params = (since,)
    return [json.loads(r["data_json"]) for r in conn.execute(sql, params).fetchall()]


def previous_assessment(conn: sqlite3.Connection, cve_id: str, before: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT data_json FROM assessments WHERE cve_id = ? AND scored_at < ? "
        "ORDER BY scored_at DESC LIMIT 1",
        (cve_id, before),
    ).fetchone()
    return json.loads(row["data_json"]) if row else None
