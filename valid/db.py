"""SQLite storage. One file, no server."""

from __future__ import annotations

import json
import os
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
    is_file = str(path) != ":memory:"
    if is_file:
        path.parent.mkdir(parents=True, exist_ok=True)
    # timeout is SQLite's busy timeout: wait, do not fail, when another connection
    # holds the lock. This matters once the daily run and the analyst dashboard
    # share the file: see the deploy notes.
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    if is_file:
        # WAL lets the dashboard read while the pipeline writes (and the reverse),
        # instead of a reader making the run's commit fail with "database is
        # locked". It is a persistent property of the file, set once here.
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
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


def _m004_llm_tables(conn: sqlite3.Connection) -> None:
    """Phase 1: the Claude client layer. llm_usage records what every model call
    cost; llm_batches and llm_batch_items track Message Batches API work from
    submission to collection; llm_pending queues model work that could not run
    (budget paused, credit exhausted, or a refusal that exhausted its fallback
    chain), so the deterministic stages keep going and nothing is lost."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS llm_usage (
            id                 INTEGER PRIMARY KEY AUTOINCREMENT,
            ts                 TEXT NOT NULL,
            cycle_start        TEXT NOT NULL,
            task               TEXT NOT NULL,
            model              TEXT NOT NULL,
            lane               TEXT NOT NULL,
            input_tokens       INTEGER NOT NULL DEFAULT 0,
            output_tokens      INTEGER NOT NULL DEFAULT 0,
            cache_write_tokens INTEGER NOT NULL DEFAULT 0,
            cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
            cost_usd           REAL NOT NULL DEFAULT 0,
            stop_reason        TEXT,
            request_id         TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_llm_usage_ts ON llm_usage(ts);

        CREATE TABLE IF NOT EXISTS llm_batches (
            batch_id          TEXT PRIMARY KEY,
            task              TEXT NOT NULL,
            lane              TEXT NOT NULL,
            submitted_at      TEXT NOT NULL,
            status            TEXT NOT NULL,
            request_count     INTEGER NOT NULL,
            reserved_cost_usd REAL NOT NULL DEFAULT 0,
            collected_at      TEXT
        );

        CREATE TABLE IF NOT EXISTS llm_batch_items (
            batch_id   TEXT NOT NULL REFERENCES llm_batches(batch_id),
            custom_id  TEXT NOT NULL,
            item_ref   TEXT NOT NULL,
            status     TEXT NOT NULL,
            PRIMARY KEY (batch_id, custom_id)
        );

        CREATE TABLE IF NOT EXISTS llm_pending (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            enqueued_at  TEXT NOT NULL,
            task         TEXT NOT NULL,
            lane         TEXT NOT NULL,
            item_ref     TEXT NOT NULL,
            reason       TEXT NOT NULL,
            payload_json TEXT
        );
        """
    )


def _m005_vulnrichment(conn: sqlite3.Connection) -> None:
    """Defect 6: CISA Vulnrichment as a fallback CVSS source for CVEs the NVD has
    not finished analyzing. One row per CVE we have looked up, mirroring the nvd
    table: found=0 caches a 404 so we do not refetch every run, and the raw CVE
    JSON 5.0 record is kept so the parse can improve without a refetch."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS vulnrichment (
            cve_id      TEXT PRIMARY KEY,
            fetched_at  TEXT NOT NULL,
            found       INTEGER NOT NULL,
            raw_json    TEXT
        );
        """
    )


def _m006_claims(conn: sqlite3.Connection) -> None:
    """Phase 2a: grounded claims extracted from articles, and a per-article
    extraction record. Claims are stored per article, not folded into a frozen
    assessment, so a report renders them live (joined through article_cves) and
    a re-surfaced CVE shows the claims of whatever article brought it back. The
    extraction record is keyed by (article_id, content_hash) so the model is
    called again only when the article's content actually changes."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS claims (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            article_id          INTEGER NOT NULL REFERENCES articles(id),
            field               TEXT NOT NULL,
            value               TEXT NOT NULL,
            supporting_sentence TEXT NOT NULL,
            label               TEXT NOT NULL,
            attributed_to       TEXT,
            status              TEXT NOT NULL,
            drop_reason         TEXT,
            created_at          TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_claims_article ON claims(article_id);
        CREATE TABLE IF NOT EXISTS article_extractions (
            article_id    INTEGER PRIMARY KEY REFERENCES articles(id),
            content_hash  TEXT,
            model         TEXT,
            extracted_at  TEXT NOT NULL,
            status        TEXT NOT NULL,
            kept_count    INTEGER NOT NULL DEFAULT 0,
            dropped_count INTEGER NOT NULL DEFAULT 0,
            review_reason TEXT
        );
        """
    )


def _m007_article_links(conn: sqlite3.Connection) -> None:
    """Phase 2b: outbound links captured from an article's HTML (the fetched page
    and the feed summary). Used to find cited primary sources and to count
    corroboration by distinct source. Only links to a host other than the
    article's own are stored. Existing articles cannot be backfilled: their page
    HTML was not kept, so links appear as articles are next fetched or revised."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS article_links (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            article_id INTEGER NOT NULL REFERENCES articles(id),
            url        TEXT NOT NULL,
            host       TEXT NOT NULL,
            UNIQUE(article_id, url)
        );
        CREATE INDEX IF NOT EXISTS idx_article_links_article ON article_links(article_id);
        CREATE INDEX IF NOT EXISTS idx_article_links_host ON article_links(host);
        """
    )


def _m008_article_kind(conn: sqlite3.Connection) -> None:
    """Phase 2b following: mark how an article entered the store. 'feed' (the
    default, for everything so far) came from a configured feed; 'primary' was
    fetched by the follow stage from a cited primary source. The distinction
    keeps primary sources out of the outlet count and the follow-candidate
    selection, and lets the report show them separately."""
    cols = [r[1] for r in conn.execute("PRAGMA table_info(articles)").fetchall()]
    if "kind" not in cols:
        conn.execute("ALTER TABLE articles ADD COLUMN kind TEXT NOT NULL DEFAULT 'feed'")


def _m009_article_triage(conn: sqlite3.Connection) -> None:
    """Phase 3: the triage of a non-CVE article into an item type and a grounded
    fact sheet, plus the per-article outcome of the attempt. One row per article,
    keyed by article_id with its content_hash so a revised article is triaged
    again (mirrors article_extractions). `status` records the outcome: 'ok' (a
    type was decided), 'review' (a refusal, truncation, or unreadable output that
    needs a human), or a retryable stop ('budget', 'unavailable'); `type` is null
    unless the status is ok. Without this record a failed triage would either be
    re-billed every run or vanish silently, and a non-CVE article has no CVE and
    no item, so nothing else would ever surface it. Facts are stored as JSON,
    kept and dropped separately, so the report can show the fact sheet and an
    audit list the way claims do. Forward-only: existing articles are triaged as
    they are next selected, never backfilled silently."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS article_triage (
            article_id      INTEGER PRIMARY KEY REFERENCES articles(id),
            content_hash    TEXT,
            status          TEXT NOT NULL,
            type            TEXT,
            target          TEXT,
            target_grounded INTEGER NOT NULL DEFAULT 0,
            facts_json      TEXT NOT NULL DEFAULT '[]',
            dropped_json    TEXT NOT NULL DEFAULT '[]',
            review_reason   TEXT,
            source          TEXT NOT NULL,
            decided_at      TEXT NOT NULL
        );
        """
    )


def _m010_non_cve_items(conn: sqlite3.Connection) -> None:
    """Phase 3 clustering: a non-CVE item is the stable identity a triaged
    article (or several articles about one event) belongs to, the analog of a
    cve_id for the CVE side. `cluster_key` is the deterministic key the assign
    step grouped on (NULL for a singleton); `first_seen` and `last_activity`
    bound the item's window so the same key reported again long after does not
    rejoin a stale item. Each triaged article points to its item through
    article_triage.item_id (NULL until assigned, or for not_relevant and failed
    rows, which are never items). Forward-only: existing triaged articles are
    assigned as the clustering step next runs, never backfilled silently."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS non_cve_items (
            id            INTEGER PRIMARY KEY,
            type          TEXT NOT NULL,
            cluster_key   TEXT,
            first_seen    TEXT NOT NULL,
            last_activity TEXT NOT NULL
        );
        ALTER TABLE article_triage ADD COLUMN item_id INTEGER REFERENCES non_cve_items(id);
        """
    )


def _m011_triage_category(conn: sqlite3.Connection) -> None:
    """Phase 3 role scoring: the model's category assignment for a triaged item
    (the Sheet's Guardrails: the model assigns a category, code scores it from
    config/item_rubrics.yaml). `category` is the role/target/function pick for the
    item's type (or the literal "none fits", or empty for a vulnerability or
    not_relevant item); `data_sensitivity` is the vendor_breach data level (or
    "not disclosed", empty otherwise). Both are classifications, NOT grounded
    facts: code validates them against the rubric at score time and never trusts
    them as facts. NULL on a row triaged before this migration, which the report
    shows as "not categorized"; triage does not revisit an already-ok row, so a
    manual re-triage is what fills these."""
    conn.executescript(
        """
        ALTER TABLE article_triage ADD COLUMN category TEXT;
        ALTER TABLE article_triage ADD COLUMN data_sensitivity TEXT;
        """
    )


def _m012_triage_category_rationale(conn: sqlite3.Connection) -> None:
    """Phase 3: the model's one-sentence reasoning for its category pick (the
    Sheet's Guardrails justification). NOT a grounded fact: shown to the analyst
    labeled as the model's classification, never checked against the article, and
    the prompt forbids a name or number in it. NULL on a row triaged before this
    migration; NULL and "" both render as "no rationale shown" (no new state)."""
    conn.execute("ALTER TABLE article_triage ADD COLUMN category_rationale TEXT")


def _m013_eei(conn: sqlite3.Connection) -> None:
    """Phase 4: the EEI (Essential Elements of Information) narrative for a CVE.
    One row per CVE (replaced on regeneration). source_hash is a digest of the
    exact brief the model wrote from, so the report can tell a current narrative
    from a stale one after a re-extraction or re-score, and the stage can skip a
    CVE whose brief is unchanged. status 'ok' is publishable; 'review' means the
    code-checks failed twice (the report shows a flag, not the unverified prose,
    until an analyst surface lands in Phase 5); 'budget' or 'unavailable' are
    retryable (RETRYABLE_EXTRACTION), so the CVE comes back next run."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS eei (
            cve_id        TEXT PRIMARY KEY,
            source_hash   TEXT NOT NULL,
            model         TEXT,
            created_at    TEXT NOT NULL,
            status        TEXT NOT NULL,
            review_reason TEXT,
            summary       TEXT,
            assessment    TEXT
        )"""
    )


def _m014_analyst_overrides(conn: sqlite3.Connection) -> None:
    """Phase 5: analyst corrections, saved in the database so a review survives a
    re-run and the next scoring pass honors it. One row per (target, field),
    replaced on change and deleted on revert. `target_kind` is 'cve' or 'non_cve';
    `target_id` is the CVE id, or a non-CVE card id ('item:<n>' or 'article:<n>').
    `field` names what was corrected (a CARVER dimension 'dim:<Name>', the
    'criticality_category', an 'ack', or for non-CVE cards 'not_relevant',
    'category', 'merge_into' and 'detach'); `value` is the payload and `reason`
    the analyst's note. CVE corrections are patched straight into the stored
    assessment when written; non-CVE corrections are a read overlay applied when
    the report and dashboard assemble the day, so they never fight re-triage or
    re-clustering."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS analyst_overrides (
            target_kind TEXT NOT NULL,
            target_id   TEXT NOT NULL,
            field       TEXT NOT NULL,
            value       TEXT,
            reason      TEXT,
            actor       TEXT NOT NULL DEFAULT 'analyst',
            created_at  TEXT NOT NULL,
            PRIMARY KEY (target_kind, target_id, field)
        )"""
    )


def _m015_alerts_sent(conn: sqlite3.Connection) -> None:
    """Phase 5 PR3: which CVEs have already been alerted on, so a re-run never
    re-sends. State-based (one row per CVE, holding the tier last alerted on),
    deliberately NOT keyed on scored_at: an analyst override rewrites scored_at
    while keeping the old `previous`, so a scored_at key would re-alert on every
    edit. A CVE is alertable when its current tier is a trigger tier and no row
    records an alert for it at that tier."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alerts_sent (
            cve_id     TEXT PRIMARY KEY,
            tier       TEXT NOT NULL,
            alerted_at TEXT NOT NULL
        )"""
    )


def _m016_msrc(conn: sqlite3.Connection) -> None:
    """Phase 3: Microsoft Security Response Center (MSRC) structured signals, read
    from the Common Vulnerability Reporting Framework (CVRF) API. Per CVE, keyed on
    cve_id and upserted like the KEV catalog: Microsoft's own exploited and
    publicly-disclosed flags, severity and impact, CVSS, and whether the CVE was
    published outside the monthly Patch Tuesday release (out_of_band). The flag is
    sticky and the first document is kept, so a CVE that appears in both an early
    release and the monthly keeps its out-of-band mark whatever order they process
    in. This is a signal and enrichment source, not a relationship source: MSRC
    CVRF does not state cross-CVE fix lineage, so none is read from it (that comes
    from the claims fix_relationship path). msrc_docs caches each document's
    last-seen CurrentReleaseDate so a 20 MB document is re-fetched only when it has
    been revised, which is also when an exploited flag can flip to Yes."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS msrc (
            cve_id              TEXT PRIMARY KEY,
            exploited           INTEGER NOT NULL DEFAULT 0,
            exploitation_status TEXT,
            publicly_disclosed  INTEGER NOT NULL DEFAULT 0,
            severity            TEXT,
            impact              TEXT,
            cvss_base           REAL,
            cvss_vector         TEXT,
            out_of_band         INTEGER NOT NULL DEFAULT 0,
            first_doc_id        TEXT,
            first_doc_title     TEXT,
            update_guide_url    TEXT,
            updated_at          TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS msrc_docs (
            doc_id               TEXT PRIMARY KEY,
            initial_release      TEXT,
            last_current_release TEXT,
            is_monthly           INTEGER NOT NULL DEFAULT 0,
            fetched_at           TEXT NOT NULL
        );
        """
    )


def _m017_pipeline_observability(conn: sqlite3.Connection) -> None:
    """Operations GUI: record what the pipeline does, so the dashboard can show
    source health, today's processing and run metrics without inferring them.

    source_fetch: one row per source per collect attempt. articles records only
    successes, so without this a dead feed and a merely quiet feed look identical;
    status and the collector's own counts let the Sources tab tell them apart and
    show a feed that erred as red regardless of its cadence. run_id ties a row to a
    pipeline run when collection happened inside one, and is NULL for a standalone
    `collect`.

    pipeline_runs / pipeline_stages: one run row per `run`, and one stage row per
    stage, written at stage boundaries. finished_at NULL means in progress, which is
    how the Today tab shows the running stage. The run records its os pid and its
    trigger (timer or a manual catch-up run), so the Today tab can tell a live run
    from one that died by checking the pid, rather than assuming a daemon. Each stage
    keeps planned_count, done_count and the stage's full stats as JSON; done_count is
    left NULL where no honest single count exists (for example enrich, where an
    all-errored NVD run must not read as fully done)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS source_fetch (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id      INTEGER,
            source_id   TEXT NOT NULL,
            started_at  TEXT NOT NULL,
            finished_at TEXT,
            status      TEXT NOT NULL,
            http_code   INTEGER,
            items_seen  INTEGER,
            items_new   INTEGER,
            error       TEXT,
            stats_json  TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_source_fetch_source
            ON source_fetch(source_id, started_at);

        CREATE TABLE IF NOT EXISTS pipeline_runs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at  TEXT NOT NULL,
            finished_at TEXT,
            trigger     TEXT,
            status      TEXT,
            pid         INTEGER
        );

        CREATE TABLE IF NOT EXISTS pipeline_stages (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id        INTEGER NOT NULL REFERENCES pipeline_runs(id),
            stage         TEXT NOT NULL,
            started_at    TEXT NOT NULL,
            finished_at   TEXT,
            planned_count INTEGER,
            done_count    INTEGER,
            status        TEXT,
            stats_json    TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_pipeline_stages_run
            ON pipeline_stages(run_id, id);
        """
    )


def _m018_vpr(conn: sqlite3.Connection) -> None:
    """Tenable Vulnerability Priority Rating (VPR), read once from Tenable public
    plugin pages for the CVE Matrix proof of concept. Display only: it never feeds
    CARVER, tiering, alerts or EEI. One row per CVE. status records the outcome of
    the lookup so the dashboard can tell a real score from "not checked yet":
    'found' (a single-CVE plugin's exact VPR), 'approx' (only multi-CVE rollup
    plugins, whose VPR is an upper bound), 'none' (no VPR coverage), or 'error' (the
    lookup failed and should be retried). plugin_id and cve_count are kept for
    diagnostics (which plugin the score came from, and how many CVEs it covered)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS vpr (
            cve_id         TEXT PRIMARY KEY,
            vpr_score      REAL,
            vpr_severity   TEXT,
            vpr_percentile REAL,
            status         TEXT NOT NULL,
            plugin_id      TEXT,
            cve_count      INTEGER,
            checked_at     TEXT NOT NULL
        );
        """
    )


MIGRATIONS: list[Callable[[sqlite3.Connection], None]] = [
    _m001_published_iso_and_last_activity,
    _m002_article_revisions,
    _m003_article_feed_hash,
    _m004_llm_tables,
    _m005_vulnrichment,
    _m006_claims,
    _m007_article_links,
    _m008_article_kind,
    _m009_article_triage,
    _m010_non_cve_items,
    _m011_triage_category,
    _m012_triage_category_rationale,
    _m013_eei,
    _m014_analyst_overrides,
    _m015_alerts_sent,
    _m016_msrc,
    _m017_pipeline_observability,
    _m018_vpr,
]


def _schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
    return int(row["version"]) if row else 0


def has_table(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def schema_current(conn: sqlite3.Connection) -> bool:
    """True when the database has every migration this code knows. A read-only
    viewer that cannot migrate uses this to decide whether its write actions and
    overlay reads are available on the database it was pointed at."""
    return _schema_version(conn) >= len(MIGRATIONS)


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


def set_article_cves(conn: sqlite3.Connection, article_id: int, cves: Iterable[str]) -> None:
    """Reconcile an article's CVE links to exactly `cves`: add new ones and drop
    any the article no longer mentions. Used on revision, so a revised article
    that dropped a CVE stops looking like a source for it (section 4 known
    limitation). The caller bumps activity only for the current CVEs, never for a
    link being removed."""
    cves = list(cves)
    conn.execute("DELETE FROM article_cves WHERE article_id = ?", (article_id,))
    conn.executemany(
        "INSERT OR IGNORE INTO article_cves (article_id, cve_id) VALUES (?, ?)",
        [(article_id, c) for c in cves],
    )


def set_article_links(
    conn: sqlite3.Connection, article_id: int, links: Iterable[tuple[str, str]]
) -> None:
    """Reconcile an article's captured outbound links to exactly `links`, each a
    (url, host) pair. Called on insert and revision; a revision re-captures from
    the new content."""
    conn.execute("DELETE FROM article_links WHERE article_id = ?", (article_id,))
    conn.executemany(
        "INSERT OR IGNORE INTO article_links (article_id, url, host) VALUES (?, ?, ?)",
        [(article_id, u, h) for u, h in links],
    )


def links_for_article(conn: sqlite3.Connection, article_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT url, host FROM article_links WHERE article_id = ? ORDER BY id", (article_id,)
    ).fetchall()


def in_window_scored_cves(conn: sqlite3.Connection, since: str | None) -> set[str]:
    """CVE ids that have been scored and are in the activity window. Primary-
    source following and its candidate selection key on this set."""
    if since:
        rows = conn.execute(
            """SELECT i.cve_id FROM items i
               WHERE EXISTS (SELECT 1 FROM assessments s WHERE s.cve_id = i.cve_id)
                 AND COALESCE(i.last_activity, i.first_seen) >= ?""",
            (since,),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT i.cve_id FROM items i
               WHERE EXISTS (SELECT 1 FROM assessments s WHERE s.cve_id = i.cve_id)"""
        ).fetchall()
    return {r["cve_id"] for r in rows}


def feed_link_candidates(
    conn: sqlite3.Connection, cve_ids: Iterable[str]
) -> list[sqlite3.Row]:
    """Outbound links captured from feed articles that mention the given CVEs,
    as (url, host, cve_id) rows. The follow stage filters these by the allowlist
    and groups them by URL. Only kind='feed' articles contribute (never a primary
    page, which would recurse)."""
    cve_ids = list(cve_ids)
    if not cve_ids:
        return []
    marks = ",".join("?" for _ in cve_ids)
    return conn.execute(
        f"""SELECT DISTINCT al.url, al.host, ac.cve_id
            FROM article_links al
            JOIN articles a ON a.id = al.article_id AND a.kind = 'feed'
            JOIN article_cves ac ON ac.article_id = al.article_id
            WHERE ac.cve_id IN ({marks})""",
        cve_ids,
    ).fetchall()


def add_primary_source(
    conn: sqlite3.Connection, url: str, cve_ids: Iterable[str], *,
    title: str | None, full_text: str | None, content_hash: str,
) -> int:
    """Store a fetched primary source as a kind='primary' article (or reuse the
    existing row at this URL) and link it additively to the given CVEs. Never
    touches items: a primary source cannot create or re-activate a scored CVE."""
    existing = get_article_by_url(conn, url)
    if existing is not None:
        article_id = int(existing["id"])
    else:
        article_id = insert_article(
            conn, source_id="primary", url=url, title=title, published=None,
            published_iso=None, summary=None, full_text=full_text,
            content_hash=content_hash, feed_hash=None, kind="primary",
        )
    link_article_cves(conn, article_id, cve_ids)
    return article_id


def primary_sources_for_cve(conn: sqlite3.Connection, cve_id: str) -> list[sqlite3.Row]:
    """The followed primary sources linked to a CVE, for live rendering in the
    report (facts['articles'] is frozen at scoring and follow runs after)."""
    return conn.execute(
        """SELECT a.url, a.title, a.fetched_at
           FROM articles a JOIN article_cves ac ON ac.article_id = a.id
           WHERE ac.cve_id = ? AND a.kind = 'primary'
           ORDER BY a.id""",
        (cve_id,),
    ).fetchall()


def corroboration_for_cve(conn: sqlite3.Connection, cve_id: str) -> dict[str, Any]:
    """Corroboration counted by distinct cited source, not by article count, so
    several outlets rewriting one advisory read as one source, not many (the
    circular-reporting concern). Returns the distinct external hosts the CVE's
    articles cite, the number of distinct outlets (feeds) that carried it, and
    the article count. `circular_hint` is set when there are more outlets than
    distinct cited sources, a sign the outlets may trace to the same source."""
    hosts = [
        r["host"] for r in conn.execute(
            """SELECT DISTINCT al.host FROM article_links al
               JOIN article_cves ac ON ac.article_id = al.article_id
               WHERE ac.cve_id = ? ORDER BY al.host""",
            (cve_id,),
        ).fetchall()
    ]
    row = conn.execute(
        """SELECT COUNT(DISTINCT a.source_id) AS outlets, COUNT(DISTINCT a.id) AS articles
           FROM articles a JOIN article_cves ac ON ac.article_id = a.id
           WHERE ac.cve_id = ? AND a.kind = 'feed'""",
        (cve_id,),
    ).fetchone()
    outlets, articles = int(row["outlets"]), int(row["articles"])
    return {
        "cited_sources": hosts,
        "outlets": outlets,
        "articles": articles,
        "circular_hint": len(hosts) >= 1 and outlets > len(hosts),
    }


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
    "source_id", "kind",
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
    # The content changed, so any claims and the extraction record are grounded in
    # the superseded text. Clear them: the article is re-selected for extraction
    # (its content hash no longer matches the stored extraction), and until then
    # the report shows no stale claims for it rather than claims from old text.
    conn.execute("DELETE FROM claims WHERE article_id = ?", (current["id"],))
    conn.execute("DELETE FROM article_extractions WHERE article_id = ?", (current["id"],))
    # Links are re-captured from the new content by the collector.
    conn.execute("DELETE FROM article_links WHERE article_id = ?", (current["id"],))


def claim_article_for_feed(conn: sqlite3.Connection, article_id: int, source_id: str) -> None:
    """A feed now carries an article previously stored as a primary source: it
    takes ownership, so the row becomes kind='feed' under the real source id."""
    conn.execute(
        "UPDATE articles SET kind = 'feed', source_id = ? WHERE id = ?", (source_id, article_id)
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


# ---- MSRC ----

def upsert_msrc(conn: sqlite3.Connection, facts: dict[str, Any]) -> bool:
    """Store (or refresh) one CVE's MSRC signals. Returns True when the stored row
    is new or a monitored signal changed.

    The confirmation signals are escalate-only, the same stance as KEV auto-
    escalation: exploited, publicly_disclosed and out_of_band are OR'd with the
    stored row, and once exploitation_status is 'Exploitation Detected' it is kept.
    This matters because a later document that first reports Exploited:Yes must not
    be reset by an older document re-fetched afterwards (a revised older month is
    re-fetched exactly when a flag has flipped). first_doc_id/title are kept from
    the first document the CVE was seen in; severity, CVSS and the URL take the
    newest document's values (callers process documents oldest to newest)."""
    cve = facts["cve_id"].upper()
    row = conn.execute(
        "SELECT exploited, exploitation_status, publicly_disclosed, severity, "
        "out_of_band FROM msrc WHERE cve_id = ?",
        (cve,),
    ).fetchone()
    new_exploited = 1 if facts.get("exploited") else 0
    new_disclosed = 1 if facts.get("publicly_disclosed") else 0
    new_oob = 1 if facts.get("out_of_band") else 0
    changed = row is None or (
        new_exploited > row["exploited"]
        or new_disclosed > row["publicly_disclosed"]
        or new_oob > row["out_of_band"]
        or (facts.get("exploitation_status") == "Exploitation Detected"
            and row["exploitation_status"] != "Exploitation Detected")
        or row["severity"] != facts.get("severity")
    )
    conn.execute(
        """INSERT INTO msrc (cve_id, exploited, exploitation_status, publicly_disclosed,
               severity, impact, cvss_base, cvss_vector, out_of_band, first_doc_id,
               first_doc_title, update_guide_url, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(cve_id) DO UPDATE SET
               exploited = MAX(msrc.exploited, excluded.exploited),
               exploitation_status = CASE
                   WHEN msrc.exploitation_status = 'Exploitation Detected'
                   THEN msrc.exploitation_status ELSE excluded.exploitation_status END,
               publicly_disclosed = MAX(msrc.publicly_disclosed, excluded.publicly_disclosed),
               severity = excluded.severity,
               impact = excluded.impact,
               cvss_base = excluded.cvss_base,
               cvss_vector = excluded.cvss_vector,
               out_of_band = MAX(msrc.out_of_band, excluded.out_of_band),
               update_guide_url = excluded.update_guide_url,
               updated_at = excluded.updated_at""",
        # first_doc_id/first_doc_title deliberately omitted from the UPDATE so the
        # first document seen is kept.
        (
            cve,
            new_exploited,
            facts.get("exploitation_status"),
            new_disclosed,
            facts.get("severity"),
            facts.get("impact"),
            facts.get("cvss_base"),
            facts.get("cvss_vector"),
            new_oob,
            facts.get("doc_id"),
            facts.get("doc_title"),
            facts.get("update_guide_url"),
            utcnow(),
        ),
    )
    return changed


def get_msrc(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM msrc WHERE cve_id = ?", (cve_id,)).fetchone()


def msrc_doc_current_release(conn: sqlite3.Connection, doc_id: str) -> str | None:
    """The CurrentReleaseDate last recorded for a document, or None if never seen.
    The collector re-fetches a document only when this value has moved."""
    row = conn.execute(
        "SELECT last_current_release FROM msrc_docs WHERE doc_id = ?", (doc_id,)
    ).fetchone()
    return row["last_current_release"] if row else None


def record_msrc_doc(
    conn: sqlite3.Connection, doc_id: str, initial: str | None,
    current: str | None, is_monthly: bool,
) -> None:
    conn.execute(
        """INSERT INTO msrc_docs (doc_id, initial_release, last_current_release,
               is_monthly, fetched_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(doc_id) DO UPDATE SET
               initial_release = excluded.initial_release,
               last_current_release = excluded.last_current_release,
               is_monthly = excluded.is_monthly,
               fetched_at = excluded.fetched_at""",
        (doc_id, initial, current, 1 if is_monthly else 0, utcnow()),
    )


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


def save_vulnrichment(conn: sqlite3.Connection, cve_id: str, raw: dict[str, Any] | None) -> None:
    conn.execute(
        """INSERT INTO vulnrichment (cve_id, fetched_at, found, raw_json) VALUES (?, ?, ?, ?)
           ON CONFLICT(cve_id) DO UPDATE SET fetched_at = excluded.fetched_at,
               found = excluded.found, raw_json = excluded.raw_json""",
        (cve_id, utcnow(), 1 if raw else 0, json.dumps(raw) if raw else None),
    )


def get_vulnrichment(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM vulnrichment WHERE cve_id = ?", (cve_id,)).fetchone()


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


def save_vpr(
    conn: sqlite3.Connection,
    cve_id: str,
    *,
    status: str,
    vpr_score: float | None = None,
    vpr_severity: str | None = None,
    vpr_percentile: float | None = None,
    plugin_id: str | None = None,
    cve_count: int | None = None,
) -> None:
    """Store one VPR lookup result. A completed check ('found'/'approx'/'none') may
    replace any prior row, but an 'error' must never overwrite a completed row (a
    transient failure should not erase a good score), so an error is written only
    when there is no row yet or the existing row is itself an error."""
    if status == "error":
        existing = conn.execute(
            "SELECT status FROM vpr WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        if existing is not None and existing[0] != "error":
            return
    conn.execute(
        """INSERT INTO vpr (cve_id, vpr_score, vpr_severity, vpr_percentile,
               status, plugin_id, cve_count, checked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(cve_id) DO UPDATE SET vpr_score = excluded.vpr_score,
               vpr_severity = excluded.vpr_severity,
               vpr_percentile = excluded.vpr_percentile, status = excluded.status,
               plugin_id = excluded.plugin_id, cve_count = excluded.cve_count,
               checked_at = excluded.checked_at""",
        (cve_id, vpr_score, vpr_severity, vpr_percentile, status, plugin_id,
         cve_count, utcnow()),
    )


def get_vpr(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM vpr WHERE cve_id = ?", (cve_id,)).fetchone()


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


def has_assessment(conn: sqlite3.Connection, cve_id: str) -> bool:
    """True if this CVE has ever been scored. The pipeline scores each CVE once
    (owner decision) and uses this to skip ones already scored on a later run."""
    row = conn.execute(
        "SELECT 1 FROM assessments WHERE cve_id = ? LIMIT 1", (cve_id,)
    ).fetchone()
    return row is not None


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


def latest_assessment(conn: sqlite3.Connection, cve_id: str) -> dict[str, Any] | None:
    """The most recent stored assessment dict for one CVE, window or not. Used by
    the analyst-override patch, which recomputes the overridden dimension in place."""
    row = conn.execute(
        "SELECT data_json FROM assessments WHERE cve_id = ? ORDER BY scored_at DESC LIMIT 1",
        (cve_id,),
    ).fetchone()
    return json.loads(row["data_json"]) if row else None


# ---- LLM usage, batches, and the pending-work queue (Phase 1) ----

def log_llm_usage(
    conn: sqlite3.Connection,
    *,
    cycle_start: str,
    task: str,
    model: str,
    lane: str,
    input_tokens: int,
    output_tokens: int,
    cache_write_tokens: int,
    cache_read_tokens: int,
    cost_usd: float,
    stop_reason: str | None,
    request_id: str | None,
) -> None:
    """Record one model response. Written for every response, refusals included,
    so the budget guard and later calibration see the true spend."""
    conn.execute(
        """INSERT INTO llm_usage
               (ts, cycle_start, task, model, lane, input_tokens, output_tokens,
                cache_write_tokens, cache_read_tokens, cost_usd, stop_reason, request_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            utcnow(precise=True), cycle_start, task, model, lane,
            input_tokens, output_tokens, cache_write_tokens, cache_read_tokens,
            cost_usd, stop_reason, request_id,
        ),
    )
    conn.commit()


def llm_actual_spend(conn: sqlite3.Connection, since: str) -> float:
    """Dollars of logged (actual) spend at or after `since`, the cycle start."""
    row = conn.execute(
        "SELECT COALESCE(SUM(cost_usd), 0) AS s FROM llm_usage WHERE ts >= ?", (since,)
    ).fetchone()
    return float(row["s"])


def llm_reserved_spend(conn: sqlite3.Connection) -> float:
    """Dollars reserved for batches submitted but not yet collected. Kept until
    collection regardless of cycle, so the guard never undercounts in-flight bulk
    work; it reconciles to actuals when the batch is collected."""
    row = conn.execute(
        "SELECT COALESCE(SUM(reserved_cost_usd), 0) AS s FROM llm_batches WHERE status = 'open'"
    ).fetchone()
    return float(row["s"])


def record_batch(
    conn: sqlite3.Connection,
    *,
    batch_id: str,
    task: str,
    lane: str,
    request_count: int,
    reserved_cost_usd: float,
    items: Iterable[tuple[str, str]],
) -> None:
    """Persist a submitted batch and its custom_id -> item_ref mapping, so results
    collected on a later run can be matched back to the items that asked for them.
    `items` is an iterable of (custom_id, item_ref)."""
    conn.execute(
        """INSERT INTO llm_batches
               (batch_id, task, lane, submitted_at, status, request_count, reserved_cost_usd)
           VALUES (?, ?, ?, ?, 'open', ?, ?)""",
        (batch_id, task, lane, utcnow(), request_count, reserved_cost_usd),
    )
    conn.executemany(
        "INSERT INTO llm_batch_items (batch_id, custom_id, item_ref, status) "
        "VALUES (?, ?, ?, 'pending')",
        [(batch_id, custom_id, item_ref) for custom_id, item_ref in items],
    )
    conn.commit()


def open_batches(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM llm_batches WHERE status = 'open' ORDER BY submitted_at"
    ).fetchall()


def batch_item_refs(conn: sqlite3.Connection, batch_id: str) -> dict[str, str]:
    """The custom_id -> item_ref map for a batch."""
    return {
        r["custom_id"]: r["item_ref"]
        for r in conn.execute(
            "SELECT custom_id, item_ref FROM llm_batch_items WHERE batch_id = ?", (batch_id,)
        ).fetchall()
    }


def set_batch_item_status(
    conn: sqlite3.Connection, batch_id: str, custom_id: str, status: str
) -> None:
    conn.execute(
        "UPDATE llm_batch_items SET status = ? WHERE batch_id = ? AND custom_id = ?",
        (status, batch_id, custom_id),
    )


def mark_batch_collected(conn: sqlite3.Connection, batch_id: str) -> None:
    """Close out a batch: its reservation is released (the actual spend is now in
    llm_usage) and it no longer appears in open_batches."""
    conn.execute(
        "UPDATE llm_batches SET status = 'collected', reserved_cost_usd = 0, collected_at = ? "
        "WHERE batch_id = ?",
        (utcnow(), batch_id),
    )
    conn.commit()


def enqueue_pending(
    conn: sqlite3.Connection,
    *,
    task: str,
    lane: str,
    item_ref: str,
    reason: str,
    payload_json: str | None = None,
) -> None:
    """Queue model work that could not run now, so a later run can pick it up."""
    conn.execute(
        "INSERT INTO llm_pending (enqueued_at, task, lane, item_ref, reason, payload_json) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (utcnow(), task, lane, item_ref, reason, payload_json),
    )
    conn.commit()


def list_pending(conn: sqlite3.Connection, task: str | None = None) -> list[sqlite3.Row]:
    if task:
        return conn.execute(
            "SELECT * FROM llm_pending WHERE task = ? ORDER BY id", (task,)
        ).fetchall()
    return conn.execute("SELECT * FROM llm_pending ORDER BY id").fetchall()


def clear_pending(conn: sqlite3.Connection, pending_id: int) -> None:
    conn.execute("DELETE FROM llm_pending WHERE id = ?", (pending_id,))
    conn.commit()


# ---- claims (Phase 2) ----


def save_claims(
    conn: sqlite3.Connection, article_id: int, processed: Iterable[Any], *, commit: bool = True
) -> None:
    """Replace this article's claims with a fresh set. `processed` is an iterable
    of objects shaped like claims.ProcessedClaim (a `.claim` with field, value,
    supporting_sentence, label and attributed_to, plus `.status` and `.reason`).
    Duck-typed so storage does not depend on the claims module. Pass commit=False
    to write the claims and the extraction record in one transaction."""
    created_at = utcnow()
    conn.execute("DELETE FROM claims WHERE article_id = ?", (article_id,))
    for pc in processed:
        c = pc.claim
        label = c.label.value if hasattr(c.label, "value") else str(c.label)
        field = c.field.value if hasattr(c.field, "value") else str(c.field)
        conn.execute(
            "INSERT INTO claims (article_id, field, value, supporting_sentence, label, "
            "attributed_to, status, drop_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (article_id, field, c.value, c.supporting_sentence, label,
             c.attributed_to, pc.status, pc.reason, created_at),
        )
    if commit:
        conn.commit()


def record_extraction(
    conn: sqlite3.Connection,
    article_id: int,
    *,
    content_hash: str | None,
    model: str | None,
    status: str,
    kept_count: int = 0,
    dropped_count: int = 0,
    review_reason: str | None = None,
    commit: bool = True,
) -> None:
    """Upsert the per-article extraction record used for idempotency."""
    conn.execute(
        "INSERT INTO article_extractions (article_id, content_hash, model, extracted_at, "
        "status, kept_count, dropped_count, review_reason) VALUES (?,?,?,?,?,?,?,?) "
        "ON CONFLICT(article_id) DO UPDATE SET content_hash=excluded.content_hash, "
        "model=excluded.model, extracted_at=excluded.extracted_at, status=excluded.status, "
        "kept_count=excluded.kept_count, dropped_count=excluded.dropped_count, "
        "review_reason=excluded.review_reason",
        (article_id, content_hash, model, utcnow(), status,
         kept_count, dropped_count, review_reason),
    )
    if commit:
        conn.commit()


# Extraction outcomes that are safe to retry on a later run without the article
# changing: the model was never actually asked (budget pause) or the API was
# down. A refusal, a truncation, or invalid output repeats deterministically, so
# those are retried only when the article's content hash changes.
RETRYABLE_EXTRACTION = ("budget", "unavailable")
# Outcomes where the model answered but produced nothing usable. The analyst
# should see that extraction did not complete, not just an empty claims section.
INCOMPLETE_EXTRACTION = ("refusal", "max_tokens", "invalid_json", "review")


def incomplete_extractions_for_cve(conn: sqlite3.Connection, cve_id: str) -> int:
    """How many of this CVE's articles had an extraction that did not complete
    (a refusal, a truncation, or invalid output), so the report can flag it."""
    placeholders = ",".join("?" for _ in INCOMPLETE_EXTRACTION)
    row = conn.execute(
        f"""SELECT COUNT(DISTINCT e.article_id) AS n FROM article_extractions e
            JOIN article_cves ac ON ac.article_id = e.article_id
            WHERE ac.cve_id = ? AND e.status IN ({placeholders})""",
        (cve_id, *INCOMPLETE_EXTRACTION),
    ).fetchone()
    return int(row["n"]) if row else 0


def articles_needing_claims(
    conn: sqlite3.Connection, since: str | None, limit: int
) -> list[sqlite3.Row]:
    """Articles that should be sent for claim extraction this run: those linked
    to an in-window CVE that has been scored (so rejected and not-yet-scored CVEs
    are excluded), minus any already extracted at their current content hash with
    a non-retryable outcome. Newest first, capped at `limit` to bound spend.

    The activity window never strands an article that has no successful
    extraction of any version yet: such an article qualifies whatever its CVE's
    activity date. Without this, an article left unprocessed by one run (the cap,
    newest-first, or a budget halt) could never be picked up by a later daily run,
    because the window would by then exclude its older activity date. An article
    re-fetched with changed content after a prior non-retryable extraction still
    respects the window, so an old, long-settled page is not re-extracted forever.
    The `limit` still bounds a run, so a backlog is worked off newest-first over
    successive runs rather than all at once."""
    placeholders = ",".join("?" for _ in RETRYABLE_EXTRACTION)
    params: list[Any] = []
    window = ""
    if since:
        window = f"""AND (
                COALESCE(i.last_activity, i.first_seen) >= ?
                OR NOT EXISTS (
                  SELECT 1 FROM article_extractions e2
                  WHERE e2.article_id = a.id
                    AND e2.status NOT IN ({placeholders})
                )
              )"""
        params.append(since)
        params += list(RETRYABLE_EXTRACTION)
    params += list(RETRYABLE_EXTRACTION)
    params.append(int(limit))
    return conn.execute(
        f"""SELECT DISTINCT a.* FROM articles a
            JOIN article_cves ac ON ac.article_id = a.id
            JOIN items i ON i.cve_id = ac.cve_id
            WHERE EXISTS (SELECT 1 FROM assessments s WHERE s.cve_id = ac.cve_id)
              {window}
              AND NOT EXISTS (
                SELECT 1 FROM article_extractions e
                WHERE e.article_id = a.id
                  AND e.content_hash IS a.content_hash
                  AND e.status NOT IN ({placeholders})
              )
            ORDER BY a.published_iso DESC, a.id DESC
            LIMIT ?""",
        params,
    ).fetchall()


def get_extraction(conn: sqlite3.Connection, article_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM article_extractions WHERE article_id = ?", (article_id,)
    ).fetchone()


def claims_for_cve(
    conn: sqlite3.Connection, cve_id: str, status: str = "kept"
) -> list[sqlite3.Row]:
    """Claims of a given status for every article linked to this CVE, newest
    article first, with the article's source and url carried along."""
    return conn.execute(
        """SELECT cl.*, a.source_id, a.url, a.title AS article_title, a.published_iso, a.kind
           FROM claims cl
           JOIN articles a ON a.id = cl.article_id
           JOIN article_cves ac ON ac.article_id = cl.article_id
           WHERE ac.cve_id = ? AND cl.status = ?
           ORDER BY a.published_iso DESC, a.id DESC, cl.id""",
        (cve_id, status),
    ).fetchall()


# ---- EEI writer (Phase 4) ----

def save_eei(
    conn: sqlite3.Connection,
    cve_id: str,
    *,
    source_hash: str,
    model: str | None,
    status: str,
    summary: str | None,
    assessment: str | None,
    review_reason: str | None = None,
    commit: bool = True,
) -> None:
    """Store (replacing) the EEI narrative for a CVE. One row per CVE: a
    regeneration or a rewrite at a new brief hash overwrites the prior row."""
    conn.execute(
        """INSERT INTO eei (cve_id, source_hash, model, created_at, status,
                            review_reason, summary, assessment)
           VALUES (?,?,?,?,?,?,?,?)
           ON CONFLICT(cve_id) DO UPDATE SET
             source_hash=excluded.source_hash, model=excluded.model,
             created_at=excluded.created_at, status=excluded.status,
             review_reason=excluded.review_reason, summary=excluded.summary,
             assessment=excluded.assessment""",
        (cve_id, source_hash, model, utcnow(), status, review_reason, summary, assessment),
    )
    if commit:
        conn.commit()


def get_eei(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM eei WHERE cve_id = ?", (cve_id,)).fetchone()


# ---- analyst overrides (Phase 5) ----

def save_override(
    conn: sqlite3.Connection, *, target_kind: str, target_id: str, field: str,
    value: str | None = None, reason: str | None = None, actor: str = "analyst",
    commit: bool = True,
) -> None:
    """Record (replacing) one analyst correction. See _m014 for the field vocabulary."""
    conn.execute(
        """INSERT INTO analyst_overrides
             (target_kind, target_id, field, value, reason, actor, created_at)
           VALUES (?,?,?,?,?,?,?)
           ON CONFLICT(target_kind, target_id, field) DO UPDATE SET
             value=excluded.value, reason=excluded.reason,
             actor=excluded.actor, created_at=excluded.created_at""",
        (target_kind, target_id, field, value, reason, actor, utcnow(precise=True)),
    )
    if commit:
        conn.commit()


def clear_override(
    conn: sqlite3.Connection, *, target_kind: str, target_id: str, field: str,
    commit: bool = True,
) -> None:
    conn.execute(
        "DELETE FROM analyst_overrides WHERE target_kind=? AND target_id=? AND field=?",
        (target_kind, target_id, field),
    )
    if commit:
        conn.commit()


def get_overrides(
    conn: sqlite3.Connection, target_kind: str, target_id: str,
) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM analyst_overrides WHERE target_kind=? AND target_id=?",
        (target_kind, target_id),
    ).fetchall()


def all_overrides(conn: sqlite3.Connection, target_kind: str) -> list[sqlite3.Row]:
    """Every override for a kind, for the assembly overlay (one query per day)."""
    return conn.execute(
        "SELECT * FROM analyst_overrides WHERE target_kind=?", (target_kind,)
    ).fetchall()


# ---- alerts (Phase 5 PR3) ----

def alerts_sent_map(conn: sqlite3.Connection) -> dict[str, str]:
    """cve_id -> the tier it was last alerted on. Used to decide what is new."""
    return {r["cve_id"]: r["tier"]
            for r in conn.execute("SELECT cve_id, tier FROM alerts_sent").fetchall()}


def record_alert(conn: sqlite3.Connection, cve_id: str, tier: str, commit: bool = True) -> None:
    """Mark a CVE as alerted at `tier` (replacing any prior row)."""
    conn.execute(
        """INSERT INTO alerts_sent (cve_id, tier, alerted_at) VALUES (?,?,?)
           ON CONFLICT(cve_id) DO UPDATE SET tier=excluded.tier, alerted_at=excluded.alerted_at""",
        (cve_id, tier, utcnow(precise=True)),
    )
    if commit:
        conn.commit()


# ---- triage (Phase 3: non-CVE items) ----

def save_triage(
    conn: sqlite3.Connection,
    article_id: int,
    processed: Any,
    *,
    content_hash: str | None,
    source: str,
    commit: bool = True,
) -> None:
    """Store (replacing) one article's triage. `processed` is shaped like
    triage.ProcessedTriage (a `.type` with a `.value`, `.target`, a
    `.target_grounded` bool, and `.facts`, each a ProcessedFact with a `.fact`
    carrying kind/value/supporting_sentence, plus `.status` and `.reason`).
    Duck-typed so storage does not depend on the triage module. Kept and dropped
    facts are stored separately, the dropped with their reason for the audit."""
    kept = [
        {"kind": _enum_value(pf.fact.kind), "value": pf.fact.value,
         "supporting_sentence": pf.fact.supporting_sentence}
        for pf in processed.facts if pf.status == "kept"
    ]
    dropped = [
        {"kind": _enum_value(pf.fact.kind), "value": pf.fact.value, "reason": pf.reason}
        for pf in processed.facts if pf.status == "dropped"
    ]
    conn.execute("DELETE FROM article_triage WHERE article_id = ?", (article_id,))
    conn.execute(
        """INSERT INTO article_triage
           (article_id, content_hash, status, type, target, target_grounded,
            facts_json, dropped_json, review_reason, source, decided_at,
            category, data_sensitivity, category_rationale)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (article_id, content_hash, "ok", _enum_value(processed.type),
         processed.target or None, 1 if processed.target_grounded else 0,
         json.dumps(kept), json.dumps(dropped), None, source, utcnow(),
         # Stored verbatim (even ""), so a NULL means only "triaged before category
         # assignment" and is never confused with the model returning an empty pick.
         getattr(processed, "category", ""),
         getattr(processed, "data_sensitivity", ""),
         getattr(processed, "category_rationale", "")),
    )
    if commit:
        conn.commit()


def record_triage_incomplete(
    conn: sqlite3.Connection,
    article_id: int,
    *,
    content_hash: str | None,
    status: str,
    source: str,
    review_reason: str | None = None,
    commit: bool = True,
) -> None:
    """Record a triage attempt that produced no usable type (a refusal,
    truncation, invalid output, a budget pause, or an unavailable model). The row
    has a null type and no facts; `status` decides whether the article is tried
    again (see articles_needing_triage). This is what keeps a failed non-CVE
    article from being re-billed every run or vanishing without a trace."""
    conn.execute("DELETE FROM article_triage WHERE article_id = ?", (article_id,))
    conn.execute(
        """INSERT INTO article_triage
           (article_id, content_hash, status, type, target, target_grounded,
            facts_json, dropped_json, review_reason, source, decided_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (article_id, content_hash, status, None, None, 0, "[]", "[]",
         review_reason, source, utcnow()),
    )
    if commit:
        conn.commit()


def _enum_value(x: Any) -> str:
    return x.value if hasattr(x, "value") else str(x)


def get_triage(conn: sqlite3.Connection, article_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM article_triage WHERE article_id = ?", (article_id,)
    ).fetchone()


def unassigned_non_cve_triage(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Triaged articles that are a real item (ok, a relevant type) but not yet
    assigned to a non_cve_item. Oldest first, so the earliest article of a
    cluster seeds it and sets first_seen. Used by the deterministic assign step,
    which mirrors run_scoring over unassessed CVEs: no model, no spend."""
    return conn.execute(
        """SELECT t.article_id, t.type, t.target, t.target_grounded, t.facts_json, a.published_iso
           FROM article_triage t JOIN articles a ON a.id = t.article_id
           WHERE t.status = 'ok' AND t.type IS NOT NULL AND t.type != 'not_relevant'
             AND t.item_id IS NULL
           ORDER BY a.published_iso ASC, a.id ASC"""
    ).fetchall()


def find_open_non_cve_item(
    conn: sqlite3.Connection, item_type: str, cluster_key: str, not_before: str
) -> sqlite3.Row | None:
    """The most recently active item of this type and key whose last_activity is
    at or after `not_before` (the window floor), or None. A NULL key never
    matches here, so a singleton never joins anything."""
    return conn.execute(
        """SELECT * FROM non_cve_items
           WHERE type = ? AND cluster_key = ? AND last_activity >= ?
           ORDER BY last_activity DESC LIMIT 1""",
        (item_type, cluster_key, not_before),
    ).fetchone()


def create_non_cve_item(
    conn: sqlite3.Connection, item_type: str, cluster_key: str | None, seen: str
) -> int:
    cur = conn.execute(
        "INSERT INTO non_cve_items (type, cluster_key, first_seen, last_activity) VALUES (?,?,?,?)",
        (item_type, cluster_key, seen, seen),
    )
    return int(cur.lastrowid)


def attach_to_non_cve_item(conn: sqlite3.Connection, article_id: int, item_id: int, activity: str) -> None:
    """Link an article to its item and advance the item's last_activity if this
    article is newer (first_seen never moves backward because articles are
    assigned oldest first)."""
    conn.execute("UPDATE article_triage SET item_id = ? WHERE article_id = ?", (item_id, article_id))
    conn.execute(
        "UPDATE non_cve_items SET last_activity = ? WHERE id = ? AND last_activity < ?",
        (activity, item_id, activity),
    )


def delete_orphan_non_cve_items(conn: sqlite3.Connection) -> int:
    """Drop items no triaged article points at any longer (for example after a
    re-triage reset item_id). Keeps the table honest; returns the count removed."""
    cur = conn.execute(
        "DELETE FROM non_cve_items WHERE id NOT IN (SELECT item_id FROM article_triage WHERE item_id IS NOT NULL)"
    )
    return cur.rowcount


def triaged_non_cve_items(conn: sqlite3.Connection, since: str | None) -> list[sqlite3.Row]:
    """Every in-window feed article with no linked CVE, LEFT JOINed to its triage
    row at the current content hash. The report buckets these so each such
    article is surfaced exactly once: an 'ok' row is an item (or a not_relevant
    audit entry), a failed row (review/budget/unavailable) is an audit entry with
    its reason, and a NULL status (never triaged, or triaged only at a stale hash)
    is an audit entry too. Nothing else would surface a non-CVE article, so the
    join must be LEFT, never INNER. Newest first; the report regroups by type.

    The window matches the CVE side's "items active in the last N days": an item
    active in the window brings every member, even one published earlier, so a
    cluster is never shown with half its sources. An unclustered article (audit
    entry, or a relevant article not yet assigned) windows on its own date."""
    params: list[Any] = []
    window = ""
    if since:
        window = "AND COALESCE(i.last_activity, a.published_iso) >= ?"
        params.append(since)
    return conn.execute(
        f"""SELECT a.id, a.source_id, a.title, a.url, a.published, a.published_iso,
                   t.status, t.type, t.target, t.target_grounded,
                   t.facts_json, t.dropped_json, t.review_reason, t.item_id,
                   t.category, t.data_sensitivity, t.category_rationale,
                   i.first_seen AS item_first_seen, i.last_activity AS item_last_activity
            FROM articles a
            LEFT JOIN article_triage t
              ON t.article_id = a.id AND t.content_hash IS a.content_hash
            LEFT JOIN non_cve_items i ON i.id = t.item_id
            WHERE a.kind = 'feed'
              AND NOT EXISTS (SELECT 1 FROM article_cves ac WHERE ac.article_id = a.id)
              {window}
            ORDER BY a.published_iso DESC, a.id DESC""",
        params,
    ).fetchall()


def articles_needing_triage(
    conn: sqlite3.Connection, since: str | None, limit: int
) -> list[sqlite3.Row]:
    """Feed articles with no linked CVE, published within the window, that are not
    already triaged at their current content hash with a non-retryable outcome.
    These are the non-CVE items a later stage sends to the model. A 'budget' or
    'unavailable' row is retryable, so the article comes back next run; an 'ok' or
    'review' row does not. Newest first, capped to bound spend. In-window is by
    published_iso (articles carry no last_activity of their own).

    As with articles_needing_claims, the window never strands an article that has
    no successful triage of any version yet: such an article qualifies whatever
    its published date, so one left unprocessed by an earlier run (the cap,
    newest-first, or a budget halt) is still picked up later instead of being
    excluded forever once its date falls outside the window. A re-fetched, changed
    article that was already triaged still respects the window. The `limit` still
    bounds a run, so a backlog is worked off newest-first over successive runs."""
    placeholders = ",".join("?" for _ in RETRYABLE_EXTRACTION)
    params: list[Any] = list(RETRYABLE_EXTRACTION)
    window = ""
    if since:
        window = f"""AND (
                a.published_iso >= ?
                OR NOT EXISTS (
                  SELECT 1 FROM article_triage t2
                  WHERE t2.article_id = a.id
                    AND t2.status NOT IN ({placeholders})
                )
              )"""
        params.append(since)
        params += list(RETRYABLE_EXTRACTION)
    params.append(int(limit))
    return conn.execute(
        f"""SELECT a.* FROM articles a
            WHERE a.kind = 'feed'
              AND NOT EXISTS (SELECT 1 FROM article_cves ac WHERE ac.article_id = a.id)
              AND NOT EXISTS (
                SELECT 1 FROM article_triage t
                WHERE t.article_id = a.id AND t.content_hash IS a.content_hash
                  AND t.status NOT IN ({placeholders})
              )
              {window}
            ORDER BY a.published_iso DESC, a.id DESC
            LIMIT ?""",
        params,
    ).fetchall()


# ---- pipeline observability (operations GUI) ----

def record_source_fetch(
    conn: sqlite3.Connection, *, source_id: str, started_at: str, status: str,
    finished_at: str | None = None, http_code: int | None = None,
    items_seen: int | None = None, items_new: int | None = None,
    error: str | None = None, stats_json: str | None = None,
    run_id: int | None = None, commit: bool = True,
) -> int:
    """Record one source collection attempt. status is 'ok' or 'error'."""
    cur = conn.execute(
        """INSERT INTO source_fetch
           (run_id, source_id, started_at, finished_at, status, http_code,
            items_seen, items_new, error, stats_json)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (run_id, source_id, started_at, finished_at, status, http_code,
         items_seen, items_new, error, stats_json),
    )
    if commit:
        conn.commit()
    return int(cur.lastrowid)


def start_run(conn: sqlite3.Connection, trigger: str) -> int:
    cur = conn.execute(
        "INSERT INTO pipeline_runs (started_at, trigger, pid) VALUES (?, ?, ?)",
        (utcnow(precise=True), trigger, os.getpid()),
    )
    conn.commit()
    return int(cur.lastrowid)


def finish_run(conn: sqlite3.Connection, run_id: int, status: str) -> None:
    conn.execute(
        "UPDATE pipeline_runs SET finished_at = ?, status = ? WHERE id = ?",
        (utcnow(precise=True), status, run_id),
    )
    conn.commit()


def start_stage(conn: sqlite3.Connection, run_id: int, stage: str) -> int:
    cur = conn.execute(
        "INSERT INTO pipeline_stages (run_id, stage, started_at) VALUES (?, ?, ?)",
        (run_id, stage, utcnow(precise=True)),
    )
    conn.commit()
    return int(cur.lastrowid)


def update_stage_counts(
    conn: sqlite3.Connection, stage_id: int,
    planned: int | None = None, done: int | None = None,
    stats_json: str | None = None,
) -> None:
    """Set the planned/done counts and stats JSON on an open stage. COALESCE keeps a
    value already recorded when this is called again with None."""
    conn.execute(
        """UPDATE pipeline_stages
           SET planned_count = COALESCE(?, planned_count),
               done_count    = COALESCE(?, done_count),
               stats_json    = COALESCE(?, stats_json)
           WHERE id = ?""",
        (planned, done, stats_json, stage_id),
    )
    conn.commit()


def finish_stage(conn: sqlite3.Connection, stage_id: int, status: str = "ok") -> None:
    conn.execute(
        "UPDATE pipeline_stages SET finished_at = ?, status = ? WHERE id = ?",
        (utcnow(precise=True), status, stage_id),
    )
    conn.commit()


# ---- Today-tab reads (operations GUI) ----

def latest_run(conn: sqlite3.Connection) -> sqlite3.Row | None:
    """The most recently started pipeline run, or None."""
    return conn.execute(
        "SELECT * FROM pipeline_runs ORDER BY started_at DESC, id DESC LIMIT 1"
    ).fetchone()


def runs_since(conn: sqlite3.Connection, since: str) -> list[sqlite3.Row]:
    """Pipeline runs started at or after `since`, newest first."""
    return conn.execute(
        "SELECT * FROM pipeline_runs WHERE started_at >= ? ORDER BY started_at DESC, id DESC",
        (since,),
    ).fetchall()


def run_stages(conn: sqlite3.Connection, run_id: int) -> list[sqlite3.Row]:
    """All recorded stages for a run, in start order."""
    return conn.execute(
        "SELECT * FROM pipeline_stages WHERE run_id = ? ORDER BY started_at, id",
        (run_id,),
    ).fetchall()


def source_fetches_for_run(conn: sqlite3.Connection, run_id: int) -> list[sqlite3.Row]:
    """Per-source collection rows for a run (for the live collect count)."""
    return conn.execute(
        "SELECT * FROM source_fetch WHERE run_id = ? ORDER BY started_at, id", (run_id,)
    ).fetchall()


def distinct_article_cves_in_window(
    conn: sqlite3.Connection, start: str, end: str
) -> int:
    """Count of distinct CVE identifiers on articles FIRST collected in [start, end]
    (inclusive ISO strings). revise_article resets fetched_at to the revision time
    and archives the prior version in article_revisions, so an article revised in
    this window is excluded here (it was first seen in an earlier run): the NOT
    EXISTS drops any article with a version from before `start`. Follow-up adoption
    (claim_article_for_feed) changes an article's kind without touching fetched_at,
    so an adopted article is not pulled into a later window by that alone. The
    collect stage calls this once at run time to freeze the run's tally (see
    instrument.COLLECT_NEW_CVES_KEY); the result is not a stable key to re-query
    later, because a later revision moves that article into a later window.
    Read-only."""
    row = conn.execute(
        "SELECT COUNT(DISTINCT ac.cve_id) AS n FROM article_cves ac "
        "JOIN articles a ON a.id = ac.article_id "
        "WHERE a.fetched_at >= ? AND a.fetched_at <= ? "
        "AND NOT EXISTS (SELECT 1 FROM article_revisions r "
        "WHERE r.article_id = a.id AND r.fetched_at < ?)",
        (start, end, start),
    ).fetchone()
    return int(row["n"]) if row and row["n"] is not None else 0


def llm_calls_since(conn: sqlite3.Connection, since: str) -> int:
    """Count of model calls logged at or after `since` (live progress for a model
    stage, which records its final counts only once it finishes)."""
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM llm_usage WHERE ts >= ?", (since,)
    ).fetchone()
    return int(row["n"]) if row else 0


def assessments_scored_since(conn: sqlite3.Connection, since: str) -> list[dict[str, Any]]:
    """The latest assessment of every CVE (re)scored at or after `since`, newest
    first. Each item is the parsed assessment data (the same shape the review board
    renders: cve_id, tier, total, max_total, facts.title)."""
    rows = conn.execute(
        """SELECT a.data_json, a.scored_at
             FROM assessments a
             JOIN (SELECT cve_id, MAX(scored_at) AS m FROM assessments GROUP BY cve_id) l
               ON l.cve_id = a.cve_id AND l.m = a.scored_at
            WHERE a.scored_at >= ?
            ORDER BY a.scored_at DESC, a.total DESC""",
        (since,),
    ).fetchall()
    return [json.loads(r["data_json"]) for r in rows if r["data_json"]]


def article_ids_decided_since(conn: sqlite3.Connection, since: str) -> set[int]:
    """Article ids whose triage decision was made at or after `since`: the non-CVE
    articles this run processed today. Any triage type (the caller maps these onto
    the override-respecting board cards, so analyst corrections still apply)."""
    return {int(r["article_id"]) for r in conn.execute(
        "SELECT DISTINCT article_id FROM article_triage WHERE decided_at >= ?", (since,))}
