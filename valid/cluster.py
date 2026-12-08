"""Phase 3 clustering: assign triaged non-CVE articles to stable non_cve_items.

Deterministic, no model, no spend. Mirrors run_scoring over unassessed CVEs: it
picks up each ok, relevant triaged article not yet assigned, computes its cluster
key (valid.triage.cluster_key), and either joins an existing item of the same
type and key active within the window or creates a new one. A singleton (no key)
always gets its own item. Articles are processed oldest first, so the earliest
report of an event seeds the item and sets first_seen.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import db
from .triage import cluster_key

DEFAULT_WINDOW_DAYS = 14


@dataclass
class ClusterStats:
    assigned: int = 0  # articles linked to an item this run
    new_items: int = 0
    joined: int = 0  # articles that joined an existing item
    orphans_removed: int = 0


def _window_floor(published_iso: str | None, window_days: int) -> str | None:
    """The oldest last_activity an existing item may have for this article to
    join it: `window_days` before the article's date. None when the article has
    no parseable date, which keeps it from joining anything (it starts its own
    item) rather than merging on a guess."""
    try:
        dt = datetime.fromisoformat(published_iso) if published_iso else None
    except ValueError:
        dt = None
    if dt is None:
        return None
    return (dt - timedelta(days=window_days)).isoformat()


def assign_non_cve_items(conn: sqlite3.Connection, *, window_days: int = DEFAULT_WINDOW_DAYS) -> ClusterStats:
    stats = ClusterStats()
    for r in db.unassigned_non_cve_triage(conn):
        facts = json.loads(r["facts_json"]) if r["facts_json"] else []
        key = cluster_key(r["type"], r["target"] or "", facts, target_grounded=bool(r["target_grounded"]))
        seen = r["published_iso"] or db.utcnow()
        floor = _window_floor(r["published_iso"], window_days)
        # An article with no date to window on is not a trustworthy merge signal:
        # keep it a singleton (key None) so it neither joins an item nor seeds one
        # a later article could join on a guess (see _window_floor).
        if floor is None:
            key = None
        item_id: int | None = None
        if key is not None:
            existing = db.find_open_non_cve_item(conn, r["type"], key, floor)
            if existing is not None:
                item_id = existing["id"]
        if item_id is None:
            item_id = db.create_non_cve_item(conn, r["type"], key, seen)
            stats.new_items += 1
        else:
            stats.joined += 1
        db.attach_to_non_cve_item(conn, r["article_id"], item_id, seen)
        stats.assigned += 1
    stats.orphans_removed = db.delete_orphan_non_cve_items(conn)
    conn.commit()
    return stats
