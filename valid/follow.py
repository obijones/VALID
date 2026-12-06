"""Phase 2b following stage: fetch the primary sources an in-window CVE's
reporting points to, store them, and link them so claims extract from them too.

Candidates are the allowlisted links captured from feed articles (`article_links`)
plus the allowlisted NVD references tagged Vendor Advisory, Patch or Mitigation,
for in-window scored CVEs. Each fetch goes through the guarded fetcher
(`valid.collectors.primary`). A primary source never creates or re-activates a
scored CVE: it is linked only to CVEs that already cite it and are in window.

Like the claims stage, this never aborts a run: a missing config or a disabled
flag skips cleanly, and every per-URL failure is counted by reason.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from . import db
from .collectors.primary import fetch_primary, host_allowed, load_primary_config
from .config import ConfigError
from .enrich.nvd import load_nvd
from .extract import canonicalize_url, content_hash
from .pipeline import since_iso

log = logging.getLogger(__name__)

try:  # the same optional dependency the feed collector uses for article text
    import trafilatura
except ImportError:  # pragma: no cover
    trafilatura = None

_NVD_TAGS = {"Vendor Advisory", "Patch", "Mitigation"}


def _page_title(html: str | None) -> str | None:
    """A best-effort title for a fetched primary source, so the report links read
    better than a bare URL. Never raises: no title is fine."""
    if not html or trafilatura is None:
        return None
    try:
        meta = trafilatura.extract_metadata(html)
        title = (getattr(meta, "title", None) or "").strip() if meta else ""
        return title or None
    except Exception:  # noqa: BLE001 - a missing title must never fail a fetch
        return None


@dataclass
class FollowStats:
    selected: int = 0           # distinct candidate URLs that needed a fetch
    fetched: int = 0            # fetched, extracted and stored
    linked: int = 0            # already stored; a link was added, no fetch
    skipped: str | None = None  # set when the whole stage was skipped
    reasons: dict[str, int] = field(default_factory=dict)  # rejection reason -> count


def _candidate_urls(conn, cve_ids: set[str], allowlist) -> dict[str, set[str]]:
    """Map each allowlisted candidate URL to the CVEs it should link to: the
    outbound links captured from feed articles that mention those CVEs, plus the
    tagged NVD references of those CVEs."""
    out: dict[str, set[str]] = {}
    for r in db.feed_link_candidates(conn, cve_ids):
        if host_allowed(r["host"], allowlist):
            out.setdefault(r["url"], set()).add(r["cve_id"])
    for cve in cve_ids:
        info = load_nvd(conn, cve)
        if info is None:
            continue
        urls: set[str] = set()
        for tag in _NVD_TAGS:
            urls.update(info.refs_with_tag(tag))
        for url in urls:
            if not url or not url.lower().startswith("https://"):
                continue
            if host_allowed(urlsplit(url).hostname or "", allowlist):
                out.setdefault(canonicalize_url(url), set()).add(cve)
    return out


def follow_stage(
    conn,
    days: int | None,
    *,
    config_dir: str = "config",
    client: httpx.Client | None = None,
    resolver=None,
    sleep: bool = True,
    announce=None,
) -> FollowStats:
    try:
        cfg = load_primary_config(config_dir)
    except ConfigError as exc:
        log.warning("Following skipped: %s", exc)
        return FollowStats(skipped="config")
    if not cfg.enabled:
        return FollowStats(skipped="disabled")
    if trafilatura is None:
        log.warning("Following skipped: trafilatura is not installed")
        return FollowStats(skipped="no_trafilatura")

    cve_ids = db.in_window_scored_cves(conn, since_iso(days))
    candidates = _candidate_urls(conn, cve_ids, cfg.allowlist)

    stats = FollowStats()
    reasons: Counter[str] = Counter()
    to_fetch: list[tuple[str, set[str]]] = []
    for url, cves in candidates.items():
        existing = db.get_article_by_url(conn, url)
        if existing is None:
            to_fetch.append((url, cves))
        elif existing["kind"] == "primary":
            # A primary source already stored on a past run: add any newly-citing
            # CVEs, never re-fetch.
            with conn:
                db.link_article_cves(conn, int(existing["id"]), cves)
            stats.linked += 1
        else:
            # A feed already owns this URL: it is an outlet in its own right and
            # already links the CVEs its own page names. Adding the citing
            # article's other CVEs here would misattribute its claims and count it
            # as corroboration, so it is left untouched.
            reasons["feed_owned"] += 1

    # Most-cited candidates first, then capped, to bound egress and spend.
    to_fetch.sort(key=lambda uc: (-len(uc[1]), uc[0]))
    to_fetch = to_fetch[: cfg.max_fetch_per_run]
    stats.selected = len(to_fetch)
    if announce and to_fetch:
        announce(f"Follow: fetching up to {len(to_fetch)} primary source(s) from the allowlist.")

    owns_client = client is None
    if client is None:
        client = httpx.Client(
            headers={"User-Agent": cfg.user_agent},
            timeout=cfg.timeout_seconds,
            follow_redirects=False,
        )
    robots_cache: dict = {}
    try:
        for i, (url, cves) in enumerate(to_fetch):
            result = fetch_primary(url, cfg, client=client, resolver=resolver, robots_cache=robots_cache)
            if not result.ok:
                reasons[result.reason or "unknown"] += 1
            else:
                text = trafilatura.extract(result.html, include_comments=False, include_tables=True)
                if not text:
                    reasons["no_text"] += 1
                else:
                    # Store under the candidate URL, not the post-redirect URL, so
                    # the next run finds this row and does not re-fetch it.
                    with conn:
                        db.add_primary_source(
                            conn, url, cves, title=_page_title(result.html),
                            full_text=text, content_hash=content_hash(text),
                        )
                    stats.fetched += 1
            if sleep and i + 1 < len(to_fetch):
                time.sleep(cfg.polite_delay_seconds)
    finally:
        if owns_client:
            client.close()

    stats.reasons = dict(reasons)
    return stats
