"""Deterministic extraction: CVE IDs, URL canonicalization, HTML to text.

Claim extraction and FUD removal with Claude come in the next stage. Anything
with a strict format (CVE IDs, URLs) stays in code and never goes to a model.
"""

from __future__ import annotations

import hashlib
import html
import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)

TRACKING_PARAMS = {"fbclid", "gclid", "mc_cid", "mc_eid", "ref", "source"}


def extract_cves(*texts: str | None) -> list[str]:
    """Return unique, upper-cased CVE IDs in the order they first appear."""
    seen: dict[str, None] = {}
    for text in texts:
        if not text:
            continue
        for year, num in CVE_RE.findall(text):
            if not 1999 <= int(year) <= 2100:
                continue
            seen.setdefault(f"CVE-{year}-{num}", None)
    return list(seen)


def canonicalize_url(url: str) -> str:
    """Drop fragments and tracking parameters so the same article dedupes."""
    parts = urlsplit(url.strip())
    query = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if not k.lower().startswith("utm_") and k.lower() not in TRACKING_PARAMS
    ]
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, urlencode(query), ""))


_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'\s]+)["']""", re.IGNORECASE)


def extract_links(html_fragment: str | None, base_url: str) -> list[tuple[str, str]]:
    """Outbound http(s) links found in an HTML fragment, as (canonical_url, host)
    pairs, deduped in first-seen order. Relative links are resolved against
    base_url; links to base_url's own host (internal navigation) are dropped, as
    are non-http schemes (mailto, javascript). Used to find cited primary
    sources. The fragment is untrusted article text: this only reads hrefs."""
    if not html_fragment:
        return []
    base_host = urlsplit(base_url).netloc.lower()
    out: dict[str, str] = {}
    for raw in _HREF_RE.findall(html_fragment):
        absolute = urljoin(base_url, html.unescape(raw))
        parts = urlsplit(absolute)
        if parts.scheme.lower() not in ("http", "https"):
            continue
        host = parts.netloc.lower()
        if not host or host == base_host:
            continue
        out.setdefault(canonicalize_url(absolute), host)
    return list(out.items())


def html_to_text(fragment: str | None) -> str:
    if not fragment:
        return ""
    text = _TAG_RE.sub(" ", fragment)
    return _WS_RE.sub(" ", html.unescape(text)).strip()


_TLP_RE = re.compile(
    r"TLP[:\s]*(CLEAR|WHITE|GREEN|AMBER\+STRICT|AMBER|RED)", re.IGNORECASE
)


def tlp_marking(text: str | None) -> str | None:
    """The Traffic Light Protocol marking found in text, upper-cased, or None.
    Legacy TLP:WHITE is normalized to its current name CLEAR. Used to keep only
    TLP:CLEAR material (section 7): an unmarked public page returns None and is
    treated as clear; any explicit non-CLEAR marking is a reason to skip."""
    m = _TLP_RE.search(text or "")
    if not m:
        return None
    label = m.group(1).upper()
    return "CLEAR" if label == "WHITE" else label


def content_hash(text: str) -> str:
    normalized = _WS_RE.sub(" ", text.lower()).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def to_iso_utc(parsed: time.struct_time | None = None, raw: str | None = None) -> str | None:
    """Normalize a publication date to an ISO 8601 UTC string (second precision).

    Prefer feedparser's `published_parsed`/`updated_parsed` struct_time, which is
    already in UTC. Fall back to parsing a raw RFC 822 date string (what RSS feeds
    carry). Returns None when neither can be read, so sorting falls back to id.
    """
    if parsed is not None:
        return datetime(*parsed[:6], tzinfo=timezone.utc).replace(microsecond=0).isoformat()
    if raw:
        try:
            dt = parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            return None
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    return None
