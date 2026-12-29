"""Pure presentation helpers for the dashboard, kept out of the templates so the
show-or-flag decisions stay in Python where they can be unit-tested against the
report's own behavior. No FastAPI or Jinja imports here."""
from __future__ import annotations

from datetime import datetime
from typing import Any
from urllib.parse import urlsplit


def humanize_hours(hours: float | None) -> str | None:
    """A short, human reading of a duration in hours. None passes through as None
    so the template can show a dash."""
    if hours is None:
        return None
    if hours < 1:
        minutes = max(1, round(hours * 60))
        return f"{minutes} minute" + ("s" if minutes != 1 else "")
    if hours < 48:
        h = round(hours)
        return f"{h} hour" + ("s" if h != 1 else "")
    days = round(hours / 24)
    return f"{days} day" + ("s" if days != 1 else "")


def humanize_ts(ts: datetime | None, now: datetime) -> str | None:
    """A timestamp as a short 'N ago' reading, or None for never."""
    if ts is None:
        return None
    delta = (now - ts).total_seconds() / 3600.0
    if delta < 0:
        return "just now"
    return f"{humanize_hours(delta)} ago"


TRIGGER_LABELS = {"timer": "timer", "ondemand": "on-demand", "manual": "manual"}


def trigger_label(trigger: str | None) -> str:
    """Display label for a run's trigger. The pipeline stores 'ondemand'; the UI
    shows 'on-demand'. An empty trigger renders blank; an unknown value passes
    through unchanged so a new trigger is never hidden."""
    if not trigger:
        return ""
    return TRIGGER_LABELS.get(trigger, trigger)


def safe_href(url: Any) -> str | None:
    """The URL if it is safe to use as an href (an http or https scheme), else
    None so the caller renders it as plain text. Source and claim URLs come from
    feeds and article text, which are untrusted: autoescaping does not stop a
    `javascript:` href, because it contains none of the escaped characters."""
    if not isinstance(url, str):
        return None
    try:
        scheme = urlsplit(url.strip()).scheme.lower()
    except ValueError:
        return None
    return url if scheme in ("http", "https") else None


def eei_display(eei: dict[str, Any] | None) -> dict[str, Any]:
    """Mirror report._render_eei's gate as a dict the template renders without any
    logic of its own: `show` True means render the briefing prose; otherwise
    `flag` is the one-line reason it is withheld (never unverified or stale prose).
    """
    if not eei:
        return {"show": False, "flag": None}
    status, stale = eei.get("status"), eei.get("stale")
    if status == "ok" and not stale:
        return {
            "show": True,
            "flag": None,
            "summary": (eei.get("summary") or "").strip(),
            "assessment": (eei.get("assessment") or "").strip(),
        }
    if status == "ok" and stale:
        note = "the underlying data changed since it was written; rerun the eei stage"
    elif status == "review":
        note = f"held for analyst review ({eei.get('review_reason') or 'checks failed'})"
    else:
        note = f"deferred ({status})"
    return {"show": False, "flag": f"Analyst briefing not shown: {note}."}
