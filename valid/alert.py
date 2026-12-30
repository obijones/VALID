"""Email alerting for CVEs newly in scope (Phase 5 PR3).

In scope = the current tier is a trigger tier (EMERGENCY by default), OR the CVE
is confirmed exploited (CISA KEV or Microsoft), since CARVER v2's category-capped
totals can hold an exploited CVE below EMERGENCY. Dedup is by severity, so a
demotion never re-sends and only a genuine escalation re-alerts.


Deterministic selection, guarded sending, nothing private committed. Settings in
config/alerts.yaml are non-identifying; the addresses and the password come from
the environment (the *_ENV names below), mirroring how the API keys are handled.

Dedup is state-based (db.alerts_sent, one row per CVE holding the tier it was
last alerted on), deliberately NOT keyed on scored_at: an analyst override
rewrites scored_at, so a scored_at key would re-alert on every edit. A CVE is
alertable when it is in scope and has not been alerted at its current severity or
higher, so a plain re-run never re-sends and a demotion does not re-alert. The
first enabled run should baseline (record the current set without sending) to
avoid a backlog flood.

The email is text/plain with a fixed subject (a count, never feed text, so a CR
or LF in a title can never inject a header). The body carries only the verified
facts and an NVD link, no article text, claims or briefing prose.
"""
from __future__ import annotations

import os
import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any, Callable

from . import db
from .carver import is_confirmed_exploited
from .report import tier_severity

HOST_ENV = "VALID_SMTP_HOST"
USERNAME_ENV = "VALID_SMTP_USERNAME"
FROM_ENV = "VALID_SMTP_FROM"
TO_ENV = "VALID_SMTP_TO"
PASSWORD_ENV = "SMTP_PASSWORD_VALID"


@dataclass
class AlertStats:
    enabled: bool = False
    considered: int = 0
    sent: int = 0
    recorded: int = 0
    dry_run: bool = False
    baseline: bool = False
    skipped_reason: str | None = None


@dataclass
class _Settings:
    host: str
    port: int
    security: str
    username: str
    sender: str
    recipients: list[str] = field(default_factory=list)
    password: str = ""


def trigger_tiers(cfg: Any) -> set[str]:
    return set((cfg.alerts or {}).get("trigger_tiers") or ["EMERGENCY"])


def alert_exploited(cfg: Any) -> bool:
    """Whether a confirmed-exploited CVE (CISA KEV or Microsoft) alerts regardless
    of its tier. On by default, because CARVER v2's category-capped totals can hold
    an exploited CVE below the EMERGENCY band."""
    return bool((cfg.alerts or {}).get("alert_exploited", True))


def _resolve_settings(cfg: Any) -> tuple[_Settings | None, str | None]:
    """Build send settings from config (non-secret) and the environment
    (addresses, password). Returns (settings, None) or (None, reason) when
    something required is missing, so the caller skips cleanly."""
    a = cfg.alerts or {}
    host = os.environ.get(HOST_ENV)
    sender = os.environ.get(FROM_ENV)
    to = os.environ.get(TO_ENV)
    password = os.environ.get(PASSWORD_ENV)
    missing = [name for name, val in (
        (HOST_ENV, host), (FROM_ENV, sender), (TO_ENV, to), (PASSWORD_ENV, password)
    ) if not val]
    if missing:
        return None, "missing environment: " + ", ".join(missing)
    recipients = [r.strip() for r in (to or "").split(",") if r.strip()]
    if not recipients:
        return None, f"no recipients in {TO_ENV}"
    return _Settings(
        host=host, port=int(a.get("port", 587)), security=a.get("security", "starttls"),
        username=os.environ.get(USERNAME_ENV) or sender, sender=sender,
        recipients=recipients, password=password,
    ), None


def _not_yet_alerted(prev_tier: str | None, current_tier: str | None) -> bool:
    """Dedup across rubrics: alert a CVE only the first time, or when it becomes
    strictly more severe than the tier it was last alerted at. Keying on equality
    alone would re-send when a CVE is DEMOTED (e.g. EMERGENCY to MEDIUM, or a
    legacy "Act now" re-scored to v2 MEDIUM), since that is also a tier change."""
    if prev_tier is None:
        return True
    return tier_severity(current_tier) < tier_severity(prev_tier)


def alertable(conn, cfg: Any, assessments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The CVEs that are in scope for an alert and have not already been alerted at
    their current severity or higher. In scope = the current tier is a trigger
    tier, OR (by default) the CVE is confirmed exploited. A plain re-run never
    re-sends, a promotion re-alerts, and a demotion does not. Input order kept."""
    tiers = trigger_tiers(cfg)
    want_exploited = alert_exploited(cfg)
    already = db.alerts_sent_map(conn)
    return [
        a for a in assessments
        if (a.get("tier") in tiers or (want_exploited and is_confirmed_exploited(a)))
        and _not_yet_alerted(already.get(a["cve_id"]), a.get("tier"))
    ]


def render_digest(items: list[dict[str, Any]], cfg: Any) -> tuple[str, str]:
    """A plain-text digest. The subject is a fixed count (no feed text); the body
    carries verified facts and an NVD link only."""
    prefix = (cfg.alerts or {}).get("subject_prefix", "VALID")
    n = len(items)
    # Neutral wording: the gate is "trigger tier OR confirmed exploited", so the
    # subject must not claim a single tier. It stays a fixed count (no feed text),
    # so a CR or LF in a title can never inject a header.
    subject = f"{prefix}: {n} new CVE(s) to review"
    lines = [f"{n} CVE(s) newly flagged for review. Open the dashboard or the day's "
             "report for the full assessment.", ""]
    for a in items:
        f = a.get("facts") or {}
        lines.append(f"{a['cve_id']}  [{a.get('tier')}]  CARVER {a.get('total')}/{a.get('max_total', 60)}")
        if f.get("title"):
            lines.append(f"    {f['title']}")
        vp = " ".join(x for x in (f.get("vendor"), f.get("product")) if x)
        if vp:
            lines.append(f"    vendor/product: {vp}")
        kev = f.get("kev") or {}
        if kev.get("due_date"):
            lines.append(f"    KEV federal due: {kev['due_date']}")
        lines.append(f"    https://nvd.nist.gov/vuln/detail/{a['cve_id']}")
        lines.append("")
    return subject, "\n".join(lines).rstrip() + "\n"


def send_email(s: _Settings, subject: str, body: str) -> None:
    """Send one text/plain message. TLS certificates are always verified. Raises
    on any failure so the caller can report it and retry next run."""
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = s.sender
    msg["To"] = ", ".join(s.recipients)
    msg.set_content(body)
    ctx = ssl.create_default_context()
    if s.security == "ssl":
        with smtplib.SMTP_SSL(s.host, s.port, context=ctx, timeout=30) as srv:
            srv.login(s.username, s.password)
            srv.send_message(msg)
    else:
        with smtplib.SMTP(s.host, s.port, timeout=30) as srv:
            srv.starttls(context=ctx)
            srv.login(s.username, s.password)
            srv.send_message(msg)


def run_alert_stage(
    conn, cfg: Any, assessments: list[dict[str, Any]], *,
    dry_run: bool = False, baseline: bool = False,
    announce: Callable[[str], None] | None = None,
) -> AlertStats:
    """Select, then baseline, preview, or send. `baseline` records the current
    alertable set without sending (first-enable). `dry_run` prints the digest and
    neither sends nor records. Otherwise, if disabled it skips; if enabled but
    credentials or recipients are missing it skips with a reason; on a successful
    send it records each CVE. alerts_sent is written only after a send succeeds,
    so a failed send retries next run. A send failure propagates to the caller."""
    say = announce or (lambda m: None)
    st = AlertStats(dry_run=dry_run, baseline=baseline)
    enabled = bool((cfg.alerts or {}).get("enabled"))
    if not enabled and not dry_run and not baseline:
        st.skipped_reason = "alerting disabled (config/alerts.yaml)"
        return st
    items = alertable(conn, cfg, assessments)
    st.enabled = enabled
    st.considered = len(items)

    if baseline:
        for a in items:
            db.record_alert(conn, a["cve_id"], a["tier"], commit=False)
        conn.commit()
        st.recorded = len(items)
        say(f"Baseline: recorded {len(items)} CVE(s) as already alerted; sent nothing.")
        return st

    if not items:
        say("No newly alertable CVEs.")
        return st

    subject, body = render_digest(items, cfg)
    if dry_run:
        say("--- alert (dry run); not sent, not recorded ---")
        say(f"Subject: {subject}")
        say(body)
        return st

    settings, err = _resolve_settings(cfg)
    if err:
        st.skipped_reason = err
        say(f"Alert skipped: {err}")
        return st

    send_email(settings, subject, body)  # raises on failure; caller reports it
    for a in items:
        db.record_alert(conn, a["cve_id"], a["tier"], commit=False)
    conn.commit()
    st.sent = len(items)
    st.recorded = len(items)
    say(f"Alert: sent 1 digest covering {len(items)} CVE(s).")
    return st
