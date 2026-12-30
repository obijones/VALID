"""Phase 5 PR3 email alerting: selection, state-based dedup, baseline, guarded
send, and header safety. No test ever opens a real SMTP connection (smtplib is
faked), and the conftest safety net strips the SMTP env vars besides.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from valid import alert, db
from valid.cli import main
from valid.config import load_config

from .conftest import ROOT

CONFIG = str(ROOT / "config")


def _cfg(enabled=True, **over):
    cfg = load_config(CONFIG)
    cfg.alerts = {"enabled": enabled, "trigger_tiers": ["Act now"],
                  "security": "starttls", "port": 587, "subject_prefix": "VALID", **over}
    return cfg


def _a(cve, tier="Act now", total=58, title="t", **facts):
    return {"cve_id": cve, "tier": tier, "total": total, "max_total": 60,
            "facts": {"title": title, **facts}}


class _FakeSMTP:
    instances = []

    def __init__(self, host, port, context=None, timeout=None):
        self.host, self.port, self.context = host, port, context
        self.started_tls = False
        self.logged_in = None
        self.sent = []
        _FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        self.started_tls = True
        self.tls_context = context

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, msg):
        self.sent.append(msg)


@pytest.fixture
def fake_smtp(monkeypatch):
    _FakeSMTP.instances = []
    monkeypatch.setattr(alert.smtplib, "SMTP", _FakeSMTP)
    monkeypatch.setattr(alert.smtplib, "SMTP_SSL", _FakeSMTP)
    return _FakeSMTP


def _set_env(monkeypatch):
    monkeypatch.setenv("VALID_SMTP_HOST", "smtp.example.invalid")
    monkeypatch.setenv("VALID_SMTP_FROM", "valid@example.invalid")
    monkeypatch.setenv("VALID_SMTP_TO", "soc@example.invalid, lead@example.invalid")
    monkeypatch.setenv("SMTP_PASSWORD_VALID", "secret")


# ---- selection and dedup ----

def test_alertable_picks_trigger_tier_only(conn):
    cfg = _cfg()
    items = alert.alertable(conn, cfg, [_a("CVE-1", "Act now"), _a("CVE-2", "Prioritize")])
    assert [a["cve_id"] for a in items] == ["CVE-1"]


def test_alertable_includes_confirmed_exploited_below_tier(conn):
    cfg = _cfg(trigger_tiers=["EMERGENCY"])
    items = alert.alertable(conn, cfg, [
        _a("CVE-1", "MEDIUM", kev={"date_added": "x"}),   # KEV-exploited, below tier
        _a("CVE-2", "MEDIUM", msrc={"exploited": True}),  # Microsoft-exploited, below tier
        _a("CVE-3", "MEDIUM"),                            # not exploited, excluded
        _a("CVE-4", "EMERGENCY"),                         # tier match
    ])
    assert [a["cve_id"] for a in items] == ["CVE-1", "CVE-2", "CVE-4"]


def test_alert_exploited_toggle_off_restricts_to_trigger_tiers(conn):
    cfg = _cfg(trigger_tiers=["EMERGENCY"], alert_exploited=False)
    items = alert.alertable(conn, cfg, [
        _a("CVE-1", "MEDIUM", kev={"date_added": "x"}),   # exploited but gate off
        _a("CVE-2", "EMERGENCY"),
    ])
    assert [a["cve_id"] for a in items] == ["CVE-2"]


def test_alerted_cve_is_not_reselected_regardless_of_scored_at(conn):
    # State-based dedup: once alerted at Act now, a later assessment still at Act
    # now (e.g. after an analyst override rewrote scored_at) is not re-selected.
    cfg = _cfg()
    db.record_alert(conn, "CVE-1", "Act now")
    assert alert.alertable(conn, cfg, [_a("CVE-1", "Act now")]) == []


def test_no_realert_on_demotion(conn):
    # Alerted at EMERGENCY, then still exploited but dropped to MEDIUM: in scope,
    # but a demotion, so it must not re-send.
    cfg = _cfg(trigger_tiers=["EMERGENCY"])
    db.record_alert(conn, "CVE-1", "EMERGENCY")
    assert alert.alertable(conn, cfg, [_a("CVE-1", "MEDIUM", kev={"date_added": "x"})]) == []


def test_realert_on_promotion(conn):
    cfg = _cfg(trigger_tiers=["EMERGENCY"])
    db.record_alert(conn, "CVE-1", "MEDIUM")  # earlier alerted as exploited MEDIUM
    out = alert.alertable(conn, cfg, [_a("CVE-1", "EMERGENCY")])
    assert [a["cve_id"] for a in out] == ["CVE-1"]


def test_no_realert_on_v1_to_v2_rename_at_same_severity(conn):
    # A legacy "Act now" row re-scored to v2 EMERGENCY is the same severity band,
    # not a promotion, so it must not re-send.
    cfg = _cfg(trigger_tiers=["EMERGENCY"])
    db.record_alert(conn, "CVE-1", "Act now")
    assert alert.alertable(conn, cfg, [_a("CVE-1", "EMERGENCY")]) == []


# ---- baseline ----

def test_baseline_records_without_sending(conn, fake_smtp, monkeypatch):
    _set_env(monkeypatch)
    cfg = _cfg(enabled=False)  # baseline works even before enabling
    st = alert.run_alert_stage(conn, cfg, [_a("CVE-1"), _a("CVE-2")], baseline=True)
    assert st.recorded == 2 and st.sent == 0
    assert fake_smtp.instances == []
    assert db.alerts_sent_map(conn) == {"CVE-1": "Act now", "CVE-2": "Act now"}


# ---- send path ----

def test_send_records_only_after_success(conn, fake_smtp, monkeypatch):
    _set_env(monkeypatch)
    cfg = _cfg()
    st = alert.run_alert_stage(conn, cfg, [_a("CVE-1", title="Edge flaw")])
    assert st.sent == 1 and st.recorded == 1
    srv = fake_smtp.instances[0]
    assert srv.started_tls and srv.tls_context is not None  # TLS verified
    assert srv.logged_in == ("valid@example.invalid", "secret")
    msg = srv.sent[0]
    assert msg["To"] == "soc@example.invalid, lead@example.invalid"
    assert db.alerts_sent_map(conn) == {"CVE-1": "Act now"}


def test_failed_send_is_not_recorded(conn, monkeypatch):
    _set_env(monkeypatch)
    cfg = _cfg()

    def boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr(alert, "send_email", boom)
    with pytest.raises(RuntimeError):
        alert.run_alert_stage(conn, cfg, [_a("CVE-1")])
    assert db.alerts_sent_map(conn) == {}  # retry next run


def test_ssl_security_uses_implicit_tls(conn, fake_smtp, monkeypatch):
    _set_env(monkeypatch)
    cfg = _cfg(security="ssl", port=465)
    alert.run_alert_stage(conn, cfg, [_a("CVE-1")])
    srv = fake_smtp.instances[0]
    assert srv.port == 465 and srv.context is not None and not srv.started_tls


# ---- skips ----

def test_disabled_skips(conn, fake_smtp, monkeypatch):
    _set_env(monkeypatch)
    st = alert.run_alert_stage(conn, _cfg(enabled=False), [_a("CVE-1")])
    assert st.skipped_reason and st.sent == 0 and fake_smtp.instances == []


def test_enabled_but_missing_credentials_skips(conn, fake_smtp):
    # env stripped by conftest; enabled with alertable items but no creds.
    st = alert.run_alert_stage(conn, _cfg(), [_a("CVE-1")])
    assert st.skipped_reason and "missing environment" in st.skipped_reason
    assert st.sent == 0 and fake_smtp.instances == []


def test_dry_run_sends_and_records_nothing(conn, fake_smtp, monkeypatch):
    _set_env(monkeypatch)
    printed = []
    st = alert.run_alert_stage(conn, _cfg(), [_a("CVE-1")], dry_run=True,
                               announce=printed.append)
    assert st.sent == 0 and db.alerts_sent_map(conn) == {}
    assert fake_smtp.instances == []
    assert any("Subject:" in line for line in printed)


# ---- header safety ----

def test_subject_is_fixed_and_carries_no_feed_text(conn):
    cfg = _cfg()
    evil = "Breach\r\nBcc: attacker@example.invalid"
    subject, body = alert.render_digest([_a("CVE-1", title=evil), _a("CVE-2")], cfg)
    assert subject == "VALID: 2 new CVE(s) to review"
    assert "\r" not in subject and "\n" not in subject
    assert "Bcc" not in subject
    assert evil in body  # the title still appears in the plain-text body


def test_evil_title_cannot_inject_a_header(conn, fake_smtp, monkeypatch):
    _set_env(monkeypatch)
    cfg = _cfg()
    alert.run_alert_stage(conn, cfg, [_a("CVE-1", title="x\r\nBcc: a@example.invalid")])
    msg = fake_smtp.instances[0].sent[0]
    assert msg["Bcc"] is None and "Bcc" not in str(msg["Subject"])


# ---- window independence through the CLI ----

def _seed_db(tmp_path, cves):
    """cves: list of (cve_id, activity_days_ago). Each is an EMERGENCY assessment
    (the live CARVER v2 trigger tier in config/alerts.yaml)."""
    path = str(tmp_path / "valid.db")
    conn = db.connect(path)
    for cve, age in cves:
        iso = (datetime.now(timezone.utc) - timedelta(days=age)).replace(microsecond=0).isoformat()
        conn.execute("INSERT INTO items (cve_id, first_seen, origins, last_activity) "
                     "VALUES (?,?,?,?)", (cve, iso, '["f"]', iso))
        db.save_assessment(conn, {
            "cve_id": cve, "tier": "EMERGENCY", "tier_meaning": "", "tier_evidence": "",
            "total": 28, "max_total": 30, "scored_at": db.utcnow(precise=True), "flags": [],
            "dimensions": [{"dimension": "Criticality", "score": 5, "rule": "",
                            "evidence": [], "confidence": "High"}],
            "facts": {"title": f"{cve} title"}})
    conn.commit()
    conn.close()
    return path


def test_cli_alert_selection_ignores_the_day_window(tmp_path, capsys):
    # A dormant EMERGENCY CVE (10 days old) must still be considered, or a retry or
    # a days-old analyst promotion would be lost to the daily window.
    path = _seed_db(tmp_path, [("CVE-2026-OLD", 10), ("CVE-2026-NEW", 0)])
    rc = main(["--db", path, "--config-dir", "config", "alert", "--dry-run"])
    err = capsys.readouterr().err
    assert rc == 0
    assert "CVE-2026-OLD" in err and "CVE-2026-NEW" in err


def test_validate_alerts_catches_misconfig():
    from valid.config import ConfigError, validate_alerts
    tiers = {"Act now", "Prioritize", "Routine", "Awareness"}
    validate_alerts({}, tiers)  # empty is fine (absent file)
    validate_alerts({"trigger_tiers": ["Act now"], "security": "ssl", "port": 465}, tiers)
    with pytest.raises(ConfigError):
        validate_alerts({"trigger_tiers": ["Act Now"]}, tiers)  # wrong case
    with pytest.raises(ConfigError):
        validate_alerts({"security": "tls"}, tiers)  # not starttls/ssl
    with pytest.raises(ConfigError):
        validate_alerts({"port": "587"}, tiers)  # must be int


def test_committed_alerts_yaml_is_valid():
    cfg = load_config(CONFIG)  # load_config runs validate_alerts
    assert cfg.alerts.get("enabled") is False  # ships off


def test_cli_baseline_covers_the_whole_backlog(tmp_path):
    path = _seed_db(tmp_path, [("CVE-2026-OLD", 10), ("CVE-2026-NEW", 0)])
    main(["--db", path, "--config-dir", "config", "alert", "--baseline"])
    conn = db.connect(path)
    recorded = db.alerts_sent_map(conn)
    conn.close()
    assert recorded == {"CVE-2026-OLD": "EMERGENCY", "CVE-2026-NEW": "EMERGENCY"}
