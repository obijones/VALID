"""Phase 5 read-only dashboard: the index and detail pages, the review window,
the 404-avoidance for a detail link outside the window, URL-scheme and HTML
escaping of untrusted source and claim text, the EEI show-or-flag gate, parity
with the report's assembly, and proof the viewer never writes the database.

Needs the `web` extra; skipped cleanly (not silently passed) without it. CI
installs `.[dev,web]`, so the skip count there is 0.
"""
from __future__ import annotations


import pytest

pytest.importorskip("fastapi")

from datetime import datetime, timedelta, timezone  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

from valid import db  # noqa: E402
from valid.config import load_config  # noqa: E402
from valid.dashboard import create_app  # noqa: E402
from valid.dashboard.view import eei_display, safe_href  # noqa: E402
from valid.report import assemble_day  # noqa: E402
from valid.triage import FactKind, ItemType, StoryFact, Triage, process_triage  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")
EDGE = "CVE-2026-11111"
OLD = "CVE-2026-22222"


def _iso(days_ago: int = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).replace(microsecond=0).isoformat()


def _assessment(cve, *, tier="Act now", total=50, facts=None, flags=None):
    return {
        "cve_id": cve, "tier": tier, "tier_meaning": "act now", "tier_evidence": "KEV-listed",
        "total": total, "max_total": 60, "scored_at": db.utcnow(precise=True),
        "flags": flags or [],
        "dimensions": [{"dimension": "Criticality", "score": 8, "rule": "edge product",
                        "evidence": ["internet exposed"], "confidence": "High"}],
        "facts": facts or {"title": f"{cve} title"},
    }


def _seed_cve(conn, cve, *, activity_days=0, **kw):
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (cve, _iso(activity_days), '["testfeed"]', _iso(activity_days)),
    )
    db.save_assessment(conn, _assessment(cve, **kw))
    conn.commit()


def _article(conn, cve, *, url, title="t", claims=()):
    aid = db.insert_article(
        conn, source_id="testfeed", url=url, title=title, published="raw",
        published_iso=_iso(0), summary="s", full_text="x", content_hash="h" + url,
    )
    db.link_article_cves(conn, aid, [cve])
    for field, value, sent in claims:
        conn.execute(
            "INSERT INTO claims (article_id, field, value, supporting_sentence, label, "
            "attributed_to, status, drop_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (aid, field, value, sent, "fact_unattributed", None, "kept", None, db.utcnow()),
        )
    conn.commit()
    return aid


@pytest.fixture
def seeded(tmp_path):
    path = tmp_path / "valid.db"
    conn = db.connect(str(path))
    _seed_cve(
        conn, EDGE, activity_days=0, tier="Act now", total=58,
        facts={
            "title": "FortiOS flaw", "vendor": "Fortinet", "product": "FortiOS",
            "kev": {"date_added": "2026-12-01", "due_date": "2026-12-22",
                    "known_ransomware_use": "Known"},
            "epss": {"score": 0.93, "percentile": 0.998, "date": "2026-12-04"},
            "nvd_status": "Analyzed", "exploit_refs": ["https://exploit.example/poc"],
        },
    )
    _article(conn, EDGE, url="https://news.example/forti", title="Forti news",
             claims=[("impact", "remote code execution",
                      "An attacker can achieve remote code execution.")])
    # An out-of-window CVE, 100 days dormant.
    _seed_cve(conn, OLD, activity_days=100, tier="Routine", total=20,
              facts={"title": "Old library flaw"})
    conn.close()
    return str(path)


def _breach(conn, url, text="Acme exposed names."):
    aid = db.insert_article(
        conn, source_id="testfeed", url=url, title="Breach report", published="raw",
        published_iso=_iso(0), summary="s", full_text="body", content_hash="h" + url, kind="feed",
    )
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="", data_sensitivity="",
               category_rationale="",
               facts=[StoryFact(kind=FactKind.DATA_EXPOSED, value="names", supporting_sentence=text)])
    db.save_triage(conn, aid, process_triage(t, text), content_hash="h" + url, source="model")
    conn.commit()
    return aid


def _client(path, default_days=1):
    return TestClient(create_app(path, config_dir=CONFIG, default_days=default_days))


# ---- index ----

def test_index_lists_in_window_cve_with_link(seeded):
    r = _client(seeded).get("/")
    assert r.status_code == 200
    assert EDGE in r.text
    assert f'href="/cve/{EDGE}"' in r.text
    assert "FortiOS flaw" in r.text
    assert OLD not in r.text            # 100 days old, excluded at the default window


def test_index_days_zero_includes_dormant(seeded):
    r = _client(seeded).get("/?days=0")
    assert r.status_code == 200
    assert OLD in r.text


def test_board_merges_same_title_cves_into_multiple_row(tmp_path):
    """Same-title, same-tier CVEs collapse into one expandable 'multiple' row on
    the Review board, keeping every CVE's link and score; a distinct CVE does not."""
    path = str(tmp_path / "v.db")
    conn = db.connect(path)
    _seed_cve(conn, "CVE-2026-0001", tier="Routine", total=35,
              facts={"title": "Vim is a text editor"})
    _seed_cve(conn, "CVE-2026-0002", tier="Routine", total=32,
              facts={"title": "Vim is a text editor"})
    _seed_cve(conn, "CVE-2026-0003", tier="Act now", total=50,
              facts={"title": "A unique flaw"})
    conn.close()
    r = _client(path, default_days=0).get("/")
    assert r.status_code == 200
    assert "<summary>multiple</summary>" in r.text
    assert 'href="/cve/CVE-2026-0001"' in r.text
    assert 'href="/cve/CVE-2026-0002"' in r.text
    assert "32 to 35 / 60" in r.text                  # range label
    assert 'href="/cve/CVE-2026-0003"' in r.text      # distinct CVE, ordinary row
    assert "Scored CVEs (3)" in r.text                # counts CVEs, not rows
    for cve in ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"):
        assert r.text.count(f'href="/cve/{cve}"') == 1


def test_default_days_from_cli_flag_applies_without_query_string(seeded):
    # `python -m valid dashboard --days 0` must widen the default window, not just
    # accept the flag: the dormant CVE shows with no ?days in the URL.
    r = _client(seeded, default_days=0).get("/")
    assert r.status_code == 200
    assert OLD in r.text


def test_non_cve_item_shows_sources_with_scheme_guarded_links(tmp_path):
    path = tmp_path / "noncve.db"
    conn = db.connect(str(path))
    _breach(conn, "javascript:alert(1)")           # a hostile source URL
    conn.close()
    r = _client(str(path)).get("/?days=0")
    assert r.status_code == 200
    assert "Breach report" in r.text               # the item and its source are shown
    assert 'href="javascript:' not in r.text       # but the link is never active
    assert "javascript:alert(1)" in r.text          # rendered as inert text instead


def test_empty_day_renders(tmp_path):
    path = tmp_path / "empty.db"
    db.connect(str(path)).close()
    r = _client(str(path)).get("/")
    assert r.status_code == 200
    assert "No scored CVEs" in r.text


# ---- detail ----

def test_detail_renders_carver_facts_and_claim(seeded):
    r = _client(seeded).get(f"/cve/{EDGE}")
    assert r.status_code == 200
    for want in ("CARVER matrix", "Criticality", "FortiOS", "Act now",
                 "remote code execution", "Known"):
        assert want in r.text


def test_detail_loads_cve_outside_window(seeded):
    # A link from a wide-window index must not 404 under the detail route.
    r = _client(seeded).get(f"/cve/{OLD}")
    assert r.status_code == 200
    assert "Old library flaw" in r.text


def test_unknown_cve_is_404(seeded):
    assert _client(seeded).get("/cve/CVE-2026-99999").status_code == 404


# ---- untrusted input ----

def test_untrusted_url_and_markup_are_neutralized(tmp_path):
    path = tmp_path / "xss.db"
    conn = db.connect(str(path))
    _seed_cve(conn, EDGE, activity_days=0, facts={"title": "t"})
    _article(conn, EDGE, url="javascript:alert(1)", title="Evil link",
             claims=[("impact", "<script>alert('x')</script>",
                      "A sentence <b>with</b> markup.")])
    conn.close()
    r = _client(str(path)).get(f"/cve/{EDGE}")
    assert r.status_code == 200
    assert 'href="javascript:' not in r.text        # never an active href
    assert "javascript:alert(1)" in r.text          # shown as inert text instead
    assert "<script>alert(" not in r.text           # claim markup escaped
    assert "&lt;script&gt;" in r.text


# ---- EEI gate ----

def test_eei_review_shows_flag_not_prose(seeded):
    conn = db.connect(seeded)
    db.save_eei(conn, EDGE, source_hash="whatever", model="m", status="review",
                summary="UNPUBLISHED SUMMARY", assessment="UNPUBLISHED BODY",
                review_reason="checks failed")
    conn.close()
    r = _client(seeded).get(f"/cve/{EDGE}")
    assert "held for analyst review" in r.text
    assert "UNPUBLISHED SUMMARY" not in r.text
    assert "UNPUBLISHED BODY" not in r.text


def test_detail_survives_db_written_before_eei_migration(tmp_path):
    # The read-only viewer cannot migrate, so a database from before the eei
    # migration must render without a briefing rather than 500.
    path = tmp_path / "old.db"
    conn = db.connect(str(path))
    _seed_cve(conn, EDGE, activity_days=0, facts={"title": "pre-migration flaw"})
    conn.execute("DROP TABLE eei")
    conn.commit()
    conn.close()
    r = _client(str(path)).get(f"/cve/{EDGE}")
    assert r.status_code == 200
    assert "No briefing written" in r.text


def test_eei_display_gate_unit():
    ok = eei_display({"status": "ok", "stale": False, "summary": "S", "assessment": "B"})
    assert ok["show"] and ok["summary"] == "S"
    assert eei_display({"status": "ok", "stale": True})["show"] is False
    assert "review" in eei_display({"status": "review", "stale": False,
                                    "review_reason": "refusal"})["flag"]
    assert eei_display(None) == {"show": False, "flag": None}


def test_safe_href_unit():
    assert safe_href("https://x/y") == "https://x/y"
    assert safe_href("http://x/y") == "http://x/y"
    assert safe_href("javascript:alert(1)") is None
    assert safe_href("mailto:a@b") is None
    assert safe_href(None) is None


# ---- parity + read-only ----

def test_dashboard_matches_report_assembly(tmp_path):
    # Same CVE ids and same non-CVE sources as the report assembly, at days=0.
    path = tmp_path / "parity.db"
    conn = db.connect(str(path))
    _seed_cve(conn, EDGE, activity_days=0, facts={"title": "t"})
    _breach(conn, "https://news.example/breach")
    cfg = load_config(CONFIG)
    assessments, non_cve = assemble_day(conn, cfg, CONFIG, 0)
    conn.close()
    cve_ids = {a["cve_id"] for a in assessments}
    src_urls = {s["url"] for it in non_cve for s in it["sources"]}
    assert cve_ids == {EDGE}
    assert "https://news.example/breach" in src_urls
    page = _client(str(path), default_days=0).get("/").text
    for cve in cve_ids:
        assert cve in page
    for url in src_urls:
        assert url in page


def test_viewer_never_writes_the_database(seeded):
    import hashlib
    import sqlite3

    # Logical content, not raw bytes: the database is in WAL mode (so the pipeline
    # and the dashboard can share it), which means a read legitimately touches the
    # -shm wal-index and the main file's bytes can move at a checkpoint. What must
    # not change is the data, so hash a dump of it.
    def content() -> str:
        c = sqlite3.connect(seeded)
        try:
            return hashlib.sha256("\n".join(c.iterdump()).encode()).hexdigest()
        finally:
            c.close()

    before = content()
    c = _client(seeded)
    assert c.get("/").status_code == 200
    assert c.get(f"/cve/{EDGE}").status_code == 200
    # The read-only connection applies no migrations and no writes.
    assert content() == before
    # Any -wal a read-only connection created is an empty file (the wal-index): a
    # non-empty one would mean a write went through the dashboard.
    import os.path
    wal = seeded + "-wal"
    assert not os.path.exists(wal) or os.path.getsize(wal) == 0
