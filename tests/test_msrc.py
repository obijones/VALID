"""MSRC (Microsoft Security Response Center) CVRF collector: structured-signal
storage, the out-of-band flag, the exploited-CVE gate, and report rendering.
Fixtures are trimmed real CVRF documents (tests/fixtures/msrc_cvrf.json).
"""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import httpx
import pytest

from valid import db
from valid.collectors.msrc import collect_msrc
from valid.report import _render_msrc

FIX = json.loads((Path(__file__).parent / "fixtures" / "msrc_cvrf.json").read_text())
ROUTINE = FIX["routine_cve"]
TODAY = date(2026, 12, 13)
SOURCE = {"id": "msrc", "name": "MSRC", "type": "msrc",
          "url": "https://api.msrc.microsoft.com/cvrf/v3.0",
          "options": {"months_back": 2, "gate": "exploited"}}


class _Counter:
    def __init__(self):
        self.doc_fetches = 0

    def client(self):
        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("/updates"):
                return httpx.Response(200, json=FIX["updates"])
            for doc_id in ("Dec-2026", "2026-Dec"):
                if url.endswith(f"/cvrf/{doc_id}"):
                    self.doc_fetches += 1
                    return httpx.Response(200, json=FIX[doc_id])
            return httpx.Response(404)
        return httpx.Client(transport=httpx.MockTransport(handler))


def _run(conn, counter=None):
    counter = counter or _Counter()
    with counter.client() as client:
        return collect_msrc(SOURCE, conn, client, {}, today=TODAY), counter


def test_stores_signals_and_skips_out_of_window_doc(conn):
    stats, counter = _run(conn)
    assert stats["docs_in_window"] == 2          # the 2020 doc is out of window
    assert counter.doc_fetches == 2
    # 145693 is exploited (Exploitation Detected), routine is not.
    m = db.get_msrc(conn, "CVE-2026-145693")
    assert m["exploited"] == 1
    assert m["exploitation_status"] == "Exploitation Detected"
    assert db.get_msrc(conn, ROUTINE)["exploited"] == 0


def test_out_of_band_is_sticky_both_orders():
    # 145693 is in the early (non-monthly) doc and the monthly doc. Whatever order
    # they process in, the out-of-band mark must survive.
    for order in (("Dec-2026", "2026-Dec"), ("2026-Dec", "Dec-2026")):
        conn = db.connect(":memory:")
        for doc_id in order:
            oob = (doc_id == "Dec-2026")
            db.upsert_msrc(conn, {"cve_id": "CVE-2026-145693", "exploited": True,
                                  "publicly_disclosed": False, "out_of_band": oob,
                                  "doc_id": doc_id, "doc_title": doc_id,
                                  "update_guide_url": "u"})
        assert db.get_msrc(conn, "CVE-2026-145693")["out_of_band"] == 1, order
        # first_doc is kept, not overwritten by the later document.
        assert db.get_msrc(conn, "CVE-2026-145693")["first_doc_id"] == order[0]
        conn.close()


def test_exploited_is_escalate_only_both_orders():
    # Exploited:Yes in one document, No in the other. Whatever order they process
    # in, the flag must not be reset to 0 (a revised older month is re-fetched
    # exactly when a flag flips).
    for order in ((True, False), (False, True)):
        conn = db.connect(":memory:")
        for ex in order:
            db.upsert_msrc(conn, {"cve_id": "CVE-2026-1", "exploited": ex,
                                  "publicly_disclosed": ex, "out_of_band": False,
                                  "exploitation_status": "Exploitation Detected" if ex else None,
                                  "update_guide_url": "u"})
        m = db.get_msrc(conn, "CVE-2026-1")
        assert m["exploited"] == 1 and m["publicly_disclosed"] == 1, order
        assert m["exploitation_status"] == "Exploitation Detected", order
        conn.close()


def test_gate_creates_items_only_for_exploited_cves(conn):
    stats, _ = _run(conn)
    # 145693 and 105519 are exploited and new -> items created (145693 is deduped
    # across the two documents). The routine CVE and the non-exploited early CVE
    # get MSRC facts but no item.
    assert stats["new_items"] == 2
    assert conn.execute("SELECT 1 FROM items WHERE cve_id='CVE-2026-145693'").fetchone()
    assert conn.execute("SELECT 1 FROM items WHERE cve_id='CVE-2026-105519'").fetchone()
    assert conn.execute("SELECT 1 FROM items WHERE cve_id=?", (ROUTINE,)).fetchone() is None
    assert conn.execute("SELECT 1 FROM items WHERE cve_id='CVE-2026-118743'").fetchone() is None


def test_gated_article_links_only_the_primary_cve(conn):
    # 105519's advisory body (its FAQ) names CVE-2026-142748, but only the primary
    # CVE is linked, so the FAQ mention never leaks into the corpus.
    _run(conn)
    row = conn.execute(
        "SELECT id, full_text FROM articles WHERE url LIKE '%CVE-2026-105519'").fetchone()
    assert "CVE-2026-142748" in row["full_text"]        # the body does mention it
    linked = {r["cve_id"] for r in conn.execute(
        "SELECT cve_id FROM article_cves WHERE article_id=?", (row["id"],)).fetchall()}
    assert linked == {"CVE-2026-105519"}
    assert conn.execute("SELECT 1 FROM items WHERE cve_id='CVE-2026-142748'").fetchone() is None


def test_rerun_is_idempotent_and_uses_the_cache(conn):
    _run(conn)
    arts = conn.execute("SELECT COUNT(*) n FROM articles").fetchone()["n"]
    items = conn.execute("SELECT COUNT(*) n FROM items").fetchone()["n"]
    stats, counter = _run(conn)                          # second run, same data
    assert counter.doc_fetches == 0                      # cache: nothing re-fetched
    assert stats["docs_unchanged"] == 2
    assert stats["new_items"] == 0
    assert conn.execute("SELECT COUNT(*) n FROM articles").fetchone()["n"] == arts
    assert conn.execute("SELECT COUNT(*) n FROM items").fetchone()["n"] == items


def test_enriches_existing_item_without_creating_an_article(conn):
    # A routine Microsoft CVE already in the corpus gets MSRC facts but no gate.
    db.upsert_item(conn, ROUTINE, "bleepingcomputer")
    _run(conn)
    assert db.get_msrc(conn, ROUTINE) is not None
    assert conn.execute(
        "SELECT 1 FROM articles WHERE url LIKE ?", (f"%{ROUTINE}",)).fetchone() is None


def test_render_msrc_line():
    assert _render_msrc(None) == []
    # No notable flag -> no line.
    assert _render_msrc({"exploited": 0, "publicly_disclosed": 0, "out_of_band": 0,
                         "exploitation_status": None, "update_guide_url": "u"}) == []
    line = _render_msrc({"exploited": 1, "publicly_disclosed": 1, "out_of_band": 1,
                         "exploitation_status": "Exploitation Detected",
                         "update_guide_url": "https://msrc.example/CVE-2026-1"})[0]
    assert "Microsoft Security Response Center (MSRC)" in line
    assert "exploitation detected" in line
    assert "publicly disclosed" in line
    assert "published outside the monthly Patch Tuesday release" in line
    assert "https://msrc.example/CVE-2026-1" in line
    for dash in ("–", "—"):
        assert dash not in line
