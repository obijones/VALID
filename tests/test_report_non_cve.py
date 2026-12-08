"""Phase 3 rendering: non-CVE triaged items in the report.

Deterministic and offline. The key invariant is that every in-window no-CVE
article is surfaced exactly once (as an item card or an audit entry), so a
failed or untriaged article can never silently vanish.
"""

from __future__ import annotations

import json

from valid import db
from valid.report import (
    _non_cve_index_section,
    _render_non_cve_card,
    build_non_cve_items,
    render_index,
    render_non_cve,
    write_reports,
)
from valid.triage import FactKind, ItemType, StoryFact, Triage, process_triage

NAMES = {"testfeed": "Test Feed"}
RELIABILITY = {"testfeed": "B"}


def _row(**over):
    base = dict(
        id=1, source_id="testfeed", title="t", url="https://x/1",
        published="Mon, 01 Dec 2026", published_iso="2026-12-05T00:00:00+00:00",
        status="ok", type="vendor_breach", target="Acme", target_grounded=1,
        facts_json="[]", dropped_json="[]", review_reason=None,
        item_id=None, item_first_seen=None, item_last_activity=None,
    )
    base.update(over)
    return base


def _build(rows):
    return build_non_cve_items(rows, NAMES, RELIABILITY)


# ---- empty-kind markers say WHY a kind is empty ----


def test_empty_kind_markers_distinguish_dropped_from_absent():
    row = _row(
        facts_json=json.dumps([{"kind": "data_exposed", "value": "names", "supporting_sentence": "x"}]),
        dropped_json=json.dumps([{"kind": "affected_count", "value": "14 million", "reason": "value_ungrounded"}]),
    )
    card = "\n".join(_render_non_cve_card(_build([row])[0]))
    assert "Data exposed: names" in card
    # affected_count was proposed but dropped by grounding:
    assert "Affected count: not reported (proposed but not verified against the text)" in card
    # vendor_role was never proposed:
    assert "Vendor role: not reported (not in the extracted facts; check the source)" in card
    # the dropped fact is also shown in its own audit line:
    assert "Dropped facts (not grounded in the article)" in card
    assert "Affected count: 14 million (value_ungrounded)" in card


# ---- text hygiene and the ungrounded-target flag ----


def test_clean_folds_dashes_in_title_target_values_and_renders_quote():
    row = _row(
        title="Acme Breach — 2026",
        target="Acme — Corp",
        facts_json=json.dumps(
            [{"kind": "data_exposed", "value": "a — b", "supporting_sentence": "quote — here"}]),
    )
    card = "\n".join(_render_non_cve_card(_build([row])[0]))
    assert "—" not in card and "–" not in card
    assert "Acme - Corp" in card            # target folded
    assert "Acme Breach - 2026" in card     # news title folded
    assert "Data exposed: a - b" in card    # model value folded
    assert '"quote - here"' in card         # the verbatim sentence is rendered, folded


def test_ungrounded_target_is_flagged_only_when_ungrounded():
    flagged = "\n".join(_render_non_cve_card(_build([_row(target_grounded=0)])[0]))
    assert "Target not verified against the article text" in flagged
    clean = "\n".join(_render_non_cve_card(_build([_row(target_grounded=1)])[0]))
    assert "Target not verified" not in clean


# ---- audit sections for not_relevant / failed / untriaged ----


def test_audit_sections_render_with_reasons():
    rows = [
        _row(status="ok", type="not_relevant", target=""),
        _row(id=2, url="https://x/2", status="review", type=None, review_reason="refusal"),
        _row(id=3, url="https://x/3", status=None, type=None),
    ]
    page = render_non_cve(_build(rows))
    assert "Reviewed, judged not security-relevant" in page
    assert "Needs a human (triage did not complete)" in page and "refusal" in page
    assert "Not yet triaged" in page


# ---- the index section and a CVE-less day ----


def test_index_section_counts_and_cveless_day():
    non_cve = _build([
        _row(type="vendor_breach"),
        _row(id=2, url="https://x/2", type="not_relevant"),
    ])
    idx = render_index([], "stamp", non_cve)
    assert "No CVE items in the collection window." in idx
    assert "## Non-CVE items (not scored)" in idx
    assert "| Vendor breach | 1 |" in idx
    assert "| not relevant (audit) | 1 |" in idx
    # With no non-CVE items, the section is absent.
    assert "## Non-CVE items (not scored)" not in render_index([], "stamp", [])
    assert _non_cve_index_section([]) == []


# ---- write_reports writes the page only when there are items ----


def test_write_reports_writes_non_cve_page(tmp_path):
    out = write_reports([], {"tiers": []}, tmp_path, _build([_row()]))
    assert (out / "non-cve.md").exists()
    assert (out / "index.md").exists()


def test_write_reports_skips_page_when_no_non_cve(tmp_path):
    out = write_reports([], {"tiers": []}, tmp_path, [])
    assert not (out / "non-cve.md").exists()


# ---- the exactly-once invariant, through the real LEFT JOIN query ----


def _art(conn, url, *, ch="h", title="t"):
    return db.insert_article(
        conn, source_id="testfeed", url=url, title=title, published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s", full_text="body",
        content_hash=ch, kind="feed",
    )


def _breach(conn, aid, text):
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme",
               facts=[StoryFact(kind=FactKind.DATA_EXPOSED, value="names", supporting_sentence=text)])
    db.save_triage(conn, aid, process_triage(t, text), content_hash="h", source="model")


def test_every_non_cve_article_surfaces_exactly_once(conn):
    text = "Acme exposed names."
    relevant = _art(conn, "https://x/ok"); _breach(conn, relevant, text)
    notrel = _art(conn, "https://x/nr")
    db.save_triage(conn, notrel, process_triage(Triage(type=ItemType.NOT_RELEVANT, target="", facts=[]), ""),
                   content_hash="h", source="model")
    reviewed = _art(conn, "https://x/rev")
    db.record_triage_incomplete(conn, reviewed, content_hash="h", status="review", source="model", review_reason="refusal")
    budget = _art(conn, "https://x/bud")
    db.record_triage_incomplete(conn, budget, content_hash="h", status="budget", source="model")
    untriaged = _art(conn, "https://x/new")
    stale = _art(conn, "https://x/stale", ch="h2")
    _breach(conn, stale, text)  # triage saved at content_hash "h", but article is "h2": stale
    # A CVE-linked article must never appear here.
    cve = _art(conn, "https://x/cve"); db.link_article_cves(conn, cve, ["CVE-2026-1"])

    items = _build(db.triaged_non_cve_items(conn, None))
    urls = {it["sources"][0]["url"] for it in items}
    assert "https://x/cve" not in urls
    assert len(items) == 6  # the six non-CVE articles, each once
    buckets = sorted(it["bucket"] for it in items)
    assert buckets == ["failed", "failed", "item", "not_relevant", "untriaged", "untriaged"]
