"""Phase 3 rendering: non-CVE triaged items in the report.

Deterministic and offline. The key invariant is that every in-window no-CVE
article is surfaced exactly once (as an item card or an audit entry), so a
failed or untriaged article can never silently vanish.
"""

from __future__ import annotations

import json

from valid import db
from valid.config import load_criticality, load_item_rubrics
from valid.report import (
    _non_cve_index_section,
    _render_non_cve_card,
    build_non_cve_items,
    non_cve_json,
    render_index,
    render_non_cve,
    write_reports,
)
from valid.triage import FactKind, ItemType, StoryFact, Triage, process_triage
from valid.triage_extract import build_category_guide

NAMES = {"testfeed": "Test Feed"}
RELIABILITY = {"testfeed": "B"}
C = load_criticality("config")
R = load_item_rubrics("config", C)
DATA_EXPOSED_FACT = {"kind": "data_exposed", "value": "names", "supporting_sentence": "s"}


def _row(**over):
    base = dict(
        id=1, source_id="testfeed", title="t", url="https://x/1",
        published="Mon, 01 Dec 2026", published_iso="2026-12-05T00:00:00+00:00",
        status="ok", type="vendor_breach", target="Acme", target_grounded=1,
        facts_json="[]", dropped_json="[]", review_reason=None,
        item_id=None, item_first_seen=None, item_last_activity=None,
        category=None, data_sensitivity=None, category_rationale=None,
    )
    base.update(over)
    return base


def _build(rows):
    return build_non_cve_items(rows, NAMES, RELIABILITY)


def _build_scored(rows):
    return build_non_cve_items(rows, NAMES, RELIABILITY, rubrics=R, criticality=C)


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
    assert "## Non-CVE items (role scored, not tiered)" in idx
    assert "| Vendor breach | 1 |" in idx
    assert "| not relevant (audit) | 1 |" in idx
    # With no non-CVE items, the section is absent.
    assert "## Non-CVE items (role scored, not tiered)" not in render_index([], "stamp", [])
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
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="", data_sensitivity="", category_rationale="",
               facts=[StoryFact(kind=FactKind.DATA_EXPOSED, value="names", supporting_sentence=text)])
    db.save_triage(conn, aid, process_triage(t, text), content_hash="h", source="model")


def test_every_non_cve_article_surfaces_exactly_once(conn):
    text = "Acme exposed names."
    relevant = _art(conn, "https://x/ok"); _breach(conn, relevant, text)
    notrel = _art(conn, "https://x/nr")
    db.save_triage(conn, notrel, process_triage(Triage(type=ItemType.NOT_RELEVANT, target="", category="", data_sensitivity="", category_rationale="", facts=[]), ""),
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


# ---- role scoring on the card ----

DATA_HI = "Regulated, financial, health, or mass-scale personal data"


def test_scored_card_shows_role_score_and_assumption_label():
    row = _row(type="vendor_breach", category="Identity and access",
               facts_json=json.dumps([DATA_EXPOSED_FACT]))
    card = "\n".join(_render_non_cve_card(_build_scored([row])[0]))
    assert "Role score:" in card and "10/10" in card
    assert "assumes relevance" in card  # the owner's assumption label


def test_breach_scores_on_the_higher_axis_with_a_grounded_data_fact():
    row = _row(type="vendor_breach", category="Marketing and engagement platform",
               data_sensitivity=DATA_HI, facts_json=json.dumps([DATA_EXPOSED_FACT]))
    it = _build_scored([row])[0]
    assert it["score"] == 9 and it["score_basis"] == "data_sensitivity"  # data (9) beats role (3)


def test_three_non_scored_states_render_distinctly():
    tl = _render_non_cve_card(_build_scored([_row(type="malware_campaign", category="none fits")])[0])
    nc = _render_non_cve_card(_build_scored([_row(type="malware_campaign", category=None)])[0])
    ur = _render_non_cve_card(_build_scored([_row(type="malware_campaign", category="not a real row")])[0])
    assert any("Threat landscape" in ln for ln in tl)
    assert any("Triaged before category assignment" in ln for ln in nc)
    assert any("not in the current rubric" in ln for ln in ur)


def test_threat_landscape_item_is_in_its_own_section_not_items():
    items = _build_scored([
        _row(id=1, type="malware_campaign", category="Developer supply chain"),
        _row(id=2, url="https://x/2", type="malware_campaign", category="none fits"),
    ])
    buckets = sorted(i["bucket"] for i in items)
    assert buckets == ["item", "threat_landscape"]
    page = render_non_cve(items)
    assert "## Threat landscape" in page and "## Items" in page


def test_a_renamed_category_is_unrecognized_not_threat_landscape():
    # A stored value that is not a current rubric row must be flagged, not quietly
    # dropped into the owner's threat-landscape bucket.
    it = _build_scored([_row(type="malware_campaign", category="Old Row Name")])[0]
    assert it["score_basis"] == "unrecognized" and it["bucket"] == "item" and it["score_flagged"]


def test_data_level_ignored_without_a_grounded_data_exposed_fact():
    # Same category and data level, but no kept data_exposed fact: the data axis
    # is ignored, so with no role either the item is threat landscape.
    it = _build_scored([_row(type="vendor_breach", category="none fits",
                             data_sensitivity=DATA_HI, facts_json="[]")])[0]
    assert it["score"] is None and it["bucket"] == "threat_landscape"


def test_report_writes_without_scores_when_rubric_unavailable(tmp_path):
    # rubrics=None models a rubric that did not load: the page still writes.
    non_cve = build_non_cve_items([_row(type="vendor_breach", category="Identity and access")],
                                  NAMES, RELIABILITY, rubrics=None, criticality=None)
    page = render_non_cve(non_cve)
    assert "Role score unavailable" in page
    out = write_reports([], {"tiers": []}, tmp_path, non_cve)
    assert (out / "non-cve.md").exists()


def test_category_guide_lists_every_rubric_and_criticality_name():
    guide = build_category_guide(R, C)
    for cat in C["categories"]:
        assert cat["name"] in guide
    for name in ("Developer supply chain", "High-privilege business functions",
                 DATA_HI, "Marketing and engagement platform", "none fits"):
        assert name in guide


def test_exactly_once_holds_with_a_threat_landscape_item():
    rows = [
        _row(id=1, type="vendor_breach", category="Identity and access"),
        _row(id=2, url="https://x/2", type="malware_campaign", category="none fits"),
        _row(id=3, url="https://x/3", status="ok", type="not_relevant", target=""),
        _row(id=4, url="https://x/4", status="review", type=None, review_reason="refusal"),
    ]
    items = _build_scored(rows)
    assert len(items) == 4  # one card each, across item / threat_landscape / audit buckets
    assert sorted(i["bucket"] for i in items) == ["failed", "item", "not_relevant", "threat_landscape"]


# ---- the three states round-trip through real storage, not just _row() ----

def _save(conn, url, typ, category, data=""):
    aid = db.insert_article(
        conn, source_id="testfeed", url=url, title="t", published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s", full_text="body",
        content_hash="h", kind="feed",
    )
    t = Triage(type=typ, target="X", category=category, data_sensitivity=data, category_rationale="r",
               facts=[StoryFact(kind=FactKind.OTHER, value="v", supporting_sentence="s")])
    db.save_triage(conn, aid, process_triage(t, "s"), content_hash="h", source="model")
    return aid


def test_category_round_trips_through_storage_to_the_right_state(conn):
    _save(conn, "https://x/1", ItemType.MALWARE_CAMPAIGN, "Developer supply chain")
    _save(conn, "https://x/2", ItemType.MALWARE_CAMPAIGN, "none fits")
    _save(conn, "https://x/3", ItemType.MALWARE_CAMPAIGN, "")  # a model miss, not "none fits"
    nul = _save(conn, "https://x/4", ItemType.MALWARE_CAMPAIGN, "Developer supply chain")
    conn.execute("UPDATE article_triage SET category=NULL WHERE article_id=?", (nul,))  # pre-migration row
    conn.commit()
    items = {it["sources"][0]["url"]: it for it in _build_scored(db.triaged_non_cve_items(conn, None))}
    assert items["https://x/1"]["score_basis"] == "targets" and items["https://x/1"]["score"] == 7
    assert items["https://x/2"]["bucket"] == "threat_landscape"
    assert items["https://x/3"]["score_basis"] == "unrecognized" and items["https://x/3"]["score_flagged"]
    assert items["https://x/4"]["score_basis"] == "not_categorized"


# ---- the model's category rationale (its classification, not a fact) ----

def test_rationale_renders_labeled_and_folds_dashes():
    row = _row(type="vendor_breach", category="Identity and access",
               facts_json=json.dumps([DATA_EXPOSED_FACT]),
               category_rationale="identity provider role — central to access")
    card = "\n".join(_render_non_cve_card(_build_scored([row])[0]))
    assert "the model's reasoning, not a quote from the" in card  # labeled, not a fact
    assert "—" not in card and "–" not in card          # dashes folded
    assert "identity provider role" in card


def test_rationale_omitted_when_absent_or_empty():
    for val in (None, ""):
        row = _row(type="vendor_breach", category="Identity and access",
                   facts_json=json.dumps([DATA_EXPOSED_FACT]), category_rationale=val)
        card = "\n".join(_render_non_cve_card(_build_scored([row])[0]))
        assert "Why this category" not in card


def test_rationale_truncated_with_a_visible_marker():
    row = _row(type="malware_campaign", category="Developer supply chain",
               category_rationale="x" * 600)
    card = "\n".join(_render_non_cve_card(_build_scored([row])[0]))
    assert "(rationale truncated)" in card


def test_rationale_shows_on_a_threat_landscape_card():
    row = _row(type="malware_campaign", category="none fits",
               category_rationale="no listed target category applies to this item")
    it = _build_scored([row])[0]
    assert it["bucket"] == "threat_landscape"
    assert "no listed target category applies" in "\n".join(_render_non_cve_card(it))


def test_rationale_round_trips_through_storage_without_disturbing_the_score(conn):
    aid = db.insert_article(
        conn, source_id="testfeed", url="https://x/rat", title="t", published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s", full_text="body",
        content_hash="h", kind="feed",
    )
    t = Triage(type=ItemType.MALWARE_CAMPAIGN, target="X", category="Developer supply chain",
               data_sensitivity="", category_rationale="a package registry role",
               facts=[StoryFact(kind=FactKind.OTHER, value="v", supporting_sentence="s")])
    db.save_triage(conn, aid, process_triage(t, "s"), content_hash="h", source="model")
    it = _build_scored(db.triaged_non_cve_items(conn, None))[0]
    assert it["category_rationale"] == "a package registry role"
    assert it["score"] == 7 and it["score_basis"] == "targets"  # rationale is display only


# ---- non-CVE items in assessments.json (the combined object) ----

def _load_assessments(tmp_path, cve, non_cve):
    out = write_reports(cve, {"tiers": []}, tmp_path, non_cve)
    return json.loads((out / "assessments.json").read_text())


def test_assessments_json_combined_shape(tmp_path):
    d = _load_assessments(tmp_path, [], _build_scored([_row(type="vendor_breach",
        category="Identity and access", facts_json=json.dumps([DATA_EXPOSED_FACT]))]))
    assert set(d) == {"generated", "cve_items", "non_cve_items", "non_cve_audit",
                      "non_cve_scoring_available"}
    assert d["cve_items"] == []  # old bare array is now under cve_items
    assert d["non_cve_scoring_available"] is True
    for key in ("cve_items", "non_cve_items", "non_cve_audit"):
        assert isinstance(d[key], list)


def test_assessments_json_item_shape_and_types(tmp_path):
    # A stray set (the render dict's dropped_kinds) would serialize as a string via
    # default=str, so assert the collection fields are really lists.
    row = _row(type="malware_campaign", category="Developer supply chain")
    it = _load_assessments(tmp_path, [], _build_scored([row]))["non_cve_items"][0]
    assert it["item_type"] == "malware_campaign"
    assert it["role_score"] == 7 and it["score_basis"] == "targets"
    assert "(examples:" not in (it["category"] or "")  # cleaned form
    for key in ("facts", "dropped_facts", "empty_fact_kinds", "score_evidence", "sources"):
        assert isinstance(it[key], list), key


def test_assessments_json_order_matches_the_page_not_the_score(tmp_path):
    items = _build_scored([
        _row(id=1, type="malware_campaign", category="End-user devices and consumer accounts"),  # score 4
        _row(id=2, url="https://x/2", type="vendor_breach", category="Identity and access",
             facts_json=json.dumps([DATA_EXPOSED_FACT])),  # score 10
        _row(id=3, url="https://x/3", type="malware_campaign", category="none fits"),  # threat landscape
    ])
    d = _load_assessments(tmp_path, [], items)
    kinds = [(i["item_type"], i["bucket"]) for i in d["non_cve_items"]]
    # vendor_breach before malware_campaign (type order, NOT score 10 vs 4), threat landscape last
    assert kinds == [("vendor_breach", "item"), ("malware_campaign", "item"),
                     ("malware_campaign", "threat_landscape")]


def test_assessments_json_exactly_once_reconciles_through_the_real_query(conn):
    text = "Acme exposed names."
    _breach(conn, _art(conn, "https://x/ok"), text)                 # item
    db.save_triage(conn, _art(conn, "https://x/tl"), process_triage(
        Triage(type=ItemType.MALWARE_CAMPAIGN, target="X", category="none fits",
               data_sensitivity="", category_rationale="none", facts=[]), ""),
        content_hash="h", source="model")                          # threat landscape
    db.save_triage(conn, _art(conn, "https://x/nr"), process_triage(
        Triage(type=ItemType.NOT_RELEVANT, target="", category="", data_sensitivity="",
               category_rationale="", facts=[]), ""), content_hash="h", source="model")  # audit
    db.record_triage_incomplete(conn, _art(conn, "https://x/rev"), content_hash="h",
                                status="review", source="model", review_reason="refusal")  # audit
    built = _build_scored(db.triaged_non_cve_items(conn, None))
    d = non_cve_json(built)
    assert len(d["non_cve_items"]) + len(d["non_cve_audit"]) == len(built)
    assert len(d["non_cve_items"]) == 2 and len(d["non_cve_audit"]) == 2


def test_assessments_json_serializes_when_scoring_unavailable(tmp_path):
    non_cve = build_non_cve_items([_row(type="vendor_breach", category="Identity and access")],
                                  NAMES, RELIABILITY, rubrics=None, criticality=None)
    d = _load_assessments(tmp_path, [], non_cve)  # must not raise
    assert d["non_cve_scoring_available"] is False
    assert d["non_cve_items"][0]["role_score"] is None


def test_assessments_json_normalizes_sentinels_in_category(tmp_path):
    # The model may copy the guide's gloss: "None fits." or "not disclosed (when ...)".
    # bucket/score_basis stay authoritative; the category string is normalized so a
    # consumer comparing strings is not tripped by the near-miss.
    tl = _load_assessments(tmp_path, [], _build_scored([
        _row(type="malware_campaign", category="None fits.")]))["non_cve_items"][0]
    assert tl["bucket"] == "threat_landscape" and tl["category"] == "none fits"
    breach = _load_assessments(tmp_path, [], _build_scored([_row(
        type="vendor_breach", category="Identity and access",
        data_sensitivity="not disclosed (when the article does not say)",
        facts_json=json.dumps([DATA_EXPOSED_FACT]))]))["non_cve_items"][0]
    assert breach["data_sensitivity"] == "not disclosed"
