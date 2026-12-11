"""Phase 3: triage schema, grounding validation, and storage.

Deterministic and offline, like the claims tests. The model output is faked;
these tests exercise the grounding rules, the closed enums, the failed-outcome
record, and storage. The validator does not depend on the item type, so per-type
classification accuracy against the 33 real no-CVE titles is measured by the live
check in the next PR, not here.
"""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from valid import db, triage
from valid.triage import (
    FactKind,
    ItemType,
    StoryFact,
    Triage,
    deterministic_type,
    process_triage,
)

# A short, realistic vendor-breach article (Woolworths, article 11 in the DB).
BREACH_TEXT = (
    "Woolworths disclosed a data breach affecting up to 14 million Australians. "
    "The incident exposed customer names and email addresses."
)


def _fact(kind, value, sentence):
    return StoryFact(kind=kind, value=value, supporting_sentence=sentence)


# ---- the one deterministic rule ----

def test_deterministic_type_cve_is_vulnerability_else_none():
    assert deterministic_type(has_cve=True) is ItemType.VULNERABILITY
    assert deterministic_type(has_cve=False) is None


# ---- the closed enums ----

def test_out_of_enum_type_is_rejected():
    with pytest.raises(ValidationError):
        Triage(type="data_leak", target="x", category="", data_sensitivity="", category_rationale="", facts=[])


def test_out_of_enum_fact_kind_is_rejected():
    with pytest.raises(ValidationError):
        StoryFact(kind="ransom_amount", value="x", supporting_sentence="y")


# ---- grounding ----

def test_grounded_target_and_facts_are_kept():
    t = Triage(
        type=ItemType.VENDOR_BREACH,
        target="Woolworths",
        category="", data_sensitivity="", category_rationale="",
        facts=[
            _fact(FactKind.AFFECTED_COUNT, "up to 14 million Australians affected",
                  "Woolworths disclosed a data breach affecting up to 14 million Australians."),
            _fact(FactKind.DATA_EXPOSED, "customer names and email addresses",
                  "The incident exposed customer names and email addresses."),
        ],
    )
    p = process_triage(t, BREACH_TEXT)
    assert p.type is ItemType.VENDOR_BREACH
    assert p.target_grounded is True
    assert len(p.kept) == 2
    assert all(pf.status == "kept" for pf in p.facts)


def test_ungrounded_target_is_flagged_not_dropped():
    # The analyst still sees the item (with its link); the target is just flagged.
    t = Triage(type=ItemType.VENDOR_BREACH, target="Okta identity provider",
               category="", data_sensitivity="", category_rationale="", facts=[])
    p = process_triage(t, BREACH_TEXT)
    assert p.target == "Okta identity provider"
    assert p.target_grounded is False


def test_fact_with_sentence_not_in_article_is_dropped_ungrounded():
    t = Triage(
        type=ItemType.VENDOR_BREACH, target="Woolworths", category="", data_sensitivity="", category_rationale="",
        facts=[_fact(FactKind.OTHER, "a ransom was paid",
                     "The company paid a ransom of 5 bitcoin.")],
    )
    p = process_triage(t, BREACH_TEXT)
    assert p.kept == []
    assert p.facts[0].status == "dropped" and p.facts[0].reason == "ungrounded"


def test_fact_with_invented_number_is_dropped_value_ungrounded():
    # The sentence is real, but the value's figure is not in it: non-FUD guard.
    t = Triage(
        type=ItemType.VENDOR_BREACH, target="Woolworths", category="", data_sensitivity="", category_rationale="",
        facts=[_fact(FactKind.AFFECTED_COUNT, "50 million accounts affected",
                     "Woolworths disclosed a data breach affecting up to 14 million Australians.")],
    )
    p = process_triage(t, BREACH_TEXT)
    assert p.kept == []
    assert p.facts[0].reason == "value_ungrounded"


def test_not_relevant_is_preserved():
    # Only the model may set it, and it must survive to the audit list.
    t = Triage(type=ItemType.NOT_RELEVANT, target="", category="", data_sensitivity="", category_rationale="", facts=[])
    p = process_triage(t, "An opinion piece on the state of cybersecurity.")
    assert p.type is ItemType.NOT_RELEVANT
    assert p.target_grounded is False


# ---- storage ----

def _article(conn, *, url, ch, cves=(), text=BREACH_TEXT, published_iso="2026-12-05T00:00:00"):
    aid = db.insert_article(conn, source_id="news1", url=url, title="t", published="2026-12-05",
                            published_iso=published_iso, summary="s", full_text=text,
                            content_hash=ch, feed_hash="f-" + ch)
    if cves:
        db.set_article_cves(conn, aid, list(cves))
    return aid


def test_save_and_get_triage_round_trip(conn):
    aid = _article(conn, url="https://news1/wool", ch="h1")
    t = Triage(
        type=ItemType.VENDOR_BREACH, target="Woolworths", category="", data_sensitivity="", category_rationale="",
        facts=[
            _fact(FactKind.AFFECTED_COUNT, "up to 14 million Australians affected",
                  "Woolworths disclosed a data breach affecting up to 14 million Australians."),
            _fact(FactKind.OTHER, "a ransom was paid", "The company paid a ransom of 5 bitcoin."),
        ],
    )
    db.save_triage(conn, aid, process_triage(t, BREACH_TEXT),
                   content_hash="h1", source="model")
    row = db.get_triage(conn, aid)
    assert row["status"] == "ok"
    assert row["type"] == "vendor_breach"
    assert row["target"] == "Woolworths"
    assert row["target_grounded"] == 1
    kept = json.loads(row["facts_json"])
    dropped = json.loads(row["dropped_json"])
    assert [f["kind"] for f in kept] == ["affected_count"]
    assert dropped[0]["reason"] == "ungrounded"


def test_articles_needing_triage_selects_only_untriaged_non_cve_in_window(conn):
    # a non-CVE in-window article: selected.
    a1 = _article(conn, url="https://news1/a1", ch="c1")
    # a CVE article: never selected (the CVE pipeline owns it).
    _article(conn, url="https://news1/a2", ch="c2", cves=["CVE-2026-0001"])
    # a non-CVE article outside the window, already triaged at its current hash:
    # not selected (the window applies to settled articles). A never-triaged old
    # article would be selected instead, so one left behind is not stranded; that
    # bypass is covered in test_claim_extract.
    a3 = _article(conn, url="https://news1/a3", ch="c3", published_iso="2026-11-01T00:00:00")
    db.record_triage_incomplete(conn, a3, content_hash="c3", status="ok", source="model")
    conn.commit()
    since = "2026-12-01T00:00:00"
    ids = [r["id"] for r in db.articles_needing_triage(conn, since, limit=50)]
    assert ids == [a1]


def test_review_outcome_is_not_re_selected(conn):
    # A refusal or unreadable output is terminal: do not re-bill it every run.
    aid = _article(conn, url="https://news1/rev", ch="h1")
    db.record_triage_incomplete(conn, aid, content_hash="h1", status="review",
                                source="model", review_reason="refusal")
    assert aid not in [r["id"] for r in db.articles_needing_triage(conn, "2026-12-01T00:00:00", 50)]


def test_budget_outcome_is_re_selected(conn):
    # A budget pause is retryable: the article comes back next run.
    aid = _article(conn, url="https://news1/bud", ch="h1")
    db.record_triage_incomplete(conn, aid, content_hash="h1", status="budget", source="model")
    assert aid in [r["id"] for r in db.articles_needing_triage(conn, "2026-12-01T00:00:00", 50)]


def test_articles_needing_triage_skips_current_hash_then_reappears_on_change(conn):
    aid = _article(conn, url="https://news1/chg", ch="h1")
    conn.commit()
    since = "2026-12-01T00:00:00"
    assert aid in [r["id"] for r in db.articles_needing_triage(conn, since, 50)]
    db.save_triage(conn, aid, process_triage(Triage(type=ItemType.NOT_RELEVANT, target="", category="", data_sensitivity="", category_rationale="", facts=[]), ""),
                   content_hash="h1", source="model")
    # triaged at the current hash: skipped.
    assert aid not in [r["id"] for r in db.articles_needing_triage(conn, since, 50)]
    # the article is revised (new content hash): it needs triage again.
    conn.execute("UPDATE articles SET content_hash = ? WHERE id = ?", ("h2", aid))
    conn.commit()
    assert aid in [r["id"] for r in db.articles_needing_triage(conn, since, 50)]


def test_category_rationale_required_and_generated_before_category():
    # Required (no default) so strict structured output keeps it, and ordered
    # before category so the reasoning drives the pick, not a post-hoc gloss.
    from valid.llm.client import output_format_for
    sch = output_format_for(Triage)["schema"]
    assert "category_rationale" in sch["required"]
    props = list(sch["properties"])
    assert props.index("category_rationale") < props.index("category")


def test_process_triage_strips_category_rationale():
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="Identity and access",
               data_sensitivity="", category_rationale="  an identity provider role  ", facts=[])
    assert process_triage(t, "Acme is here").category_rationale == "an identity provider role"
