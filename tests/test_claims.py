"""Phase 2a: the deterministic grounding and FUD filter, and claim storage.

No model runs here. Each fixture pairs a synthetic article with one claim the
model might return and the outcome the filter must produce. The articles are
authored, not scraped: the repository is public, so no real article text is
committed. Together the cases cover every drop reason (including an injected
fake quote, a changed version, a changed CVE digit, a stitched quote, an
ellipsis, speculation, an unlinked CVE and a fabricated source) and the keeps
that typographic and whitespace differences must not break.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from valid import db
from valid.claims import Claim, ClaimExtraction, ClaimLabel, process_claims

_FIX = Path(__file__).parent / "fixtures" / "claims"
CASES = json.loads((_FIX / "cases.json").read_text())
MULTI = json.loads((_FIX / "multi_claim.json").read_text())


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_claim_is_kept_or_dropped_as_expected(case):
    extraction = ClaimExtraction(claims=[Claim(**case["claim"])])
    processed = process_claims(extraction, case["article_text"], set(case["article_cves"]))
    assert len(processed) == 1
    pc = processed[0]
    assert pc.status == case["expect"]["status"]
    assert pc.reason == case["expect"]["reason"]


@pytest.mark.parametrize("article", MULTI, ids=[a["name"] for a in MULTI])
def test_multiparagraph_article_claims(article):
    # Several claims against a multi-paragraph, FUD-heavy article: exercises
    # whole-sentence selection (a fragment that drops a negation or hedge must
    # fail), token-level version matching, the value-contradiction guard, and
    # word-boundary attribution.
    claims = [Claim(**c) for c in article["claims"]]
    processed = process_claims(
        ClaimExtraction(claims=claims), article["article_text"], set(article["article_cves"])
    )
    got = [{"status": p.status, "reason": p.reason} for p in processed]
    assert got == article["expect"]


def test_at_least_ten_articles_including_fud():
    # The phase's acceptance bar: a fixture set of at least 10 real-style
    # articles, including FUD-heavy ones, with injected fake quotes caught.
    assert len({c["article_text"] for c in CASES}) >= 10
    assert any(c["claim"]["label"] == "speculation" for c in CASES)
    assert any(c["expect"]["reason"] == "ungrounded" for c in CASES)


def test_order_and_counts_across_a_multiclaim_article():
    article = "Tracked as CVE-2026-50001, the bug allows remote code execution."
    kept = Claim(
        field="impact", value="remote code execution",
        supporting_sentence="Tracked as CVE-2026-50001, the bug allows remote code execution.",
        label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None,
    )
    dropped = Claim(
        field="impact", value="this is catastrophic",
        supporting_sentence="This is catastrophic.", label=ClaimLabel.SPECULATION,
        attributed_to=None,
    )
    processed = process_claims(
        ClaimExtraction(claims=[kept, dropped]), article, {"CVE-2026-50001"}
    )
    assert [p.status for p in processed] == ["kept", "dropped"]  # input order preserved
    assert sum(p.status == "kept" for p in processed) == 1
    assert sum(p.status == "dropped" for p in processed) == 1


def test_empty_extraction_is_allowed():
    assert process_claims(ClaimExtraction(claims=[]), "any text", set()) == []


def test_strict_schema_marks_every_property_required():
    # Anthropic strict structured output needs every property in `required` and
    # additionalProperties false. A default on a Pydantic field quietly drops it
    # from `required`, so build the schema the SDK sends and assert neither
    # Claim nor ClaimExtraction has an optional property.
    from anthropic.lib._parse._transform import to_json_output_format

    schema = to_json_output_format(ClaimExtraction)["schema"]
    for name in ("Claim", "ClaimExtraction"):
        obj = schema["$defs"][name] if name in schema.get("$defs", {}) else schema
        assert obj["additionalProperties"] is False, name
        assert set(obj["required"]) == set(obj["properties"]), name


# ---- storage ----


def test_claims_round_trip_and_cve_join(conn):
    aid = db.insert_article(
        conn, source_id="testfeed", url="https://x/a1", title="t",
        published="raw", published_iso="2026-12-05T00:00:00+00:00",
        summary="s", full_text="Tracked as CVE-2026-60001, remote code execution.",
        content_hash="h1",
    )
    db.link_article_cves(conn, aid, ["CVE-2026-60001"])

    kept = Claim(
        field="impact", value="remote code execution",
        supporting_sentence="Tracked as CVE-2026-60001, remote code execution.",
        label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None,
    )
    processed = process_claims(
        ClaimExtraction(claims=[kept]), "Tracked as CVE-2026-60001, remote code execution.",
        {"CVE-2026-60001"},
    )
    dropped = process_claims(
        ClaimExtraction(claims=[Claim(
            field="impact", value="end of the world",
            supporting_sentence="End of the world.", label=ClaimLabel.SPECULATION,
            attributed_to=None)]),
        "whatever", set(),
    )
    db.save_claims(conn, aid, processed + dropped)
    db.record_extraction(
        conn, aid, content_hash="h1", model="claude-sonnet-5-5",
        status="ok", kept_count=1, dropped_count=1,
    )

    kept_rows = db.claims_for_cve(conn, "CVE-2026-60001")
    assert [r["value"] for r in kept_rows] == ["remote code execution"]  # dropped not returned
    assert kept_rows[0]["source_id"] == "testfeed"

    rec = db.get_extraction(conn, aid)
    assert rec["content_hash"] == "h1" and rec["kept_count"] == 1 and rec["dropped_count"] == 1


def test_save_claims_replaces_previous_set(conn):
    aid = db.insert_article(
        conn, source_id="s", url="https://x/a2", title="t", published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s", full_text="x", content_hash="h",
    )
    db.link_article_cves(conn, aid, ["CVE-2026-60002"])
    first = process_claims(
        ClaimExtraction(claims=[Claim(
            field="impact", value="foo", supporting_sentence="x",
            label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None)]),
        "x", {"CVE-2026-60002"},
    )
    db.save_claims(conn, aid, first)
    assert len(db.claims_for_cve(conn, "CVE-2026-60002")) == 1
    # Re-extraction of the same article replaces, it does not accumulate.
    db.save_claims(conn, aid, first)
    assert len(db.claims_for_cve(conn, "CVE-2026-60002")) == 1


# ---- claim_cves: attributing a condition to a specific CVE ----

from valid.claims import claim_cves  # noqa: E402


def test_claim_cves_single_cve_article_is_that_cve():
    assert claim_cves("requires an account", "It requires an account.", {"CVE-2026-0001"}) == {"CVE-2026-0001"}


def test_claim_cves_value_named_takes_precedence():
    # Value names CVE-2; sentence names CVE-1. The value wins.
    got = claim_cves("CVE-2026-0002 requires an account",
                     "CVE-2026-0001 and CVE-2026-0002 were disclosed; CVE-2026-0002 requires an account.",
                     {"CVE-2026-0001", "CVE-2026-0002"})
    assert got == {"CVE-2026-0002"}


def test_claim_cves_sentence_one_cve_when_value_has_none():
    got = claim_cves("requires an account",
                     "CVE-2026-0001 requires an account.",
                     {"CVE-2026-0001", "CVE-2026-0002"})
    assert got == {"CVE-2026-0001"}


def test_claim_cves_contrastive_sentence_two_cves_is_ambiguous_without_value():
    # "CVE-A requires an account, while CVE-B does not" must not attribute the
    # account requirement to both; with no value CVE it is ambiguous.
    got = claim_cves("requires an account",
                     "CVE-2026-0001 requires an account, while CVE-2026-0002 does not.",
                     {"CVE-2026-0001", "CVE-2026-0002"})
    assert got == set()


def test_claim_cves_multi_article_no_cve_named_is_ambiguous():
    assert claim_cves("requires an account", "It requires an account.",
                      {"CVE-2026-0001", "CVE-2026-0002"}) == set()


def test_claim_cves_ignores_unlinked_cve_in_value():
    # A CVE in the value that is not linked to the article is not an attribution
    # (grounding would already have dropped such a claim, but be defensive).
    assert claim_cves("CVE-2099-0009 requires an account", "x", {"CVE-2026-0001"}) == {"CVE-2026-0001"}


# ---- chain_cves: the members of an exploit chain ----

from valid.claims import chain_cves  # noqa: E402


def test_chain_cves_value_names_both_members():
    # The value states the chain; a third CVE named only contrastively in the
    # sentence is not a member.
    got = chain_cves(
        "CVE-2026-0001 is chained with CVE-2026-0002",
        "Unlike CVE-2026-0003, CVE-2026-0001 is chained with CVE-2026-0002.",
        {"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"})
    assert got == {"CVE-2026-0001", "CVE-2026-0002"}


def test_chain_cves_falls_back_to_sentence_when_value_has_no_cve():
    got = chain_cves(
        "chained together for remote code execution",
        "CVE-2026-0001 and CVE-2026-0002 are chained together for remote code execution.",
        {"CVE-2026-0001", "CVE-2026-0002"})
    assert got == {"CVE-2026-0001", "CVE-2026-0002"}


def test_chain_cves_single_cve_article_is_that_cve_when_partner_unnamed():
    # "Part of a chain, the other link not identified by CVE": the one linked CVE
    # is the member, so the claim still surfaces under it with no partner.
    got = chain_cves(
        "chained with an unpatched flaw",
        "It is chained with a separate, unpatched flaw to gain code execution.",
        {"CVE-2026-0001"})
    assert got == {"CVE-2026-0001"}


def test_chain_cves_ignores_unlinked_cve_in_value():
    got = chain_cves("CVE-2026-0001 chained with CVE-2099-0009",
                     "CVE-2026-0001 chained with CVE-2099-0009.", {"CVE-2026-0001"})
    assert got == {"CVE-2026-0001"}


def test_chained_with_claim_naming_another_cve_survives_the_filter():
    # value_grounded and cve_verified must not drop a chaining claim: the partner
    # CVE is in the quote and linked, so both already pass.
    sentence = "CVE-2026-0001 is chained with CVE-2026-0002 to reach code execution."
    processed = process_claims(
        ClaimExtraction(claims=[Claim(
            field="chained_with", value="CVE-2026-0001 is chained with CVE-2026-0002",
            supporting_sentence=sentence, label=ClaimLabel.FACT_UNATTRIBUTED,
            attributed_to=None)]),
        sentence, {"CVE-2026-0001", "CVE-2026-0002"})
    assert processed[0].status == "kept", processed[0].reason


def test_chained_with_unlinked_partner_is_dropped_cve_unverified():
    # A partner the code never linked to the article cannot be introduced by the
    # model: cve_verified drops it, so a fabricated chain cannot appear.
    sentence = "CVE-2026-0001 is chained with CVE-2099-0009 to reach code execution."
    processed = process_claims(
        ClaimExtraction(claims=[Claim(
            field="chained_with", value="CVE-2026-0001 is chained with CVE-2099-0009",
            supporting_sentence=sentence, label=ClaimLabel.FACT_UNATTRIBUTED,
            attributed_to=None)]),
        sentence, {"CVE-2026-0001"})
    assert processed[0].status == "dropped" and processed[0].reason == "cve_unverified"
