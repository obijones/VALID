"""Phase 2c: Admiralty Code ratings, derived in code.

Reliability is the source's configured letter (live), credibility is 1 to 3 from
signals VALID can verify and only where unambiguous (the claim's article is about
a single in-window CVE). The 4 and 5 rungs are intentionally never assigned.
"""

from __future__ import annotations

import pytest

from valid import admiralty, db
from valid.claims import Claim, ClaimExtraction, ClaimLabel, process_claims
from valid.report import render_item, with_claims


# ---- pure rating functions ----

def test_source_letter_feed_primary_and_unrated():
    rel = {"news1": "C"}
    assert admiralty.source_letter("news1", "feed", rel, "B") == "C"
    assert admiralty.source_letter("primary", "primary", rel, "B") == "B"
    assert admiralty.source_letter("unknown", "feed", rel, "B") is None


def test_rating_code_unrated_source_reads_as_F():
    assert admiralty.rating_code(None, 3) == "F3"
    assert admiralty.rating_code("B", 1) == "B1"


def _ctx(**kw):
    base = dict(unambiguous=True, in_kev=False, has_patch=False, corroborated=False)
    base.update(kw)
    return base


@pytest.mark.parametrize("field,value,label,ctx,expected", [
    # confirmed exploitation needs KEV, a single-CVE article, and no attribution
    ("exploitation_status", "actively exploited in the wild", "fact_unattributed", _ctx(in_kev=True), 1),
    # an attributed exploitation claim on a KEV CVE is probably true, not confirmed
    ("exploitation_status", "exploited by a named group", "fact_attributed", _ctx(in_kev=True), 2),
    # a negated exploitation claim is not a confirmation
    ("exploitation_status", "no active exploitation observed", "fact_unattributed", _ctx(in_kev=True), 3),
    # multi-CVE article: CVE-specific confirmation does not apply
    ("exploitation_status", "actively exploited", "fact_unattributed", _ctx(in_kev=True, unambiguous=False), 3),
    # no KEV: possibly true
    ("exploitation_status", "actively exploited", "fact_unattributed", _ctx(in_kev=False), 3),
    # Microsoft confirming exploitation is treated exactly like a KEV listing:
    ("exploitation_status", "actively exploited in the wild", "fact_unattributed", _ctx(msrc_exploited=True), 1),
    ("exploitation_status", "exploited by a named group", "fact_attributed", _ctx(msrc_exploited=True), 2),
    ("exploitation_status", "no active exploitation observed", "fact_unattributed", _ctx(msrc_exploited=True), 3),
    ("exploitation_status", "actively exploited", "fact_unattributed", _ctx(msrc_exploited=True, unambiguous=False), 3),
    ("exploitation_status", "actively exploited", "stated_uncertainty", _ctx(msrc_exploited=True), 3),
    # patch confirmed by an NVD Patch reference (or primary)
    ("patch_status", "a patch is available", "fact_unattributed", _ctx(has_patch=True), 2),
    ("patch_status", "a patch is available", "fact_unattributed", _ctx(has_patch=False), 3),
    # independent corroboration raises any field to probably true
    ("impact", "remote code execution", "fact_unattributed", _ctx(corroborated=True), 2),
    ("impact", "remote code execution", "fact_unattributed", _ctx(), 3),
    # stated uncertainty is capped at 3 even with KEV
    ("exploitation_status", "actively exploited", "stated_uncertainty", _ctx(in_kev=True), 3),
])
def test_credibility(field, value, label, ctx, expected):
    assert admiralty.credibility(field, value, label, **ctx) == expected


# ---- integration through with_claims / render_item ----

def _assessment(cve):
    return {"cve_id": cve, "facts": {"title": "t", "articles": []}, "tier": "Prioritize",
            "tier_meaning": "x", "total": 40, "max_total": 60,
            "scored_at": "2026-12-05T00:00:00", "flags": [],
            "dimensions": [{"dimension": "Criticality", "score": 5, "rule": "r",
                            "evidence": [], "confidence": "high"}]}


def _save_claim(conn, aid, cve, field, value, sentence, label=ClaimLabel.FACT_UNATTRIBUTED):
    processed = process_claims(
        ClaimExtraction(claims=[Claim(field=field, value=value, supporting_sentence=sentence,
                                      label=label, attributed_to=None)]),
        sentence, {cve},
    )
    db.save_claims(conn, aid, processed)


def _feed_article(conn, cve, *, source="news1", url="https://news1/x", full_text="x", ch="h"):
    aid = db.insert_article(conn, source_id=source, url=url, title="t", published="2026-12-05",
                            published_iso="2026-12-05T00:00:00", summary="s",
                            full_text=full_text, content_hash=ch, feed_hash="f")
    db.set_article_cves(conn, aid, [cve])
    return aid


def test_source_reporting_uses_live_reliability_letter(conn):
    # Scored with the source unrated; a letter set in config later must show live.
    cve = "CVE-2026-90001"
    _feed_article(conn, cve)
    conn.commit()
    a = _assessment(cve)
    with_claims(conn, [a], reliability={"news1": "B"}, names={"news1": "News One"})
    md = render_item(a)
    assert "| News One | B |" in md    # the live letter, not 'unrated'


def _score(conn, cve):
    db.upsert_item(conn, cve, "news1")
    db.bump_item_activity(conn, cve)
    conn.execute("INSERT INTO assessments (cve_id, scored_at, total, tier, data_json)"
                 " VALUES (?,?,?,?,?)", (cve, db.utcnow(), 40, "Prioritize", "{}"))


def test_kept_claim_rated_confirmed_on_single_cve_kev_article(conn):
    cve = "CVE-2026-90002"
    aid = _feed_article(conn, cve, url="https://news1/e", ch="h2")
    _score(conn, cve)
    db.upsert_kev(conn, {"cveID": cve})
    _save_claim(conn, aid, cve, "exploitation_status", "actively exploited in the wild",
                "It is actively exploited in the wild.")
    conn.commit()
    a = _assessment(cve)
    with_claims(conn, [a], reliability={"news1": "C"})
    kept = a["claims"]["kept"]
    assert kept and kept[0]["rating"] == "C1"
    assert "`C1`" in render_item(a)


def test_kept_claim_confirmed_on_single_cve_msrc_exploited_article(conn):
    # Microsoft marks the CVE exploited (not KEV-listed): an unattributed
    # exploitation claim on a single-CVE article is confirmed (1), like KEV.
    cve = "CVE-2026-90012"
    aid = _feed_article(conn, cve, url="https://news1/m", ch="hm")
    _score(conn, cve)
    db.upsert_msrc(conn, {
        "cve_id": cve, "exploited": True, "publicly_disclosed": False,
        "exploitation_status": "Exploitation Detected", "out_of_band": False,
        "update_guide_url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"})
    assert db.get_kev(conn, cve) is None    # confirmation comes from Microsoft, not KEV
    _save_claim(conn, aid, cve, "exploitation_status", "actively exploited in the wild",
                "It is actively exploited in the wild.")
    conn.commit()
    a = _assessment(cve)
    with_claims(conn, [a], reliability={"news1": "C"})
    kept = a["claims"]["kept"]
    assert kept and kept[0]["rating"] == "C1"


def test_claim_on_multi_cve_article_is_not_confirmed(conn):
    # Same KEV exploitation claim, but the article also names a second in-window
    # scored CVE, so confirmation against this CVE must not apply.
    x, y = "CVE-2026-90003", "CVE-2026-90004"
    for c in (x, y):
        db.upsert_item(conn, c, "news1")
        db.bump_item_activity(conn, c)
        conn.execute("INSERT INTO assessments (cve_id, scored_at, total, tier, data_json)"
                     " VALUES (?,?,?,?,?)", (c, db.utcnow(), 40, "Prioritize", "{}"))
    aid = db.insert_article(conn, source_id="news1", url="https://news1/multi", title="t",
                            published=None, published_iso=None, summary="s", full_text="x",
                            content_hash="h3", feed_hash="f3")
    db.set_article_cves(conn, aid, [x, y])
    db.upsert_kev(conn, {"cveID": x})
    _save_claim(conn, aid, x, "exploitation_status", "actively exploited",
                "It is actively exploited.")
    conn.commit()
    a = _assessment(x)
    with_claims(conn, [a], reliability={"news1": "C"})
    kept = a["claims"]["kept"]
    assert kept and kept[0]["rating"] == "C3"   # possibly true, not confirmed


def test_confirmation_needs_a_truly_single_cve_article(conn):
    # The second CVE is neither scored nor in window; it must still make the
    # article multi-CVE, so the KEV exploitation claim is not confirmed.
    x, y = "CVE-2026-90010", "CVE-2026-90011"
    _score(conn, x)                                   # only x is scored / in window
    aid = db.insert_article(conn, source_id="news1", url="https://news1/round", title="t",
                            published=None, published_iso=None, summary="s", full_text="x",
                            content_hash="hr", feed_hash="fr")
    db.set_article_cves(conn, aid, [x, y])
    db.upsert_kev(conn, {"cveID": x})
    _save_claim(conn, aid, x, "exploitation_status", "actively exploited",
                "It is actively exploited.")
    conn.commit()
    a = _assessment(x)
    with_claims(conn, [a], reliability={"news1": "C"})
    assert a["claims"]["kept"][0]["rating"] == "C3"   # window must not rescue it


def test_primary_claim_is_not_raised_by_its_own_existence(conn):
    # A primary source must not self-corroborate: its patch claim, with no NVD
    # Patch reference, stays possibly true. Letter still comes from the blanket.
    cve = "CVE-2026-90005"
    _feed_article(conn, cve)
    _score(conn, cve)
    pid = db.add_primary_source(conn, "https://vendor.test/adv", [cve], title="Advisory",
                                full_text="A patch is available. Attributed to group X.",
                                content_hash="p")
    text = "A patch is available. Attributed to group X."
    processed = process_claims(ClaimExtraction(claims=[
        Claim(field="patch_status", value="a patch is available",
              supporting_sentence="A patch is available.",
              label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None),
        Claim(field="threat_actor", value="attributed to group X",
              supporting_sentence="Attributed to group X.",
              label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None),
    ]), text, {cve})
    db.save_claims(conn, pid, processed)
    conn.commit()
    a = _assessment(cve)
    with_claims(conn, [a], reliability={"news1": "C"}, primary_letter="B")
    by_field = {c["field"]: c["rating"] for c in a["claims"]["kept"]}
    assert by_field["patch_status"] == "B3"      # no NVD patch ref, no self-corroboration
    assert by_field["threat_actor"] == "B3"      # primary existence does not upgrade it
