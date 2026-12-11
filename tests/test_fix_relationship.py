"""Offline tests for the fix_relationship claim field: the lineage-cue gate and
the report rendering. No model call, no database."""

from valid.claims import Claim, ClaimExtraction, ClaimField, ClaimLabel, process_claims
from valid.report import _render_fix_relationship


def _one(value, sentence, article_text, cve_ids, label=ClaimLabel.FACT_ATTRIBUTED,
         attributed_to="Microsoft"):
    processed = process_claims(
        ClaimExtraction(claims=[Claim(
            field=ClaimField.FIX_RELATIONSHIP, value=value, supporting_sentence=sentence,
            label=label, attributed_to=attributed_to)]),
        article_text, {c.upper() for c in cve_ids})
    return processed[0]


def test_fix_relationship_kept_with_lineage_cue():
    text = ("Microsoft says CVE-2026-142748 was an incomplete fix that "
            "CVE-2026-105519 now completes.")
    pc = _one("CVE-2026-142748 was an incomplete fix completed by CVE-2026-105519",
              text, text, ["CVE-2026-142748", "CVE-2026-105519"])
    assert pc.status == "kept", pc.reason


def test_fix_relationship_dropped_on_mere_co_mention():
    # Same CVEs, both linked, quote grounded, but the sentence states no lineage:
    # the gate sends it to the audit list instead of surfacing a false link.
    text = "Microsoft patched CVE-2026-142748 and CVE-2026-105519 in the same cumulative update."
    pc = _one("CVE-2026-142748 and CVE-2026-105519 are related",
              text, text, ["CVE-2026-142748", "CVE-2026-105519"])
    assert pc.status == "dropped" and pc.reason == "no_lineage_cue"


def test_fix_relationship_gate_rejects_incidental_roundup_phrasing():
    # Real roundup phrasings that a loose cue list would wrongly pass. Each names
    # two linked CVEs and is grounded, but states no fix lineage.
    cves = ["CVE-2026-142748", "CVE-2026-105519"]
    for text in (
        "Microsoft released an out-of-band update for two related vulnerabilities, "
        "CVE-2026-142748 and CVE-2026-105519.",
        "CVE-2026-142748 is an authentication bypass; CVE-2026-105519 was also fixed.",
        "The advisory lists a variant command injection in CVE-2026-142748 and "
        "CVE-2026-105519.",
    ):
        pc = _one("CVE-2026-142748 and CVE-2026-105519", text, text, cves,
                  label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None)
        assert pc.status == "dropped" and pc.reason == "no_lineage_cue", (text, pc.reason)


def test_fix_relationship_dropped_when_related_cve_not_linked():
    # The related CVE must be one the code already linked to the article; an
    # unlinked one is rejected by the inherited cve_verified guard.
    text = "CVE-2026-142748 was an incomplete fix that CVE-2026-105519 completes."
    pc = _one("CVE-2026-142748 incomplete fix completed by CVE-2026-105519",
              text, text, ["CVE-2026-142748"],
              label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None)
    assert pc.status == "dropped" and pc.reason == "cve_unverified"


def test_fix_relationship_dropped_when_quote_not_in_article():
    text = "An unrelated sentence about something else entirely."
    pc = _one("CVE-2026-142748 was an incomplete fix completed by CVE-2026-105519",
              "CVE-2026-142748 was an incomplete fix completed by CVE-2026-105519",
              text, ["CVE-2026-142748", "CVE-2026-105519"])
    assert pc.status == "dropped" and pc.reason == "ungrounded"


def test_render_fix_relationship_shows_section_and_related():
    rels = [{
        "field": "fix_relationship",
        "value": "CVE-2026-142748 was an incomplete fix completed by CVE-2026-105519",
        "supporting_sentence": "CVE-2026-142748 was an incomplete fix that CVE-2026-105519 completes.",
        "label": "fact_attributed", "attributed_to": "Microsoft",
        "related_cves": ["CVE-2026-105519"], "relation_single_cve": False,
        "source": "thehackernews", "kind": "feed", "url": None,
    }]
    out = "\n".join(_render_fix_relationship(rels))
    assert "Related vulnerabilities (fix lineage)" in out
    assert "CVE-2026-105519" in out
    assert "not used together in one attack" in out
    assert _render_fix_relationship([]) == []
