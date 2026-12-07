"""Phase 3a: the deterministic attack-chain and prerequisites section.

Pure translation of the frozen facts, so every test is a plain function call on
a facts dict. No model, no database.
"""

from __future__ import annotations

from valid import attack_chain, db
from valid.claims import Claim, ClaimExtraction, ClaimLabel, process_claims
from valid.report import render_item, with_claims


def _cvss(**kw):
    base = dict(
        version="3.1", vector="x", base_score=8.8, attack_vector="NETWORK",
        attack_complexity="LOW", privileges_required="NONE", user_interaction="NONE",
        confidentiality="HIGH", integrity="HIGH", availability="HIGH", scope_changed=False,
    )
    base.update(kw)
    return base


def _facts(**kw):
    base = dict(title="t", vendor="Acme", product="Widget", cvss=_cvss())
    base.update(kw)
    return base


def _md(facts):
    return "\n".join(attack_chain.render(facts))


def test_target_from_vendor_and_product():
    assert "**Target:** Acme Widget" in _md(_facts())


def test_target_falls_back_to_searchable_then_unknown():
    assert "microsoft (from NVD affected-product data)" in _md(
        _facts(vendor=None, product=None, searchable="microsoft"))
    assert "not identified in the NVD data" in _md(
        _facts(vendor=None, product=None, searchable=None))


def test_network_no_priv_no_interaction_renders_each_precondition():
    md = _md(_facts())
    assert "Exploitable remotely if the vulnerable interface is reachable" in md
    assert "That reachability is itself a prerequisite." in md
    assert "No prior privileges on the target are required." in md
    assert "No user interaction is required." in md
    assert "No special conditions" in md


def test_severity_reducing_conditions_are_shown_as_prerequisites():
    # local reach, high privileges, required interaction, high complexity: each a
    # precondition that makes exploitation harder, and each must appear plainly.
    md = _md(_facts(cvss=_cvss(
        attack_vector="LOCAL", privileges_required="HIGH",
        user_interaction="REQUIRED", attack_complexity="HIGH")))
    assert "Requires local access to the host" in md
    assert "Administrative or otherwise high-privileged access" in md
    assert "A legitimate user must be induced to act" in md
    assert "Conditions outside the attacker's control must hold" in md


def test_impact_and_scope_rendered():
    md = _md(_facts(cvss=_cvss(scope_changed=True, availability="NONE")))
    assert "Confidentiality: full disclosure of data is possible." in md
    assert "Availability: no impact." in md
    assert "Scope: exploitation can affect resources beyond the vulnerable component." in md


def test_no_cvss_says_so_and_does_not_invent_a_chain():
    md = _md(_facts(cvss=None))
    assert "has not published a CVSS vector" in md
    assert "Prerequisites for a threat actor" not in md
    assert "If exploited" not in md
    # the rest of the section still renders
    assert "Exploitation status" in md


def test_kev_listed_with_ransomware_note():
    md = _md(_facts(kev={"date_added": "2021-11-03", "known_ransomware_use": "Known"}))
    assert "CISA KEV: listed as exploited in the wild (added 2021-11-03)." in md
    assert "Associated with known ransomware campaigns." in md


def test_kev_not_listed_and_no_ransomware_note_when_unknown():
    md = _md(_facts(kev={"date_added": "2026-01-01", "known_ransomware_use": "Unknown"}))
    assert "CISA KEV: listed as exploited in the wild (added 2026-01-01)." in md
    assert "ransomware" not in md.lower()
    assert "CISA KEV: not listed." in _md(_facts())


def test_public_exploit_line():
    md = _md(_facts(exploit_refs=["http://example.test/poc"]))
    assert "Public exploit code is referenced by the NVD." in md


def test_epss_is_not_repeated_here():
    # EPSS lives in Verified facts directly above; this section must not restate
    # it (the percentile is not a 30-day probability and must not be mislabelled).
    md = _md(_facts(epss={"percentile": 0.973, "score": 0.5, "date": "2026-12-04"}))
    assert "EPSS" not in md
    assert "percentile" not in md


def test_cvss_v4_attack_requirements_present_is_shown():
    v4 = _cvss(version="4.0",
               vector="CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:A/VC:H/VI:N/VA:N",
               attack_vector="LOCAL", user_interaction="REQUIRED")
    md = _md(_facts(cvss=v4))
    assert "specific deployment or configuration condition must be present" in md
    assert "CVSS v4 attack requirements" in md


def test_cvss_v4_without_attack_requirements_has_no_line():
    v4 = _cvss(version="4.0", vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H")
    md = _md(_facts(cvss=v4))
    assert "attack requirements" not in md
    # and a v3 vector never gets an AT line either
    assert "attack requirements" not in _md(_facts())


def test_remediation_patch_pending_and_absent():
    assert "A patch or vendor advisory is referenced by the NVD." in _md(
        _facts(patch_refs=["http://vendor.test/advisory"]))
    assert "NVD analysis is pending" in _md(_facts(nvd_status="Awaiting Analysis"))
    assert "NVD analysis is pending" in _md(_facts(nvd_status="Received"))
    assert "No patch reference is recorded in the NVD data." in _md(_facts(nvd_status="Analyzed"))


def test_vulnrichment_origin_is_disclosed():
    md = _md(_facts(cvss=_cvss(origin="vulnrichment")))
    assert "CISA Vulnrichment CVSS vector" in md


def test_reported_lines_placed_inside_section_after_preconditions():
    rl = ["**Reported conditions**", "", "- **prerequisite**: an account is required", ""]
    out = attack_chain.render(_facts(), reported_lines=rl)
    md = "\n".join(out)
    i_prereq = md.index("Prerequisites for a threat actor")
    i_reported = md.index("**Reported conditions**")
    i_status = md.index("**Exploitation status**")
    assert i_prereq < i_reported < i_status


def test_reported_lines_show_even_without_a_cvss_vector():
    rl = ["**Reported conditions**", "", "- **initial access**: exposed interface", ""]
    md = "\n".join(attack_chain.render(_facts(cvss=None), reported_lines=rl))
    assert "has not published a CVSS vector" in md
    assert "**Reported conditions**" in md
    assert "exposed interface" in md


# ---- integration: strict per-CVE attribution through with_claims ----

def _assessment(cve, facts):
    return {"cve_id": cve, "facts": facts, "tier": "Prioritize", "tier_meaning": "x",
            "total": 40, "max_total": 60, "scored_at": "2026-12-05T00:00:00",
            "flags": [], "dimensions": []}


def _article(conn, cves, *, url, ch, text):
    aid = db.insert_article(conn, source_id="news1", url=url, title="t", published="2026-12-05",
                            published_iso="2026-12-05T00:00:00", summary="s", full_text=text,
                            content_hash=ch, feed_hash="f-" + ch)
    db.set_article_cves(conn, aid, cves)
    return aid


def _prereq_claim(conn, aid, cves, value, sentence, *, field="prerequisite",
                  label=ClaimLabel.FACT_UNATTRIBUTED, attributed_to=None):
    processed = process_claims(
        ClaimExtraction(claims=[Claim(field=field, value=value, supporting_sentence=sentence,
                                      label=label, attributed_to=attributed_to)]),
        sentence, set(cves))
    db.save_claims(conn, aid, processed)


def test_prerequisite_on_single_cve_article_is_reported(conn):
    cve = "CVE-2026-70001"
    aid = _article(conn, [cve], url="https://news1/a", ch="h1",
                   text="An authenticated account is required.")
    _prereq_claim(conn, aid, [cve], "an authenticated account is required",
                  "An authenticated account is required.")
    conn.commit()
    a = _assessment(cve, _facts(articles=[]))
    with_claims(conn, [a])
    rc = a["reported_conditions"]
    assert len(rc) == 1 and rc[0]["field"] == "prerequisite"
    assert "Reported conditions" in render_item(a)


def test_initial_access_on_single_cve_article_is_reported(conn):
    cve = "CVE-2026-71001"
    aid = _article(conn, [cve], url="https://news1/ia", ch="hia",
                   text="The one requirement is network access to the controller.")
    _prereq_claim(conn, aid, [cve], "network access to the controller is required",
                  "The one requirement is network access to the controller.",
                  field="initial_access")
    conn.commit()
    a = _assessment(cve, _facts(articles=[]))
    with_claims(conn, [a])
    rc = a["reported_conditions"]
    assert len(rc) == 1 and rc[0]["field"] == "initial_access"
    md = render_item(a)
    assert "**initial access**" in md


def test_stated_uncertainty_prerequisite_keeps_its_unconfirmed_note(conn):
    # A hedged prerequisite must not read as a plain fact on this prominent
    # surface: its label note has to render in Reported conditions too.
    cve = "CVE-2026-71002"
    sentence = "It is unclear whether authentication is required."
    aid = _article(conn, [cve], url="https://news1/unc", ch="hunc", text=sentence)
    _prereq_claim(conn, aid, [cve], "authentication may be required", sentence,
                  label=ClaimLabel.STATED_UNCERTAINTY)
    conn.commit()
    a = _assessment(cve, _facts(articles=[]))
    with_claims(conn, [a])
    assert a["reported_conditions"], "the hedged prerequisite should still be reported"
    md = render_item(a)
    i = md.index("**Reported conditions**")
    j = md.index("**Exploitation status**")
    block = md[i:j]
    assert "unconfirmed" in block.lower()   # the stated-uncertainty note is present


def test_prerequisite_on_multi_cve_article_unnamed_is_not_reported(conn):
    x, y = "CVE-2026-70002", "CVE-2026-70003"
    aid = _article(conn, [x, y], url="https://news1/multi", ch="h2",
                   text="An authenticated account is required.")
    _prereq_claim(conn, aid, [x, y], "an authenticated account is required",
                  "An authenticated account is required.")
    conn.commit()
    a = _assessment(x, _facts(articles=[]))
    with_claims(conn, [a])
    assert a["reported_conditions"] == []          # ambiguous: not attributed here
    assert "Reported conditions" not in render_item(a)


def test_prerequisite_named_cve_on_multi_article_attributes_to_that_cve_only(conn):
    x, y = "CVE-2026-70004", "CVE-2026-70005"
    sentence = "CVE-2026-70004 requires an authenticated account, while CVE-2026-70005 does not."
    aid = _article(conn, [x, y], url="https://news1/named", ch="h3", text=sentence)
    _prereq_claim(conn, aid, [x, y], "CVE-2026-70004 requires an authenticated account", sentence)
    conn.commit()
    ax = _assessment(x, _facts(articles=[]))
    ay = _assessment(y, _facts(articles=[]))
    with_claims(conn, [ax, ay])
    assert len(ax["reported_conditions"]) == 1      # attributed to the named CVE
    assert ay["reported_conditions"] == []          # not to its sibling


def test_chained_with_surfaces_under_both_members_with_partners(conn):
    x, y = "CVE-2026-80001", "CVE-2026-80002"
    sentence = "CVE-2026-80001 is chained with CVE-2026-80002 to reach code execution."
    aid = _article(conn, [x, y], url="https://news1/chain", ch="hc", text=sentence)
    _prereq_claim(conn, aid, [x, y], "CVE-2026-80001 is chained with CVE-2026-80002",
                  sentence, field="chained_with")
    conn.commit()
    ax, ay = _assessment(x, _facts(articles=[])), _assessment(y, _facts(articles=[]))
    with_claims(conn, [ax, ay])
    assert [c["chain_partners"] for c in ax["chain"]] == [[y]]
    assert [c["chain_partners"] for c in ay["chain"]] == [[x]]
    md = render_item(ax)
    assert "Part of an exploit chain" in md
    assert f"Chained with (as reported): {y}" in md
    assert "—" not in md and "–" not in md   # output standards: no em or en dashes


def test_chained_with_excludes_a_contrastive_third_cve(conn):
    # "Unlike C, A is chained with B": C is on the article but not in the chain,
    # so it must inherit nothing, in the chain subsection or the Claims list.
    x, y, z = "CVE-2026-80004", "CVE-2026-80005", "CVE-2026-80006"
    sentence = ("Unlike CVE-2026-80006, CVE-2026-80004 is chained with "
                "CVE-2026-80005 in the attack.")
    aid = _article(conn, [x, y, z], url="https://news1/chain3", ch="hc3", text=sentence)
    _prereq_claim(conn, aid, [x, y, z], "CVE-2026-80004 is chained with CVE-2026-80005",
                  sentence, field="chained_with")
    conn.commit()
    az = _assessment(z, _facts(articles=[]))
    with_claims(conn, [az])
    assert az["chain"] == []
    assert all(c["field"] != "chained_with" for c in az["claims"]["kept"])
    assert "Part of an exploit chain" not in render_item(az)


def test_chained_with_single_cve_unnamed_partner(conn):
    cve = "CVE-2026-80007"
    sentence = "It is chained with a separate, unpatched flaw to gain code execution."
    aid = _article(conn, [cve], url="https://news1/chain1", ch="hc1", text=sentence)
    _prereq_claim(conn, aid, [cve], "chained with an unpatched flaw", sentence,
                  field="chained_with")
    conn.commit()
    a = _assessment(cve, _facts(articles=[]))
    with_claims(conn, [a])
    assert a["chain"] and a["chain"][0]["chain_partners"] == []
    md = render_item(a)
    assert "Part of an exploit chain" in md
    assert "not identified by CVE in the reporting" in md


def test_chained_with_partner_only_quote_on_multi_cve_article(conn):
    # The quote names only the partner (B), not the reported CVE. On a multi-CVE
    # article, B shows the chain with a neutral "not resolved" line (not a false
    # "no CVE partner"), and the reported CVE A, absent from the chain, gets
    # nothing: the prompt asks the model to quote A's name so A is a member, but
    # when it does not, A is honestly left out rather than guessed.
    a_cve, b_cve = "CVE-2026-80009", "CVE-2026-80010"
    sentence = "The flaw can be chained with CVE-2026-80010 for remote code execution."
    aid = _article(conn, [a_cve, b_cve], url="https://news1/chainp", ch="hcp", text=sentence)
    _prereq_claim(conn, aid, [a_cve, b_cve], "chained with CVE-2026-80010", sentence,
                  field="chained_with")
    conn.commit()
    ax, ay = _assessment(a_cve, _facts(articles=[])), _assessment(b_cve, _facts(articles=[]))
    with_claims(conn, [ax, ay])
    assert ax["chain"] == []
    assert "Part of an exploit chain" not in render_item(ax)
    assert ay["chain"] and ay["chain"][0]["chain_partners"] == []
    assert "not resolved from the quote" in render_item(ay)


def test_chained_with_stated_uncertainty_keeps_its_note(conn):
    cve = "CVE-2026-80008"
    sentence = "It is unclear whether this flaw is chained with the authentication bypass."
    aid = _article(conn, [cve], url="https://news1/chainu", ch="hcu", text=sentence)
    _prereq_claim(conn, aid, [cve], "this flaw may be chained with the authentication bypass",
                  sentence, field="chained_with", label=ClaimLabel.STATED_UNCERTAINTY)
    conn.commit()
    a = _assessment(cve, _facts(articles=[]))
    with_claims(conn, [a])
    assert a["chain"]
    md = render_item(a)
    i = md.index("Part of an exploit chain")
    j = md.index("**Exploitation status**")
    assert "unconfirmed" in md[i:j].lower()


def test_render_item_places_section_after_facts_before_sources_no_eei():
    a = {
        "cve_id": "CVE-2026-0001", "facts": _facts(articles=[]), "tier": "Prioritize",
        "tier_meaning": "x", "total": 40, "max_total": 60,
        "scored_at": "2026-12-05T00:00:00", "flags": [],
        "dimensions": [{"dimension": "Criticality", "score": 5, "rule": "r",
                        "evidence": [], "confidence": "high"}],
    }
    md = render_item(a)
    i_facts = md.index("## Verified facts")
    i_chain = md.index("## Attack chain and prerequisites")
    i_src = md.index("## Source reporting")
    assert i_facts < i_chain < i_src
    assert "Essential elements of information" not in md
