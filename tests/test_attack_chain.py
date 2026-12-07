"""Phase 3a: the deterministic attack-chain and prerequisites section.

Pure translation of the frozen facts, so every test is a plain function call on
a facts dict. No model, no database.
"""

from __future__ import annotations

from valid import attack_chain
from valid.report import render_item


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
