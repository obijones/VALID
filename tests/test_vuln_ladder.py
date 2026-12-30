"""CARVER v2 Vulnerability ladder (Carver_Matrix_v2) and the Effect no-impact guard.

The ladder, checked in order: a public exploit with no user interaction is 5;
confirmed exploitation (CISA KEV or Microsoft) is 4; email delivery or a
non-default feature precondition is 2 (box 2 beats the user-interaction check);
user interaction required is 3; everything else is a best-effort 3. Nothing is
ever auto-assigned 1 ("Not vulnerable" is an analyst override only).
"""
from __future__ import annotations

from valid.carver import Inputs, score_effect, score_vulnerability
from valid.criticality import Classification
from valid.cvss import parse_vector
from valid.enrich.nvd import NvdInfo


def _cls():
    return Classification(category="web server", criticality=6, recognizability=6,
                          method="keyword", product_text="iis", matched_keywords=["iis"],
                          weight=2)


def _nvd(desc, cvss=None):
    return NvdInfo(cve_id="CVE-9999-0", description=desc, published=None,
                   status="Analyzed", cvss=cvss, references=[])


def _inp(desc, vector=None, kev=None, msrc=None, refs=None):
    cvss = parse_vector(vector, 7.0, "nvd", origin="nvd") if vector else None
    nvd = _nvd(desc, cvss)
    if refs:
        nvd = NvdInfo(cve_id="CVE-9999-0", description=desc, published=None,
                      status="Analyzed", cvss=cvss,
                      references=[{"url": u, "tags": ["Exploit"]} for u in refs])
    return Inputs(cve_id="CVE-9999-0", kev=kev, nvd=nvd, epss=None,
                  classification=_cls(), msrc=msrc)


def _v(cfg, **kw):
    return score_vulnerability(_inp(**kw), cfg.rubric).score


# ---- the ladder, top to bottom ----

def test_public_exploit_no_user_action_is_5(cfg):
    assert _v(cfg, desc="rce", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              refs=["http://exploit.example/poc"]) == 5


def test_confirmed_exploited_is_4(cfg):
    assert _v(cfg, desc="x", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
              kev={"date_added": "2026-01-01"}) == 4


def test_email_delivery_is_2(cfg):
    assert _v(cfg, desc="A user is compromised via a crafted email attachment.",
              vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N") == 2


def test_email_with_user_interaction_stays_2_not_3(cfg):
    # Box 2 is checked before the user-interaction branch: phishing's user action
    # does not lift it to 3.
    d = score_vulnerability(
        _inp(desc="The victim receives a phishing email that steals the session.",
             vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"), cfg.rubric)
    assert d.score == 2


def test_email_but_exploited_is_4(cfg):
    # Confirmed exploitation outranks the box-2 precondition.
    assert _v(cfg, desc="Delivered via email attachment.",
              vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
              kev={"date_added": "2026-01-01"}) == 4


def test_feature_precondition_is_2(cfg):
    assert _v(cfg, desc="The debug interface must be enabled for the flaw to be reachable.",
              vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 2


def test_enabled_by_default_does_not_match_box2(cfg):
    # "enabled by default" is the opposite of a non-default precondition, so it must
    # not be read as box 2; with UI:N and nothing else this is the best-effort 3.
    assert _v(cfg, desc="The vulnerable parser is enabled by default in all builds.",
              vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 3


def test_user_interaction_required_is_3(cfg):
    assert _v(cfg, desc="A user must open a malicious document.",
              vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N") == 3


def test_ui_none_with_nothing_is_best_effort_3(cfg):
    d = score_vulnerability(
        _inp(desc="A network service mishandles input.",
             vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), cfg.rubric)
    assert d.score == 3 and "best-effort" in d.rule.lower()


def test_no_cvss_is_best_effort_3(cfg):
    assert _v(cfg, desc="Details pending.") == 3


def test_scorer_never_auto_assigns_1(cfg):
    for desc, vec in [("plain", None),
                      ("plain", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                      ("user must click", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:N")]:
        assert _v(cfg, desc=desc, vector=vec) >= 2


# ---- Effect no-impact guard ----

def test_effect_all_none_is_no_impact(cfg):
    d = score_effect(_inp(desc="no impact",
                          vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), cfg.rubric)
    assert d.score == cfg.rubric["effect"]["no_impact"]


def test_effect_missing_impact_uses_default_not_1(cfg):
    # A CVSS object whose impact metrics did not parse (all None) must fall back to
    # the neutral default, not be read as "no impact" (a 1).
    cvss = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "nvd", origin="nvd")
    cvss.confidentiality = cvss.integrity = cvss.availability = None
    inp = Inputs(cve_id="CVE-9999-0", kev=None, nvd=_nvd("x", cvss), epss=None,
                 classification=_cls())
    d = score_effect(inp, cfg.rubric)
    assert d.score == cfg.rubric["effect"]["no_cvss_default"]
