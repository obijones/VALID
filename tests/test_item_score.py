"""Non-CVE role scoring: the item_rubrics.yaml loader and the pure scorer.

Offline. Pins the owner's decisions (2026-12-08): vendor_breach takes the higher
of role and data sensitivity, malware and social engineering use their own
tables, and an unresolved category is flagged, never dropped.
"""

from __future__ import annotations

import pytest

from valid.config import ConfigError, load_config, load_item_rubrics, validate_item_rubrics
from valid.item_score import score_item

CFG = load_config("config")
C = CFG.criticality
R = load_item_rubrics("config", C)


# ---- the shipped config loads and is well-formed ----


def test_shipped_item_rubrics_load_and_validate():
    assert R["assumption_label"].strip()
    assert R["unclassified"]["review"] is True
    # The two Sheet high anchors share one social-engineering row scored 9.
    fns = {f["name"]: f["score"] for f in R["social_engineering"]["functions"]}
    assert fns["High-privilege business functions"] == 9
    assert fns["Generic credential phishing"] == 3


# ---- loader validation ----


def _ok():
    return {
        "assumption_label": "x",
        "unclassified": {"score": 5, "review": True},
        "vendor_breach": {"role_extra": [{"name": "Marketing and engagement platform", "score": 3}],
                          "data_sensitivity": [{"name": "d", "score": 9}]},
        "malware_campaign": {"targets": [{"name": "t", "score": 10}]},
        "social_engineering": {"functions": [{"name": "f", "score": 9}]},
    }


def test_validate_accepts_a_good_file():
    validate_item_rubrics(_ok(), {"Identity and access"})


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(assumption_label="  "),
    lambda d: d.update(unclassified={"score": 0, "review": True}),
    lambda d: d.update(unclassified={"score": 5, "review": "yes"}),
    lambda d: d["malware_campaign"]["targets"].append({"name": "bad", "score": 11}),
    lambda d: d["malware_campaign"]["targets"].append({"name": "noscore"}),
    lambda d: d["social_engineering"]["functions"].append({"name": "f", "score": 4}),  # duplicate name
    lambda d: d["malware_campaign"].pop("targets"),                 # a key typo would drop the whole table
    lambda d: d["social_engineering"].update(functions=[]),         # present but empty
    lambda d: d["vendor_breach"]["data_sensitivity"].append({"name": "boolscore", "score": True}),  # bool is not a score
])
def test_validate_rejects_bad_files(mutate):
    d = _ok()
    mutate(d)
    with pytest.raises(ConfigError):
        validate_item_rubrics(d, {"Identity and access"})


def test_role_extra_may_not_collide_with_a_criticality_category():
    d = _ok()
    d["vendor_breach"]["role_extra"][0]["name"] = "Identity and access"
    with pytest.raises(ConfigError):
        validate_item_rubrics(d, {"Identity and access"})


# ---- the scorer ----


def test_vendor_breach_role_from_criticality_category():
    s = score_item("vendor_breach", {"role_category": "Identity and access"}, R, C)
    assert s.score == 10 and s.basis == "role" and not s.flagged
    assert s.assumption_label == R["assumption_label"]


def test_vendor_breach_role_uses_score_point_for_a_range():
    # Operating systems and browsers is 6 to 7; mid resolves to 7.
    s = score_item("vendor_breach", {"role_category": "Operating systems and browsers"}, R, C)
    assert s.score == 7


def test_vendor_breach_role_extra_row():
    s = score_item("vendor_breach", {"role_category": "Marketing and engagement platform"}, R, C)
    assert s.score == 3 and s.basis == "role"


def test_vendor_breach_data_only():
    s = score_item("vendor_breach",
                   {"data_sensitivity": "Regulated, financial, health, or mass-scale personal data"}, R, C)
    assert s.score == 9 and s.basis == "data_sensitivity"


def test_vendor_breach_takes_the_higher_axis():
    # A marketing platform (role 3) that leaked mass personal data (9): data wins,
    # but both axes are recorded as evidence.
    s = score_item("vendor_breach", {
        "role_category": "Marketing and engagement platform",
        "data_sensitivity": "Regulated, financial, health, or mass-scale personal data",
    }, R, C)
    assert s.score == 9 and s.basis == "data_sensitivity"
    assert any("role" in e for e in s.evidence) and any("data" in e for e in s.evidence)


def test_vendor_breach_unresolved_is_flagged():
    s = score_item("vendor_breach", {"role_category": None, "data_sensitivity": None}, R, C)
    assert s.flagged and s.basis == "unclassified" and s.category is None
    bad = score_item("vendor_breach", {"role_category": "Nonexistent category"}, R, C)
    assert bad.flagged


def test_malware_campaign_targets():
    hi = score_item("malware_campaign", {"target_category": "Critical infrastructure or operational technology"}, R, C)
    assert hi.score == 10 and hi.basis == "targets"
    dev = score_item("malware_campaign", {"target_category": "Developer supply chain"}, R, C)
    assert dev.score == 7
    unknown = score_item("malware_campaign", {"target_category": "something else"}, R, C)
    assert unknown.flagged


def test_social_engineering_functions():
    hi = score_item("social_engineering", {"function_category": "High-privilege business functions"}, R, C)
    assert hi.score == 9 and hi.basis == "functions"
    lo = score_item("social_engineering", {"function_category": "Generic credential phishing"}, R, C)
    assert lo.score == 3
    unknown = score_item("social_engineering", {"function_category": "mystery"}, R, C)
    assert unknown.flagged


def test_vulnerability_and_not_relevant_are_not_role_scored():
    assert score_item("vulnerability", {}, R, C).flagged
    assert score_item("not_relevant", {}, R, C).flagged
