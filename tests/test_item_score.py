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
    assert "unclassified" not in R  # non-scored states are code-driven, no numeric default
    # The two Sheet high anchors share one social-engineering row scored 9.
    fns = {f["name"]: f["score"] for f in R["social_engineering"]["functions"]}
    assert fns["High-privilege business functions"] == 9
    assert fns["Generic credential phishing"] == 3


# ---- loader validation ----


def _ok():
    return {
        "assumption_label": "x",
        "vendor_breach": {"role_extra": [{"name": "Marketing and engagement platform", "score": 3}],
                          "data_sensitivity": [{"name": "d", "score": 9}]},
        "malware_campaign": {"targets": [{"name": "t", "score": 10}]},
        "social_engineering": {"functions": [{"name": "f", "score": 9}]},
    }


def test_validate_accepts_a_good_file():
    validate_item_rubrics(_ok(), {"Identity and access"})


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(assumption_label="  "),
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


DATA_HI = "Regulated, financial, health, or mass-scale personal data"


def test_vendor_breach_data_counts_only_with_a_grounded_data_exposed_fact():
    # A breach whose org role does not fit a category but that exposed regulated
    # data: with a kept data_exposed fact, it scores on the data axis and is not
    # flagged (role "none fits" is a deliberate call, not a miss).
    a = {"role_category": "none fits", "data_sensitivity": DATA_HI, "has_data_exposed": True}
    s = score_item("vendor_breach", a, R, C)
    assert s.score == 9 and s.basis == "data_sensitivity" and not s.flagged
    # Without a grounded fact, the level is ignored (noted, not scored); with the
    # role "none fits" too, the item is threat landscape.
    ignored = score_item("vendor_breach", {**a, "has_data_exposed": False}, R, C)
    assert ignored.score is None and ignored.basis == "threat_landscape"
    assert any("ignored" in e for e in ignored.evidence)


def test_category_match_tolerates_the_examples_suffix_and_case():
    # The prompt guide renders "Name (examples: ...)" and the model sometimes copies
    # the whole bullet. That near-miss must still score, not count as unrecognized.
    s = score_item("malware_campaign",
                   {"target_category": "developer supply chain (examples: PyPI, npm)"}, R, C)
    assert s.score == 7 and s.basis == "targets" and not s.flagged
    assert "(examples:" not in s.category  # the stored/shown category is the clean name
    # A genuinely wrong name is still unrecognized.
    bad = score_item("malware_campaign", {"target_category": "something made up"}, R, C)
    assert bad.basis == "unrecognized" and bad.flagged


def test_sentinels_tolerate_a_trailing_gloss_or_period():
    # "not disclosed (when ...)" copied from the guide on a breach WITH a grounded
    # data fact must not flag the item: it just means no data axis.
    s = score_item("vendor_breach", {
        "role_category": "Core business platforms",
        "data_sensitivity": "not disclosed (when the article does not say what was exposed)",
        "has_data_exposed": True,
    }, R, C)
    assert s.basis == "role" and s.score is not None and not s.flagged
    # "None fits." with a trailing period is still the threat-landscape sentinel.
    tl = score_item("malware_campaign", {"target_category": "None fits."}, R, C)
    assert tl.basis == "threat_landscape"


def test_vendor_breach_takes_the_higher_axis():
    # A marketing platform (role 3) that leaked mass personal data (9): data wins,
    # but both axes are recorded as evidence.
    s = score_item("vendor_breach", {
        "role_category": "Marketing and engagement platform",
        "data_sensitivity": DATA_HI, "has_data_exposed": True,
    }, R, C)
    assert s.score == 9 and s.basis == "data_sensitivity"
    assert any("role" in e for e in s.evidence) and any("data" in e for e in s.evidence)


def test_non_scored_states_are_distinct():
    # No category stored at all (a row triaged before category assignment).
    nc = score_item("vendor_breach", {"role_category": None, "data_sensitivity": None}, R, C)
    assert nc.score is None and nc.basis == "not_categorized" and nc.flagged
    # The model judged no row fits.
    tl = score_item("malware_campaign", {"target_category": "none fits"}, R, C)
    assert tl.score is None and tl.basis == "threat_landscape" and not tl.flagged
    # A stored value that is not a current row (a rename or cross-type pick).
    ur = score_item("malware_campaign", {"target_category": "something not in the table"}, R, C)
    assert ur.score is None and ur.basis == "unrecognized" and ur.flagged
    # A type with no role table.
    assert score_item("vulnerability", {"role_category": "x"}, R, C).basis == "no_rubric"


def test_vendor_breach_unrecognized_role_with_good_data_still_scores_but_flags():
    s = score_item("vendor_breach", {
        "role_category": "Nonexistent category", "data_sensitivity": DATA_HI, "has_data_exposed": True,
    }, R, C)
    assert s.score == 9 and s.basis == "data_sensitivity" and s.flagged  # data carries it, bad role flagged
    assert any("unrecognized" in e for e in s.evidence)


def test_vendor_breach_role_from_criticality_category_label():
    s = score_item("vendor_breach", {"role_category": "Identity and access"}, R, C)
    assert s.assumption_label == R["assumption_label"]


def test_malware_campaign_targets():
    hi = score_item("malware_campaign", {"target_category": "Critical infrastructure or operational technology"}, R, C)
    assert hi.score == 10 and hi.basis == "targets"
    dev = score_item("malware_campaign", {"target_category": "Developer supply chain"}, R, C)
    assert dev.score == 7


def test_social_engineering_functions():
    hi = score_item("social_engineering", {"function_category": "High-privilege business functions"}, R, C)
    assert hi.score == 9 and hi.basis == "functions"
    lo = score_item("social_engineering", {"function_category": "Generic credential phishing"}, R, C)
    assert lo.score == 3
