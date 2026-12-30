from valid.carver import assign_tier
from valid.criticality import classify, point_score
from valid.cvss import parse_vector
from valid.extract import canonicalize_url, extract_cves


def test_extract_cves_dedupes_and_uppercases():
    text = "Fixes cve-2026-1234 and CVE-2026-1234, plus CVE-2025-1234567. Not CVE-26-1."
    assert extract_cves(text) == ["CVE-2026-1234", "CVE-2025-1234567"]


def test_canonicalize_url_strips_tracking_and_fragment():
    a = canonicalize_url("https://News.example/a/?utm_source=rss&id=7#top")
    b = canonicalize_url("https://news.example/a?id=7")
    assert a == b == "https://news.example/a?id=7"


def test_parse_cvss_v31():
    c = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N", 8.2)
    assert (c.attack_vector, c.attack_complexity, c.privileges_required) == ("NETWORK", "LOW", "NONE")
    assert c.user_interaction == "REQUIRED"
    assert c.scope_changed is True
    assert (c.confidentiality, c.integrity, c.availability) == ("HIGH", "LOW", "NONE")


def test_parse_cvss_v40():
    c = parse_vector("CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:P/VC:H/VI:H/VA:H/SC:L/SI:N/SA:N")
    assert c.attack_vector == "LOCAL"
    assert c.user_interaction == "REQUIRED"
    assert c.scope_changed is True
    assert c.integrity == "HIGH"


def test_point_score():
    assert point_score(6, 7, "mid") == 7  # rounds half up
    assert point_score(5, 7, "mid") == 6
    assert point_score(5, 7, "low") == 5
    assert point_score(5, 7, "high") == 7


def test_classify_edge_product(cfg):
    c = classify("CVE-X", cfg.criticality, ["Fortinet", "FortiOS", "fortinet fortios"],
                 "SSL VPN heap overflow")
    assert c.category == "Edge and perimeter"
    assert c.criticality == 9
    assert "fortios" in c.matched_keywords


def test_classify_library_and_word_boundaries(cfg):
    c = classify("CVE-X", cfg.criticality, ["openssl openssl"], "certificate parsing issue")
    assert c.category == "Developer libraries and components"
    assert c.criticality == 6
    # 'nas' must not match inside 'nasdaq'
    c2 = classify("CVE-X", cfg.criticality, ["nasdaq tool"], None)
    assert c2.flagged


def test_classify_unclassified_and_override(cfg):
    c = classify("CVE-Y", cfg.criticality, ["Acme", "Widget Server"], "command injection")
    assert c.flagged and c.criticality == 5
    cfg.criticality["overrides"] = {"CVE-Y": "Core business platforms"}
    c2 = classify("CVE-Y", cfg.criticality, ["Acme", "Widget Server"], "command injection")
    assert c2.method == "override" and c2.criticality == 8


def test_tiers(cfg):
    r = cfg.rubric
    # CARVER v2 tiers are pure total bands (of 30): 25+ EMERGENCY, 13 to 24 MEDIUM,
    # else LOW. Exploitation and per-dimension scores do not change the tier.
    assert assign_tier(r, kev_listed=True, criticality=5, effect=5, total=25)["name"] == "EMERGENCY"
    assert assign_tier(r, kev_listed=False, criticality=1, effect=1, total=30)["name"] == "EMERGENCY"
    assert assign_tier(r, kev_listed=True, criticality=5, effect=5, total=24)["name"] == "MEDIUM"
    assert assign_tier(r, kev_listed=False, criticality=1, effect=1, total=13)["name"] == "MEDIUM"
    assert assign_tier(r, kev_listed=False, criticality=1, effect=1, total=12)["name"] == "LOW"
    assert assign_tier(r, kev_listed=True, criticality=5, effect=5, total=6)["name"] == "LOW"
    # The tier evidence names the total threshold that fired.
    t = assign_tier(r, kev_listed=True, criticality=5, effect=5, total=25)
    assert "total 25 >= 25" in t["evidence"]


def test_rubric_rejects_unknown_tier_condition_key(cfg):
    import pytest
    from valid.config import validate_rubric, ConfigError
    bad = {"tiers": [{"name": "Act now", "when": {"kev_listed": True, "min_efect": 9}}]}
    with pytest.raises(ConfigError, match="unknown key"):
        validate_rubric(bad)
    # The shipped rubric validates.
    validate_rubric(cfg.rubric)
