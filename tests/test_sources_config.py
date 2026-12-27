"""The shipped config/sources.yaml loads, validates, and carries the sources
we expect. Defect 7 added the FBI IC3 PSA feed; the IC3 CSA (Industry Alerts)
feed is deliberately NOT added (PDF bodies, empty summaries)."""

from __future__ import annotations

from valid.config import load_config


def _sources_by_id():
    cfg = load_config("config")  # also runs validate_sources; raises on any problem
    return {s["id"]: s for s in cfg.sources.get("sources", [])}


def test_shipped_sources_config_loads_and_validates():
    by_id = _sources_by_id()
    # the long-standing feeds are still present
    assert {"cisa-kev", "bleepingcomputer", "thehackernews", "cisa-advisories"} <= set(by_id)


def test_ic3_psa_source_is_present_and_enabled():
    src = _sources_by_id().get("ic3-psa")
    assert src is not None, "IC3 PSA source missing from config/sources.yaml"
    assert src["type"] == "rss"
    assert src["url"] == "https://www.ic3.gov/PSA/RSS"
    assert src["enabled"] is True
    assert src["reliability"] == "A"           # owner's Admiralty rating, 2026-12-10
    assert src["options"]["fetch_full_text"] is True


def test_research_and_researcher_sources_present():
    by_id = _sources_by_id()
    # watchTowr: two feeds, both full-text, reliability B (provisional, owner's call).
    for sid, url in (("watchtowr-labs", "https://labs.watchtowr.com/rss/"),
                     ("watchtowr", "https://watchtowr.com/feed/")):
        src = by_id.get(sid)
        assert src is not None, f"{sid} missing from config/sources.yaml"
        assert src["type"] == "rss" and src["url"] == url and src["enabled"] is True
        assert src["reliability"] == "B"
        assert src["options"]["fetch_full_text"] is True

    # Mastodon researcher accounts, reliability C (provisional).
    for sid, url in (("beaumont", "https://cyberplace.social/@GossiTheDog.rss"),
                     ("dormann", "https://infosec.exchange/@wdormann.rss")):
        src = by_id.get(sid)
        assert src is not None, f"{sid} missing from config/sources.yaml"
        assert src["type"] == "rss" and src["url"] == url and src["enabled"] is True
        assert src["reliability"] == "C"

    # Both researchers post freely off-topic, so each uses a cyber-keyword gate
    # (not cve_only), and they share one keyword list (a YAML anchor).
    beaumont = by_id["beaumont"]["options"]
    dormann = by_id["dormann"]["options"]
    for opts in (beaumont, dormann):
        assert "cve_only" not in opts
        assert isinstance(opts["relevance_keywords"], list) and opts["relevance_keywords"]
    assert beaumont["relevance_keywords"] == dormann["relevance_keywords"]


def test_msrc_source_present():
    src = _sources_by_id().get("msrc")
    assert src is not None, "msrc missing from config/sources.yaml"
    assert src["type"] == "msrc"
    assert src["url"] == "https://api.msrc.microsoft.com/cvrf/v3.0"
    assert src["enabled"] is True
    assert src["reliability"] == "A"
    assert src["options"]["gate"] == "exploited"


def test_ic3_csa_industry_alerts_feed_is_not_added():
    # Held: its items link to PDFs with empty summaries, so it would ingest as
    # title-only articles until PDF text extraction exists.
    by_id = _sources_by_id()
    assert "ic3-csa" not in by_id
    urls = {s.get("url") for s in by_id.values()}
    assert "https://www.ic3.gov/CSA/RSS" not in urls
