"""Phase 4 EEI writer: the deterministic checks (every one, including a
hallucinated number being caught), the brief builder's per-CVE claim scoping,
the stage wiring (skip paths, hash-skip, regenerate-once, review, circuit
breaker), and the report section with its staleness flag. No real API: a fake
client returns canned ModelResults.
"""

from __future__ import annotations

import pytest

from pathlib import Path

from valid import db
from valid.eei import Brief, EEIDraft, build_brief, check_eei
from valid.eei_extract import _in_scope, eei_stage, run_eei
from valid.llm.client import ModelResult
from valid.llm.config import EEISettings, load_llm_config
from valid.report import _render_eei, attach_eei, render_item, with_claims

from .conftest import ROOT

ACRONYMS = (("RCE", "remote code execution"), ("KEV", "Known Exploited Vulnerabilities"))
BANNED = ("unprecedented", "could potentially")


def _brief(text: str) -> Brief:
    return Brief(cve_id="CVE-2026-1000", text=text, source_hash="h")


def _check(summary: str, assessment: str, brief_text: str) -> list[str]:
    return check_eei(
        EEIDraft(summary=summary, assessment=assessment), _brief(brief_text),
        acronyms=ACRONYMS, banned_phrases=BANNED,
    )


# ---- the deterministic checks ----

def test_clean_draft_passes():
    brief = "CVE-2026-1000\nCVSS 3.1 base score: 9.8\nCARVER total: 50 of 60"
    reasons = _check(
        "A flaw in the product allows remote code execution (RCE).",
        "Patch now. CVSS 3.1 base score 9.8; scored 50 of 60. No public exploit is on file.",
        brief,
    )
    assert reasons == []


def test_hallucinated_number_is_caught_even_when_a_date_contains_it():
    # The only "12" in the brief sits inside the KEV date 2026-12-05. A draft that
    # claims "12 affected versions" must be caught: dates are stripped from the
    # number corpus before grounding, so the date's 12 cannot ground the count.
    brief = ("CVE-2026-1000\nListed in CISA KEV: added 2026-12-05\n"
             "CVSS 3.1 base score: 9.8\nCARVER total: 50 of 60")
    reasons = _check(
        "The flaw affects 12 versions of the product.",
        "Patch now. It is listed in the Known Exploited Vulnerabilities (KEV) catalog.",
        brief,
    )
    assert "ungrounded_number:12" in reasons
    # A grounded number from the same brief is accepted.
    assert "ungrounded_number:9.8" not in reasons


def test_grounded_date_passes_hallucinated_date_caught():
    brief = "CVE-2026-1000\nListed in CISA KEV: added 2026-12-05"
    ok = _check("Added to the Known Exploited Vulnerabilities (KEV) catalog on 2026-12-05.",
                "Patch now.", brief)
    assert not any(r.startswith("ungrounded_date") for r in ok)
    bad = _check("Added to the Known Exploited Vulnerabilities (KEV) catalog on 2026-11-01.",
                 "Patch now.", brief)
    assert "ungrounded_date:2026-11-01" in bad


def test_ungrounded_cve_is_caught():
    brief = "CVE-2026-1000\nCARVER total: 50 of 60"
    reasons = _check("CVE-2026-1000 is chained with CVE-2026-9999.", "Patch now.", brief)
    assert "ungrounded_cve:CVE-2026-9999" in reasons
    assert "ungrounded_cve:CVE-2026-1000" not in reasons


def test_em_and_en_dash_rejected():
    brief = "CVE-2026-1000"
    assert "em_or_en_dash" in _check("A flaw — serious — here.", "Patch now.", brief)
    assert "em_or_en_dash" in _check("Scores 8 to 9.", "Range 8–9.", brief)
    # A hyphen-minus is allowed.
    assert "em_or_en_dash" not in _check("A well-known flaw.", "Patch now.", brief)


def test_banned_fud_phrases_rejected():
    brief = "CVE-2026-1000"
    reasons = _check("This is an unprecedented flaw.", "It could potentially spread.", brief)
    assert "banned_phrase:unprecedented" in reasons
    assert "banned_phrase:could potentially" in reasons


def test_acronym_must_be_expanded_on_first_use():
    brief = "CVE-2026-1000"
    assert "acronym_not_expanded:RCE" in _check("The flaw allows RCE.", "Patch now.", brief)
    # Either order of expansion is accepted.
    assert "acronym_not_expanded:RCE" not in _check(
        "The flaw allows remote code execution (RCE).", "Patch now.", brief)
    assert "acronym_not_expanded:RCE" not in _check(
        "The flaw allows RCE (remote code execution).", "Patch now.", brief)


def test_paragraph_shape_enforced():
    brief = "CVE-2026-1000"
    assert "empty_summary" in _check("", "Patch now.", brief)
    assert "multiple_paragraphs_in_assessment" in _check(
        "A flaw.", "Patch now.\n\nA second paragraph.", brief)


# ---- brief builder scoping ----

def _article_with_claims(conn, url, cves, claims):
    aid = db.insert_article(
        conn, source_id="testfeed", url=url, title="t", published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s", full_text="x",
        content_hash="h" + url,
    )
    db.link_article_cves(conn, aid, cves)
    for field, value, sent in claims:
        conn.execute(
            "INSERT INTO claims (article_id, field, value, supporting_sentence, label, "
            "attributed_to, status, drop_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (aid, field, value, sent, "fact_unattributed", None, "kept", None, db.utcnow()),
        )
    conn.commit()
    return aid


def _assessment(cve, tier="Act now", total=50, facts=None):
    return {
        "cve_id": cve, "tier": tier, "tier_meaning": "act now", "tier_evidence": None,
        "total": total, "max_total": 60, "scored_at": db.utcnow(precise=True), "flags": [],
        "dimensions": [{"dimension": "Criticality", "score": 8, "rule": "high-criticality product",
                        "evidence": ["x"], "confidence": "High"}],
        "facts": facts or {},
    }


def test_build_brief_scopes_claims_to_the_subject_cve(conn):
    # A roundup article links two CVEs; a prerequisite names CVE-A only. CVE-A's
    # brief includes it; CVE-B's must not (the bleed the scoping prevents).
    a, b = "CVE-2026-1000", "CVE-2026-2000"
    _article_with_claims(conn, "https://x/roundup", [a, b], [
        ("prerequisite", f"{a} requires an authenticated account", f"{a} requires an authenticated account, unlike {b}."),
        ("affected_product", "Networking Central is affected", "Networking Central is affected by two flaws."),
    ])
    brief_a = build_brief(conn, _assessment(a), 12000).text
    brief_b = build_brief(conn, _assessment(b), 12000).text
    assert "authenticated account" in brief_a
    assert "authenticated account" not in brief_b
    # The claim naming neither CVE in value, with both in the sentence, is not
    # attributable to one CVE, so it lands on neither brief.
    assert "Networking Central" not in brief_a
    assert "Networking Central" not in brief_b


def test_build_brief_is_deterministic_hash(conn):
    a = "CVE-2026-1000"
    _article_with_claims(conn, "https://x/one", [a], [("impact", "remote code execution", "s")])
    assess = _assessment(a, facts={"vendor": "Acme", "product": "Widget"})
    assert build_brief(conn, assess, 12000).source_hash == build_brief(conn, assess, 12000).source_hash


# ---- stage wiring ----

def _mr(**over):
    base = dict(ok=True, task="eei_writer", lane="fast", model="claude-sonnet-5-5",
                parsed=None, stop_reason="end_turn", needs_review=False,
                review_reason=None, request_id=None)
    base.update(over)
    return ModelResult(**base)


class FakeClient:
    def __init__(self, results):
        self._results = list(results)
        self.calls = 0
        self.instructions = []

    def run(self, task, *, schema, system, instructions, untrusted=None, item_ref="", lane="fast"):
        self.instructions.append(instructions)
        r = self._results[self.calls]
        self.calls += 1
        return r


_SETTINGS = EEISettings(enabled=True, acronyms=ACRONYMS, banned_phrases=BANNED)


def _draft(summary, assessment):
    return _mr(parsed=EEIDraft(summary=summary, assessment=assessment))


def test_run_eei_writes_a_clean_draft(conn):
    a = "CVE-2026-1000"
    assess = _assessment(a, facts={"vendor": "Acme", "product": "Widget"})
    good = _draft("Acme Widget has a flaw allowing remote code execution (RCE).",
                  "Patch now. No public exploit is on file.")
    client = FakeClient([good])
    stats = run_eei(conn, client, [assess], system="sys", settings=_SETTINGS, sleep=False)
    assert (stats.written, stats.review, client.calls) == (1, 0, 1)
    row = db.get_eei(conn, a)
    assert row["status"] == "ok" and "remote code execution" in row["summary"]


def test_run_eei_regenerates_once_then_succeeds(conn):
    a = "CVE-2026-1000"
    assess = _assessment(a, facts={"vendor": "Acme", "product": "Widget"})
    bad = _draft("Acme Widget allows RCE.", "Patch now.")              # bare acronym
    good = _draft("Acme Widget allows remote code execution (RCE).", "Patch now.")
    client = FakeClient([bad, good])
    stats = run_eei(conn, client, [assess], system="sys", settings=_SETTINGS, sleep=False)
    assert (stats.written, client.calls) == (1, 2)
    assert "acronym_not_expanded:RCE" in client.instructions[1]  # the fix was named
    assert db.get_eei(conn, a)["status"] == "ok"


def test_run_eei_two_failures_go_to_review(conn):
    a = "CVE-2026-1000"
    assess = _assessment(a, facts={"vendor": "Acme", "product": "Widget"})
    bad = _draft("Acme Widget allows RCE.", "Patch now.")
    client = FakeClient([bad, bad])
    stats = run_eei(conn, client, [assess], system="sys", settings=_SETTINGS, sleep=False)
    assert (stats.written, stats.review, client.calls) == (0, 1, 2)
    row = db.get_eei(conn, a)
    assert row["status"] == "review" and "acronym_not_expanded:RCE" in row["review_reason"]


def test_run_eei_refusal_is_review_without_retry(conn):
    a = "CVE-2026-1000"
    assess = _assessment(a)
    client = FakeClient([_mr(ok=False, parsed=None, review_reason="refusal")])
    stats = run_eei(conn, client, [assess], system="sys", settings=_SETTINGS, sleep=False)
    assert (stats.review, client.calls) == (1, 1)  # no regenerate on a hard refusal
    assert db.get_eei(conn, a)["status"] == "review"


def test_run_eei_budget_is_circuit_breaker(conn):
    a1, a2 = _assessment("CVE-2026-1000"), _assessment("CVE-2026-2000")
    client = FakeClient([_mr(ok=False, parsed=None, review_reason="budget"), _draft("x", "y")])
    stats = run_eei(conn, client, [a1, a2], system="sys", settings=_SETTINGS, sleep=False)
    assert stats.stopped == "budget" and client.calls == 1  # stopped before the second CVE
    assert db.get_eei(conn, "CVE-2026-2000") is None


def test_run_eei_skips_a_fresh_brief(conn):
    a = "CVE-2026-1000"
    assess = _assessment(a, facts={"vendor": "Acme", "product": "Widget"})
    brief = build_brief(conn, assess, _SETTINGS.max_chars)
    db.save_eei(conn, a, source_hash=brief.source_hash, model="m", status="ok",
                summary="s", assessment="t")
    client = FakeClient([])  # must not be called
    stats = run_eei(conn, client, [assess], system="sys", settings=_SETTINGS, sleep=False)
    assert (stats.skipped_fresh, client.calls) == (1, 0)


def test_run_eei_rewrites_when_brief_changed(conn):
    a = "CVE-2026-1000"
    assess = _assessment(a, facts={"vendor": "Acme", "product": "Widget"})
    db.save_eei(conn, a, source_hash="stale-hash", model="m", status="ok", summary="s", assessment="t")
    good = _draft("Acme Widget allows remote code execution (RCE).", "Patch now.")
    client = FakeClient([good])
    stats = run_eei(conn, client, [assess], system="sys", settings=_SETTINGS, sleep=False)
    assert (stats.written, client.calls) == (1, 1)


# ---- report rendering ----

def test_render_eei_shows_ok_hides_review_and_stale():
    ok = _render_eei({"status": "ok", "stale": False, "summary": "A summary.", "assessment": "An assessment."})
    assert any("Analyst briefing" in ln for ln in ok)
    assert "A summary." in ok and "An assessment." in ok

    review = _render_eei({"status": "review", "stale": False,
                          "summary": "UNVERIFIED_PROSE_SUMMARY", "assessment": "UNVERIFIED_PROSE_BODY",
                          "review_reason": "ungrounded_number:12"})
    assert any("not shown" in ln and "review" in ln for ln in review)
    joined = "\n".join(review)
    assert "UNVERIFIED_PROSE_SUMMARY" not in joined and "UNVERIFIED_PROSE_BODY" not in joined

    stale = _render_eei({"status": "ok", "stale": True, "summary": "s", "assessment": "t"})
    assert any("not shown" in ln and "changed" in ln for ln in stale)

    assert _render_eei(None) == []


def test_attach_eei_marks_stale_when_brief_changes(conn):
    a = "CVE-2026-1000"
    assess = _assessment(a, facts={"vendor": "Acme", "product": "Widget"})
    db.save_eei(conn, a, source_hash="old", model="m", status="ok", summary="s", assessment="t")
    attach_eei(conn, [assess], 12000)
    assert assess["eei"]["stale"] is True


def test_end_to_end_written_eei_renders_not_stale(conn):
    # The real risk: the stage hashes the brief from the raw assessment, the
    # report hashes it after with_claims mutates the dict. If those differ, every
    # narrative shows stale. Prove a freshly written EEI renders as prose.
    a = "CVE-2026-1000"
    _article_with_claims(conn, "https://x/e2e", [a], [("impact", "remote code execution", "s")])
    assess = _assessment(a, facts={"title": "Widget flaw", "vendor": "Acme", "product": "Widget"})
    db.save_assessment(conn, assess)
    good = _draft("Acme Widget allows remote code execution (RCE).", "Patch now. No public exploit is on file.")
    run_eei(conn, FakeClient([good]), [dict(assess)], system="sys", settings=_SETTINGS, sleep=False)

    # Report path: with_claims mutates the dict, then attach_eei, then render.
    with_claims(conn, [assess], reliability={}, names={}, primary_letter=None)
    attach_eei(conn, [assess], _SETTINGS.max_chars)
    assert assess["eei"]["stale"] is False and assess["eei"]["status"] == "ok"
    md = render_item(assess)
    assert "## Analyst briefing" in md and "remote code execution (RCE)" in md


def test_in_scope_filters_sorts_and_caps():
    items = [
        {"cve_id": "A", "tier": "Act now", "total": 40, "max_total": 60},
        {"cve_id": "B", "tier": "Routine", "total": 55, "max_total": 60},   # wrong tier, dropped
        {"cve_id": "C", "tier": "Prioritize", "total": 50, "max_total": 60},
    ]
    chosen = _in_scope(items, ("Act now", "Prioritize"), 10)
    # Routine gone; sorted by tier severity (Act now above Prioritize), not raw total.
    assert [a["cve_id"] for a in chosen] == ["A", "C"]
    assert [a["cve_id"] for a in _in_scope(items, ("Act now", "Prioritize"), 1)] == ["A"]  # cap


def test_in_scope_includes_confirmed_exploited_below_tier():
    items = [
        {"cve_id": "A", "tier": "EMERGENCY", "total": 26, "facts": {}},
        {"cve_id": "B", "tier": "MEDIUM", "total": 18, "facts": {"kev": {"date_added": "x"}}},
        {"cve_id": "C", "tier": "MEDIUM", "total": 20, "facts": {"msrc": {"exploited": True}}},
        {"cve_id": "D", "tier": "MEDIUM", "total": 22, "facts": {}},  # not exploited, dropped
    ]
    chosen = {a["cve_id"] for a in _in_scope(items, ("EMERGENCY",), 10)}
    assert chosen == {"A", "B", "C"}   # KEV and Microsoft-exploited MEDIUM rows kept
    # The toggle off restricts strictly to the scope tiers.
    off = _in_scope(items, ("EMERGENCY",), 10, include_exploited=False)
    assert [a["cve_id"] for a in off] == ["A"]


def _config_with_eei(tmp_path):
    # A copy of the real config with eei enabled and the real prompt copied in, so
    # the skip path proves config/prompts/eei.md loads.
    cfgdir = tmp_path / "config"
    (cfgdir / "prompts").mkdir(parents=True)
    llm = (ROOT / "config" / "llm.yaml").read_text().replace("  enabled: false", "  enabled: true")
    (cfgdir / "llm.yaml").write_text(llm)
    for name in ("eei.md",):
        (cfgdir / "prompts" / name).write_text((ROOT / "config" / "prompts" / name).read_text())
    return str(cfgdir)


def test_eei_stage_skips_with_no_credentials(conn, tmp_path):
    # Enabled and the prompt present, but conftest strips every credential: the
    # stage must reach the credential pre-flight (so the prompt loaded) and skip.
    stats = eei_stage(conn, None, config_dir=_config_with_eei(tmp_path), sleep=False)
    assert stats.skipped == "no_credentials"


def test_eei_stage_skips_when_disabled(conn, tmp_path):
    # EEI ships enabled now, so the disabled-skip path is exercised with an
    # override config that turns it off.
    cfgdir = tmp_path / "config"
    (cfgdir / "prompts").mkdir(parents=True)
    llm = (ROOT / "config" / "llm.yaml").read_text().replace(
        "eei:\n  enabled: true", "eei:\n  enabled: false")
    (cfgdir / "llm.yaml").write_text(llm)
    (cfgdir / "prompts" / "eei.md").write_text((ROOT / "config" / "prompts" / "eei.md").read_text())
    stats = eei_stage(conn, None, config_dir=str(cfgdir), sleep=False)
    assert stats.skipped == "disabled"


# ---- config ----

def test_eei_config_parses_and_is_enabled():
    cfg = load_llm_config("config")
    assert cfg.eei.enabled is True  # turned on in production 2026-12-13
    assert cfg.eei.scope_tiers == ("EMERGENCY",)  # CARVER v2 top tier
    assert cfg.eei.scope_exploited is True         # plus any confirmed-exploited CVE
    assert dict(cfg.eei.acronyms)["KEV"] == "Known Exploited Vulnerabilities"
    assert "unprecedented" in cfg.eei.banned_phrases
