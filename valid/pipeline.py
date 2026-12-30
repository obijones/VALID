"""Glue between storage, enrichment and scoring."""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from dataclasses import replace

from . import db
from .carver import (
    RUBRIC_VERSION, DimensionScore, Inputs, assign_tier, score_accessibility,
    score_criticality, score_effect, score_item, score_recognizability,
    score_recuperability, score_vulnerability,
)
from .config import Config
from .criticality import classify
from .enrich import (
    enrich_epss,
    enrich_nvd,
    enrich_vulnrichment,
    load_nvd,
    load_vulnrichment_cvss,
)
from .titles import condense_title

log = logging.getLogger(__name__)


def since_iso(days: int | None) -> str | None:
    if not days:
        return None
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def item_ids(conn: sqlite3.Connection, days: int | None) -> list[str]:
    return [r["cve_id"] for r in db.list_items(conn, since_iso(days))]


def _needs_cvss_fallback(conn: sqlite3.Connection, cve_id: str) -> bool:
    """True when NVD gave us no CVSS vector for this CVE (no record, or a record
    still awaiting analysis), so Vulnrichment is worth a look."""
    nvd = load_nvd(conn, cve_id)
    return nvd is None or nvd.cvss is None


def run_enrichment(
    conn: sqlite3.Connection,
    client: httpx.Client,
    cve_ids: list[str],
    nvd_api_key: str | None,
    sleep: bool = True,
) -> dict[str, Any]:
    nvd = enrich_nvd(conn, client, cve_ids, nvd_api_key, sleep=sleep)
    # Fall back to CISA Vulnrichment only for CVEs NVD could not score, keeping
    # the extra fetches to the few that need them (defect 6).
    need_fallback = [cve for cve in cve_ids if _needs_cvss_fallback(conn, cve)]
    vulnrichment = enrich_vulnrichment(conn, client, need_fallback, sleep=sleep)
    return {
        "nvd": nvd,
        "vulnrichment": vulnrichment,
        "epss": enrich_epss(conn, client, cve_ids),
    }


def build_inputs(conn: sqlite3.Connection, cfg: Config, cve_id: str) -> Inputs:
    kev_row = db.get_kev(conn, cve_id)
    kev = dict(kev_row) if kev_row else None
    if kev:
        kev.pop("raw_json", None)
    nvd = load_nvd(conn, cve_id)
    # Defect 6: when NVD has no CVSS vector yet, fall back to CISA Vulnrichment.
    fallback_cvss = None
    if nvd is None or nvd.cvss is None:
        fallback_cvss = load_vulnrichment_cvss(conn, cve_id)
    epss_row = db.get_epss(conn, cve_id)
    epss = dict(epss_row) if epss_row and epss_row["percentile"] is not None else None

    product_texts = []
    if kev:
        product_texts += [kev.get("vendor_project") or "", kev.get("product") or "",
                          kev.get("vulnerability_name") or ""]
    if nvd:
        product_texts += nvd.cpe_vendor_products()
    description = (nvd.description if nvd else None) or (kev or {}).get("short_description")
    classification = classify(cve_id, cfg.criticality, product_texts, description)
    msrc_row = db.get_msrc(conn, cve_id)
    return Inputs(
        cve_id=cve_id, kev=kev, nvd=nvd, epss=epss,
        classification=classification, fallback_cvss=fallback_cvss,
        msrc=dict(msrc_row) if msrc_row else None,
    )


def facts_for(conn: sqlite3.Connection, inp: Inputs, cfg: Config) -> dict[str, Any]:
    """Verified, structured facts for the report. Every value here comes from
    KEV, NVD, EPSS or the article store, never from a model."""
    reliability = {s["id"]: s.get("reliability") for s in cfg.sources.get("sources", [])}
    names = {s["id"]: s.get("name", s["id"]) for s in cfg.sources.get("sources", [])}
    kev, nvd, cv = inp.kev, inp.nvd, inp.cvss
    title = (kev or {}).get("vulnerability_name")
    if not title and nvd and nvd.description:
        title = condense_title(nvd.description, inp.classification.product_text)
    articles = [
        {
            "source": names.get(a["source_id"], a["source_id"]),
            "reliability": reliability.get(a["source_id"]),
            "title": a["title"],
            "url": a["url"],
            "published": a["published"],
        }
        for a in db.articles_for_cve(conn, inp.cve_id)
    ]
    return {
        "title": title or inp.cve_id,
        "vendor": (kev or {}).get("vendor_project"),
        "product": (kev or {}).get("product"),
        # A searchable handle (vendor and product names from KEV and the NVD
        # Common Platform Enumeration) so the analyst can look an unmatched item
        # up in internal knowledge bases even when no category matched.
        "searchable": inp.classification.product_text or None,
        "description": (nvd.description if nvd else None) or (kev or {}).get("short_description"),
        "nvd_status": nvd.status if nvd else None,
        "nvd_published": nvd.published if nvd else None,
        "cvss": cv.to_dict() if cv else None,
        "kev": {
            "date_added": kev.get("date_added"),
            "due_date": kev.get("due_date"),
            "required_action": kev.get("required_action"),
            "known_ransomware_use": kev.get("known_ransomware_use"),
        } if kev else None,
        # Microsoft's confirmed-exploitation state at score time, frozen so the
        # MSRC re-tier stage can tell when it later escalates (parallels kev above).
        "msrc": {
            "exploited": bool(inp.msrc["exploited"]),
            "exploitation_status": inp.msrc["exploitation_status"],
        } if inp.msrc else None,
        "epss": {
            "score": inp.epss.get("epss"),
            "percentile": inp.epss.get("percentile"),
            "date": inp.epss.get("score_date"),
        } if inp.epss else None,
        "patch_refs": nvd.refs_with_tag("Patch")[:5] if nvd else [],
        "vendor_advisories": nvd.refs_with_tag("Vendor Advisory")[:5] if nvd else [],
        "exploit_refs": inp.public_exploit_refs[:5],
        "articles": articles,
    }


def run_scoring(
    conn: sqlite3.Connection, cfg: Config, cve_ids: list[str], rescore: bool = False
) -> list[dict[str, Any]]:
    scored_at = db.utcnow(precise=True)
    out = []
    for cve in cve_ids:
        # Owner decision: a CVE is scored once, when it is first seen, and is not
        # re-scored on later runs, even if its evidence changes. (A future
        # reviewed/triaged flag in the planned GUI will gate whether new articles
        # about an already-handled CVE or product are surfaced at all.) The
        # explicit operator re-score path (`valid score --rescore`) skips this
        # guard, which is why the change-tracking block below is kept rather than
        # removed: a re-score records the prior assessment as `previous` and bumps
        # item activity only when the total or tier actually changed. A re-score
        # rebuilds EVERY dimension from the NVD, EPSS and KEV data already STORED
        # for the CVE, not only the classification, so it overrides "scored once"
        # for all stored evidence. It does not re-fetch NVD (enrichment skips a
        # CVE that already has a record), so a newer NVD CPE is not picked up by a
        # re-score alone.
        if not rescore and db.has_assessment(conn, cve):
            continue
        inp = build_inputs(conn, cfg, cve)
        # A CVE the NVD withdrew is not a real vulnerability. Skip it unless KEV
        # still lists it (KEV is the stronger signal, and a contradiction is
        # worth surfacing rather than dropping).
        if inp.nvd is not None and inp.nvd.rejected and not inp.kev_listed:
            log.info("Skipping scoring for %s: NVD status '%s'", cve, inp.nvd.status)
            continue
        assessment = score_item(inp, cfg.rubric)
        # Honor any analyst overrides so a re-score (which rebuilds every
        # dimension from stored evidence) does not silently discard them.
        apply_cve_overrides(conn, cfg, cve, assessment, inp)
        assessment["scored_at"] = scored_at
        assessment["facts"] = facts_for(conn, inp, cfg)
        prev = db.previous_assessment(conn, cve, scored_at)
        if prev:
            # Anchor `previous` to the last PIPELINE score. When the row we
            # supersede is an analyst patch, its own `previous` already points at
            # that baseline, so carry it forward rather than pointing at the edit;
            # otherwise the report's Change column would compare against the
            # analyst's intermediate edit (bug #50, reachable here through the
            # automatic KEV re-tier after an edit).
            if prev.get("analyst_patched"):
                anchor = prev.get("previous")
                if anchor:
                    assessment["previous"] = anchor
                else:
                    assessment.pop("previous", None)
            else:
                assessment["previous"] = {
                    "scored_at": prev["scored_at"], "total": prev["total"],
                    "tier": prev["tier"], "max_total": prev.get("max_total"),
                }
            # A genuine score change is activity; a re-run with the same result is not.
            if prev["total"] != assessment["total"] or prev["tier"] != assessment["tier"]:
                db.bump_item_activity(conn, cve, scored_at)
        db.save_assessment(conn, assessment)
        out.append(assessment)
    conn.commit()
    return out


DIMENSION_NAMES = (
    "Criticality", "Accessibility", "Recuperability",
    "Vulnerability", "Effect", "Recognizability",
)


def override_fields_for_cve(cve_id: str) -> list[str]:
    """The analyst-override field names a CVE can carry (one per CARVER dimension,
    plus the Criticality category)."""
    return [f"dim:{n}" for n in DIMENSION_NAMES] + ["criticality_category"]


_SCORERS = {
    "Criticality": score_criticality, "Accessibility": score_accessibility,
    "Recuperability": score_recuperability, "Vulnerability": score_vulnerability,
    "Effect": score_effect, "Recognizability": score_recognizability,
}


def _override_classification(cfg: Config, category_name: str):
    """A Classification for an analyst's Criticality category choice, mirroring the
    YAML-override path in criticality.classify. Raises ValueError on an unknown
    category so the caller can reject the correction before storing it."""
    from .criticality import Classification, point_score

    cats = cfg.criticality.get("categories", [])
    cat = next((c for c in cats if c["name"] == category_name), None)
    if cat is None:
        raise ValueError(f"unknown Criticality category '{category_name}'")
    point = cfg.criticality.get("score_point", "mid")
    return Classification(
        category=cat["name"],
        criticality=point_score(cat["criticality_low"], cat["criticality_high"], point),
        recognizability=int(cat["recognizability"]),
        accessibility=int(cat["accessibility"]),
        method="override",
        product_text="",
    )


def _retier(cfg: Config, inp: Inputs, assessment: dict[str, Any]) -> None:
    dims = assessment["dimensions"]
    idx = {d["dimension"]: i for i, d in enumerate(dims)}
    total = sum(d["score"] for d in dims)
    tier = assign_tier(cfg.rubric, inp.exploited,
                       dims[idx["Criticality"]]["score"], dims[idx["Effect"]]["score"], total,
                       exploited_source=inp.exploited_source)
    assessment.update(total=total, tier=tier["name"], tier_meaning=tier["meaning"],
                      tier_evidence=tier["evidence"])


def apply_cve_overrides(
    conn: sqlite3.Connection, cfg: Config, cve_id: str,
    assessment: dict[str, Any], inp: Inputs,
) -> bool:
    """Overlay every active analyst override for this CVE onto `assessment` in
    place and recompute the total and tier. Shared by the first/full score path
    (run_scoring, so a re-score keeps overrides) and the incremental dashboard
    path (repatch_cve). A dimension override replaces that dimension's score; a
    Criticality category override recomputes Criticality and Recognizability
    through the scorers (so the public-exploit bonus still applies) and its rule
    text marks it as a dashboard override, to tell it from the YAML overrides:
    map. Returns True if any override applied."""
    active = {o["field"]: o for o in db.get_overrides(conn, "cve", cve_id)}
    if not active:
        return False
    dims = assessment["dimensions"]
    idx = {d["dimension"]: i for i, d in enumerate(dims)}
    o = active.get("criticality_category")
    if o:
        used = replace(inp, classification=_override_classification(cfg, o["value"]))
        # In v2 all four category-derived dimensions follow the chosen category.
        crit = score_criticality(used, cfg.rubric)
        recup = score_recuperability(used, cfg.rubric)
        access = score_accessibility(used, cfg.rubric)
        recog = score_recognizability(used, cfg.rubric)
        crit.rule = f"Analyst override (dashboard): category '{o['value']}'"
        crit.evidence.append(f"analyst reason: {o['reason']}")
        recog.evidence.append(f"analyst category: {o['value']}")
        dims[idx["Criticality"]] = crit.to_dict()
        dims[idx["Recuperability"]] = recup.to_dict()
        dims[idx["Accessibility"]] = access.to_dict()
        dims[idx["Recognizability"]] = recog.to_dict()
    for name in DIMENSION_NAMES:
        od = active.get(f"dim:{name}")
        if od:
            score = int(max(1, min(5, int(od["value"]))))
            dims[idx[name]] = DimensionScore(
                name, score, f"Analyst override: {od['reason']}",
                [f"analyst: {od['reason']}"], "high").to_dict()
    _retier(cfg, inp, assessment)
    return True


def repatch_cve(conn: sqlite3.Connection, cfg: Config, cve_id: str, field: str) -> bool:
    """Recompute the stored assessment after one analyst correction on `field` is
    set or cleared, inside the write request. First restores that field's freshly
    recomputed baseline (so a revert is exact when the stored evidence is
    unchanged, and a re-set starts clean), then overlays every active override via
    apply_cve_overrides. Only the field's dimension(s) move; the others keep their
    stored scored-once values. Scoring reads only stored evidence (no fetch, no
    model), so this is free, and an override on a CVE outside the daily window
    still applies. Returns False when the CVE has no stored assessment."""
    assessment = db.latest_assessment(conn, cve_id)
    if assessment is None:
        return False
    prev_total, prev_tier = assessment["total"], assessment["tier"]
    was_patch = assessment.get("analyst_patched", False)
    inp = build_inputs(conn, cfg, cve_id)
    # A stored assessment from an older rubric has dimensions on a different scale
    # (v1 was 1 to 10, total /60), so carrying them forward and re-tiering against
    # the current /30 bands would be nonsense. Rebuild every dimension from stored
    # evidence first, upgrading the row to the current rubric, then apply the edit.
    if assessment.get("rubric_version") != RUBRIC_VERSION:
        fresh = score_item(inp, cfg.rubric)
        for key in ("dimensions", "max_total", "rubric_version", "classification", "flags"):
            assessment[key] = fresh[key]
    dims = assessment["dimensions"]
    idx = {d["dimension"]: i for i, d in enumerate(dims)}
    if field == "criticality_category":
        # All four category-derived dimensions follow the category, so a revert
        # must restore every one of them from the stored evidence (not just
        # Criticality and Recognizability), or Recuperability and Accessibility
        # would keep the reverted category's values.
        dims[idx["Criticality"]] = score_criticality(inp, cfg.rubric).to_dict()
        dims[idx["Recuperability"]] = score_recuperability(inp, cfg.rubric).to_dict()
        dims[idx["Accessibility"]] = score_accessibility(inp, cfg.rubric).to_dict()
        dims[idx["Recognizability"]] = score_recognizability(inp, cfg.rubric).to_dict()
    elif field.startswith("dim:"):
        name = field[4:]
        dims[idx[name]] = _SCORERS[name](inp, cfg.rubric).to_dict()
    else:
        return False
    apply_cve_overrides(conn, cfg, cve_id, assessment, inp)
    _retier(cfg, inp, assessment)  # in case no override is active (a full revert)
    assessment["scored_at"] = db.utcnow(precise=True)
    assessment["analyst_patched"] = True
    # Change-tracking pointer for the report: anchor `previous` to the last
    # PIPELINE score (the baseline before analyst edits began), not the last
    # edit. On the first edit since a score the superseded row IS that baseline;
    # on later edits keep the baseline pointer the prior patch row already
    # carries, so re-saving a reason or reverting an edit neither hides a real
    # promotion nor invents a tier change. A --rescore builds a fresh dict with
    # no marker, so the anchor resets to the rescore automatically. (Before this,
    # the stale carried-over pointer read "new" for a scored-once CVE just
    # edited, or named a long-gone prior tier.)
    if not was_patch:
        prev = db.previous_assessment(conn, cve_id, assessment["scored_at"])
        if prev:
            assessment["previous"] = {
                "scored_at": prev["scored_at"], "total": prev["total"],
                "tier": prev["tier"], "max_total": prev.get("max_total"),
            }
        else:
            assessment.pop("previous", None)
    db.save_assessment(conn, assessment)
    if prev_total != assessment["total"] or prev_tier != assessment["tier"]:
        db.bump_item_activity(conn, cve_id, assessment["scored_at"])
    conn.commit()
    return True


def _kev_state_changed(stored_kev: dict[str, Any] | None, current_kev: Any) -> bool:
    """True if a CVE's CISA KEV state ESCALATED since its last full score.
    `stored_kev` is the assessment's facts["kev"] (a dict when it was KEV-listed,
    else None); `current_kev` is the live `kev` row (or None). Fires on a new
    listing (which raises Vulnerability to the confirmed-exploitation level), and
    on a known-ransomware flag turning to Known (kept so the stored KEV facts stay
    current; the v2 Effect score does not read the ransomware flag). Escalate-only
    by design: a CVE not currently
    listed never fires (collect_kev never deletes a row, so a present -> None drop
    cannot occur anyway), and a ransomware flag turning away from Known is
    ignored, so this stage never silently de-escalates an assessment."""
    if current_kev is None:
        return False
    if not stored_kev:
        return True  # newly listed
    current_rw = (current_kev["known_ransomware_use"] or "").casefold()
    stored_rw = (stored_kev.get("known_ransomware_use") or "").casefold()
    return current_rw == "known" and stored_rw != "known"


def rescore_for_kev_changes(conn: sqlite3.Connection, cfg: Config) -> list[dict[str, Any]]:
    """Re-score any already-scored CVE whose CISA KEV state changed since its last
    full score. This is the one deliberate exception to the score-once rule: a CVE
    CISA adds to KEV after it was first scored has its Vulnerability raised to the
    confirmed-exploitation level, which can lift its CARVER v2 total into a higher
    tier band and so make it alertable, instead of keeping its pre-KEV tier until a
    manual --rescore. (The tier is a pure total band in v2, so a KEV listing does
    not force a top tier on its own.) The signal is
    facts["kev"], which only a full score writes (a dashboard patch carries it
    forward untouched), so a KEV listing that lands between a score and an analyst
    edit is still caught. Uses the shared rescore path, so analyst overrides,
    history and the report's change pointer are all preserved. Returns the
    re-scored assessments (empty when nothing changed)."""
    stale = [
        a["cve_id"] for a in db.latest_assessments(conn, None)
        if _kev_state_changed((a.get("facts") or {}).get("kev"), db.get_kev(conn, a["cve_id"]))
    ]
    if not stale:
        return []
    return run_scoring(conn, cfg, stale, rescore=True)


def _msrc_exploitation_escalated(
    stored_facts: dict[str, Any], current: Any, kev_listed: bool
) -> bool:
    """True if a CVE's confirmed-exploitation state ESCALATED to true since its
    last full score because Microsoft now marks it exploited. Compares the
    EFFECTIVE exploited state, not MSRC presence: the stored state is true when the
    assessment already carried a KEV listing or an MSRC exploited flag, so a legacy
    KEV-listed row (which has facts["kev"] but no facts["msrc"]) is NOT selected and
    never churns. `current` is the live MSRC row (or None). Escalate-only: fires
    only when exploitation is confirmed now and was not recorded before."""
    current_exploited = kev_listed or (current is not None and bool(current["exploited"]))
    stored_exploited = bool(stored_facts.get("kev")) or bool(
        (stored_facts.get("msrc") or {}).get("exploited"))
    return current_exploited and not stored_exploited


def rescore_for_msrc_changes(conn: sqlite3.Connection, cfg: Config) -> list[dict[str, Any]]:
    """Re-score any already-scored CVE that Microsoft now marks exploited but did
    not when it was last scored (and that KEV had not already confirmed). Mirrors
    the KEV re-tier stage: Microsoft's exploited flag is the same confirmed-
    exploitation signal as a KEV listing, so it escalates Vulnerability to the
    maximum and the CVE to Act now when Criticality or Effect clear the bar, and
    `run_scoring`'s bump-on-change re-windows it. Escalate-only and keyed on the
    frozen facts, so legacy rows do not churn and an assessment is never silently
    de-escalated. Runs after the KEV stage; a CVE the KEV stage already rescored
    this run has a fresh facts["msrc"] and so is not selected again."""
    stale = [
        a["cve_id"] for a in db.latest_assessments(conn, None)
        if _msrc_exploitation_escalated(
            a.get("facts") or {}, db.get_msrc(conn, a["cve_id"]),
            db.get_kev(conn, a["cve_id"]) is not None)
    ]
    if not stale:
        return []
    return run_scoring(conn, cfg, stale, rescore=True)


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, default=str)
