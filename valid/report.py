"""Markdown and JSON output for analyst review."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from urllib.parse import urlsplit

from . import admiralty, attack_chain, db
from .claims import chain_cves, claim_cves
from .criticality import ASSUMPTION_LABEL
from .enrich.nvd import load_nvd
from .extract import extract_cves

# Claim fields that describe the attack chain, surfaced in the attack-chain
# section (Reported conditions) in addition to the general Claims audit list.
_REPORTED_FIELDS = {"initial_access", "prerequisite"}

KEY_TERMS = [
    ("CARVER", "Criticality, Accessibility, Recuperability, Vulnerability, Effect, Recognizability"),
    ("CVE", "Common Vulnerabilities and Exposures"),
    ("CVSS", "Common Vulnerability Scoring System"),
    ("EPSS", "Exploit Prediction Scoring System"),
    ("KEV", "CISA Known Exploited Vulnerabilities catalog"),
    ("CISA", "Cybersecurity and Infrastructure Security Agency"),
    ("NVD", "National Vulnerability Database"),
    ("CNA", "CVE Numbering Authority"),
    ("ADP", "Authorized Data Publisher (here, CISA Vulnrichment)"),
    ("FUD", "fear, uncertainty and doubt"),
]

# Fold typography that would violate the output standards (em and en dashes,
# curly quotes, non-breaking space) before text from an article or the model
# reaches the report. Article quotes are stored verbatim and cleaned only here.
_TYPO = str.maketrans({
    "‘": "'", "’": "'", "“": '"', "”": '"',
    "–": "-", "—": "-", "‒": "-", "―": "-", "−": "-",
    " ": " ",
})

# Label wording follows HANDOFF: unattributed facts need corroboration, stated
# uncertainty is shown unconfirmed.
_LABEL_NOTE = {
    "fact_attributed": "attributed",
    "fact_unattributed": "unattributed, needs corroboration",
    "stated_uncertainty": "unconfirmed",
}


def _clean(text: Any) -> str:
    """One render-time pass for any article or model string in the claims
    section: fold typography, escape Markdown so a quote cannot inject a link,
    table cell, code span or raw HTML, and flatten whitespace."""
    t = str(text if text is not None else "").translate(_TYPO)
    for ch in ("\\", "`", "|", "[", "]", "*", "_"):
        t = t.replace(ch, "\\" + ch)
    t = t.replace("<", "&lt;").replace(">", "&gt;")
    return " ".join(t.split())


def with_claims(
    conn: sqlite3.Connection,
    assessments: list[dict[str, Any]],
    *,
    reliability: dict[str, str | None] | None = None,
    names: dict[str, str] | None = None,
    primary_letter: str | None = None,
) -> list[dict[str, Any]]:
    """Attach each CVE's live claims (kept and dropped), corroboration, primary
    sources, the live Source reporting rows, and the per-claim Admiralty rating.

    Everything is read at report time, never from the frozen assessment, so a
    letter rated after scoring, a KEV or NVD status that landed later, and
    articles linked since scoring are all reflected. `reliability` and `names`
    map a source id to its configured letter and display name; `primary_letter`
    is the blanket letter for followed primary sources. CVE-specific confirmation
    is applied only when the claim's article names exactly one CVE: on a roundup
    a claim is attached to every CVE the article names and may not be about this
    one. Mutates and returns."""
    reliability = reliability or {}
    names = names or {}
    article_cve_cache: dict[int, set[str]] = {}

    def article_cve_set(article_id: int) -> set[str]:
        # Every CVE the article names, upper-cased, independent of the window or
        # whether each was scored.
        if article_id not in article_cve_cache:
            article_cve_cache[article_id] = {
                r[0].upper() for r in conn.execute(
                    "SELECT cve_id FROM article_cves WHERE article_id = ?", (article_id,))
            }
        return article_cve_cache[article_id]

    def single_cve_article(article_id: int) -> bool:
        # Any second CVE makes a claim's subject ambiguous.
        return len(article_cve_set(article_id)) == 1

    for a in assessments:
        cve = a["cve_id"]
        kept = _claim_dicts(conn, cve, "kept", article_cve_set)
        dropped = _claim_dicts(conn, cve, "dropped")
        corr = db.corroboration_for_cve(conn, cve)
        primary = [
            {"url": r["url"], "title": r["title"]}
            for r in db.primary_sources_for_cve(conn, cve)
        ]
        # CVE-level confirmation signals, read live.
        in_kev = db.get_kev(conn, cve) is not None
        info = load_nvd(conn, cve)
        has_patch = bool(info and info.refs_with_tag("Patch"))
        hosts = corr.get("cited_sources") or []
        corroborated = len(hosts) >= 2 and not corr.get("circular_hint")
        for c in kept:
            letter = admiralty.source_letter(c["source"], c.get("kind"), reliability, primary_letter)
            number = admiralty.credibility(
                c["field"], c["value"], c["label"],
                unambiguous=single_cve_article(c["article_id"]),
                in_kev=in_kev, has_patch=has_patch, corroborated=corroborated,
            )
            c["reliability"], c["credibility"] = letter, number
            c["rating"] = admiralty.rating_code(letter, number)
        for c in dropped:
            c["reliability"] = admiralty.source_letter(c["source"], c.get("kind"), reliability, primary_letter)
        # Attack-chain claims (initial access, prerequisite) surfaced in the
        # attack-chain section, but only where they attribute to THIS CVE: on a
        # multi-CVE roundup a condition about a sibling CVE must not be shown here.
        a["reported_conditions"] = [
            c for c in kept
            if c["field"] in _REPORTED_FIELDS
            and cve.upper() in claim_cves(
                c["value"], c["supporting_sentence"], article_cve_set(c["article_id"]))
        ]
        # Exploit-chain claims surfaced in the attack-chain section. _claim_dicts
        # already kept a chained_with claim only under the CVEs that are chain
        # members, so each here belongs to this CVE; its partners are the other
        # members, best-effort from the identifiers the reporting names.
        chain = [c for c in kept if c["field"] == "chained_with"]
        for c in chain:
            members = chain_cves(
                c["value"], c["supporting_sentence"], article_cve_set(c["article_id"]))
            c["chain_partners"] = sorted(members - {cve.upper()})
            # Distinguishes "single-CVE article, partner genuinely not named by a
            # CVE" from "multi-CVE article, the quote named only one member": on a
            # roundup an empty partner list means the quote did not resolve the
            # others, not that the chain has none.
            c["chain_single_cve"] = single_cve_article(c["article_id"])
        a["chain"] = chain
        a["claims"] = {"kept": kept, "dropped": dropped,
                       "incomplete": db.incomplete_extractions_for_cve(conn, cve)}
        a["corroboration"] = corr
        a["primary_sources"] = primary
        a["source_reporting"] = [
            {"source": names.get(r["source_id"], r["source_id"]),
             "reliability": reliability.get(r["source_id"]),
             "published": r["published"], "title": r["title"], "url": r["url"]}
            for r in db.articles_for_cve(conn, cve) if r["kind"] == "feed"
        ]
    return assessments


def _claim_dicts(
    conn: sqlite3.Connection, cve_id: str, status: str,
    article_cves_of: Any = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in db.claims_for_cve(conn, cve_id, status):
        # An article can mention several CVEs; a kept claim whose value names a
        # different CVE does not belong under this one. Dropped claims are never
        # filtered this way: a cve_unverified or altered-CVE drop names a CVE
        # that is not this one by definition, and hiding it would keep the
        # invented identifier out of the audit list, which is exactly what the
        # analyst needs to see.
        if status == "kept":
            if r["field"] == "chained_with":
                # A chaining claim names other CVEs on purpose, so the general
                # filter would wrongly drop it. Keep it only under the CVEs that
                # are members of the chain: claims_for_cve returns it under every
                # CVE the article links, and a contrastive or unrelated CVE on the
                # same article must not inherit it.
                linked = (
                    article_cves_of(r["article_id"]) if article_cves_of is not None
                    else {x[0].upper() for x in conn.execute(
                        "SELECT cve_id FROM article_cves WHERE article_id = ?", (r["article_id"],))}
                )
                if cve_id.upper() not in chain_cves(r["value"], r["supporting_sentence"], linked):
                    continue
            elif any(c.upper() != cve_id.upper() for c in extract_cves(r["value"])):
                continue
        out.append({
            "field": r["field"], "value": r["value"],
            "supporting_sentence": r["supporting_sentence"],
            "label": r["label"], "attributed_to": r["attributed_to"],
            "drop_reason": r["drop_reason"], "source": r["source_id"],
            "kind": r["kind"], "url": r["url"], "article_id": r["article_id"],
        })
    return out


def _claim_line(c: dict[str, Any]) -> list[str]:
    """The two markdown lines for one kept claim: the labelled value, then its
    supporting sentence and source. Shared by the Claims list and the attack
    chain's Reported conditions so the label note (which keeps a stated
    uncertainty from reading as a fact), the attribution, the primary-source mark
    and the Admiralty code never drift between the two surfaces."""
    note = _LABEL_NOTE.get(c["label"], c["label"])
    attr = ""
    if c["label"] == "fact_attributed" and c["attributed_to"]:
        attr = f" to {_clean(c['attributed_to'])}"
    field = _clean(c["field"].replace("_", " "))
    mark = "[primary source] " if c.get("kind") == "primary" else ""
    code = f"`{c['rating']}` " if c.get("rating") else ""
    return [
        f"- {code}{mark}**{field}** ({note}{attr}): {_clean(c['value'])}",
        f'  - "{_clean(c["supporting_sentence"])}" ({_clean(_source_label(c))})',
    ]


def _render_reported_conditions(reported: list[dict[str, Any]]) -> list[str]:
    """Markdown for the Reported conditions subsection of the attack chain:
    grounded initial-access and prerequisite claims attributed to this CVE, each
    with its supporting sentence and source. Contradiction with the CVSS vector
    is left for the analyst to read; VALID does not adjudicate it."""
    if not reported:
        return []
    lines = [
        "**Reported conditions**",
        "_From source reporting, attributed to this CVE: how a threat actor gets in, "
        "and conditions a severity vector does not capture._",
        "",
    ]
    for c in reported:
        lines += _claim_line(c)
    lines.append("")
    return lines


def _render_chained_with(chain: list[dict[str, Any]]) -> list[str]:
    """Markdown for the exploit-chain subsection of the attack chain: claims where
    the source reports this CVE as used together with another vulnerability. The
    partners are the other chain members the reporting names by identifier; when
    none are named, the line says so rather than imply a single-flaw attack."""
    if not chain:
        return []
    lines = [
        "**Part of an exploit chain**",
        "_The source reports this CVE as used together with another vulnerability "
        "in one attack. Chain members it names by identifier are listed; read the "
        "quote for how they combine._",
        "",
    ]
    for c in chain:
        lines += _claim_line(c)
        partners = c.get("chain_partners") or []
        if partners:
            lines.append(
                "  - Chained with (as reported): " + ", ".join(_clean(p) for p in partners))
        elif c.get("chain_single_cve"):
            lines.append(
                "  - The other link in the chain is not identified by CVE in the reporting.")
        else:
            lines.append(
                "  - The other chain member is not resolved from the quote; read it.")
    lines.append("")
    return lines


def _source_label(c: dict[str, Any]) -> str:
    """How a claim's source reads in the report: the host for a followed primary
    source (source_id is just 'primary'), otherwise the feed id."""
    if c.get("kind") == "primary":
        return "primary: " + (urlsplit(c.get("url") or "").hostname or "source")
    return c["source"]


def _render_corroboration(corr: dict[str, Any]) -> list[str]:
    """One line counting corroboration by distinct cited source, with a note when
    outlets outnumber distinct sources (possible circular reporting)."""
    if not corr or corr.get("articles", 0) == 0:
        return []
    hosts = corr.get("cited_sources") or []
    outlets, articles = corr["outlets"], corr["articles"]
    tail = (
        f"citing {len(hosts)} distinct external source(s): "
        + ", ".join(_clean(h) for h in hosts)
        if hosts else "citing no captured external sources"
    )
    lines = [f"**Corroboration:** {articles} article(s) from {outlets} outlet(s), {tail}."]
    if corr.get("circular_hint"):
        lines.append(
            "_More outlets than distinct cited sources: the outlets may trace to "
            "the same source (possible circular reporting)._"
        )
    lines.append("")
    return lines


def _render_claims(claims: dict[str, Any]) -> list[str]:
    kept, dropped = claims.get("kept", []), claims.get("dropped", [])
    incomplete = claims.get("incomplete", 0)
    if not kept and not dropped and not incomplete:
        return []
    lines = [
        "## Claims", "",
        "_Proposed by Claude, then kept only where the code matched the supporting "
        "sentence verbatim in the source text. Quotes are cleaned for typography._",
        "",
        f"_{admiralty.legend()}_",
        "",
    ]
    if incomplete:
        lines += [
            f"Claim extraction did not complete for {incomplete} article(s) "
            "(a refusal, a truncation, or unreadable output); those articles need "
            "manual review.",
            "",
        ]
    # Claims grounded in a followed primary source first; the news-article claims
    # after. Prefer the primary source, which is what the reporting points to.
    for c in sorted(kept, key=lambda c: 0 if c.get("kind") == "primary" else 1):
        lines += _claim_line(c)
    if not kept:
        lines.append("No proposed claim survived grounding.")
    lines.append("")
    if dropped:
        lines += ["### Dropped claims (filtered, shown for audit)", ""]
        for c in dropped:
            lines.append(
                f"- _{_clean(c['drop_reason'])}_: {_clean(c['value'])} ({_clean(_source_label(c))})"
            )
        lines.append("")
    return lines


def _tier_rank(rubric: dict[str, Any]) -> dict[str, int]:
    return {t["name"]: i for i, t in enumerate(rubric.get("tiers", []))}


def sort_assessments(assessments: list[dict[str, Any]], rubric: dict[str, Any]) -> list[dict[str, Any]]:
    rank = _tier_rank(rubric)
    return sorted(assessments, key=lambda a: (rank.get(a["tier"], 99), -a["total"], a["cve_id"]))


def _cell(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _score_line(a: dict[str, Any]) -> str:
    return " / ".join(str(d["score"]) for d in a["dimensions"])


def _change(a: dict[str, Any]) -> str:
    prev = a.get("previous")
    if not prev:
        return "new"
    if prev["tier"] != a["tier"]:
        return f"tier changed from {prev['tier']}"
    diff = a["total"] - prev["total"]
    return f"{diff:+d}" if diff else "no change"


def render_item(a: dict[str, Any]) -> str:
    f = a["facts"]
    lines = [f"# {a['cve_id']}: {f['title']}", ""]
    lines += [
        f"**Tier:** {a['tier']} ({a['tier_meaning']})  ",
        f"**CARVER total:** {a['total']} of {a['max_total']}  ",
        f"**Scored:** {a['scored_at']} ({_change(a)})",
        "",
    ]
    if a["flags"]:
        lines.append("**Review flags**")
        lines += [f"- {fl}" for fl in a["flags"]]
        lines.append("")

    lines += [
        "## CARVER matrix",
        "",
        f"_{ASSUMPTION_LABEL}_",
        "",
        "| Dimension | Score | Rule applied | Evidence | Confidence |",
        "|---|---|---|---|---|",
    ]
    for d in a["dimensions"]:
        ev = "<br>".join(_cell(e) for e in d["evidence"]) or "None"
        lines.append(
            f"| {d['dimension']} | {d['score']} | {_cell(d['rule'])} | {ev} | {d['confidence']} |"
        )
    lines.append(f"| **Total** | **{a['total']}** | | | |")
    lines.append("")

    lines += ["## Verified facts", ""]
    if f.get("vendor") or f.get("product"):
        lines.append(f"- **Vendor and product:** {f.get('vendor') or '?'} {f.get('product') or ''}".rstrip())
    elif f.get("searchable"):
        lines.append(f"- **Searchable identifiers (from NVD CPE):** {f['searchable']}")
    if f.get("description"):
        lines.append(f"- **Description (NVD or KEV):** {f['description']}")
    if f.get("cvss"):
        c = f["cvss"]
        if c.get("origin") == "vulnrichment":
            src = c.get("source") or "CISA-ADP"
            provenance = f" (from CISA Vulnrichment, {src}; NVD has not published a vector)"
        else:
            provenance = ""
        lines.append(f"- **CVSS {c['version']}:** {c.get('base_score')} `{c['vector']}`{provenance}")
    if f.get("kev"):
        k = f["kev"]
        lines.append(
            f"- **KEV:** added {k['date_added']}, federal due date {k['due_date']}, "
            f"known ransomware use: {k['known_ransomware_use']}"
        )
    else:
        lines.append("- **KEV:** not listed")
    if f.get("epss"):
        e = f["epss"]
        lines.append(f"- **EPSS:** {e['score']:.4f} ({e['percentile'] * 100:.1f}th percentile) on {e['date']}")
    if f.get("nvd_status"):
        lines.append(f"- **NVD status:** {f['nvd_status']}")
    for label, key in (("Patch", "patch_refs"), ("Vendor advisory", "vendor_advisories"), ("Public exploit", "exploit_refs")):
        for url in f.get(key) or []:
            lines.append(f"- **{label}:** {url}")
    lines.append("")

    lines += attack_chain.render(
        f, reported_lines=(
            _render_reported_conditions(a.get("reported_conditions") or [])
            + _render_chained_with(a.get("chain") or [])))

    lines += ["## Source reporting", ""]
    # Rendered from a live query (attached by with_claims) so a reliability letter
    # rated after scoring, and articles linked since scoring, are reflected; falls
    # back to the frozen facts for any caller that did not attach it.
    source_rows = a.get("source_reporting")
    if source_rows is None:
        source_rows = f["articles"]
    if source_rows:
        lines += ["| Source | Reliability | Published | Article |", "|---|---|---|---|"]
        for art in source_rows:
            lines.append(
                f"| {_cell(art['source'])} | {_cell(art['reliability'] or 'unrated')} | "
                f"{_cell(art['published'])} | [{_cell(art['title'])}]({art['url']}) |"
            )
    else:
        lines.append("No news articles in the collection window mention this CVE.")
    lines.append("")

    primary = a.get("primary_sources") or []
    if primary:
        lines.append("**Primary sources followed**")
        for p in primary:
            lines.append(f"- [{_cell(p['title'] or p['url'])}]({p['url']})")
        lines.append("")

    lines += _render_corroboration(a.get("corroboration") or {})

    lines += _render_claims(a.get("claims") or {})
    return "\n".join(lines)


def render_index(assessments: list[dict[str, Any]], generated: str) -> str:
    lines = [
        "# CARVER assessment summary",
        "",
        f"Generated {generated}. {len(assessments)} items, highest priority first. "
        f"Scores are Criticality / Accessibility / Recuperability / Vulnerability / Effect / "
        f"Recognizability. {ASSUMPTION_LABEL}",
        "",
        "| Tier | CVE | Title | Total | C / A / R / V / E / R | Change | Flags |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in assessments:
        lines.append(
            f"| {a['tier']} | [{a['cve_id']}](items/{a['cve_id']}.md) | {_cell(a['facts']['title'])} | "
            f"{a['total']} | {_score_line(a)} | {_change(a)} | {len(a['flags'])} |"
        )
    lines += ["", "## Key terms", ""]
    lines += [f"- **{abbr}:** {full}" for abbr, full in KEY_TERMS]
    lines.append("")
    return "\n".join(lines)


def write_reports(assessments: list[dict[str, Any]], rubric: dict[str, Any], out_dir: str | Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    run_dir = Path(out_dir) / stamp
    (run_dir / "items").mkdir(parents=True, exist_ok=True)
    ordered = sort_assessments(assessments, rubric)
    for a in ordered:
        (run_dir / "items" / f"{a['cve_id']}.md").write_text(render_item(a), encoding="utf-8")
    (run_dir / "index.md").write_text(render_index(ordered, stamp), encoding="utf-8")
    (run_dir / "assessments.json").write_text(json.dumps(ordered, indent=2, default=str), encoding="utf-8")
    return run_dir
