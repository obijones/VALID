"""Markdown and JSON output for analyst review."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from urllib.parse import urlsplit

from . import admiralty, attack_chain, db, triage
from .claims import chain_cves, claim_cves
from .cvematrix import DIMENSION_NAMES, VARIES, group_summary
from .eei import build_brief
from .criticality import ASSUMPTION_LABEL
from .item_score import NONE_FITS, THREAT_LANDSCAPE, _canon, _is_sentinel, score_item
from .enrich.nvd import load_nvd
from .extract import extract_cves

# Claim fields that describe the attack chain, surfaced in the attack-chain
# section (Reported conditions) in addition to the general Claims audit list.
_REPORTED_FIELDS = {"initial_access", "prerequisite"}

KEY_TERMS = [
    ("CARVER", "Criticality, Accessibility, Recuperability, Vulnerability, Effect, Recognizability"),
    ("CVE", "Common Vulnerabilities and Exposures"),
    ("CVSS", "Common Vulnerability Scoring System (base score; v3.1 and v4.0 shown separately)"),
    ("EPSS", "Exploit Prediction Scoring System (probability of exploitation)"),
    ("KEV", "CISA Known Exploited Vulnerabilities catalog"),
    ("RCE", "remote code execution, derived from the CVE text (NVD description, any KEV name, Microsoft impact): Yes when it states remote code execution, or arbitrary code or command execution with a network attack vector; No when it does not; Unknown when there is no text, the CVE is rejected, or arbitrary code or command execution is stated but no attack vector is known"),
    ("Remotely exploitable", "read from the CVSS attack vector: Yes for a network vector, No for a known non-network vector (Adjacent, Local, Physical), Unknown when no CVSS vector is available"),
    ("MSRC", "Microsoft Security Response Center"),
    ("CISA", "Cybersecurity and Infrastructure Security Agency"),
    ("NVD", "National Vulnerability Database"),
    ("CNA", "CVE Numbering Authority"),
    ("ADP", "Authorized Data Publisher (here, CISA Vulnrichment)"),
    ("FUD", "fear, uncertainty and doubt"),
    ("varies and -", "in a merged (same-title) row, \"varies\" means the grouped CVEs do not share one value, so open each CVE's page for its own; \"-\" means the value was not available"),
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
        a["msrc"] = db.get_msrc(conn, cve)
        # Microsoft confirming exploitation is treated like a KEV listing for an
        # exploitation claim's credibility (owner decision, parity with tiering).
        msrc_exploited = a["msrc"] is not None and bool(a["msrc"]["exploited"])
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
                msrc_exploited=msrc_exploited,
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
        # Fix-lineage claims: this CVE reported as an incomplete/partial fix,
        # follow-up, bypass, variant or supersedence of another. Surfaced in its
        # own section, not the attack chain. Related CVEs resolve the same way as
        # chain members; _claim_dicts already kept each only under the CVEs it names.
        fixrel = [c for c in kept if c["field"] == "fix_relationship"]
        for c in fixrel:
            members = chain_cves(
                c["value"], c["supporting_sentence"], article_cve_set(c["article_id"]))
            c["related_cves"] = sorted(members - {cve.upper()})
            c["relation_single_cve"] = single_cve_article(c["article_id"])
        a["fix_relationships"] = fixrel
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
            if r["field"] in ("chained_with", "fix_relationship"):
                # A chaining or fix-lineage claim names other CVEs on purpose, so
                # the general filter would wrongly drop it. Keep it only under the
                # CVEs it relates (chain members, or the CVEs in the fix lineage):
                # claims_for_cve returns it under every CVE the article links, and a
                # contrastive or unrelated CVE on the same article must not inherit
                # it. The member-resolution (value, else sentence, else lone CVE) is
                # the same for both fields.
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


def _render_fix_relationship(rels: list[dict[str, Any]]) -> list[str]:
    """Markdown for the fix-lineage subsection: claims where the source reports
    this CVE as an incomplete or partial fix, a follow-up, a bypass, a variant or
    a supersedence of another vulnerability. Grounded and quote-backed; it is a
    boost for the analyst's investigation, not a verdict, so the quote carries the
    direction of the lineage and the related CVEs are listed where named."""
    if not rels:
        return []
    lines = [
        "## Related vulnerabilities (fix lineage)",
        "_The source reports this CVE as related to another through patching or a "
        "shared root cause (an incomplete fix, a follow-up, a bypass, a variant, or "
        "a supersedence), not used together in one attack. Read the quote for the "
        "direction; confirm against the vendor advisory before acting._",
        "",
    ]
    for c in rels:
        lines += _claim_line(c)
        related = c.get("related_cves") or []
        if related:
            lines.append(
                "  - Related CVEs (as reported): " + ", ".join(_clean(p) for p in related))
        elif c.get("relation_single_cve"):
            lines.append(
                "  - The related vulnerability is not identified by CVE in the reporting.")
        else:
            lines.append(
                "  - The related CVE is not resolved from the quote; read it.")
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


# ---- non-CVE items (Phase 3): triaged articles with no CVE, not scored yet ----

# The order types are shown in, and their analyst-facing labels.
_NONCVE_TYPE_ORDER = ("vendor_breach", "malware_campaign", "social_engineering", "vulnerability")
_NONCVE_TYPE_LABEL = {
    "vendor_breach": "Vendor breach",
    "malware_campaign": "Malware campaign",
    "social_engineering": "Social engineering",
    "vulnerability": "Vulnerability (no CVE yet)",
}
_KIND_LABEL = {
    "vendor_role": "Vendor role", "affected_count": "Affected count",
    "breached_service": "Breached service", "data_exposed": "Data exposed",
    "geographic_scope": "Geographic scope", "threat_actor": "Threat actor", "date": "Date",
    "malware_family": "Malware family", "targeted_systems": "Targeted systems",
    "delivery_vector": "Delivery vector", "targeted_function": "Targeted function",
    "lure": "Lure", "other": "Other",
}

# String-keyed view of the taxonomy in triage.py, so a stored type/kind string
# maps straight to the expected kinds without importing enum members here.
_EXPECTED_KINDS = {t.value: [k.value for k in kinds] for t, kinds in triage.EXPECTED_KINDS.items()}


def _kind_label(kind: str) -> str:
    return _KIND_LABEL.get(kind, kind.replace("_", " ").capitalize())


def _noncve_bucket(status: Any, typ: Any) -> str:
    if status == "ok" and typ and typ != "not_relevant":
        return "item"
    if status == "ok" and typ == "not_relevant":
        return "not_relevant"
    if status in ("review", "budget", "unavailable"):
        return "failed"
    return "untriaged"  # NULL: never triaged, or only at a stale content hash


def _noncve_source(r: sqlite3.Row, names: dict[str, str], reliability: dict[str, Any]) -> dict[str, Any]:
    sid = r["source_id"]
    return {
        "source": names.get(sid, sid), "reliability": reliability.get(sid),
        "published": r["published"], "url": r["url"], "title": r["title"],
        "article_id": r["id"],  # stable key for a per-source analyst action (detach)
    }


def _display_category(raw: Any) -> str | None:
    """The stored category/data level as the matcher sees it, for the JSON: a
    sentinel ("none fits", "not disclosed") is emitted in its canonical form even
    when the model copied the guide's trailing gloss, and the "(examples: ...)"
    suffix is stripped, so a consumer that compares strings is not tripped by a
    near-miss. (bucket and score_basis stay authoritative; this is display.)"""
    if raw is None:
        return None
    for sentinel in (NONE_FITS, "not disclosed"):
        if _is_sentinel(raw, sentinel):
            return sentinel
    return _canon(raw) or None


def _assignment(
    typ: str, rep: sqlite3.Row, kept: list[dict[str, Any]],
    category_override: str | None = None,
) -> dict[str, Any]:
    """The model's stored category picks, shaped for score_item. A data level is
    offered only when a data_exposed fact was kept, so the score never rests on
    the model's guess. An analyst category override, when given, replaces the
    model's category for scoring."""
    cat = category_override or rep["category"]  # None on a row triaged before category
    if typ == "vendor_breach":
        return {
            "role_category": cat,
            "data_sensitivity": rep["data_sensitivity"],
            "has_data_exposed": any(f["kind"] == "data_exposed" for f in kept),
        }
    if typ == "malware_campaign":
        return {"target_category": cat}
    if typ == "social_engineering":
        return {"function_category": cat}
    return {}


def _article_id(card_id: str) -> int | None:
    """The article id inside an "article:<n>" card/override id, or None."""
    kind, _, rest = (card_id or "").partition(":")
    return int(rest) if kind == "article" and rest.isdigit() else None


def _noncve_overlay(override_rows: list[sqlite3.Row]) -> dict[int, dict[str, sqlite3.Row]]:
    """Index non-CVE overrides by the article they name. Every non-CVE override is
    keyed on a member article id, which never changes, rather than the item id,
    which re-triage and re-clustering reset. A card is corrected when any of its
    member articles carries the override."""
    by_article: dict[int, dict[str, sqlite3.Row]] = {}
    for o in override_rows:
        aid = _article_id(o["target_id"])
        if aid is not None:
            by_article.setdefault(aid, {})[o["field"]] = o
    return by_article


class _Union:
    """Tiny union-find over group ids, for applying analyst merges."""

    def __init__(self) -> None:
        self.parent: dict[Any, Any] = {}

    def find(self, x: Any) -> Any:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: Any, b: Any) -> None:
        self.parent[self.find(a)] = self.find(b)


def build_non_cve_items(
    rows: list[sqlite3.Row], names: dict[str, str], reliability: dict[str, Any],
    rubrics: dict[str, Any] | None = None, criticality: dict[str, Any] | None = None,
    overrides: list[sqlite3.Row] | None = None,
) -> list[dict[str, Any]]:
    """Shape db.triaged_non_cve_items rows for the renderer, bucketing so every
    non-CVE article is surfaced exactly once. Relevant articles are grouped by
    their non_cve_item (so a story reported by several outlets is one card with
    several sources); an unassigned relevant article falls back to its own card.
    Rows arrive newest first, so a group's first member is its most recent
    report, which the card speaks from, including its category (owner rule: score
    from the newest source). Audit rows stay one per article.

    When `rubrics` and `criticality` are given, each item is role-scored from its
    stored category via score_item, and an item the model marked "none fits" is
    bucketed as threat_landscape (surfaced, not scored). When they are None (the
    rubric did not load), items are rendered without scores and the page says so,
    so the report still writes."""
    by_article = _noncve_overlay(overrides or [])
    # Pass 1: group item rows by their natural card (the non_cve_item, or the
    # article itself when unclustered), applying any analyst detach that splits an
    # article to its own card. row_order keeps the newest-first order so a group's
    # representative stays the latest report.
    groups: dict[tuple, list[sqlite3.Row]] = {}
    group_order: list[tuple] = []
    row_order: dict[int, int] = {}
    items: list[dict[str, Any]] = []
    for i, r in enumerate(rows):
        bucket = _noncve_bucket(r["status"], r["type"])
        if bucket != "item":
            items.append({
                "bucket": bucket, "type": r["type"], "review_reason": r["review_reason"],
                "sources": [_noncve_source(r, names, reliability)],
            })
            continue
        aid = r["id"]
        row_order[aid] = i
        if "detach" in by_article.get(aid, {}):
            gid: tuple = ("article", aid)
        else:
            gid = ("item", r["item_id"]) if r["item_id"] is not None else ("article", aid)
        if gid not in groups:
            groups[gid] = []
            group_order.append(gid)
        groups[gid].append(r)
    # Pass 2: apply analyst merges. A merge names a member article of each card, so
    # union the groups those two articles currently belong to. Keyed on article
    # ids, a merge survives the re-triage and re-clustering that reset item ids.
    where = {r["id"]: gid for gid, ms in groups.items() for r in ms}
    uf = _Union()
    for aid, fields in by_article.items():
        mo = fields.get("merge_into")
        if mo and aid in where:
            dest = _article_id(mo["value"])
            if dest in where:
                uf.union(where[aid], where[dest])
    merged: dict[tuple, list[sqlite3.Row]] = {}
    merged_order: list[tuple] = []
    for gid in group_order:
        root = uf.find(gid)
        if root not in merged:
            merged[root] = []
            merged_order.append(root)
        merged[root] += groups[gid]
    # Pass 3: build each card.
    for root in merged_order:
        members = sorted(merged[root], key=lambda m: row_order[m["id"]])
        rep = members[0]  # newest member: the card speaks from the latest report
        typ = rep["type"]
        # Card-level overrides are read from any member, the representative first,
        # so a correction holds even if the member it was keyed on is no longer rep.
        card_ov: dict[str, sqlite3.Row] = {}
        for m in members:
            for f, o in by_article.get(m["id"], {}).items():
                card_ov.setdefault(f, o)
        # Analyst marked the whole card not relevant: it leaves the items and goes
        # to the audit list with the analyst's reason, still surfaced exactly once.
        if "not_relevant" in card_ov:
            items.append({
                "bucket": "not_relevant", "type": typ,
                "review_reason": card_ov["not_relevant"]["reason"] or "analyst marked not relevant",
                "by_analyst": True,
                "sources": [_noncve_source(m, names, reliability) for m in members],
            })
            continue
        kept = json.loads(rep["facts_json"]) if rep["facts_json"] else []
        dropped = json.loads(rep["dropped_json"]) if rep["dropped_json"] else []
        present = {f["kind"] for f in kept}
        expected = _EXPECTED_KINDS.get(typ, [])
        item: dict[str, Any] = {
            "bucket": "item",
            "card_id": f"article:{rep['id']}",
            "article_ids": [m["id"] for m in members],
            "type": typ,
            "target": rep["target"],
            "target_grounded": bool(rep["target_grounded"]),
            "facts": kept,
            "dropped": dropped,
            "empty_kinds": [k for k in expected if k not in present],
            "dropped_kinds": {d["kind"] for d in dropped},
            "expected": expected,
            "first_seen": rep["item_first_seen"],
            "sources": [_noncve_source(m, names, reliability) for m in members],
            "score": None, "score_basis": None, "score_evidence": [],
            "score_flagged": False, "assumption_label": "",
            "category_rationale": rep["category_rationale"],
            # The model's picks in their cleaned, matcher-normalized form, for the
            # JSON. None when nothing is stored (a pre-category row).
            "category": _display_category(rep["category"]),
            "data_sensitivity": _display_category(rep["data_sensitivity"]),
        }
        cat_override = card_ov["category"]["value"] if "category" in card_ov else None
        if cat_override is not None:
            item["category"] = _display_category(cat_override)
            item["category_by_analyst"] = True
        if "ack" in card_ov:
            item["ack"] = {"note": card_ov["ack"]["value"] or "", "actor": card_ov["ack"]["actor"]}
        if rubrics is not None and criticality is not None:
            s = score_item(typ, _assignment(typ, rep, kept, cat_override), rubrics, criticality)
            item.update(score=s.score, score_basis=s.basis, score_evidence=s.evidence,
                        score_flagged=s.flagged, assumption_label=s.assumption_label)
            if s.basis == THREAT_LANDSCAPE:
                item["bucket"] = "threat_landscape"
        items.append(item)
    return items


def _noncve_source_line(s: dict[str, Any]) -> str:
    return (
        f"- **Source:** {_clean(s['source'])} ({_cell(s['reliability'] or 'unrated')}), "
        f"{_cell(s['published'])}: [{_clean(s['title'])}]({s['url']})"
    )


_SCORE_BASIS_LABEL = {
    "role": "organization role", "data_sensitivity": "data sensitivity",
    "targets": "targeted systems", "functions": "business function",
}
_SCORE_STATE_NOTE = {
    "threat_landscape": "Threat landscape: the model found no role category that fits. "
                        "Shown for awareness with its facts, not role scored.",
    "no_rubric": "Not role scored (vulnerabilities have no role rubric).",
    "not_categorized": "Triaged before category assignment; re-triage to role score it.",
    "unrecognized": "The model's category is not in the current rubric; needs review.",
}


def _noncve_score_line(it: dict[str, Any]) -> list[str]:
    basis = it.get("score_basis")
    if basis is None:  # the rubric did not load this run
        return ["- _Role score unavailable (the item rubric did not load this run)._"]
    lines: list[str] = []
    if it.get("score") is not None:
        why = _SCORE_BASIS_LABEL.get(basis, basis)
        lines.append(f"- **Role score:** {it['score']}/10 (by {why}). {_clean(it['assumption_label'])}")
        if it.get("score_evidence"):
            lines.append(f"    - _{_clean('; '.join(it['score_evidence']))}_")
        if it.get("score_flagged"):
            lines.append("    - _Flagged: a category did not resolve; see evidence and read the source._")
    else:
        note = _SCORE_STATE_NOTE.get(basis, "Not role scored.")
        lines.append(f"- _{note}_")
    return lines


_RATIONALE_CAP = 400  # one sentence; a runaway value is cut with a visible marker


def _noncve_rationale_line(it: dict[str, Any]) -> list[str]:
    raw = (it.get("category_rationale") or "").strip()
    if not raw:  # NULL (pre-migration) or "" (vulnerability / not_relevant): omit
        return []
    if len(raw) > _RATIONALE_CAP:
        raw = raw[:_RATIONALE_CAP].rstrip() + " ... (rationale truncated)"
    # Labeled as the model's classification, never a quoted fact, so the analyst
    # corrects it if it is wrong (memory: the analyst owns the business-use call).
    return [f"- **Why this category (the model's reasoning, not a quote from the "
            f"article, correct it if wrong):** {_clean(raw)}"]


def _render_non_cve_card(it: dict[str, Any]) -> list[str]:
    label = _NONCVE_TYPE_LABEL.get(it["type"], it["type"])
    target = _clean(it["target"]) if it["target"] else "(no target named)"
    lines = [f"### {label}: {target}", ""]
    if it["target"] and not it["target_grounded"]:
        lines += ["_Target not verified against the article text; read the source._", ""]
    lines += _noncve_score_line(it)
    lines += _noncve_rationale_line(it)
    n = len(it["sources"])
    if it.get("first_seen"):
        plural = "source" if n == 1 else "sources"
        lines.append(f"- **First reported:** {_cell(str(it['first_seen'])[:10])} ({n} {plural})")
    for s in it["sources"]:
        lines.append(_noncve_source_line(s))
    if n > 1:
        lines.append("- _The facts below, the role score, and the category reasoning are "
                     "from the most recent source; the other sources may add detail, so "
                     "read them too._")
    lines.append("- **Facts**")
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for fct in it["facts"]:
        by_kind.setdefault(fct["kind"], []).append(fct)

    def _emit(kind: str, facts: list[dict[str, Any]]) -> None:
        for fct in facts:
            lines.append(f"    - {_kind_label(kind)}: {_clean(fct['value'])}")
            # The verbatim sentence the value is grounded in, so the analyst can
            # check it without opening the article (mirrors _claim_line).
            if fct.get("supporting_sentence"):
                lines.append(f'      - "{_clean(fct["supporting_sentence"])}"')

    # Expected kinds in order: show each kept fact, or an honest empty marker
    # that says WHY it is empty.
    for kind in it["expected"]:
        if by_kind.get(kind):
            _emit(kind, by_kind[kind])
        else:
            why = ("proposed but not verified against the text"
                   if kind in it["dropped_kinds"]
                   else "not in the extracted facts; check the source")
            lines.append(f"    - {_kind_label(kind)}: not reported ({why})")
    # Any kept facts outside the expected set (for example `other`), after.
    for kind, facts in by_kind.items():
        if kind not in it["expected"]:
            _emit(kind, facts)
    if it["dropped"]:
        lines.append("- **Dropped facts (not grounded in the article)**")
        for d in it["dropped"]:
            lines.append(f"    - {_kind_label(d['kind'])}: {_clean(d['value'])} ({_cell(d.get('reason'))})")
    lines.append("")
    return lines


def _render_non_cve_audit(title: str, blurb: str, items: list[dict[str, Any]], *, reason: bool) -> list[str]:
    if not items:
        return []
    lines = [f"## {title}", "", blurb, ""]
    for it in items:
        tail = f" ({_clean(it['review_reason'])})" if reason and it.get("review_reason") else ""
        # One line per source: a model audit row carries one, but an analyst
        # not_relevant on a multi-article card carries all its members, and every
        # one must still appear (the exactly-once guarantee).
        for s in it["sources"]:
            lines.append(f"- [{_clean(s['title'])}]({s['url']}) ({_clean(s['source'])}){tail}")
    lines.append("")
    return lines


def _render_non_cve_cards(items: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for typ in _NONCVE_TYPE_ORDER:
        for it in [i for i in items if i["type"] == typ]:
            lines += _render_non_cve_card(it)
    return lines


def render_non_cve(items: list[dict[str, Any]]) -> str:
    lines = [
        "# Non-CVE items (role scored, not tiered)",
        "",
        "Feed articles with no CVE identifier, triaged into an item type with a "
        "grounded fact sheet and given a role score from the item rubric. These are "
        "a boost to an investigation, not a verdict: every fact is quoted from the "
        "article, the article link is always shown, and VALID makes no judgment "
        "about whether a named vendor is one the business uses. The role score "
        "assumes relevance (it is shown with each item) and these items are not "
        "folded into the CARVER total or a tier, so a lower score here does not "
        "mean low priority. Always read the source.",
        "",
    ]
    if any(i.get("score_basis") is None for i in items if i["bucket"] in ("item", "threat_landscape")):
        lines += ["_Role scores are unavailable this run because the item rubric "
                  "did not load. The items and their facts are shown without scores._", ""]
    real = [i for i in items if i["bucket"] == "item"]
    if real:
        lines += ["## Items", ""]
        lines += _render_non_cve_cards(real)
    else:
        lines += ["No non-CVE items were classified in this window.", ""]

    landscape = [i for i in items if i["bucket"] == "threat_landscape"]
    if landscape:
        lines += [
            "## Threat landscape",
            "",
            "The model found no role category that fits these items, so they are "
            "not scored. They are real, triaged items, shown for awareness with "
            "their facts and source links. Read the source.",
            "",
        ]
        lines += _render_non_cve_cards(landscape)

    lines += _render_non_cve_audit(
        "Reviewed, judged not security-relevant",
        "Classified not_relevant (policy, opinion, marketing). Shown so the call "
        "is visible, not silent; read the source if you disagree.",
        [i for i in items if i["bucket"] == "not_relevant"], reason=False)
    lines += _render_non_cve_audit(
        "Needs a human (triage did not complete)",
        "The model refused, was cut off, or the budget or API stopped the run. "
        "Read the source directly.",
        [i for i in items if i["bucket"] == "failed"], reason=True)
    lines += _render_non_cve_audit(
        "Not yet triaged",
        "No credential was set, or these arrived after the last triage run. They "
        "will be triaged on the next run.",
        [i for i in items if i["bucket"] == "untriaged"], reason=False)
    return "\n".join(lines)


def _non_cve_index_section(items: list[dict[str, Any]]) -> list[str]:
    if not items:
        return []
    counts: dict[str, int] = {}
    for it in items:
        key = it["type"] if it["bucket"] == "item" else it["bucket"]
        counts[key] = counts.get(key, 0) + 1
    n_cards = sum(1 for it in items if it["bucket"] in ("item", "threat_landscape"))
    lines = [
        "## Non-CVE items (role scored, not tiered)",
        "",
        f"{n_cards} non-CVE item(s) this window (role scored, not folded into a "
        f"CARVER tier), plus audit entries below. See [non-cve.md](non-cve.md).",
        "",
        "| Type or state | Count |",
        "|---|---|",
    ]
    order = list(_NONCVE_TYPE_ORDER) + ["threat_landscape", "not_relevant", "failed", "untriaged"]
    state_label = {"threat_landscape": "threat landscape", "not_relevant": "not relevant (audit)",
                   "failed": "needs a human (audit)", "untriaged": "not yet triaged (audit)"}
    for key in order:
        if key in counts:
            label = _NONCVE_TYPE_LABEL.get(key, state_label.get(key, key))
            lines.append(f"| {label} | {counts[key]} |")
    lines.append("")
    return lines


# Severity order spanning both rubric versions, so a mixed table (CARVER v1 rows
# not yet re-scored, alongside v2 rows) sorts by real severity instead of dropping
# every legacy tier to the bottom. v2 names and their v1 equivalents share a band.
_TIER_SEVERITY = {
    "EMERGENCY": 0, "Act now": 0,
    "MEDIUM": 1, "Prioritize": 1,
    "LOW": 2, "Routine": 2, "Awareness": 2,
}


def tier_severity(tier: str | None) -> int:
    """Lower sorts first (more severe). Unknown tiers sort last."""
    return _TIER_SEVERITY.get(tier or "", 99)


def _norm_total(total: Any, max_total: Any) -> float:
    """Total as a fraction of its own rubric's maximum, so a v1 /60 and a v2 /30
    score compare on the same footing within a severity band."""
    try:
        return float(total) / float(max_total) if total and max_total else 0.0
    except (TypeError, ValueError, ZeroDivisionError):
        return 0.0


def tier_sort_key(tier: str | None, total: Any, max_total: Any, tiebreak: str) -> tuple:
    return (tier_severity(tier), -_norm_total(total, max_total), tiebreak)


def sort_assessments(assessments: list[dict[str, Any]], rubric: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(assessments, key=lambda a: tier_sort_key(
        a["tier"], a["total"], a.get("max_total"), a["cve_id"]))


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
    # A rubric change (different maximum) makes a raw total diff meaningless; the
    # v1 and v2 tier names never coincide, so this only guards an edge case.
    if prev.get("max_total") and prev["max_total"] != a.get("max_total"):
        return "rescored on a new rubric"
    diff = a["total"] - prev["total"]
    return f"{diff:+d}" if diff else "no change"


def group_by_title(assessments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fold CVE assessments that share a tier and a (non-empty) title into one
    group, so a family of same-titled CVEs (e.g. several Vim advisories that all
    condense to the product boilerplate) renders as a single 'multiple' row
    instead of a wall of look-alike lines.

    Each group keeps its position at the first (highest-priority) member seen, and
    later members with the same key fold in even when other CVEs sit between them,
    so this does not assume the input is sorted. Within a group, members are
    ordered by total, descending. The grouping is purely presentational: every CVE
    keeps its own score and its own drill-in, so scoring and tiering are untouched.

    Returns a list of group dicts with the fields both the report and the dashboard
    templates render, so the two surfaces cannot drift apart:
      members      the assessments in the group (length 1 = an ordinary row)
      merged       True when the group holds more than one CVE
      tier, title  shared across the group
      total_min/max, total_label  ("35", or "32 to 35" for a range)
      flags        summed flag count across members
      change_label distinct Change values, joined (report only)
    """
    order: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for a in assessments:
        title = ((a.get("facts") or {}).get("title") or "").strip()
        key = (a.get("tier", ""), title)
        if title and key in by_key:
            by_key[key]["members"].append(a)
            continue
        group: dict[str, Any] = {"members": [a]}
        if title:
            by_key[key] = group
        order.append(group)

    out: list[dict[str, Any]] = []
    for group in order:
        members = sorted(group["members"], key=lambda m: m.get("total", 0), reverse=True)
        totals = [m.get("total", 0) for m in members]
        lo, hi = min(totals), max(totals)
        changes: list[str] = []
        for m in members:
            ch = _change(m)
            if ch not in changes:
                changes.append(ch)
        out.append({
            "members": members,
            "merged": len(members) > 1,
            "tier": members[0].get("tier", ""),
            "title": (members[0].get("facts") or {}).get("title", ""),
            "total_min": lo,
            "total_max": hi,
            "total_label": str(lo) if lo == hi else f"{lo} to {hi}",
            "flags": sum(len(m.get("flags") or []) for m in members),
            "change_label": ", ".join(changes),
        })
    return out


def attach_eei(conn: sqlite3.Connection, assessments: list[dict[str, Any]], max_chars: int) -> None:
    """Attach each CVE's stored EEI narrative, read at report time. The brief is
    rebuilt from the current facts, CARVER result and claims, so a narrative is
    marked stale when its stored source hash no longer matches: a re-extraction or
    re-score can leave a narrative that cites claims no longer kept, and a stale
    one is flagged, not shown. Only a publishable ('ok') narrative whose hash still
    matches is rendered as prose.

    A no-op when the database has no eei table yet: the read-only dashboard cannot
    run migrations, so a database written before the eei migration simply has no
    narratives rather than crashing the view."""
    if not db.has_table(conn, "eei"):
        return
    for a in assessments:
        row = db.get_eei(conn, a["cve_id"])
        if row is None:
            continue
        brief = build_brief(conn, a, max_chars)
        a["eei"] = {
            "status": row["status"],
            "summary": row["summary"],
            "assessment": row["assessment"],
            "review_reason": row["review_reason"],
            "stale": row["source_hash"] != brief.source_hash,
        }


def _render_eei(eei: dict[str, Any] | None) -> list[str]:
    """The analyst briefing section, or a one-line flag when the narrative is not
    publishable (held for review, stale, or deferred). Never renders unverified or
    out-of-date prose."""
    if not eei:
        return []
    status, stale = eei.get("status"), eei.get("stale")
    if status == "ok" and not stale:
        return [
            "## Analyst briefing",
            "",
            "_Written by Claude from the verified facts, the CARVER result, and this CVE's grounded claims only; no source article text._",
            "",
            (eei.get("summary") or "").strip(),
            "",
            (eei.get("assessment") or "").strip(),
            "",
        ]
    if status == "ok" and stale:
        note = "the underlying data changed since it was written; rerun the eei stage"
    elif status == "review":
        note = f"held for analyst review ({eei.get('review_reason') or 'checks failed'})"
    else:
        note = f"deferred ({status})"
    return [f"_Analyst briefing not shown: {note}._", ""]


def _render_msrc(m: Any) -> list[str]:
    """A vendor-attributed line for a CVE Microsoft has published on, shown only
    when MSRC adds a signal beyond NVD: Microsoft's own exploited or publicly-
    disclosed flag, or that the CVE was published outside the monthly Patch Tuesday
    release. Wording is factual (no 'emergency'); the out-of-band phrase is used
    because an early or out-of-cycle release is not by itself an emergency."""
    if not m:
        return []
    clauses: list[str] = []
    if m["exploited"]:
        clauses.append((m["exploitation_status"] or "Exploitation detected").lower())
    if m["publicly_disclosed"]:
        clauses.append("publicly disclosed")
    if m["out_of_band"]:
        clauses.append("published outside the monthly Patch Tuesday release")
    if not clauses:
        return []
    return [f"- **Microsoft Security Response Center (MSRC):** {'; '.join(clauses)}. "
            f"Update guide: {m['update_guide_url']}"]


def render_item(a: dict[str, Any], mx: dict[str, Any] | None = None) -> str:
    f = a["facts"]
    lines = [f"# {a['cve_id']}: {f['title']}", ""]
    lines += [
        f"**Tier:** {a['tier']} ({a['tier_meaning']})  ",
        *([f"**Tier basis:** {a['tier_evidence']}  "] if a.get("tier_evidence") else []),
        f"**CARVER total:** {a['total']} of {a['max_total']}  ",
        f"**Scored:** {a['scored_at']} ({_change(a)})",
        "",
    ]
    if a["flags"]:
        lines.append("**Review flags**")
        lines += [f"- {fl}" for fl in a["flags"]]
        lines.append("")

    lines += _render_eei(a.get("eei"))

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
    lines += _render_msrc(a.get("msrc"))
    if f.get("epss"):
        e = f["epss"]
        lines.append(f"- **EPSS:** {e['score']:.4f} ({e['percentile'] * 100:.1f}th percentile) on {e['date']}")
    if f.get("nvd_status"):
        lines.append(f"- **NVD status:** {f['nvd_status']}")
    if mx:
        # Derived from the current records (matches the summary table), so these can
        # differ from the scoring-time CVSS above; shown so a merged "varies" resolves.
        # Both are verdicts read from data, not confirmations, so the basis is named.
        lines.append(
            f"- **Remote code execution (RCE), derived from the CVE text:** "
            f"{_verdict_cell(mx.get('rce'))}")
        lines.append(
            f"- **Remotely exploitable, derived from the CVSS attack vector:** "
            f"{_verdict_cell(mx.get('remote'))}")
        v31 = mx.get("cvss_v31")
        v40 = mx.get("cvss_v40")
        lines.append(f"- **CVSS 3.1 base score (current):** "
                     f"{f'{v31:.1f}' if v31 is not None else '-'}")
        lines.append(f"- **CVSS 4.0 base score (current):** "
                     f"{f'{v40:.1f}' if v40 is not None else '-'}")
    for label, key in (("Patch", "patch_refs"), ("Vendor advisory", "vendor_advisories"), ("Public exploit", "exploit_refs")):
        for url in f.get(key) or []:
            lines.append(f"- **{label}:** {url}")
    lines.append("")

    lines += attack_chain.render(
        f, reported_lines=(
            _render_reported_conditions(a.get("reported_conditions") or [])
            + _render_chained_with(a.get("chain") or [])))

    lines += _render_fix_relationship(a.get("fix_relationships") or [])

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


def _attach_live(
    conn: sqlite3.Connection, cfg: Any, config_dir: Any,
    assessments: list[dict[str, Any]],
) -> None:
    """Attach live claims (and the EEI narrative when the eei config loads) to the
    assessments in place, with the same guards the report uses. No-op on an empty
    list. Shared by the report, the `run` command and the dashboard so the three
    never drift in what they show."""
    from .collectors.primary import load_primary_config
    from .config import ConfigError
    from .llm.config import load_llm_config

    if not assessments:
        return
    srcs = cfg.sources.get("sources", [])
    reliability = {s["id"]: s.get("reliability") for s in srcs}
    names = {s["id"]: s.get("name", s["id"]) for s in srcs}
    try:
        primary_letter = load_primary_config(config_dir).reliability
    except ConfigError:
        primary_letter = None
    with_claims(conn, assessments, reliability=reliability, names=names,
                primary_letter=primary_letter)
    try:
        eei_chars = load_llm_config(config_dir).eei.max_chars
    except ConfigError:
        eei_chars = None
    if eei_chars is not None:
        attach_eei(conn, assessments, eei_chars)


def assemble_day(
    conn: sqlite3.Connection, cfg: Any, config_dir: Any, days: int | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """A day's CVE assessments (with live claims and EEI attached) and its non-CVE
    items, exactly as the report builds them. Returns (assessments, non_cve)."""
    import logging
    from .pipeline import since_iso
    from .config import ConfigError, load_item_rubrics

    since = since_iso(days)
    assessments = db.latest_assessments(conn, since)
    srcs = cfg.sources.get("sources", [])
    reliability = {s["id"]: s.get("reliability") for s in srcs}
    names = {s["id"]: s.get("name", s["id"]) for s in srcs}
    item_rubrics = None
    try:
        item_rubrics = load_item_rubrics(config_dir, cfg.criticality)
    except ConfigError as exc:
        logging.getLogger("valid.report").warning("Item rubric did not load: %s", exc)
    overrides = db.all_overrides(conn, "non_cve") if db.has_table(conn, "analyst_overrides") else []
    non_cve = build_non_cve_items(
        db.triaged_non_cve_items(conn, since), names, reliability,
        rubrics=item_rubrics, criticality=cfg.criticality, overrides=overrides)
    _attach_live(conn, cfg, config_dir, assessments)
    return assessments, non_cve


def load_one_cve(
    conn: sqlite3.Connection, cfg: Any, config_dir: Any, cve_id: str,
) -> dict[str, Any] | None:
    """The latest assessment for one CVE, with live claims and EEI attached,
    found regardless of the review window so a link from a wide-window index does
    not 404 under the default window. Returns None if the CVE is not assessed."""
    want = (cve_id or "").upper()
    for a in db.latest_assessments(conn, None):
        if (a.get("cve_id") or "").upper() == want:
            _attach_live(conn, cfg, config_dir, [a])
            return a
    return None


def load_many_cves(
    conn: sqlite3.Connection, cfg: Any, config_dir: Any, cve_ids: Any,
) -> dict[str, dict[str, Any]]:
    """The latest assessment for each requested CVE, with live claims and EEI
    attached, keyed by upper-cased CVE id. Scans assessments and attaches once for
    the whole set (not per CVE), so a large export stays linear. A CVE with no
    assessment is simply absent from the result."""
    want = {(c or "").upper() for c in cve_ids}
    found: dict[str, dict[str, Any]] = {}
    for a in db.latest_assessments(conn, None):
        key = (a.get("cve_id") or "").upper()
        if key in want:
            found.setdefault(key, a)
    _attach_live(conn, cfg, config_dir, list(found.values()))
    return found


def _kev_cell(v: Any) -> str:
    if v == VARIES:
        return "varies"
    if v is None:
        return "-"
    return "Yes" if v else "No"


def _num_cell(v: Any, places: int) -> str:
    if v == VARIES:
        return "varies"
    if v is None:
        return "-"
    return f"{v:.{places}f}"


def _verdict_cell(v: Any) -> str:
    # RCE / Remotely exploitable: "Yes"/"No"/"Unknown", "varies" in a merged row, or "-"
    # when the CVE has no stored facts at all (never silently "No").
    return v if v in ("Yes", "No", "Unknown", VARIES) else "-"


def _matrix_cells(mx: dict[str, Any] | None) -> str:
    """The six matrix columns (CISA KEV, EPSS, CVSS 3.1, CVSS 4.0, RCE, Remotely
    exploitable) for one CVE, as a trailing table fragment. Dash across all six when the
    CVE has no facts."""
    if not mx:
        return " - | - | - | - | - | - |"
    return (f" {_kev_cell(mx.get('kev'))} | {_num_cell(mx.get('epss'), 4)} | "
            f"{_num_cell(mx.get('cvss_v31'), 1)} | {_num_cell(mx.get('cvss_v40'), 1)} | "
            f"{_verdict_cell(mx.get('rce'))} | {_verdict_cell(mx.get('remote'))} |")


def _matrix_summary_cells(summary: dict[str, Any]) -> str:
    """The six matrix columns for a merged (same-title) row: a shared value or varies."""
    return (f" {_kev_cell(summary['kev'])} | {_num_cell(summary['epss'], 4)} | "
            f"{_num_cell(summary['cvss_v31'], 1)} | {_num_cell(summary['cvss_v40'], 1)} | "
            f"{_verdict_cell(summary['rce'])} | {_verdict_cell(summary['remote'])} |")


def _scale(a: dict[str, Any]) -> str:
    # Per-dimension maximum (a sixth of the total maximum: v2 /30 -> 5, legacy v1 /60 ->
    # 10), appended to the score cell so the mixed scales never read as one.
    return f" (of {max(1, int(a.get('max_total') or 30) // 6)})"


def render_index(
    assessments: list[dict[str, Any]], generated: str,
    non_cve: list[dict[str, Any]] | None = None,
    facts: dict[str, dict[str, Any]] | None = None,
) -> str:
    facts = facts or {}
    lines = [
        "# CARVER assessment summary",
        "",
        f"Generated {generated}. {len(assessments)} CVE item(s), highest priority first. "
        f"Scores are Criticality / Accessibility / Recuperability / Vulnerability / Effect / "
        f"Recognizability, each shown with its per-dimension maximum. {ASSUMPTION_LABEL}",
        "",
        "CISA KEV and EPSS here are read from the current data; a CVE's own page shows the "
        "values from when it was scored, so the two can differ.",
        "",
    ]
    if assessments:
        lines += [
            "| Tier | CVE | Title | Total | C / A / R / V / E / R | CISA KEV | EPSS | "
            "CVSS 3.1 | CVSS 4.0 | RCE | Remotely exploitable | Change | Flags |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for g in group_by_title(assessments):
            if not g["merged"]:
                a = g["members"][0]
                total = f"{a['total']}/{a['max_total']}" if a.get("max_total") else str(a["total"])
                lines.append(
                    f"| {a['tier']} | [{a['cve_id']}](items/{a['cve_id']}.md) | {_cell(a['facts']['title'])} | "
                    f"{total} | {_score_line(a)}{_scale(a)} |"
                    f"{_matrix_cells(facts.get(a['cve_id']))} {_change(a)} | {len(a['flags'])} |"
                )
            else:
                # Raw HTML is disabled when index.md is rendered to the dashboard,
                # so the merged cell uses plain markdown links (not a <details>
                # disclosure like the two dashboard tables), each CVE kept with its
                # own drill-in link and score. The group shares a tier, and the v1
                # and v2 tier names never coincide, so one maximum covers the group.
                mmax = g["members"][0].get("max_total")
                def _mt(t: Any) -> str:
                    return f"{t}/{mmax}" if mmax else str(t)
                links = ", ".join(
                    f"[{m['cve_id']}](items/{m['cve_id']}.md) ({_mt(m['total'])})"
                    for m in g["members"]
                )
                total = f"{g['total_label']}/{mmax}" if mmax else g["total_label"]
                # group_summary reads each member's `mx`; attach to throwaway copies so
                # the assessment dicts (also dumped to assessments.json) stay untouched.
                summary = group_summary(
                    [{**m, "mx": facts.get(m["cve_id"])} for m in g["members"]])
                dim_scores = " / ".join(str(summary["dims"][d]) for d in DIMENSION_NAMES)
                scale = f" (of {max(1, int(mmax or 30) // 6)})"
                lines.append(
                    f"| {g['tier']} | multiple: {links} | {_cell(g['title'])} | "
                    f"{total} | {dim_scores}{scale} |{_matrix_summary_cells(summary)} "
                    f"{_cell(g['change_label'])} | {g['flags']} |"
                )
    else:
        lines.append("No CVE items in the collection window.")
    lines.append("")
    lines += _non_cve_index_section(non_cve or [])
    lines += ["## Key terms", ""]
    lines += [f"- **{abbr}:** {full}" for abbr, full in KEY_TERMS]
    lines.append("")
    return "\n".join(lines)


def _non_cve_ordered(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Scored items then threat-landscape items, each by _NONCVE_TYPE_ORDER and
    newest first within a type: the SAME order non-cve.md shows, deliberately NOT
    sorted by score (ranking non-CVE items is the deferred tier decision, and the
    score is not comparable across items). A consumer sorts by role_score itself."""
    out: list[dict[str, Any]] = []
    for bucket in ("item", "threat_landscape"):
        for typ in _NONCVE_TYPE_ORDER:
            out += [i for i in items if i["bucket"] == bucket and i["type"] == typ]
    return out


def non_cve_item_json(it: dict[str, Any]) -> dict[str, Any]:
    """A stable JSON projection of one scored or threat-landscape non-CVE item.
    Built explicitly (not the render dict, which carries a non-serializable set),
    and NOT passed through _clean: this is a machine artifact, so strings are
    verbatim, matching the CVE side of assessments.json."""
    return {
        "bucket": it["bucket"],
        "item_type": it["type"],
        "target": it["target"] or None,
        "target_grounded": it["target_grounded"],
        "category": it.get("category"),
        "data_sensitivity": it.get("data_sensitivity"),
        "category_rationale": (it.get("category_rationale") or None),
        "role_score": it["score"],
        "score_basis": it["score_basis"],
        "score_flagged": it["score_flagged"],
        # The derivation: both breach axes, or "data ignored: no grounded fact".
        "score_evidence": list(it.get("score_evidence") or []),
        "assumption_label": it["assumption_label"] or None,
        "first_reported": it.get("first_seen"),
        "facts": [
            {"kind": f["kind"], "value": f["value"],
             "supporting_sentence": f.get("supporting_sentence")}
            for f in it["facts"]
        ],
        "dropped_facts": [
            {"kind": d["kind"], "value": d["value"], "reason": d.get("reason")}
            for d in it["dropped"]
        ],
        "empty_fact_kinds": list(it["empty_kinds"]),
        "sources": it["sources"],
    }


def _non_cve_audit_json(it: dict[str, Any]) -> dict[str, Any]:
    """An audit-bucket article (not_relevant, failed, untriaged) for the JSON, so a
    model-only not_relevant call or a failed article is never a silent drop here
    either (the same exactly-once guarantee the page gives)."""
    return {
        "bucket": it["bucket"],
        "item_type": it.get("type"),
        "review_reason": it.get("review_reason"),
        "sources": it["sources"],
    }


def non_cve_json(non_cve: list[dict[str, Any]]) -> dict[str, Any]:
    """The non-CVE half of assessments.json: the cards under non_cve_items (the
    analog of a CVE assessment), the audit articles under non_cve_audit (so the
    exactly-once invariant holds in the JSON too), and a flag that is false only
    when the item rubric failed to load (score_basis is null throughout)."""
    cards = [i for i in non_cve if i["bucket"] in ("item", THREAT_LANDSCAPE)]
    audit = [i for i in non_cve if i["bucket"] not in ("item", THREAT_LANDSCAPE)]
    scoring_available = not any(i["score_basis"] is None for i in cards)
    return {
        "non_cve_scoring_available": scoring_available,
        "non_cve_items": [non_cve_item_json(i) for i in _non_cve_ordered(cards)],
        "non_cve_audit": [_non_cve_audit_json(i) for i in audit],
    }


def write_reports(
    assessments: list[dict[str, Any]], rubric: dict[str, Any], out_dir: str | Path,
    non_cve: list[dict[str, Any]] | None = None,
    facts: dict[str, dict[str, Any]] | None = None,
) -> Path:
    """`facts` is the per-CVE matrix columns (from cvematrix.row_facts), keyed by CVE id;
    omit it (or pass {}) to write the report without those columns."""
    facts = facts or {}
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    run_dir = Path(out_dir) / stamp
    (run_dir / "items").mkdir(parents=True, exist_ok=True)
    ordered = sort_assessments(assessments, rubric)
    for a in ordered:
        (run_dir / "items" / f"{a['cve_id']}.md").write_text(
            render_item(a, facts.get(a["cve_id"])), encoding="utf-8")
    (run_dir / "index.md").write_text(
        render_index(ordered, stamp, non_cve, facts), encoding="utf-8")
    # assessments.json is now an object: CVE assessments under cve_items (the old
    # bare array), non-CVE items and audit alongside. Nothing read the old array.
    payload = {"generated": stamp, "cve_items": ordered, **non_cve_json(non_cve or [])}
    (run_dir / "assessments.json").write_text(
        json.dumps(payload, indent=2, default=str), encoding="utf-8")
    if non_cve:
        (run_dir / "non-cve.md").write_text(render_non_cve(non_cve), encoding="utf-8")
    return run_dir
