"""Phase 4 EEI (Essential Elements of Information) writer: the Pydantic schema the
model fills, the deterministic brief it writes from, and the code-checks that
verify the draft. The split mirrors claims.py / triage.py: the schema and the
pure checks live here, the stage wiring lives in eei_extract.py.

The writer never sees raw article text. Its only input is the brief built here:
the CARVER result, the enrichment facts (NVD, KEV, EPSS), and the subject CVE's
own verified claim VALUES (scoped by claim_cves, never a sibling CVE's claim from
a multi-CVE roundup, and never a supporting sentence or article title). The brief
is therefore the single grounding corpus: every number, date and CVE id in the
draft must trace back to it.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from . import db
from .claims import claim_cves
from .extract import CVE_RE, content_hash, extract_cves


class EEIDraft(BaseModel):
    """At most two short paragraphs. Strict structured output needs every field
    required (no defaults), so both are always sent. `summary`: what happened and
    what is affected. `assessment`: exploitation status, patch status, and the
    recommended action, answer first. Each must be a single paragraph (the checks
    reject an internal blank line, so the pair is at most two paragraphs)."""

    summary: str
    assessment: str


@dataclass(frozen=True)
class Brief:
    cve_id: str
    text: str
    source_hash: str


# A draft may use a hyphen-minus (U+002D) but never these: the owner bans em and
# en dashes (and their relatives) everywhere.
_BANNED_DASHES = "‐‑‒–—―−"
_NUM_TOKEN = re.compile(r"\d+(?:\.\d+)*")
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_THOUSANDS = re.compile(r"(?<=\d),(?=\d)")


def _yn(value: Any) -> str:
    return "yes" if value else "no"


def _scoped_claim_lines(conn: sqlite3.Connection, cve_id: str) -> list[str]:
    """Verified claim values that are actually about this CVE. A roundup article
    links many CVEs and claims_for_cve returns all of them, so each claim is
    re-attributed with claim_cves and kept only if it resolves to this CVE. The
    supporting sentence is used for attribution here but never put in the brief."""
    up = cve_id.upper()
    lines: list[str] = []
    for r in db.claims_for_cve(conn, cve_id, "kept"):
        art_cves = {
            x["cve_id"].upper()
            for x in conn.execute(
                "SELECT cve_id FROM article_cves WHERE article_id = ?", (r["article_id"],)
            )
        }
        if up in claim_cves(r["value"], r["supporting_sentence"], art_cves):
            lines.append(f"- {r['field']}: {r['value']}")
    return lines


def build_brief(conn: sqlite3.Connection, assessment: dict[str, Any], max_chars: int) -> Brief:
    """Assemble the trusted brief for one CVE from the CARVER result, enrichment
    facts, and the CVE's own scoped claim values. Numbers are written exactly as
    the model should cite them; dimension scores are left out (small integers
    would spuriously ground any number), the dimension rules are kept."""
    cve = assessment["cve_id"]
    f = assessment.get("facts") or {}
    parts: list[str] = [f"CVE: {cve}"]

    if f.get("vendor") or f.get("product"):
        parts.append(f"Vendor and product: {(f.get('vendor') or '?')} {(f.get('product') or '')}".rstrip())
    if f.get("description"):
        parts.append(f"Description (NVD or KEV): {f['description']}")
    if f.get("nvd_status"):
        parts.append(f"NVD status: {f['nvd_status']}")
    c = f.get("cvss")
    if c and c.get("base_score") is not None:
        parts.append(f"CVSS {c.get('version')} base score: {c['base_score']:g}")
    k = f.get("kev")
    if k:
        parts.append(
            f"Listed in CISA KEV: added {k['date_added']}, remediation due {k['due_date']}, "
            f"known ransomware use: {k['known_ransomware_use']}"
        )
    else:
        parts.append("Not listed in CISA KEV")
    e = f.get("epss")
    if e and e.get("score") is not None and e.get("percentile") is not None:
        parts.append(
            f"EPSS exploitation probability: {e['score']:.2f} "
            f"({round(e['percentile'] * 100)}th percentile)"
        )
    parts.append(f"Public exploit references on file: {len(f.get('exploit_refs') or [])}")
    parts.append(f"Patch references on file: {len(f.get('patch_refs') or [])}")

    parts.append("")
    parts.append(f"CARVER tier: {assessment.get('tier')} ({assessment.get('tier_meaning')})")
    parts.append(f"CARVER total: {assessment.get('total')} of {assessment.get('max_total')}")
    if assessment.get("tier_evidence"):
        parts.append(f"Tier basis: {assessment['tier_evidence']}")
    for dim in assessment.get("dimensions") or []:
        if dim.get("rule"):
            parts.append(f"- {dim['dimension']}: {dim['rule']}")

    claim_lines = _scoped_claim_lines(conn, cve)
    parts.append("")
    if claim_lines:
        parts.append("Verified claims about this CVE:")
        parts.extend(claim_lines)
    else:
        parts.append("No verified article claims are attributed to this CVE; use the facts above only.")

    text = "\n".join(parts)[:max_chars]
    return Brief(cve_id=cve, text=text, source_hash=content_hash(text))


# ---- deterministic checks over a draft ----


def _norm_num(token: str) -> str:
    """Fold an all-zero fractional part so '10.0' matches '10' and '94.0' matches
    '94'. A real fractional ('9.8') or a dotted version ('7.0.16') is untouched,
    so versions stay distinct."""
    if "." in token:
        head, frac = token.split(".", 1)
        if set(frac) <= {"0"}:
            return head
    return token


def _number_corpus(text: str) -> set[str]:
    """Citable numbers in text, with CVE ids and ISO dates removed first so a
    year or day component cannot ground an unrelated count, thousands separators
    folded so '12,000' matches '12000', and all-zero fractions folded so a draft's
    '10' matches a brief's '10.0'."""
    stripped = _DATE.sub(" ", CVE_RE.sub(" ", text))
    stripped = _THOUSANDS.sub("", stripped)
    return {_norm_num(t) for t in _NUM_TOKEN.findall(stripped)}


def _acronym_ok(text: str, acronym: str, expansion: str) -> bool:
    """True if the acronym is absent, or expanded at or before its first use.
    Accepts 'expansion (ACR)' and 'ACR (expansion)' and an expansion appearing
    earlier in the prose; rejects a bare acronym and one expanded only later."""
    low = text.lower()
    m = re.search(rf"(?<![A-Za-z]){re.escape(acronym.lower())}(?![A-Za-z])", low)
    if not m:
        return True
    exp = expansion.lower()
    exp_pos = low.find(exp)
    if exp_pos == -1:
        return False
    # Expansion must sit before the acronym, or immediately after it in parens.
    return exp_pos <= m.start() + len(acronym) + 4


def check_eei(
    draft: EEIDraft,
    brief: Brief,
    *,
    acronyms: tuple[tuple[str, str], ...],
    banned_phrases: tuple[str, ...],
) -> list[str]:
    """Every reason the draft is not publishable, empty if it passes. The brief
    is the grounding corpus. Ordered so the most structural problems come first."""
    reasons: list[str] = []
    fields = {"summary": draft.summary, "assessment": draft.assessment}

    # 1. Two single paragraphs.
    for name, body in fields.items():
        if not (body or "").strip():
            reasons.append(f"empty_{name}")
        elif re.search(r"\n[ \t]*\n", body):
            reasons.append(f"multiple_paragraphs_in_{name}")

    whole = f"{draft.summary}\n{draft.assessment}"

    # 2. No em or en dashes.
    if any(ch in whole for ch in _BANNED_DASHES):
        reasons.append("em_or_en_dash")

    # 3. No banned FUD phrasing.
    low = whole.lower()
    for phrase in banned_phrases:
        if phrase.lower() in low:
            reasons.append(f"banned_phrase:{phrase}")

    # 4. Every CVE id must appear in the brief (CVE stays a bare label).
    brief_cves = {c.upper() for c in extract_cves(brief.text)}
    for cve in extract_cves(whole):
        if cve.upper() not in brief_cves:
            reasons.append(f"ungrounded_cve:{cve}")

    # 5. Every date must appear in the brief.
    brief_dates = set(_DATE.findall(brief.text))
    for d in _DATE.findall(whole):
        if d not in brief_dates:
            reasons.append(f"ungrounded_date:{d}")

    # 6. Every remaining number must trace to the brief (the hallucination gate).
    brief_nums = _number_corpus(brief.text)
    for n in _number_corpus(whole):
        if n not in brief_nums:
            reasons.append(f"ungrounded_number:{n}")

    # 7. Acronyms expanded on first use.
    for acr, expansion in acronyms:
        if not _acronym_ok(whole, acr, expansion):
            reasons.append(f"acronym_not_expanded:{acr}")

    return reasons
