"""Phase 2a: claim extraction schema and the deterministic grounding and FUD
filter.

The model (Claude Sonnet) proposes atomic claims about an article; this module
decides which survive. The split is deliberate and matches the project's "code
decides facts, the model reads and writes" rule: nothing here calls a model or
touches the database, so every rule is unit-testable offline. The extraction
runner (the model call) and storage wiring live elsewhere.

What the filter enforces:
  - Grounding: the model's supporting sentence must appear in the exact article
    text we sent, after a documented normalization (whitespace, case, curly
    quotes, dashes, non-breaking spaces). A quote with an ellipsis is rejected
    outright. This is what catches an injected or fabricated quote.
  - Value grounding: any CVE id or numeric token (a version, a count) in the
    claim value must appear verbatim in that same sentence, so the model cannot
    attach a fabricated version or a changed CVE digit to a real sentence.
  - Attribution grounding: a claim labelled an attributed fact must name a
    source, and that source must appear in the sentence or the article.
  - CVE verification: a CVE named in a claim value must be one the code already
    linked to this article (article_cves), never one the model introduces alone.
  - Label filter: speculation and amplification are dropped; attributed and
    unattributed facts are kept; stated uncertainty is kept (information, not
    fear, uncertainty and doubt), to be shown labelled unconfirmed.

Dropped claims are not discarded: the caller stores them so the analyst can
audit the filter.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from enum import Enum

from pydantic import BaseModel

from .extract import extract_cves

# ---------------------------------------------------------------------------
# The model's output shape. Kept strict (closed enums) so the API's structured
# output can validate it and the model cannot invent a field or a label.
# ---------------------------------------------------------------------------


class ClaimLabel(str, Enum):
    """The fear, uncertainty and doubt (FUD) taxonomy. The first three are kept;
    speculation is dropped."""

    FACT_ATTRIBUTED = "fact_attributed"
    FACT_UNATTRIBUTED = "fact_unattributed"
    STATED_UNCERTAINTY = "stated_uncertainty"
    SPECULATION = "speculation"


class ClaimField(str, Enum):
    """What the claim is about. `other` is a catch-all so the model is never
    forced to mislabel; it still has to ground the claim."""

    AFFECTED_PRODUCT = "affected_product"
    AFFECTED_VERSIONS = "affected_versions"
    EXPLOITATION_STATUS = "exploitation_status"
    PATCH_STATUS = "patch_status"
    THREAT_ACTOR = "threat_actor"
    INITIAL_ACCESS = "initial_access"
    PREREQUISITE = "prerequisite"
    CHAINED_WITH = "chained_with"
    FIX_RELATIONSHIP = "fix_relationship"
    IMPACT = "impact"
    CVE_ID = "cve_id"
    OTHER = "other"


class Claim(BaseModel):
    # No field carries a default: the API's strict structured output requires
    # every property to be required, so a default would leave a property out of
    # the schema's `required` list and the request could be rejected. A claim
    # with no source still sends attributed_to as null.
    field: ClaimField
    value: str
    supporting_sentence: str
    label: ClaimLabel
    attributed_to: str | None


class ClaimExtraction(BaseModel):
    claims: list[Claim]


KEPT_LABELS = {
    ClaimLabel.FACT_ATTRIBUTED,
    ClaimLabel.FACT_UNATTRIBUTED,
    ClaimLabel.STATED_UNCERTAINTY,
}

# ---------------------------------------------------------------------------
# Normalization and grounding.
# ---------------------------------------------------------------------------

# Characters that differ only typographically between a feed's text and a
# human-readable quote. Trafilatura output is full of curly quotes, so mapping
# them is what makes an exact substring match reliable. Dashes are folded to a
# hyphen; a non-breaking space to a space (NFKC already does the latter, this is
# belt and braces).
_TYPO = str.maketrans(
    {
        "‘": "'",
        "’": "'",
        "‚": "'",
        "‛": "'",
        "′": "'",
        "“": '"',
        "”": '"',
        "„": '"',
        "‟": '"',
        "″": '"',
        "‐": "-",
        "‑": "-",
        "‒": "-",
        "–": "-",
        "—": "-",
        "―": "-",
        "−": "-",
        " ": " ",
    }
)
_WS = re.compile(r"\s+")
_ELLIPSIS = ("...", "…")
# A version or numeric token: a digit run, optionally dotted (2, 2.3, 8.3.0).
_NUM_TOKEN = re.compile(r"\d+(?:\.\d+)*")
# Negation markers, for the value-contradiction check on the two action fields.
# "yet to" is an idiom that negates without a negation word ("yet to be added").
_NEG = re.compile(r"\b(?:not|no|never|none|without)\b|n't|\byet to\b")
# Clause boundaries, so the negation check looks only at the clause that matches
# the value, not an unrelated clause ("..., so customers need to take no action").
_CLAUSE_SPLIT = re.compile(r"[,;:]\s+|\b(?:but|so|although|while|whereas)\b")
# A word token, for set-membership comparisons.
_TOKEN = re.compile(r"[a-z0-9]+")
# A sentence end: .!? plus an optional closing quote or bracket, then whitespace.
# Python look-behind must be fixed width, so we mark boundaries forward instead.
_BOUNDARY = re.compile(r"""([.!?][)"'”’\]]?)\s+""")
# Trailing characters a quote may legitimately drop or add: sentence punctuation
# and closing quotes or brackets. Stripped from both sides before comparison.
_TAIL = " .!?\"')]”’"
# Tiny stopword set: an attribution made only of these is not a real source.
_STOPWORDS = {"the", "a", "an", "and", "of", "to", "in", "on", "for", "it", "its"}
# Generic attribution words: these never identify a source on their own, so a
# source is grounded by its distinctive tokens ("rapid7"), not these ("report").
_ATTR_GENERIC = {
    "researcher", "researchers", "report", "reports", "advisory", "advisories",
    "team", "blog", "post", "analysis", "notice", "statement", "said", "according",
}


def normalize(text: str) -> str:
    """Fold away differences that should not defeat an exact match: Unicode
    compatibility forms, curly quotes and dashes, runs of whitespace, and case.
    Digits and version dots are preserved, so a changed number never matches."""
    folded = unicodedata.normalize("NFKC", text).translate(_TYPO)
    return _WS.sub(" ", folded).strip().casefold()


def has_ellipsis(text: str) -> bool:
    return any(mark in text for mark in _ELLIPSIS)


def _segments(text: str) -> list[str]:
    """Split text into sentence-like segments. A sentence end or a newline is a
    boundary; newlines matter because a feed can wrap a sentence mid-line and
    because the canonical text joins the title to the body with a newline."""
    marked = _BOUNDARY.sub(r"\1\n", text)
    return [s for s in (part.strip() for part in re.split(r"\n+", marked)) if s]


def _strip_tail(text: str) -> str:
    return text.rstrip(_TAIL)


def sentence_grounded(sentence: str, article_text: str) -> bool:
    """True only when the supporting sentence equals one or more contiguous whole
    sentences of the article we sent, after normalization and ignoring a dropped
    or added trailing period or quote. Requiring whole sentences (not any
    substring) is what stops the model from quoting a fragment that drops a
    negation or a hedge, which would turn uncertainty into asserted fact. An
    ellipsis means the quote was stitched or trimmed, so reject it outright."""
    if not sentence or not sentence.strip():
        return False
    if has_ellipsis(sentence):
        return False
    quote = _strip_tail(normalize(sentence))
    if not quote:
        return False
    segments = [normalize(s) for s in _segments(article_text)]
    for i in range(len(segments)):
        joined = segments[i]
        if _strip_tail(joined) == quote:
            return True
        for j in range(i + 1, len(segments)):
            joined = f"{joined} {segments[j]}"
            if _strip_tail(joined) == quote:
                return True
            if len(joined) > len(quote):  # further joins only grow; stop early
                break
    return False


def value_tokens_grounded(value: str, supporting_sentence: str) -> bool:
    """Every CVE id and every numeric token in `value` must appear in
    `supporting_sentence`. Tokens are compared whole, not as substrings, so value
    "5.3" does not match a sentence that says "8.5.3". This stops a fabricated
    version, a changed CVE digit, or an invented count (an affected-account
    figure, say) from being pinned onto a real sentence. Shared by claim values
    and non-CVE story facts."""
    sentence_tokens = set(_NUM_TOKEN.findall(normalize(supporting_sentence)))
    sentence_cves = set(extract_cves(supporting_sentence))
    for cve in extract_cves(value):
        if cve not in sentence_cves:
            return False
    for token in _NUM_TOKEN.findall(normalize(value)):
        if token not in sentence_tokens:
            return False
    return True


def value_grounded(claim: Claim) -> bool:
    """The value-grounding rule for a claim: see value_tokens_grounded."""
    return value_tokens_grounded(claim.value, claim.supporting_sentence)


def phrase_grounded(phrase: str, text: str) -> bool:
    """True when every distinctive token of `phrase` (length three or more, not a
    stopword) appears as a whole token in `text`. Used to ground a short
    descriptive value, such as a non-CVE item's target, in the article the way an
    attributed source is grounded. An empty or all-stopword phrase is not
    grounded, so a missing target cannot pass."""
    distinctive = [
        t for t in _TOKEN.findall(normalize(phrase))
        if len(t) >= 3 and t not in _STOPWORDS
    ]
    if not distinctive:
        return False
    present = _tokens(text)
    return all(t in present for t in distinctive)


def _tokens(text: str) -> set[str]:
    return set(_TOKEN.findall(normalize(text)))


# A fix_relationship claim asserts one CVE is in the other's fix lineage (an
# incomplete or partial fix, a follow-up or completion, a bypass or regression, a
# variant, or a supersedence). Grounding proves the quote is real and both CVEs
# are linked, but not that the sentence states a lineage: "also fixed CVE-B in the
# same component as CVE-A" would pass. This gate requires a lineage cue in the
# supporting sentence, so a mere co-mention on a patch roundup is sent to the
# audit list instead of surfaced as a relationship. It is the same shape as the
# value_contradicts gate on the two action fields: a field-specific guard the
# generic grounding rules cannot express.
# Multi-word lineage phrases only. Bare words (bypass, variant, partial,
# out-of-band, related) were measured against the 13 stored multi-CVE articles
# and flagged 4 false positives from ordinary roundup text ("an authentication
# bypass", "two related vulnerabilities") against 1 true lineage; the phrases
# below keep the true positive and drop all four. Keep this strict: a missed cue
# only routes a real relationship to the audit list, where the analyst still sees
# it, whereas a loose cue manufactures a false link in the report.
_LINEAGE_CUE = re.compile(
    r"("
    r"incomplete (fix|patch|update)|partial (fix|patch|update)|"
    r"(fix|patch|update) (was|is|were) incomplete|insufficient (fix|patch|update)|"
    r"patch bypass|bypass(es|ed|ing)? the (fix|patch|mitigation|update)|"
    r"regression|variant of|supersed(e|es|ed)|supplant(s|ed)?|"
    r"follow[- ]?up to|follow[- ]?on to|completes the (fix|patch|update)|"
    r"(earlier|previous|original) (fix|patch|update)|re-?patch(es|ed)?|"
    r"same (root cause|underlying (flaw|bug|vulnerability))"
    r")",
    re.IGNORECASE,
)


def fix_relationship_grounded(claim: Claim) -> bool:
    """A fix_relationship claim needs a lineage cue in its supporting sentence
    (see _LINEAGE_CUE); other fields are unaffected."""
    if claim.field is not ClaimField.FIX_RELATIONSHIP:
        return True
    return bool(_LINEAGE_CUE.search(claim.supporting_sentence))


def value_contradicts(claim: Claim) -> bool:
    """For the two fields an analyst acts on (exploitation and patch status),
    catch the one dangerous inversion: the sentence negates ("was not exploited")
    but the value asserts the positive ("exploited"). Only that direction, and
    only within the clause the value actually quotes, so an unrelated negation
    elsewhere ("..., so customers take no action") and a value that carries its
    own negation (matching a negation in a different clause) do not misfire. The
    reverse direction is left alone: it is the rarer, less dangerous case, and
    the verbatim quote is always shown beside the value. Stated uncertainty is
    exempt."""
    if claim.field not in (ClaimField.EXPLOITATION_STATUS, ClaimField.PATCH_STATUS):
        return False
    if claim.label not in (ClaimLabel.FACT_ATTRIBUTED, ClaimLabel.FACT_UNATTRIBUTED):
        return False
    sentence_clauses = [
        c for c in (p.strip() for p in _CLAUSE_SPLIT.split(normalize(claim.supporting_sentence))) if c
    ]
    if not sentence_clauses:
        return False
    # Compare clause by clause, both sides. For each value clause that does not
    # carry its own negation, find the sentence clause it quotes (most shared
    # words); a contradiction is that clause negating while the value does not.
    # Per value clause, so "patched, no workaround exists" still catches the
    # inverted "patched" even though a later clause has its own "no".
    for vc in (p.strip() for p in _CLAUSE_SPLIT.split(normalize(claim.value))):
        words = {t for t in _TOKEN.findall(vc) if t not in _STOPWORDS}
        if not words or _NEG.search(vc):
            continue
        best = max(sentence_clauses, key=lambda c: len(words & set(_TOKEN.findall(c))))
        if (words & set(_TOKEN.findall(best))) and _NEG.search(best):
            return True
    return False


def attribution_grounded(claim: Claim, article_text: str) -> bool:
    """An attributed fact must name a source whose distinctive tokens all appear,
    as whole tokens, in the sentence or the article. Matching tokens (not the
    whole phrase) means a descriptive label like "Rapid7 report" grounds when the
    article names "Rapid7", and a source ending in "(NSM)" is not defeated by the
    parenthesis. Requiring all distinctive tokens, not just one, keeps "Microsoft
    Threat Intelligence" from grounding on "microsoft" alone. Token sets keep
    "ESET" distinct from "reset". A label of only generic or stopword words (for
    example "the vendor") grounds on any one non-stopword token being present."""
    if claim.label is not ClaimLabel.FACT_ATTRIBUTED:
        return True
    source = normalize(claim.attributed_to or "").strip()
    if len(source) < 3:
        return False
    source_tokens = _TOKEN.findall(source)
    present = _tokens(claim.supporting_sentence) | _tokens(article_text)
    distinctive = [
        t for t in source_tokens
        if len(t) >= 3 and t not in _STOPWORDS and t not in _ATTR_GENERIC
    ]
    if distinctive:
        return all(t in present for t in distinctive)
    non_stop = [t for t in source_tokens if t not in _STOPWORDS]
    return bool(non_stop) and any(t in present for t in non_stop)


def cve_verified(claim: Claim, article_cve_ids: set[str]) -> bool:
    """A CVE named in the claim value must be one the code already linked to this
    article. The model never introduces a CVE id on its own."""
    linked = {c.upper() for c in article_cve_ids}
    return all(cve in linked for cve in extract_cves(claim.value))


def claim_cves(value: str, supporting_sentence: str, article_cve_ids: set[str]) -> set[str]:
    """Which linked CVE(s) a claim is about, for attributing a condition to a
    specific CVE rather than to every CVE the article happens to name.

    Precedence, so a prerequisite on a multi-CVE roundup lands on the CVE it is
    actually about and never on a sibling (for example "CVE-A requires an account,
    while CVE-B does not" attributes the account requirement to CVE-A alone):
      1. CVEs named in the claim value (grounding already requires these to be
         article-linked), if any;
      2. otherwise the CVE named in the supporting sentence, only if the sentence
         names exactly one linked CVE;
      3. otherwise the article's CVE, only if the article links exactly one;
      4. otherwise the empty set: not attributable to a single CVE.
    """
    linked = {c.upper() for c in article_cve_ids}
    in_value = {c.upper() for c in extract_cves(value)} & linked
    if in_value:
        return in_value
    in_sentence = {c.upper() for c in extract_cves(supporting_sentence)} & linked
    if len(in_sentence) == 1:
        return in_sentence
    if len(linked) == 1:
        return set(linked)
    return set()


def chain_cves(value: str, supporting_sentence: str, article_cve_ids: set[str]) -> set[str]:
    """The CVE members of an exploit chain a `chained_with` claim describes.

    A chaining claim is symmetric: "CVE-A is chained with CVE-B" is a fact about
    both, so the caller shows the claim under each member and lists the rest as
    partners. This returns the members; the partners of a given CVE are the
    members minus that CVE.

    Precedence, so a contrastive or unrelated CVE on the same article is not swept
    into the chain (for example "unlike CVE-C, CVE-A is chained with CVE-B" names
    three but chains two):
      1. the CVEs named in the claim value (grounding already requires each to be
         in the quote and linked to the article), if any, so the model states the
         chain explicitly in the value;
      2. otherwise the linked CVEs named in the supporting sentence;
      3. otherwise, on a single-CVE article, that one CVE: this is the "part of a
         chain, the other links not identified by CVE in the reporting" case;
      4. otherwise the empty set.
    """
    linked = {c.upper() for c in article_cve_ids}
    in_value = {c.upper() for c in extract_cves(value)} & linked
    if in_value:
        return in_value
    in_sentence = {c.upper() for c in extract_cves(supporting_sentence)} & linked
    if in_sentence:
        return in_sentence
    if len(linked) == 1:
        return set(linked)
    return set()


# ---------------------------------------------------------------------------
# The filter.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProcessedClaim:
    claim: Claim
    status: str  # "kept" or "dropped"
    reason: str | None  # drop reason when dropped, else None


def _drop_reason(claim: Claim, article_text: str, article_cve_ids: set[str]) -> str | None:
    """The first rule that rejects the claim, or None if it survives. Grounding
    comes before the label check on purpose: a fabricated quote is recorded as
    ungrounded, not as speculation, so the live run measures how often the model
    invents a quote rather than hiding it behind the speculation count."""
    if not sentence_grounded(claim.supporting_sentence, article_text):
        return "ungrounded"
    if not value_grounded(claim):
        return "value_ungrounded"
    if value_contradicts(claim):
        return "value_contradicts"
    if not attribution_grounded(claim, article_text):
        return "attribution_ungrounded"
    if not cve_verified(claim, article_cve_ids):
        return "cve_unverified"
    if not fix_relationship_grounded(claim):
        return "no_lineage_cue"
    if claim.label is ClaimLabel.SPECULATION:
        return "speculation"
    return None


def process_claims(
    extraction: ClaimExtraction,
    article_text: str,
    article_cve_ids: set[str],
) -> list[ProcessedClaim]:
    """Apply every rule to each claim. Returns one ProcessedClaim per input
    claim, kept or dropped with a reason, in the model's original order."""
    out: list[ProcessedClaim] = []
    for claim in extraction.claims:
        reason = _drop_reason(claim, article_text, article_cve_ids)
        out.append(ProcessedClaim(claim, "dropped" if reason else "kept", reason))
    return out
