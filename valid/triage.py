"""Phase 3: triage of articles into item types, and the grounded fact sheet for
a non-CVE item (a vendor breach, a malware campaign, a social engineering
tactic, or a vulnerability whose CVE identifier is not in the text yet).

This mirrors the claims split exactly. A model (wired in a later PR) proposes an
item type, a target, and a set of atomic facts; this module decides, in code,
which of those survive. Nothing here calls a model or touches the database, so
every rule is unit-testable offline.

Intent (owner, 2026-12-07): a non-CVE item gives the analyst honest, grounded
facts as a boost to an investigation, never a verdict and never fear,
uncertainty and doubt. VALID holds no organizational data, so it does not decide
whether a breached vendor is one the business uses; that, and the hand-off to a
vendor-management team, stay the analyst's. VALID surfaces the vendor and its
target, and the factual details (for a breach: date, number of affected
accounts, service or product breached, geographic scope, data exposed, threat
actor). The facts are often incomplete, so the report always keeps the source
article link; this module only guarantees that each fact it keeps is grounded in
the article text, and records the rest for the audit list.

What the code enforces:
  - Type is a closed enum, so the model cannot invent one.
  - The target must be grounded: its distinctive tokens must appear in the
    article. The target is the analyst's core need, so an ungrounded target is
    kept but flagged, never silently trusted.
  - Each fact must be grounded exactly as a claim is: the supporting sentence
    must appear verbatim in the article, and every number or name in the value
    must appear in that sentence, so an invented figure cannot survive.
  - Code never sets `not_relevant`. Only the model may, and the result is stored
    and shown in an audit list, because the analyst reviews everything and a
    silent "not relevant" is the one call they cannot catch.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from pydantic import BaseModel

from .claims import phrase_grounded, sentence_grounded, value_tokens_grounded


class ItemType(str, Enum):
    """The item types, from the Sheet's "Other item types" tab plus `vulnerability`
    and the model-only `not_relevant`. Code classifies an article the pipeline
    already linked to a CVE as `vulnerability` (see deterministic_type); the model
    may also return `vulnerability` for an article about a specific flaw whose CVE
    identifier is not in the text it was given (not assigned yet, or only in a
    part of the page the fetch missed)."""

    VULNERABILITY = "vulnerability"
    VENDOR_BREACH = "vendor_breach"
    MALWARE_CAMPAIGN = "malware_campaign"
    SOCIAL_ENGINEERING = "social_engineering"
    NOT_RELEVANT = "not_relevant"


class FactKind(str, Enum):
    """The atomic facts an analyst hands on. The per-type groups follow the
    Sheet's scoring basis; `other` keeps a useful fact from being forced into the
    wrong kind. The vocabulary is a closed enum because the model's structured
    output validates against it."""

    # Shared across types.
    THREAT_ACTOR = "threat_actor"
    DATE = "date"
    OTHER = "other"
    # Vendor breach: the vendor's role and the data it holds.
    VENDOR_ROLE = "vendor_role"
    AFFECTED_COUNT = "affected_count"
    BREACHED_SERVICE = "breached_service"
    DATA_EXPOSED = "data_exposed"
    GEOGRAPHIC_SCOPE = "geographic_scope"
    # Malware campaign: the systems or data the campaign targets.
    TARGETED_SYSTEMS = "targeted_systems"
    MALWARE_FAMILY = "malware_family"
    DELIVERY_VECTOR = "delivery_vector"
    # Social engineering: the business function the tactic targets.
    TARGETED_FUNCTION = "targeted_function"
    LURE = "lure"


# The fact kinds an analyst expects to see for each item type, so the report can
# mark which ones came up empty (a boost is honest about what it does not have).
# `other` is a catch-all, not an expected slot, so it is never listed here; the
# shared `threat_actor` and `date` are expected on every real type. Order is the
# order the report shows them. not_relevant has no card, so no expected kinds.
EXPECTED_KINDS: dict[ItemType, tuple[FactKind, ...]] = {
    ItemType.VENDOR_BREACH: (
        FactKind.VENDOR_ROLE, FactKind.BREACHED_SERVICE, FactKind.DATA_EXPOSED,
        FactKind.AFFECTED_COUNT, FactKind.GEOGRAPHIC_SCOPE,
        FactKind.THREAT_ACTOR, FactKind.DATE,
    ),
    ItemType.MALWARE_CAMPAIGN: (
        FactKind.MALWARE_FAMILY, FactKind.TARGETED_SYSTEMS, FactKind.DELIVERY_VECTOR,
        FactKind.THREAT_ACTOR, FactKind.DATE,
    ),
    ItemType.SOCIAL_ENGINEERING: (
        FactKind.TARGETED_FUNCTION, FactKind.LURE,
        FactKind.THREAT_ACTOR, FactKind.DATE,
    ),
    ItemType.VULNERABILITY: (
        FactKind.THREAT_ACTOR, FactKind.DATE,
    ),
}


# Generic category words that are not an identity. A malware_family value made
# only of these (a description, not a name) must not key a cluster, or unrelated
# campaigns that happen to use, say, a "remote access trojan" would merge and
# hide a distinct story. A named family (UltraMob, TZRat, Lunex) has none of
# these as its whole token set.
_GENERIC_FAMILY_WORDS = frozenset({
    "malware", "trojan", "rat", "ransomware", "stealer", "hijacker", "loader",
    "backdoor", "spyware", "worm", "botnet", "virus", "implant", "application",
    "app", "extension", "tool", "clipper", "miner", "dropper", "rootkit",
    "keylogger", "wiper", "framework", "kit", "payload", "campaign",
})


def _normalize_key(text: str) -> str:
    """Lowercase, drop surrounding punctuation, collapse whitespace. Conservative
    on purpose: two spellings that differ at all stay separate (a missed merge
    just shows two items, a wrong merge hides one)."""
    return " ".join(text.lower().strip(" .,:;\"'()[]").split())


def cluster_key(
    item_type: "ItemType | str", target: str, facts: list[dict], *, target_grounded: bool = True
) -> str | None:
    """A deterministic identity key for a non-CVE item, or None for a singleton
    (keyed by nothing, so it never merges). A wrong merge hides a story, so this
    keys only on signals that are a stable, verified identity:

      - vendor_breach: the breached organization (the target), only when that
        target is grounded in the article; an unverified target yields a singleton.
      - malware_campaign: a NAMED family only (a short proper name); a generic or
        descriptive value, or none, yields a singleton. The family comes from a
        kept fact, which is already grounded, so it needs no extra check.
      - social_engineering, vulnerability: singletons for now.

    Never keys on threat_actor (often a reporter, a tracking id, or generic) or on
    a dropped fact. `facts` is the list of kept fact dicts (kind, value)."""
    t = item_type.value if hasattr(item_type, "value") else str(item_type)
    if t == ItemType.VENDOR_BREACH.value:
        return _normalize_key(target) or None if target_grounded else None
    if t == ItemType.MALWARE_CAMPAIGN.value:
        fam = next((f["value"] for f in facts if f.get("kind") == FactKind.MALWARE_FAMILY.value), None)
        if not fam:
            return None
        key = _normalize_key(fam)
        tokens = [tok.strip("()") for tok in key.split()]
        # A name, not a description: at most two words and no generic category word.
        if key and len(tokens) <= 2 and not any(tok in _GENERIC_FAMILY_WORDS for tok in tokens):
            return key
        return None
    return None


class StoryFact(BaseModel):
    kind: FactKind
    value: str
    supporting_sentence: str


class Triage(BaseModel):
    # The model's proposed triage of one non-CVE article. The API's strict
    # structured output requires every property, so `target` and `facts` are
    # always present but may be empty: a not_relevant item has no target, and a
    # story whose article gave no details has no facts.
    #
    # `target` is who or what is targeted, in the article's own words, short
    # enough to ground by its distinctive tokens. For a vendor breach it is the
    # named vendor or product, which is the lookup handle the analyst uses to
    # decide business use; the vendor's role and the data it holds go in the
    # vendor_role and data_exposed facts, not here. For a malware campaign it is
    # the systems or data targeted, for a social engineering tactic the business
    # function targeted. Keeping target a bare handle is deliberate: a descriptive
    # phrase would be flagged ungrounded on nearly every real item.
    type: ItemType
    target: str
    # One short sentence of the model's reasoning for the category pick (for a
    # vendor_breach, covering both the role and the data level, so it cannot
    # justify the wrong axis when data wins the score). Generated BEFORE the
    # category so the reasoning drives the pick, not a post-hoc justification.
    # This is the model's classification, NOT a grounded fact: it is shown to the
    # analyst clearly labeled as such and never checked against the article. The
    # prompt forbids a name or number here, so no invented figure can ride along.
    # Empty for a vulnerability or not_relevant item.
    category_rationale: str
    # The role category for scoring (the Sheet's Guardrails: the model assigns a
    # category, code scores it from config/item_rubrics.yaml). For a vendor_breach
    # it is the breached organization's role; for a malware_campaign what the
    # campaign targets; for a social_engineering tactic the business function. The
    # exact category names are listed in the system prompt, built from the rubric.
    # The literal "none fits" means no listed row applies (the item becomes a
    # threat-landscape entry). Empty for a vulnerability or not_relevant item.
    # Not grounded (a classification, not a quote): code validates it against the
    # rubric at score time, never trusts it as a fact.
    category: str
    # vendor_breach only: the sensitivity level of the data exposed (a listed
    # name, or "not disclosed"). Empty for other types. Scored only when a
    # data_exposed fact is also kept, so the score never rests on this alone.
    data_sensitivity: str
    facts: list[StoryFact]


def deterministic_type(has_cve: bool) -> ItemType | None:
    """The one code-only classification rule: an article the code already linked
    to a CVE is a `vulnerability` and never goes to the model (the CVE pipeline
    handles it). Everything else returns None and is left to the model."""
    return ItemType.VULNERABILITY if has_cve else None


@dataclass(frozen=True)
class ProcessedFact:
    fact: StoryFact
    status: str  # "kept" or "dropped"
    reason: str | None  # drop reason when dropped, else None


@dataclass(frozen=True)
class ProcessedTriage:
    type: ItemType
    target: str
    target_grounded: bool
    facts: list[ProcessedFact]
    # The model's category picks, carried through for storage. Not grounded (a
    # classification, not a quote); validated against the rubric at score time.
    category: str = ""
    data_sensitivity: str = ""
    # The model's one-sentence reasoning for the category. Not grounded; shown
    # labeled as the model's classification, analyst-correctable.
    category_rationale: str = ""

    @property
    def kept(self) -> list[StoryFact]:
        return [pf.fact for pf in self.facts if pf.status == "kept"]


def _fact_drop_reason(fact: StoryFact, article_text: str) -> str | None:
    """The first rule that rejects a fact, or None if it survives. Same order and
    reasons as a claim, so the audit list reads consistently."""
    if not sentence_grounded(fact.supporting_sentence, article_text):
        return "ungrounded"
    if not value_tokens_grounded(fact.value, fact.supporting_sentence):
        return "value_ungrounded"
    return None


def process_triage(triage: Triage, article_text: str) -> ProcessedTriage:
    """Validate a proposed triage against the article it came from. The type is
    trusted (a closed enum). The target is grounded against the whole article and
    the result flagged rather than dropped, because an item with an ungrounded
    target is still worth the analyst's eyes (with the source link). Each fact is
    grounded like a claim; an ungrounded fact is dropped with a reason for the
    audit list. `not_relevant` is preserved as-is."""
    target = (triage.target or "").strip()
    target_grounded = bool(target) and phrase_grounded(target, article_text)
    facts: list[ProcessedFact] = []
    for f in triage.facts:
        reason = _fact_drop_reason(f, article_text)
        facts.append(ProcessedFact(f, "dropped" if reason else "kept", reason))
    return ProcessedTriage(
        triage.type, target, target_grounded, facts,
        category=(getattr(triage, "category", "") or "").strip(),
        data_sensitivity=(getattr(triage, "data_sensitivity", "") or "").strip(),
        category_rationale=(getattr(triage, "category_rationale", "") or "").strip(),
    )
