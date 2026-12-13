"""Role scoring for non-CVE items, from config/item_rubrics.yaml.

Deterministic and pure: no model, no database, no network. The model assigns a
category (as the Sheet's Guardrails require); this module turns that assignment
into a score from the rubric tables, so the number is always the owner's, never
the model's. Scoring runs at report time from the stored category, so tuning the
YAML re-scores every item with no re-triage.

The scoring basis per type (owner decisions, 2026-12-08):
  - vendor_breach: the HIGHER of the breached organization's ROLE and the
    SENSITIVITY of the data exposed. Role reuses the Criticality category table
    (referenced by name, scored through its score_point) plus item-only rows in
    item_rubrics.yaml. A data-sensitivity level counts ONLY when a data_exposed
    fact was kept for the article, so the score never rests on the model's guess.
  - malware_campaign: its own target table (what the campaign targets).
  - social_engineering: the three Sheet anchors, else a non-scored state.

Non-scored states (score is None), kept distinct so the report never mislabels:
  - THREAT_LANDSCAPE: the model judged that no row fits (it returned "none fits",
    the owner's awareness bucket). Surfaced with its facts, not scored, not a
    review item.
  - UNRECOGNIZED: a stored category is not a current rubric row (a YAML rename, a
    cross-type pick, or the model returning an empty pick on a scored type).
    Flagged for review.
  - NOT_CATEGORIZED: no category stored yet (an article triaged before category
    assignment shipped). Triage does not revisit an ok row, so a manual re-triage
    is what fills it.
  - NO_RUBRIC: a type with no role table (vulnerability). Expected, not flagged.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .criticality import point_score

THREAT_LANDSCAPE = "threat_landscape"
UNRECOGNIZED = "unrecognized"
NOT_CATEGORIZED = "not_categorized"
NO_RUBRIC = "no_rubric"
NONE_FITS = "none fits"  # the sentinel the model returns when no row fits


@dataclass
class ItemScore:
    item_type: str
    score: int | None  # None for every non-scored state
    basis: str  # role, data_sensitivity, targets, functions, or a non-scored state above
    category: str | None  # the winning category name, or None
    evidence: list[str] = field(default_factory=list)  # every axis considered, human-readable
    flagged: bool = False  # needs analyst review (an unrecognized category)
    assumption_label: str = ""

    @property
    def scored(self) -> bool:
        return self.score is not None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["scored"] = self.scored
        return d


def _norm(s: Any) -> str:
    return str(s).strip() if s is not None else ""


def _is_sentinel(value: Any, word: str) -> bool:
    """Match a guide sentinel ("none fits", "not disclosed") tolerantly. The guide
    shows these with a trailing gloss, e.g. 'not disclosed (when the article does
    not say ...)', and the model may copy the whole line or add a period, so a
    trailing parenthetical and trailing dots/spaces are ignored and case folded.
    A sentinel word never legitimately contains a parenthesis, so stripping one is
    safe here (unlike a data row name such as 'Personal data (contact ...)')."""
    n = _norm(value).casefold().strip(" .")
    i = n.find(" (")
    if i != -1:
        n = n[:i].strip()
    return n == word


def _is_none_fits(name: Any) -> bool:
    """The model explicitly judged that no row fits (the threat-landscape bucket).
    ONLY this sentinel counts: an empty category is a miss, not a deliberate "none
    fits", so it must not land in the owner's awareness bucket."""
    return _is_sentinel(name, NONE_FITS)


def _is_blank(name: Any) -> bool:
    return _norm(name) == ""


def _canon(name: Any) -> str:
    """The category as a row name. The prompt's category guide shows each row as
    'Name (examples: ...)', and the model sometimes copies the whole bullet, so a
    trailing ' (examples: ...)' is stripped before matching. The marker is literal
    and never part of a real row name (a row like 'Personal data (contact or
    identity details)' uses '(contact', not '(examples:'), so this cannot collapse
    two distinct rows."""
    n = _norm(name)
    i = n.lower().find(" (examples:")
    return n[:i].strip() if i != -1 else n


def _row_score(rows: list[dict[str, Any]], name: str) -> int | None:
    target = _canon(name).casefold()  # tolerant: ignore the examples suffix and case
    for row in rows:
        if _norm(row["name"]).casefold() == target:
            return int(row["score"])
    return None


def _role_score(name: str, rubrics: dict[str, Any], criticality: dict[str, Any]) -> int | None:
    """A vendor_breach role: an item-only row in item_rubrics.yaml first, else a
    criticality.yaml category scored through its score_point, else None."""
    extra = _row_score((rubrics.get("vendor_breach") or {}).get("role_extra") or [], name)
    if extra is not None:
        return extra
    target = _canon(name).casefold()
    point = criticality.get("score_point", "mid")
    for cat in criticality.get("categories", []):
        if _norm(cat["name"]).casefold() == target:
            return point_score(cat["criticality_low"], cat["criticality_high"], point)
    return None


def category_names(
    item_type: str, rubrics: dict[str, Any], criticality: dict[str, Any],
) -> list[str]:
    """The valid analyst category names (the role/target/function axis the
    dashboard's category action sets) for a non-CVE item type, canonicalized for
    display. Empty for a type with no category table (vulnerability, not_relevant).
    For vendor_breach this is the item-only role_extra rows plus the Criticality
    categories, matching how _role_score resolves a role."""
    if item_type == "vendor_breach":
        rows = (rubrics.get("vendor_breach") or {}).get("role_extra") or []
        names = [r["name"] for r in rows]
        names += [c["name"] for c in criticality.get("categories", [])]
        return [_canon(n) for n in names]
    single = {"malware_campaign": ("malware_campaign", "targets"),
              "social_engineering": ("social_engineering", "functions")}.get(item_type)
    if single is None:
        return []
    section, key = single
    return [_canon(r["name"]) for r in (rubrics.get(section) or {}).get(key) or []]


def is_valid_category(
    item_type: str, name: str, rubrics: dict[str, Any], criticality: dict[str, Any],
) -> bool:
    """True if `name` is one of the item type's categories, matched the tolerant
    way the scorer matches (canonical form, case-insensitive)."""
    want = _canon(name).casefold()
    return any(c.casefold() == want for c in category_names(item_type, rubrics, criticality))


def score_item(
    item_type: str,
    assignment: dict[str, Any],
    rubrics: dict[str, Any],
    criticality: dict[str, Any],
) -> ItemScore:
    """Score one non-CVE item from the model's stored category assignment.
    `assignment` keys, by type:
      - vendor_breach: role_category, data_sensitivity (strings or None), and
        has_data_exposed (bool: was a data_exposed fact kept for this article).
      - malware_campaign: target_category.
      - social_engineering: function_category.
    A None value means nothing was stored (pre-assignment row).
    """
    label = rubrics.get("assumption_label", "")

    def state(basis: str, flagged: bool) -> ItemScore:
        return ItemScore(item_type, None, basis, None, [], flagged, label)

    if item_type == "vendor_breach":
        role_name = assignment.get("role_category")
        data_name = assignment.get("data_sensitivity")
        # NULL on both columns means the row predates category assignment (migration
        # 011 does not backfill). A fresh row always carries a string, even "".
        if role_name is None and data_name is None:
            return state(NOT_CATEGORIZED, True)
        evidence: list[str] = []
        unrecognized = False
        none_fits = False

        role = None
        if _is_none_fits(role_name):
            none_fits = True
        elif _is_blank(role_name):
            evidence.append("role: (empty) (unrecognized)")
            unrecognized = True
        else:
            role = _role_score(role_name, rubrics, criticality)
            if role is not None:
                evidence.append(f"role: {_canon(role_name)} ({role})")
            else:
                evidence.append(f"role: {_canon(role_name)} (unrecognized)")
                unrecognized = True

        data = None
        has_data = bool(assignment.get("has_data_exposed"))
        # An empty, "none fits", or "not disclosed" data level is benign: it just
        # means no data axis, never an unrecognized category.
        if not _is_blank(data_name) and not _is_none_fits(data_name) and not _is_sentinel(data_name, "not disclosed"):
            if not has_data:
                # The grounding guard: a level with no kept data_exposed fact rests
                # on the model's guess, so it is recorded but never scored.
                evidence.append(f"data: {_norm(data_name)} (ignored: no grounded data_exposed fact)")
            else:
                data = _row_score((rubrics.get("vendor_breach") or {}).get("data_sensitivity") or [], data_name)
                if data is not None:
                    evidence.append(f"data: {_canon(data_name)} ({data})")
                else:
                    evidence.append(f"data: {_canon(data_name)} (unrecognized)")
                    unrecognized = True

        if role is not None or data is not None:
            # The higher axis sets the score (owner decision 2026-12-08).
            if (data or 0) >= (role or 0):
                win_basis, win_score, win_cat = "data_sensitivity", data, _canon(data_name)
            else:
                win_basis, win_score, win_cat = "role", role, _canon(role_name)
            return ItemScore(item_type, int(win_score), win_basis, win_cat, evidence, unrecognized, label)
        # Nothing scored: an unrecognized pick is flagged; only the explicit
        # sentinel is the owner's threat-landscape bucket.
        if unrecognized:
            return ItemScore(item_type, None, UNRECOGNIZED, None, evidence, True, label)
        if none_fits:
            return ItemScore(item_type, None, THREAT_LANDSCAPE, None, evidence, False, label)
        return ItemScore(item_type, None, UNRECOGNIZED, None, evidence, True, label)

    single = {
        "malware_campaign": ("target_category", ("malware_campaign", "targets"), "targets"),
        "social_engineering": ("function_category", ("social_engineering", "functions"), "functions"),
    }.get(item_type)
    if single is None:
        # vulnerability and not_relevant have no role table.
        return state(NO_RUBRIC, False)

    key, (section, table_key), basis = single
    name = assignment.get(key)
    if name is None:  # NULL: predates category assignment
        return state(NOT_CATEGORIZED, True)
    if _is_none_fits(name):
        return state(THREAT_LANDSCAPE, False)
    # An empty category on a scored type is a miss, not a deliberate "none fits":
    # flag it, do not hide it in the threat-landscape bucket.
    s = None if _is_blank(name) else _row_score((rubrics.get(section) or {}).get(table_key) or [], name)
    if s is None:
        shown = _canon(name) or "(empty)"
        return ItemScore(item_type, None, UNRECOGNIZED, None,
                         [f"{basis}: {shown} (unrecognized)"], True, label)
    return ItemScore(item_type, s, basis, _canon(name), [f"{basis}: {_canon(name)} ({s})"], False, label)
