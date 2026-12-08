"""Role scoring for non-CVE items, from config/item_rubrics.yaml.

Deterministic and pure: no model, no database, no network. The model (in a later
change) assigns a category with a short justification, as the Sheet's Guardrails
require; this module turns that assignment into a score from the rubric tables,
so the number is always the owner's, never the model's.

The scoring basis per type (owner decisions, 2026-12-08):
  - vendor_breach: the HIGHER of the breached organization's ROLE and the
    SENSITIVITY of the data exposed. Role reuses the Criticality category table
    (referenced by name, scored through its score_point) plus item-only rows in
    item_rubrics.yaml; data sensitivity is its own small table there.
  - malware_campaign: its own target table (what the campaign targets).
  - social_engineering: the three Sheet anchors (high-privilege functions, or
    generic credential phishing), else unclassified.

An unknown or absent category is never an error and never a drop: the item is
scored from the `unclassified` default and flagged for the analyst, mirroring an
unclassified CVE on the Criticality side.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .criticality import point_score


@dataclass
class ItemScore:
    item_type: str
    score: int
    basis: str  # which axis/table set the score: role, data_sensitivity, targets, functions, or unclassified
    category: str | None  # the winning category name, or None
    evidence: list[str] = field(default_factory=list)  # every axis considered, human-readable
    flagged: bool = False  # the item needs analyst review (no category resolved)
    assumption_label: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _row_score(rows: list[dict[str, Any]], name: str | None) -> int | None:
    if not name:
        return None
    for row in rows:
        if row["name"] == name:
            return int(row["score"])
    return None


def _role_score(name: str | None, rubrics: dict[str, Any], criticality: dict[str, Any]) -> int | None:
    """Resolve a vendor_breach role category: an item-only row in
    item_rubrics.yaml first, else a criticality.yaml category scored through its
    score_point, else None."""
    if not name:
        return None
    extra = _row_score((rubrics.get("vendor_breach") or {}).get("role_extra") or [], name)
    if extra is not None:
        return extra
    point = criticality.get("score_point", "mid")
    for cat in criticality.get("categories", []):
        if cat["name"] == name:
            return point_score(cat["criticality_low"], cat["criticality_high"], point)
    return None


def score_item(
    item_type: str,
    assignment: dict[str, Any],
    rubrics: dict[str, Any],
    criticality: dict[str, Any],
) -> ItemScore:
    """Score one non-CVE item. `assignment` is the category the model picked:
      - vendor_breach: {"role_category": name|None, "data_sensitivity": name|None}
      - malware_campaign: {"target_category": name|None}
      - social_engineering: {"function_category": name|None}
    Any unresolved or missing category falls to the unclassified default, flagged.
    """
    label = rubrics.get("assumption_label", "")
    unc = rubrics.get("unclassified") or {}

    def unclassified() -> ItemScore:
        return ItemScore(item_type, int(unc.get("score", 5)), "unclassified", None,
                         flagged=bool(unc.get("review", True)), assumption_label=label)

    if item_type == "vendor_breach":
        role_name = assignment.get("role_category")
        data_name = assignment.get("data_sensitivity")
        role = _role_score(role_name, rubrics, criticality)
        data = _row_score((rubrics.get("vendor_breach") or {}).get("data_sensitivity") or [], data_name)
        evidence: list[str] = []
        if role is not None:
            evidence.append(f"role: {role_name} ({role})")
        elif role_name:  # the model named a role that resolved to nothing: record it, do not hide it
            evidence.append(f"role: {role_name} (unresolved)")
        if data is not None:
            evidence.append(f"data: {data_name} ({data})")
        if role is None and data is None:
            return unclassified()
        # The higher axis sets the score (owner decision 2026-12-08).
        if (data or 0) >= (role or 0):
            return ItemScore(item_type, int(data), "data_sensitivity", data_name, evidence, False, label)
        return ItemScore(item_type, int(role), "role", role_name, evidence, False, label)

    if item_type == "malware_campaign":
        name = assignment.get("target_category")
        s = _row_score((rubrics.get("malware_campaign") or {}).get("targets") or [], name)
        if s is None:
            return unclassified()
        return ItemScore(item_type, s, "targets", name, [f"targets: {name} ({s})"], False, label)

    if item_type == "social_engineering":
        name = assignment.get("function_category")
        s = _row_score((rubrics.get("social_engineering") or {}).get("functions") or [], name)
        if s is None:
            return unclassified()
        return ItemScore(item_type, s, "functions", name, [f"function: {name} ({s})"], False, label)

    # vulnerability and not_relevant are not role-scored here.
    return unclassified()
