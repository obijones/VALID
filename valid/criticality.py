"""Criticality on the assumption that the affected product is deployed.

Classify the product into a role category by keyword, then look up the score
from criticality.yaml. Analysts correct a wrong category with the overrides
map in that file.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any

ASSUMPTION_LABEL = "Criticality assumes the affected product is deployed."


@dataclass
class Classification:
    category: str | None
    criticality: int
    recognizability: int
    accessibility: int = 3   # category network-exposure estimate (CARVER v2)
    matched_keywords: list[str] = field(default_factory=list)
    weight: int = 0
    method: str = "keyword"          # keyword, override, or unclassified
    product_text: str = ""

    @property
    def flagged(self) -> bool:
        return self.category is None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["flagged"] = self.flagged
        return d


def _kw_pattern(keyword: str) -> re.Pattern[str]:
    return re.compile(r"(?<![a-z0-9])" + re.escape(keyword.lower()) + r"(?![a-z0-9])")


def point_score(low: int, high: int, point: str) -> int:
    if point == "low":
        return low
    if point == "high":
        return high
    return int(math.floor((low + high) / 2 + 0.5))


def classify(
    cve_id: str,
    cfg: dict[str, Any],
    product_texts: list[str],
    description: str | None,
) -> Classification:
    """product_texts: vendor and product names (KEV, NVD CPE). Weighted 2.
    description: free-text description. Weighted 1."""
    point = cfg.get("score_point", "mid")
    cats = cfg.get("categories", [])
    strong = " | ".join(t for t in product_texts if t).lower()
    weak = (description or "").lower()

    override = (cfg.get("overrides") or {}).get(cve_id)
    if override:
        cat = next(c for c in cats if c["name"] == override)
        return Classification(
            category=cat["name"],
            criticality=point_score(cat["criticality_low"], cat["criticality_high"], point),
            recognizability=int(cat["recognizability"]),
            accessibility=int(cat["accessibility"]),
            method="override",
            product_text=strong,
        )

    best: tuple[int, int, dict[str, Any], list[str]] | None = None
    for cat in cats:
        weight = 0
        matched: list[str] = []
        for kw in cat.get("keywords", []):
            pat = _kw_pattern(kw)
            hit = False
            if pat.search(strong):
                weight += 2
                hit = True
            if pat.search(weak):
                weight += 1
                hit = True
            if hit:
                matched.append(kw)
        # Strong-text-only keywords match the vendor/product names (KEV, NVD CPE),
        # never the free-text description. Used where a product name is a reliable
        # signal but a passing description mention is not: an app that merely runs
        # on IIS, or names .NET, must not be pulled into that product's category.
        for kw in cat.get("strong_only_keywords", []):
            if _kw_pattern(kw).search(strong):
                weight += 2
                matched.append(kw)
        if weight == 0:
            continue
        crit = point_score(cat["criticality_low"], cat["criticality_high"], point)
        candidate = (weight, crit, cat, matched)
        if best is None or (weight, crit) > (best[0], best[1]):
            best = candidate

    if best is None:
        un = cfg.get("unclassified", {})
        # criticality/recognizability are on the 1 to 10 role scale (default 5, the
        # documented midpoint); accessibility is on the CARVER v2 1 to 5 scale.
        return Classification(
            category=None,
            criticality=int(un.get("criticality", 5)),
            recognizability=int(un.get("recognizability", 5)),
            accessibility=int(un.get("accessibility", 3)),
            method="unclassified",
            product_text=strong,
        )

    weight, crit, cat, matched = best
    return Classification(
        category=cat["name"],
        criticality=crit,
        recognizability=int(cat["recognizability"]),
        accessibility=int(cat["accessibility"]),
        matched_keywords=matched,
        weight=weight,
        product_text=strong,
    )
