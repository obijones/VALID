"""Parse Common Vulnerability Scoring System (CVSS) v3.x and v4.0 vectors into
one normalized shape the CARVER rubric can use regardless of version."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

_AV = {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"}
_LH = {"L": "LOW", "H": "HIGH"}
_PR = {"N": "NONE", "L": "LOW", "H": "HIGH"}
_IMPACT = {"H": "HIGH", "L": "LOW", "N": "NONE"}


@dataclass
class Cvss:
    version: str
    vector: str
    base_score: float | None
    attack_vector: str | None
    attack_complexity: str | None
    privileges_required: str | None
    user_interaction: str | None          # NONE or REQUIRED
    confidentiality: str | None
    integrity: str | None
    availability: str | None
    scope_changed: bool
    source: str | None = None             # who published the metric
    origin: str | None = None             # which feed supplied it: "nvd" or "vulnrichment"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _split(vector: str) -> tuple[str, dict[str, str]]:
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:"):
        raise ValueError(f"Not a CVSS vector: {vector!r}")
    version = parts[0].split(":", 1)[1]
    metrics = {}
    for p in parts[1:]:
        if ":" in p:
            k, v = p.split(":", 1)
            metrics[k] = v
    return version, metrics


def parse_vector(
    vector: str,
    base_score: float | None = None,
    source: str | None = None,
    origin: str | None = None,
) -> Cvss:
    version, m = _split(vector)
    if version.startswith("3"):
        return Cvss(
            version=version,
            vector=vector,
            base_score=base_score,
            attack_vector=_AV.get(m.get("AV", "")),
            attack_complexity=_LH.get(m.get("AC", "")),
            privileges_required=_PR.get(m.get("PR", "")),
            user_interaction={"N": "NONE", "R": "REQUIRED"}.get(m.get("UI", "")),
            confidentiality=_IMPACT.get(m.get("C", "")),
            integrity=_IMPACT.get(m.get("I", "")),
            availability=_IMPACT.get(m.get("A", "")),
            scope_changed=m.get("S") == "C",
            source=source,
            origin=origin,
        )
    if version.startswith("4"):
        subsequent = [m.get(k, "N") for k in ("SC", "SI", "SA")]
        return Cvss(
            version=version,
            vector=vector,
            base_score=base_score,
            attack_vector=_AV.get(m.get("AV", "")),
            attack_complexity=_LH.get(m.get("AC", "")),
            privileges_required=_PR.get(m.get("PR", "")),
            # v4 UI: N = none, P = passive, A = active
            user_interaction="NONE" if m.get("UI") == "N" else ("REQUIRED" if m.get("UI") else None),
            confidentiality=_IMPACT.get(m.get("VC", "")),
            integrity=_IMPACT.get(m.get("VI", "")),
            availability=_IMPACT.get(m.get("VA", "")),
            scope_changed=any(v in ("H", "L") for v in subsequent),
            source=source,
            origin=origin,
        )
    raise ValueError(f"Unsupported CVSS version {version}")
