"""Rule-based Criticality, Accessibility, Recuperability, Vulnerability,
Effect, Recognizability (CARVER) scoring.

Every dimension records the score, the rule that fired, the evidence used,
and a confidence level. All numbers come from carver_rubric.yaml.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .criticality import ASSUMPTION_LABEL, Classification
from .cvss import Cvss
from .enrich.nvd import NvdInfo

DIMENSIONS = [
    "Criticality",
    "Accessibility",
    "Recuperability",
    "Vulnerability",
    "Effect",
    "Recognizability",
]


@dataclass
class DimensionScore:
    dimension: str
    score: int
    rule: str
    evidence: list[str] = field(default_factory=list)
    confidence: str = "high"   # high, medium, low

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def clamp(value: float) -> int:
    return int(max(1, min(10, round(value))))


@dataclass
class Inputs:
    cve_id: str
    kev: dict[str, Any] | None
    nvd: NvdInfo | None
    epss: dict[str, Any] | None
    classification: Classification
    # A CVSS vector from CISA Vulnrichment, used only when NVD has none (defect 6).
    fallback_cvss: Cvss | None = None
    # The CVE's MSRC row (Microsoft's own signals), or None. Optional so existing
    # constructors keep working.
    msrc: Any = None

    @property
    def cvss(self) -> Cvss | None:
        if self.nvd and self.nvd.cvss:
            return self.nvd.cvss
        return self.fallback_cvss

    @property
    def kev_listed(self) -> bool:
        return self.kev is not None

    @property
    def msrc_exploited(self) -> bool:
        """Microsoft states this CVE is being exploited (CVRF Exploited:Yes)."""
        return self.msrc is not None and bool(self.msrc["exploited"])

    @property
    def exploited(self) -> bool:
        """Confirmed exploitation from either authoritative source: CISA KEV or
        Microsoft. Drives the Vulnerability dimension and the top tiers."""
        return self.kev_listed or self.msrc_exploited

    @property
    def exploited_source(self) -> str | None:
        """Which source confirms exploitation, KEV taking precedence for wording."""
        if self.kev_listed:
            return "KEV"
        if self.msrc_exploited:
            return "Microsoft"
        return None

    @property
    def public_exploit_refs(self) -> list[str]:
        return self.nvd.refs_with_tag("Exploit") if self.nvd else []


# ---- dimensions ----

def score_criticality(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    c = inp.classification
    if c.method == "override":
        return DimensionScore(
            "Criticality", c.criticality,
            f"Analyst override: category '{c.category}'",
            [ASSUMPTION_LABEL], "high",
        )
    if c.flagged:
        return DimensionScore(
            "Criticality", c.criticality,
            "No category matched; default score used. Analyst review needed.",
            [ASSUMPTION_LABEL, f"Product text: {c.product_text or 'none'}"], "low",
        )
    conf = "high" if c.weight >= 2 else "medium"
    return DimensionScore(
        "Criticality", c.criticality,
        f"Category '{c.category}'",
        [ASSUMPTION_LABEL, "Matched keywords: " + ", ".join(c.matched_keywords)], conf,
    )


def score_accessibility(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    r = rubric["accessibility"]
    cv = inp.cvss
    if not cv or not cv.attack_vector:
        return DimensionScore(
            "Accessibility", r["no_cvss_default"],
            "No CVSS vector available; default used", ["NVD has no CVSS for this CVE yet"], "low",
        )
    score = r["attack_vector"].get(cv.attack_vector, r["no_cvss_default"])
    parts = [f"attack vector {cv.attack_vector} = {score}"]
    if cv.privileges_required == "NONE":
        score += r["privileges_required_none_bonus"]
        parts.append(f"no privileges required +{r['privileges_required_none_bonus']}")
    elif cv.privileges_required == "HIGH":
        score -= r["privileges_required_high_penalty"]
        parts.append(f"high privileges required -{r['privileges_required_high_penalty']}")
    if cv.user_interaction == "REQUIRED":
        score -= r["user_interaction_required_penalty"]
        parts.append(f"user interaction required -{r['user_interaction_required_penalty']}")
    return DimensionScore(
        "Accessibility", clamp(score), "; ".join(parts),
        [f"CVSS {cv.version}: {cv.vector}"], "high",
    )


def score_recuperability(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    r = rubric["recuperability"]
    nvd = inp.nvd
    evidence: list[str] = []
    conf = "high"
    if nvd and nvd.refs_with_tag("Patch"):
        score, parts = r["patch_available"], ["patch reference found"]
        evidence += [f"Patch: {u}" for u in nvd.refs_with_tag("Patch")[:3]]
    elif nvd and nvd.refs_with_tag("Mitigation"):
        score, parts = r["mitigation_only"], ["mitigation reference only, no patch reference"]
        evidence += [f"Mitigation: {u}" for u in nvd.refs_with_tag("Mitigation")[:3]]
    elif nvd and nvd.analyzed:
        score, parts = r["no_fix_found"], ["NVD analysis lists no patch or mitigation reference"]
        conf = "medium"
    else:
        # Unanalyzed records usually have untagged references, so absence of a
        # Patch tag means nothing. Use the middle value and say so.
        score, parts = r["mitigation_only"], ["patch status unknown (NVD analysis pending)"]
        conf = "low"
    cv = inp.cvss
    if cv:
        if cv.integrity == "HIGH":
            score += r["integrity_high_bonus"]
            parts.append(f"high integrity impact +{r['integrity_high_bonus']}")
        if cv.availability == "HIGH":
            score += r["availability_high_bonus"]
            parts.append(f"high availability impact +{r['availability_high_bonus']}")
        if cv.scope_changed:
            score += r["scope_changed_bonus"]
            parts.append(f"impact beyond the vulnerable component +{r['scope_changed_bonus']}")
    return DimensionScore("Recuperability", clamp(score), "; ".join(parts), evidence, conf)


def score_vulnerability(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    r = rubric["vulnerability"]
    if inp.kev_listed:
        k = inp.kev or {}
        return DimensionScore(
            "Vulnerability", r["kev_listed"],
            "Listed in CISA KEV (exploitation confirmed)",
            [f"KEV date added: {k.get('date_added')}", f"KEV due date: {k.get('due_date')}"],
            "high",
        )
    if inp.msrc_exploited:
        # Microsoft confirms exploitation, but CISA has not listed it in KEV (yet):
        # the same confirmed-exploitation signal, so the same maximum score.
        status = (inp.msrc["exploitation_status"] or "exploitation detected")
        return DimensionScore(
            "Vulnerability", r["kev_listed"],
            "Microsoft reports confirmed exploitation (not yet in CISA KEV)",
            [f"MSRC: {status}", f"MSRC update guide: {inp.msrc['update_guide_url']}"],
            "high",
        )
    pct = (inp.epss or {}).get("percentile")
    evidence: list[str] = []
    if pct is None:
        score, parts, conf = r["no_data_default"], ["no KEV listing and no EPSS score yet"], "low"
    else:
        score = next(b["score"] for b in r["epss_percentile_bands"] if pct >= b["min"])
        parts = [f"EPSS {pct * 100:.1f}th percentile = {score}"]
        evidence.append(
            f"EPSS {inp.epss.get('epss'):.4f} ({pct * 100:.1f}th percentile) on {inp.epss.get('score_date')}"
        )
        conf = "high"
    cv = inp.cvss
    if cv and cv.attack_complexity == "LOW":
        score += r["low_attack_complexity_bonus"]
        parts.append(f"low attack complexity +{r['low_attack_complexity_bonus']}")
    if inp.public_exploit_refs:
        score += r["public_exploit_reference_bonus"]
        parts.append(f"public exploit reference +{r['public_exploit_reference_bonus']}")
        evidence += [f"Exploit: {u}" for u in inp.public_exploit_refs[:3]]
    score = min(score, r["non_kev_cap"])
    return DimensionScore("Vulnerability", clamp(score), "; ".join(parts), evidence, conf)


_IMPACT_POINTS = {"HIGH": 2, "LOW": 1, "NONE": 0, None: 0}


def score_effect(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    r = rubric["effect"]
    cv = inp.cvss
    if not cv:
        score, parts, conf, evidence = r["no_cvss_default"], ["No CVSS impact data; default used"], "low", []
    else:
        total = sum(_IMPACT_POINTS[x] for x in (cv.confidentiality, cv.integrity, cv.availability))
        score = r["impact_sum_map"][total]
        parts = [
            f"impact C:{cv.confidentiality} I:{cv.integrity} A:{cv.availability} (sum {total}) = {score}"
        ]
        if cv.scope_changed:
            score += r["scope_changed_bonus"]
            parts.append(f"impact beyond the vulnerable component +{r['scope_changed_bonus']}")
        conf, evidence = "high", [f"CVSS {cv.version}: {cv.vector}"]
    if inp.kev and (inp.kev.get("known_ransomware_use") or "").lower() == "known":
        score += r["known_ransomware_use_bonus"]
        parts.append(f"KEV notes known ransomware use +{r['known_ransomware_use_bonus']}")
    return DimensionScore("Effect", clamp(score), "; ".join(parts), evidence, conf)


def score_recognizability(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    r = rubric["recognizability"]
    c = inp.classification
    score = c.recognizability
    label = c.category or "unclassified"
    parts = [f"category '{label}' discoverability = {score}"]
    if inp.public_exploit_refs:
        score += r["public_exploit_reference_bonus"]
        parts.append(f"public exploit reference +{r['public_exploit_reference_bonus']}")
    return DimensionScore(
        "Recognizability", clamp(score), "; ".join(parts),
        ["Placeholder until internet exposure data is added"],
        "low" if c.flagged else "medium",
    )


# ---- tiers ----

def _condition_met(
    cond: dict[str, Any], kev_listed: bool, criticality: int, effect: int, total: int
) -> bool:
    if "kev_listed" in cond and bool(cond["kev_listed"]) != kev_listed:
        return False
    if "min_criticality" in cond and criticality < cond["min_criticality"]:
        return False
    if "min_effect" in cond and effect < cond["min_effect"]:
        return False
    if "min_total" in cond and total < cond["min_total"]:
        return False
    return True


def _condition_reason(
    cond: dict[str, Any], criticality: int, effect: int, total: int,
    exploited_source: str | None = None,
) -> str:
    """Spell out why a matched condition fired, with the actual scores, so the
    tier carries its own rule like every dimension does."""
    parts = []
    if cond.get("kev_listed"):
        # The rubric key is named kev_listed, but the signal is confirmed
        # exploitation from either KEV or Microsoft; name whichever source applies.
        if exploited_source == "Microsoft":
            parts.append("confirmed exploitation (Microsoft-reported)")
        else:
            parts.append("confirmed exploitation (KEV-listed)")
    if "min_criticality" in cond:
        parts.append(f"Criticality {criticality} >= {cond['min_criticality']}")
    if "min_effect" in cond:
        parts.append(f"Effect {effect} >= {cond['min_effect']}")
    if "min_total" in cond:
        parts.append(f"total {total} >= {cond['min_total']}")
    return " and ".join(parts) if parts else "default (no higher tier matched)"


def assign_tier(
    rubric: dict[str, Any], kev_listed: bool, criticality: int, effect: int, total: int,
    exploited_source: str | None = None,
) -> dict[str, str]:
    # `kev_listed` here is the confirmed-exploitation signal, which the caller may
    # set from CISA KEV or from Microsoft; `exploited_source` names which, for the
    # tier reason wording.
    for tier in rubric["tiers"]:
        conds = tier["when_any"] if "when_any" in tier else [tier.get("when") or {}]
        matched = next(
            (c for c in conds if _condition_met(c, kev_listed, criticality, effect, total)),
            None,
        )
        if matched is not None:
            return {
                "name": tier["name"],
                "meaning": tier.get("meaning", ""),
                "evidence": _condition_reason(matched, criticality, effect, total, exploited_source),
            }
    return {"name": "Awareness", "meaning": "", "evidence": "default (no higher tier matched)"}


def score_item(inp: Inputs, rubric: dict[str, Any]) -> dict[str, Any]:
    dims = [
        score_criticality(inp, rubric),
        score_accessibility(inp, rubric),
        score_recuperability(inp, rubric),
        score_vulnerability(inp, rubric),
        score_effect(inp, rubric),
        score_recognizability(inp, rubric),
    ]
    total = sum(d.score for d in dims)
    # dims: Criticality, Accessibility, Recuperability, Vulnerability, Effect,
    # Recognizability. The tier reads Criticality (0) and Effect (4).
    tier = assign_tier(rubric, inp.exploited, dims[0].score, dims[4].score, total,
                       exploited_source=inp.exploited_source)
    flags = []
    if inp.classification.flagged:
        flags.append("Product category not recognized; Criticality uses the default")
        if not inp.classification.product_text:
            flags.append(
                "No structured vendor or product; identify it from the description "
                "and source articles."
            )
    if inp.nvd is None:
        flags.append("No NVD record found")
    elif inp.nvd.rejected:
        # Only reaches scoring when KEV still lists it; the pipeline drops other
        # rejected CVEs. Surface the contradiction for the analyst.
        flags.append(
            f"NVD lists this CVE as '{inp.nvd.status}', but CISA KEV still lists it. "
            "Review the discrepancy."
        )
    elif not inp.nvd.analyzed:
        flags.append(f"NVD status '{inp.nvd.status}'; scores may change after analysis")
    cv = inp.cvss
    if cv is None:
        flags.append("No CVSS vector; Accessibility and Effect use defaults")
    elif cv.origin == "vulnrichment":
        flags.append(
            f"CVSS from CISA Vulnrichment ({cv.source}); NVD has not published a vector, "
            "so Accessibility and Effect may change after NVD analysis"
        )
    low = [d.dimension for d in dims if d.confidence == "low"]
    if low:
        flags.append("Low-confidence dimensions: " + ", ".join(low))
    return {
        "cve_id": inp.cve_id,
        "total": total,
        "max_total": 60,
        "tier": tier["name"],
        "tier_meaning": tier["meaning"],
        "tier_evidence": tier["evidence"],
        "dimensions": [d.to_dict() for d in dims],
        "classification": inp.classification.to_dict(),
        "flags": flags,
    }
