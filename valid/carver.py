"""Rule-based Criticality, Accessibility, Recuperability, Vulnerability,
Effect, Recognizability (CARVER) scoring.

Every dimension records the score, the rule that fired, the evidence used,
and a confidence level. All numbers come from carver_rubric.yaml.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .criticality import ASSUMPTION_LABEL, Classification
from .cvss import Cvss
from .enrich.nvd import NvdInfo
from .rce import classify_rce

# CARVER v2 rubric version, stamped onto every assessment. v1 scored each
# dimension 1 to 10 (total out of 60); v2 scores 1 to 5 (total out of 30) and
# reframes the dimensions per Carver_Matrix_v2. Stored assessments carry this so
# the two scales can be told apart while production holds a mix of both.
# v2.1: same 1-to-5 scale and /30 total as v2, but the Vulnerability ladder no
# longer defaults to 1 and the Effect parse-gap no longer reads as "no impact".
# The bump lets a rescore or a dashboard edit rebuild any row scored by the brief
# window of merged-but-rejected v2 code (see repatch_cve).
RUBRIC_VERSION = "v2.1"
MAX_TOTAL = 30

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
    return int(max(1, min(5, round(value))))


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


def is_confirmed_exploited(assessment: dict[str, Any]) -> bool:
    """True when a stored assessment's facts show confirmed exploitation from an
    authoritative source (CISA KEV or Microsoft). Lets alerts and EEI gate on
    "EMERGENCY or confirmed exploited", so an exploited CVE whose product category
    caps its CARVER total below EMERGENCY still surfaces."""
    facts = assessment.get("facts") or {}
    if facts.get("kev"):
        return True
    msrc = facts.get("msrc") or {}
    return bool(msrc.get("exploited"))


# ---- dimensions ----

# CARVER v2 (Carver_Matrix_v2): each dimension scores 1 to 5.
#
# Criticality, Recoverability (stored key "Recuperability"), Accessibility and
# Recognizability come from the product-category table in criticality.yaml.
# Criticality and Recoverability are BOTH the category's disaster-recovery (DR)
# derived value (owner decision): the category gives an initial estimate that the
# analyst refines after the manual DR lookup, via the per-dimension override.
# Vulnerability and Effect are derived from exploitation and impact signals here.

_CONFIRM_DR = "Initial estimate from product category; confirm against the DR lookup."


def _to5(score_10: int) -> int:
    """Map a 1 to 10 category role score (criticality.yaml, shared with non-CVE
    item scoring) to the CARVER v2 1 to 5 scale: 10,9 -> 5 ; 8,7 -> 4 ; and so on."""
    return (int(score_10) + 1) // 2


def _category_conf(c: Classification) -> str:
    """Confidence for a category-derived dimension: high only when the analyst set
    the category, low when nothing matched, medium otherwise (a DR-lookup estimate)."""
    if c.method == "override":
        return "high"
    return "low" if c.flagged else "medium"


def score_criticality(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    c = inp.classification
    crit = _to5(c.criticality)
    if c.method == "override":
        return DimensionScore(
            "Criticality", crit,
            f"Analyst override: category '{c.category}'", [ASSUMPTION_LABEL], "high",
        )
    if c.flagged:
        return DimensionScore(
            "Criticality", crit,
            "No category matched; default score used. Analyst review needed.",
            [ASSUMPTION_LABEL, f"Product text: {c.product_text or 'none'}", _CONFIRM_DR], "low",
        )
    return DimensionScore(
        "Criticality", crit,
        f"Category '{c.category}'",
        [ASSUMPTION_LABEL, "Matched keywords: " + ", ".join(c.matched_keywords), _CONFIRM_DR],
        "medium",
    )


def score_recuperability(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    # Recoverability (display label) shares the Criticality DR tier by owner
    # decision, so it takes the same category-derived value.
    c = inp.classification
    return DimensionScore(
        "Recuperability", _to5(c.criticality),
        "Recoverability from product category DR tier",
        [ASSUMPTION_LABEL, f"Category '{c.category or 'unclassified'}'", _CONFIRM_DR],
        _category_conf(c),
    )


def score_accessibility(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    # VALID has no per-asset network data, so Accessibility is the deployed
    # category's typical network exposure (owner decision), not the CVSS vector.
    c = inp.classification
    return DimensionScore(
        "Accessibility", c.accessibility,
        "Accessibility from product category exposure",
        [f"Category '{c.category or 'unclassified'}' network exposure"],
        _category_conf(c),
    )


# Box 2 of the Vulnerability ladder: the CVE is exploitable only once a victim is
# reached by email or a non-default feature is turned on. Narrow, positive-evidence
# patterns only: a miss costs one point and the matched phrase is shown as evidence,
# so the analyst can correct it. "enabled by default" means the opposite, so a
# feature match near that phrase is dropped.
_BOX2_EMAIL = re.compile(
    r"(phishing\s+e-?mail"
    r"|via\s+phishing"
    r"|(?:crafted|malicious|specially[\- ]crafted)\s+e-?mails?"
    r"|e-?mail\s+attachments?"
    r"|deliver(?:ed|y)?\s+(?:via|by|through)\s+e-?mail"
    r"|via\s+a?\s*(?:crafted|malicious)\s+e-?mail)",
    re.I,
)
_BOX2_FEATURE = re.compile(
    r"(must be enabled"
    r"|requires?\s+[\w\-\. ]{3,30}\s+to be (?:enabled|configured|turned on)"
    r"|when\s+[\w\-\. ]{3,30}\s+is enabled"
    r"|only (?:exploitable|vulnerable|affected) (?:when|if)\s+[\w\-\. ]{3,40}\s+(?:is )?(?:enabled|configured|turned on)"
    r"|\bis opt-in\b)",
    re.I,
)
_BOX2_NOT_DEFAULT = re.compile(r"enabled by default", re.I)


def _box2_delivery(text: str) -> tuple[str, str] | None:
    """Return (kind, matched phrase) when the text describes box-2 exploitation
    (email delivery or a non-default feature that must be enabled), else None."""
    m = _BOX2_EMAIL.search(text)
    if m:
        return "email", m.group(0)
    m = _BOX2_FEATURE.search(text)
    if m and not _BOX2_NOT_DEFAULT.search(text[max(0, m.start() - 30): m.end() + 30]):
        return "feature", m.group(0)
    return None


def score_vulnerability(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    # v2 rates exploitation maturity along the Carver_Matrix_v2 ladder (no EPSS in
    # the score; EPSS stays a column). Nothing falls to 1 for lack of signal; the
    # floor is a best-effort 3.
    r = rubric["vulnerability"]
    pub = bool(inp.public_exploit_refs)
    cv = inp.cvss
    ui_req = bool(cv and cv.user_interaction == "REQUIRED")
    ui_known = cv is not None and cv.user_interaction is not None
    evidence: list[str] = []
    # Confirmed-exploitation evidence is recorded whenever a source confirms it,
    # whatever level the dimension lands on (so a public exploit that is also
    # KEV-listed still names the source).
    if inp.exploited:
        if inp.kev_listed:
            evidence.append(f"KEV date added: {(inp.kev or {}).get('date_added')}")
        else:
            m = dict(inp.msrc) if inp.msrc is not None else {}
            evidence.append(f"MSRC: {m.get('exploitation_status') or 'exploitation detected'}")
    box2 = None if pub else _box2_delivery((inp.nvd.description if inp.nvd else "") or "")
    if pub and not ui_req:
        # Only claim "no user interaction required" when a CVSS vector confirms it;
        # with no vector the user-interaction requirement is simply unknown.
        rule = "Public exploit available" + (", no user interaction required" if ui_known else "")
        score, conf = r["public_exploit_no_user_action"], "high"
    elif inp.exploited:
        src = "CISA KEV" if inp.kev_listed else "Microsoft"
        score, rule, conf = r["confirmed_exploited"], f"Confirmed exploitation ({src})", "high"
    elif box2 is not None:
        # Checked before the user-interaction branch: the owner's rule is that
        # email delivery or a feature precondition does NOT rise to box 3.
        kind, phrase = box2
        rule = ("Exploitation requires delivery to a user by email" if kind == "email"
                else "Exploitation requires a feature to be enabled")
        score, conf = r["email_or_feature_delivery"], "medium"
        evidence.append(f'Matched text: "{phrase}"')
    elif ui_req:
        score, rule, conf = r["user_interaction_required"], "User interaction required", "high"
    else:
        score, rule, conf = r["no_reported_exploitation"], \
            "No reported exploitation; best-effort estimate", "low"
    if pub:
        evidence += [f"Exploit: {u}" for u in inp.public_exploit_refs[:3]]
    return DimensionScore("Vulnerability", clamp(score), rule, evidence, conf)


def _rce_text(inp: Inputs) -> str:
    kev = inp.kev or {}
    msrc = dict(inp.msrc) if inp.msrc is not None else {}
    parts = [
        inp.nvd.description if inp.nvd else None,
        kev.get("short_description"), kev.get("vulnerability_name"),
        msrc.get("impact"),  # Microsoft's CVE-specific impact, e.g. "Remote Code Execution"
    ]
    return " ".join(p for p in parts if p)


def score_effect(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    # v2 rates technical impact: RCE or full impact highest, down to no impact.
    r = rubric["effect"]
    cv = inp.cvss
    av = cv.attack_vector if cv else None
    rce = classify_rce(_rce_text(inp), av) == "Yes"
    if not cv:
        # Remote code execution stated in the text is a full-impact signal even
        # without a CVSS vector, so it must not fall through to the default.
        if rce:
            return DimensionScore(
                "Effect", r["rce_or_full_impact"], "Remote code execution",
                ["Remote code execution identified from the description"], "medium")
        return DimensionScore(
            "Effect", r["no_cvss_default"], "No CVSS impact data; default used", [], "low")
    all_high = cv.confidentiality == "HIGH" and cv.integrity == "HIGH" and cv.availability == "HIGH"
    if rce or all_high:
        score, rule = r["rce_or_full_impact"], (
            "Remote code execution" if rce else
            "Full confidentiality, integrity and availability impact")
    elif cv.integrity == "HIGH":
        score, rule = r["high_integrity"], "High integrity impact"
    elif cv.confidentiality == "HIGH" or cv.availability == "HIGH":
        score, rule = r["high_confidentiality_or_availability"], \
            "High confidentiality or availability impact"
    elif "LOW" in (cv.confidentiality, cv.integrity, cv.availability):
        score, rule = r["low_impact_only"], "Low impact only"
    elif cv.confidentiality == "NONE" and cv.integrity == "NONE" and cv.availability == "NONE":
        score, rule = r["no_impact"], "No confidentiality, integrity or availability impact"
    else:
        # CVSS vector present but the impact metrics did not parse: do not read that
        # gap as "no impact" (which would be a 1). Fall back to the neutral default.
        score, rule = r["no_cvss_default"], "Impact not rated in the CVSS vector; default used"
    # The parse-gap default is a guess, not a reading of the vector; mark it low.
    conf = "low" if rule.startswith("Impact not rated") else "high"
    return DimensionScore(
        "Effect", clamp(score), rule, [f"CVSS {cv.version}: {cv.vector}"], conf)


def score_recognizability(inp: Inputs, rubric: dict[str, Any]) -> DimensionScore:
    c = inp.classification
    return DimensionScore(
        "Recognizability", _to5(c.recognizability),
        "Recognizability from product category discoverability",
        [f"Category '{c.category or 'unclassified'}' discoverability"],
        _category_conf(c),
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
    return {"name": "LOW", "meaning": "", "evidence": "default (no higher tier matched)"}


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
    # v2 tiers are pure total bands, so assign_tier ignores the Criticality and
    # Effect arguments; they are still passed for signature stability.
    tier = assign_tier(rubric, inp.exploited, dims[0].score, dims[4].score, total,
                       exploited_source=inp.exploited_source)
    flags = []
    if inp.classification.flagged:
        flags.append("Product category not recognized; Criticality, Recoverability, "
                     "Accessibility and Recognizability use the default")
        if not inp.classification.product_text:
            flags.append(
                "No structured vendor or product; identify it from the description "
                "and source articles."
            )
    else:
        flags.append("Criticality and Recoverability are category estimates; confirm "
                     "against the DR lookup and override if they differ")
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
        flags.append("No CVSS vector; Effect uses the default")
    elif cv.origin == "vulnrichment":
        flags.append(
            f"CVSS from CISA Vulnrichment ({cv.source}); NVD has not published a vector, "
            "so Effect may change after NVD analysis"
        )
    low = [d.dimension for d in dims if d.confidence == "low"]
    if low:
        flags.append("Low-confidence dimensions: " + ", ".join(low))
    return {
        "cve_id": inp.cve_id,
        "total": total,
        "max_total": MAX_TOTAL,
        "rubric_version": RUBRIC_VERSION,
        "tier": tier["name"],
        "tier_meaning": tier["meaning"],
        "tier_evidence": tier["evidence"],
        "dimensions": [d.to_dict() for d in dims],
        "classification": inp.classification.to_dict(),
        "flags": flags,
    }
