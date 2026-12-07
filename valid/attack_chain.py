"""Phase 3a: the honest attack chain and prerequisites for a CVE, derived in
code from the verified facts (Phase 3a).

An analyst reviewing an item needs two things above the scores: what the CVE
targets, and the honest path and preconditions a threat actor needs to use it.
Both come from data VALID already froze at scoring time, so this module calls no
model and touches no database; it translates the parsed CVSS vector and the
NVD/CISA facts into plain language, and nothing else.

What it does NOT do: it does not infer, soften, or embellish. The CVSS vector
expresses only the abstract preconditions (where the attacker must be, what
privileges and interaction are needed, how reliable the attack is). It cannot
express a non-default configuration, an exposed interface, a prior foothold, or
chaining with another CVE; those live only in article text and are added, as
grounded claims attributed to this CVE, through the Reported conditions and the
exploit-chain subsections that report.py passes in as `reported_lines`. When the
NVD has not published a vector yet, this section says so rather than invent a
chain.

Severity-reducing preconditions (local or physical reach, privileges needed,
required user interaction, high attack complexity) are listed as their own
prerequisite lines, not buried under the impact, so an analyst sees at once what
makes exploitation harder.
"""

from __future__ import annotations

from typing import Any

# Each CVSS metric value maps to one analyst-facing sentence. Phrasing states the
# precondition plainly; it never rates how bad the CVE is (the CARVER matrix does
# that) and never adds fear, uncertainty or doubt.

_REACH = {
    "NETWORK": "Exploitable remotely if the vulnerable interface is reachable by the attacker; no local or adjacent access is needed. That reachability is itself a prerequisite.",
    "ADJACENT_NETWORK": "Requires access to the same local or logical network (adjacent), not the open internet.",
    "LOCAL": "Requires local access to the host, such as an existing session, shell, or local account.",
    "PHYSICAL": "Requires physical access to the device.",
}
# CVSS v4 Attack Requirements (AT). v3 folded these into attack complexity; v4
# splits them out, and AT:P is exactly the kind of severity-reducing condition
# this section must show, so it is read from the vector string here.
_ATTACK_REQ = {
    "P": "A specific deployment or configuration condition must be present, or a race won, for exploitation to succeed (CVSS v4 attack requirements).",
}
_PRIV = {
    "NONE": "No prior privileges on the target are required.",
    "LOW": "A low-privileged account on the target is required first.",
    "HIGH": "Administrative or otherwise high-privileged access on the target is required first.",
}
_INTERACTION = {
    "NONE": "No user interaction is required.",
    "REQUIRED": "A legitimate user must be induced to act, for example to open a file, click a link, or visit a page.",
}
_COMPLEXITY = {
    "LOW": "No special conditions; the attack is straightforward to repeat.",
    "HIGH": "Conditions outside the attacker's control must hold (for example winning a race or defeating a mitigation), which lowers reliability.",
}
# NVD vulnStatus values that mean analysis is not finished, so an absent patch
# reference does not mean no patch exists.
_NVD_PENDING = {"Received", "Awaiting Analysis", "Undergoing Analysis"}

_IMPACT_WORD = {
    "confidentiality": {
        "HIGH": "Confidentiality: full disclosure of data is possible.",
        "LOW": "Confidentiality: some data disclosure is possible.",
        "NONE": "Confidentiality: no impact.",
    },
    "integrity": {
        "HIGH": "Integrity: data or system state can be fully modified.",
        "LOW": "Integrity: limited modification is possible.",
        "NONE": "Integrity: no impact.",
    },
    "availability": {
        "HIGH": "Availability: the component can be fully denied (for example crashed or hung).",
        "LOW": "Availability: reduced performance or intermittent denial is possible.",
        "NONE": "Availability: no impact.",
    },
}


def _target(facts: dict[str, Any]) -> str:
    """What the CVE targets, from the verified facts; never guessed."""
    vendor = (facts.get("vendor") or "").strip()
    product = (facts.get("product") or "").strip()
    if vendor or product:
        return f"{vendor} {product}".strip()
    if facts.get("searchable"):
        return f"{facts['searchable']} (from NVD affected-product data)"
    return "not identified in the NVD data"


def _attack_requirements(vector: str) -> str | None:
    """CVSS v4 AT metric, read from the raw vector (not stored in cvss.py)."""
    if not vector.startswith("CVSS:4"):
        return None
    for part in vector.split("/"):
        if part.startswith("AT:"):
            return _ATTACK_REQ.get(part.split(":", 1)[1])
    return None


def _prerequisites(cvss: dict[str, Any]) -> list[str]:
    """One bullet per CVSS precondition, in the order an attacker meets them."""
    out: list[str] = []
    reach = _REACH.get(cvss.get("attack_vector") or "")
    if reach:
        out.append(f"- {reach}")
    at = _attack_requirements(cvss.get("vector") or "")
    if at:
        out.append(f"- {at}")
    for key, table in (
        ("privileges_required", _PRIV),
        ("user_interaction", _INTERACTION),
        ("attack_complexity", _COMPLEXITY),
    ):
        phrase = table.get(cvss.get(key) or "")
        if phrase:
            out.append(f"- {phrase}")
    return out


def _impact(cvss: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("confidentiality", "integrity", "availability"):
        phrase = _IMPACT_WORD[key].get(cvss.get(key) or "")
        if phrase:
            out.append(f"- {phrase}")
    if cvss.get("scope_changed"):
        out.append("- Scope: exploitation can affect resources beyond the vulnerable component.")
    return out


def render(facts: dict[str, Any], reported_lines: list[str] | None = None) -> list[str]:
    """Markdown lines for the attack-chain section of one CVE's report.

    Builds the deterministic part from the frozen facts dict. `reported_lines`,
    when given, is pre-rendered markdown for the Reported conditions subsection
    (grounded prerequisite and initial-access claims attributed to this CVE); it
    is placed after the CVSS-derived preconditions and shown even when there is no
    vector, since an NVD-pending item is where reported conditions matter most.
    """
    lines = ["## Attack chain and prerequisites", ""]
    cvss = facts.get("cvss") or {}
    origin = cvss.get("origin")
    if origin == "vulnrichment":
        provenance = ("Derived in code from the CISA Vulnrichment CVSS vector (the NVD has "
                      "not published one) and the facts above, not from news reporting.")
    else:
        provenance = ("Derived in code from the CVSS vector and the NVD and CISA facts above, "
                      "not from news reporting.")
    lines += [f"_{provenance}_", ""]

    lines.append(f"**Target:** {_target(facts)}")
    lines.append("")

    prereqs = _prerequisites(cvss)
    if prereqs:
        lines.append("**Prerequisites for a threat actor**")
        lines += prereqs
        lines.append("")
        impact = _impact(cvss)
        if impact:
            lines.append("**If exploited**")
            lines += impact
            lines.append("")
    else:
        lines.append(
            "The NVD has not published a CVSS vector for this CVE yet, so the "
            "preconditions are not available here; see the description above and "
            "the source reporting below."
        )
        lines.append("")

    if reported_lines:
        lines += reported_lines

    kev = facts.get("kev")
    status: list[str] = []
    if kev:
        s = f"- CISA KEV: listed as exploited in the wild (added {kev.get('date_added')})."
        if str(kev.get("known_ransomware_use", "")).lower() == "known":
            s += " Associated with known ransomware campaigns."
        status.append(s)
    else:
        status.append("- CISA KEV: not listed.")
    if facts.get("exploit_refs"):
        status.append("- Public exploit code is referenced by the NVD.")
    lines.append("**Exploitation status**")
    lines += status
    lines.append("")

    if facts.get("patch_refs"):
        remediation = "- A patch or vendor advisory is referenced by the NVD."
    elif str(facts.get("nvd_status") or "") in _NVD_PENDING:
        remediation = ("- No patch reference recorded yet; NVD analysis is pending, so a fix "
                       "may exist that the NVD has not catalogued.")
    else:
        remediation = "- No patch reference is recorded in the NVD data."
    lines += ["**Remediation**", remediation, ""]
    return lines
