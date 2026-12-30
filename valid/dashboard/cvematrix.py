"""Pure logic for the ad-hoc CVE Matrix tab: pull both CVSS base scores from the
stored NVD and CISA Vulnrichment records, classify remote code execution (RCE) from a
CVE's text, and assemble one display row per cohort CVE. No FastAPI, SQLite, or
network here, so it unit-tests against synthetic records.

CVSS selection matches the scoring pipeline: within a version, prefer NVD's own
"Primary" score, and when NVD carries no score for a version, fall back to
Vulnrichment (CISA-ADP, then the CNA, then any other ADP). This is why the matrix can
show a v3.1 or v4.0 score for a 2026 CVE that NVD has not yet analysed.

RCE rule (fixed, shown on the page): "Yes" when the text states remote code execution
(or arbitrary code/command execution with a network attack vector); "No" when it
clearly does not; "Unknown" when there is no text, when the CVE is rejected, or when
arbitrary code/command execution is stated but no attack vector is known.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..cvss import Cvss, parse_vector
from ..pipeline import DIMENSION_NAMES

# Short column headers for the six CARVER dimensions, in scoring order.
DIMENSION_ABBR = {
    "Criticality": "C", "Accessibility": "A", "Recuperability": "R",
    "Vulnerability": "V", "Effect": "E", "Recognizability": "Rc",
}

# One plain line per dimension, shown in the "why" popover to orient the analyst.
DIMENSION_BLURB = {
    "Criticality": "The affected product's role when deployed in a typical enterprise.",
    "Accessibility": "How reachable the vulnerable component is to a threat actor.",
    "Recuperability": "How hard it is to recover, from patch availability and impact.",
    "Vulnerability": "How likely exploitation is, from known exploitation (CISA KEV), EPSS probability and attack complexity.",
    "Effect": "The impact if exploited, from the confidentiality, integrity and availability triad.",
    "Recognizability": "A category-level estimate of how easily a threat actor can find exposed instances, a placeholder until internet-exposure data is added.",
}

# NVD metric key and Vulnrichment CVE-5.0 key for each version we surface.
_VERSION_KEYS = {"3.1": ("cvssMetricV31", "cvssV3_1"), "4.0": ("cvssMetricV40", "cvssV4_0")}

_RCE_DIRECT = re.compile(
    r"\bremote code[\s-]?execution\b|\brce\b|"
    r"remotely\s+execut\w*\s+(?:arbitrary\s+)?code|"
    r"execut\w*\s+(?:arbitrary\s+)?code\s+(?:remotely|over\s+(?:a\s+)?network|across\s+(?:a\s+)?network)",
    re.I)
# "arbitrary <code|commands>" but not "arbitrary SQL/JavaScript/web/HTML/script ..."
# (the standard SQL-injection and cross-site-scripting wording), plus code/command
# injection. Gated on a network attack vector in classify_rce.
_RCE_ARBITRARY = re.compile(
    r"arbitrary\s+(?!sql\b|javascript\b|web\b|html\b|script\b)(?:[\w-]+\s+){0,2}(?:code|commands?)\b"
    r"|\b(?:os\s+|shell\s+)?command\s+injection\b"
    r"|\bcode\s+injection\b",
    re.I)


def _as_dict(raw_json: Any) -> dict | None:
    if not raw_json:
        return None
    if isinstance(raw_json, dict):
        return raw_json
    try:
        data = json.loads(raw_json)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


# ---- NVD ----

def _nvd_obj(raw: dict | None) -> dict | None:
    # The stored NVD record is the flat CVE object; tolerate a {"cve": ...} wrapper.
    if raw is None:
        return None
    inner = raw.get("cve")
    return inner if isinstance(inner, dict) else raw


def _nvd_metric_cvss(obj: dict | None, metric_key: str) -> Cvss | None:
    """Primary-first CVSS for one NVD metric key, parsed like the enricher does."""
    if not obj:
        return None
    metrics = obj.get("metrics") if isinstance(obj.get("metrics"), dict) else {}
    entries = metrics.get(metric_key) or []
    for e in sorted(entries, key=lambda e: 0 if e.get("type") == "Primary" else 1):
        data = e.get("cvssData") or {}
        vector = data.get("vectorString")
        if not vector:
            continue
        try:
            return parse_vector(vector, data.get("baseScore"), e.get("source"), origin="nvd")
        except ValueError:
            continue
    return None


# ---- Vulnrichment ----

def _vuln_metric_lists(raw: dict | None) -> list[list[dict]]:
    """Metric lists in the pipeline's container preference: CISA-ADP, CNA, other ADP."""
    if not raw:
        return []
    containers = raw.get("containers") or {}
    adp = containers.get("adp") or []
    cisa = [a for a in adp if (a.get("providerMetadata") or {}).get("shortName") == "CISA-ADP"]
    lists = [a.get("metrics") for a in cisa]
    lists.append((containers.get("cna") or {}).get("metrics"))
    lists += [a.get("metrics") for a in adp if a not in cisa]
    return [m for m in lists if isinstance(m, list)]


def _vuln_version_cvss(raw: dict | None, key: str) -> Cvss | None:
    for metrics in _vuln_metric_lists(raw):
        for metric in metrics:
            data = metric.get(key) if isinstance(metric, dict) else None
            if isinstance(data, dict) and data.get("vectorString"):
                try:
                    return parse_vector(data["vectorString"], data.get("baseScore"),
                                        "vulnrichment", origin="vulnrichment")
                except ValueError:
                    continue
    return None


def version_cvss(version: str, nvd_obj: dict | None, vuln_raw: dict | None) -> Cvss | None:
    """CVSS for one version: NVD Primary-first, else Vulnrichment."""
    nvd_key, vuln_key = _VERSION_KEYS[version]
    return _nvd_metric_cvss(nvd_obj, nvd_key) or _vuln_version_cvss(vuln_raw, vuln_key)


def _primary_attack_vector(nvd_obj: dict | None, vuln_raw: dict | None) -> str | None:
    """Attack vector from the pipeline's preferred score (v3.1, then v4.0, then v3.0)."""
    for version in ("3.1", "4.0"):
        cv = version_cvss(version, nvd_obj, vuln_raw)
        if cv:
            return cv.attack_vector
    cv = _nvd_metric_cvss(nvd_obj, "cvssMetricV30") or _vuln_version_cvss(vuln_raw, "cvssV3_0")
    return cv.attack_vector if cv else None


def nvd_description(nvd_obj: dict | None) -> str | None:
    if not nvd_obj:
        return None
    descs = nvd_obj.get("descriptions")
    if not isinstance(descs, list):
        return None
    for d in descs:
        if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
            return str(d["value"])
    return None


def remotely_exploitable(attack_vector: str | None) -> str:
    """Whether the CVE is reachable over a network, from the CVSS attack vector:
    "Yes" for NETWORK, "No" for a known non-network vector (ADJACENT, LOCAL,
    PHYSICAL), "Unknown" when no vector is available."""
    if attack_vector is None:
        return "Unknown"
    return "Yes" if attack_vector == "NETWORK" else "No"


def classify_rce(text: str | None, attack_vector: str | None = None) -> str:
    """"Yes" / "No" / "Unknown" per the fixed rule in the module docstring."""
    if not text or not text.strip():
        return "Unknown"
    if _RCE_DIRECT.search(text):
        return "Yes"
    if _RCE_ARBITRARY.search(text):
        if attack_vector == "NETWORK":
            return "Yes"
        if attack_vector is None:   # arbitrary code, but we cannot confirm it is remote
            return "Unknown"
        return "No"                 # a known non-network vector: not remote
    return "No"


def _dimension_scores(assessment: dict | None) -> dict[str, int | None]:
    scores: dict[str, int | None] = {name: None for name in DIMENSION_NAMES}
    if not assessment:
        return scores
    for d in assessment.get("dimensions", []) or []:
        name = d.get("dimension")
        s = d.get("score")
        if name in scores and isinstance(s, (int, float)) and not isinstance(s, bool):
            scores[name] = int(s)
    return scores


def build_row(cve_id: str, *, assessment: dict | None = None, kev: dict | None = None,
              msrc: dict | None = None, epss: float | None = None, nvd_raw: Any = None,
              nvd_found: bool | None = None, vuln_raw: Any = None) -> dict[str, Any]:
    """One display row. `status` is derived from the NVD record independently of the
    assessment, so a CVE with no NVD data never hides behind a bare score, and the
    cohort count is never silently short. `linkable` is true only when a read-only
    drill-down can resolve the CVE (it needs a stored assessment)."""
    nvd_obj = _nvd_obj(_as_dict(nvd_raw))
    vuln = _as_dict(vuln_raw)
    rejected = bool(nvd_obj and nvd_obj.get("vulnStatus") == "Rejected" and not kev)
    if rejected:
        status = "rejected"
    elif nvd_found is False:
        status = "no-nvd"
    elif assessment is not None:
        status = "assessed"
    else:
        status = "unscored"

    v31 = version_cvss("3.1", nvd_obj, vuln)
    v40 = version_cvss("4.0", nvd_obj, vuln)
    attack_vector = _primary_attack_vector(nvd_obj, vuln)
    remote = remotely_exploitable(attack_vector)
    if rejected:
        rce = "Unknown"
    else:
        # MSRC's first_doc_title is the monthly roundup's title ("November 2026
        # Security Updates"), not CVE-specific, so it is deliberately left out: the
        # CVE-specific MSRC signal is `impact` (e.g. "Remote Code Execution").
        text_parts = [nvd_description(nvd_obj), (kev or {}).get("short_description"),
                      (kev or {}).get("vulnerability_name"), (msrc or {}).get("impact")]
        text = " ".join(p for p in text_parts if p)
        rce = classify_rce(text, attack_vector)

    facts = (assessment or {}).get("facts") or {}
    title = facts.get("title") or (kev or {}).get("vulnerability_name") or cve_id
    vendor = facts.get("vendor") or (kev or {}).get("vendor_project")
    product = facts.get("product") or (kev or {}).get("product")
    return {
        "cve_id": cve_id,
        "status": status,
        # A read-only drill-down resolves only a stored, non-rejected assessment
        # (latest_assessments filters rejected CVEs out), so link only those.
        "linkable": assessment is not None and not rejected,
        "title": title,
        "vendor": vendor,
        "product": product,
        "dimensions": _dimension_scores(assessment),
        "tier": assessment.get("tier") if assessment else None,
        "total": assessment.get("total") if assessment else None,
        "max_total": assessment.get("max_total") if assessment else None,
        "kev": kev is not None,
        "epss": epss,
        "cvss_v31": v31.base_score if v31 else None,
        "cvss_v40": v40.base_score if v40 else None,
        "rce": rce,
        "remote": remote,
    }


def build_matrix(cohort_ids: list[str], *, assessments: dict[str, dict],
                 kev: dict[str, dict], msrc: dict[str, dict],
                 epss: dict[str, float | None], nvd: dict[str, tuple[Any, bool]],
                 vuln: dict[str, Any]) -> list[dict[str, Any]]:
    """Rows for every cohort CVE. `nvd` maps cve -> (raw_json, found). A CVE missing
    from a map is absent, never zero."""
    rows = []
    for cve in cohort_ids:
        raw, found = nvd.get(cve, (None, None))
        rows.append(build_row(
            cve, assessment=assessments.get(cve), kev=kev.get(cve), msrc=msrc.get(cve),
            epss=epss.get(cve), nvd_raw=raw, nvd_found=found, vuln_raw=vuln.get(cve)))
    return rows
