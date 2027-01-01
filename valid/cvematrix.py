"""Matrix-row logic shared by the dashboard, the exports and the Markdown report. The
core (CVSS extraction, RCE classification, build_matrix) is pure: given stored NVD and
CISA Vulnrichment records it assembles one display row per CVE, with no FastAPI or
network, so it unit-tests against synthetic records. `row_facts` is the one thin
database adapter: it reads the per-CVE tables (read-only) and runs them through
build_matrix, so every surface derives the same columns the same way. Lives outside the
dashboard package so the pipeline (report.py) can use it without the web extra.

Pull both CVSS base scores from the stored NVD and CISA Vulnrichment records, classify
remote code execution (RCE) from a CVE's text, and assemble one display row per CVE.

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
import sqlite3
from typing import Any

from . import db
from .cvss import Cvss, parse_vector
from .pipeline import DIMENSION_NAMES
from .rce import classify_rce  # shared RCE classifier (also used by the scorer)

# Short column headers for the six CARVER dimensions, in scoring order.
DIMENSION_ABBR = {
    "Criticality": "C", "Accessibility": "A", "Recuperability": "R",
    "Vulnerability": "V", "Effect": "E", "Recognizability": "Rc",
}

# One plain line per dimension, shown in the "why" popover to orient the analyst.
# Two sets, because the live daily data is mostly still on the legacy v1 rubric (scores
# of 10, out of 60) while the CVE Matrix cohorts are all v2 (scores 1 to 5, out of 30),
# and the two rubrics derive several dimensions from different inputs. why_context picks
# the set from the assessment's max_total, so a v1 row is never described with v2 wording.

# CARVER v1 (legacy, /60): Accessibility and Effect come from the CVSS vector, Vulnerability
# folds in EPSS, Recuperability from patch status and impact.
DIMENSION_BLURB_V1 = {
    "Criticality": "How critical the affected product is, estimated from its product category.",
    "Accessibility": "How reachable the vulnerability is, from the CVSS attack vector and whether privileges or user interaction are required.",
    "Recuperability": "How hard recovery would be, from whether a patch or mitigation is available and the integrity and availability impact.",
    "Vulnerability": "Exploitation likelihood, from confirmed exploitation (CISA KEV), the EPSS percentile, and the CVSS attack complexity.",
    "Effect": "The technical impact if exploited, from the CVSS confidentiality, integrity, and availability impact.",
    "Recognizability": "How easily a threat actor can find exposed instances, estimated from the product category.",
}

# CARVER v2 (scores 1 to 5).
DIMENSION_BLURB = {
    "Criticality": "The affected product's disaster-recovery tier when deployed, estimated from its category until the analyst confirms it against the DR lookup.",
    "Accessibility": "The deployed product category's typical network exposure (internet-facing down to segmented or air-gapped).",
    "Recuperability": "Recoverability: the same disaster-recovery tier as Criticality, how hard the asset is to restore after an incident.",
    "Vulnerability": "Exploitation maturity, from a public exploit or confirmed exploitation down to a best-effort estimate when none is reported (EPSS is shown separately, not in this score).",
    "Effect": "The technical impact if exploited, from remote code execution or full impact down to none.",
    "Recognizability": "A category-level estimate of how easily a threat actor can find exposed instances.",
}

# ---- plain-language rendering of the scorer's terse rules (display only) ----
#
# The scorer records each dimension's reasoning in a compact, jargon-heavy form
# ("attack vector LOCAL = 3", "impact C:HIGH I:HIGH A:HIGH (sum 6) = 9", a raw CVSS
# vector string). That belongs on the drill-down. The popover shows a plain-language,
# concise equivalent instead, built here without touching the (frozen) scorer.

_AV_PLAIN = {
    "NETWORK": "reachable over a network",
    "ADJACENT_NETWORK": "reachable from an adjacent network",
    "ADJACENT": "reachable from an adjacent network",
    "LOCAL": "needs local access",
    "PHYSICAL": "needs physical access",
}

# Standalone/default rules that carry their own "; " and so are matched whole, before
# the clause split.
_WHOLE_RULE_PLAIN = {
    "No CVSS vector available; default used":
        "no CVSS vector available, so a default score was used",
    "No CVSS impact data; default used":
        "no CVSS impact data, so a default score was used",
    "No category matched; default score used. Analyst review needed.":
        "no product category matched, so a default score was used; needs analyst review",
    "no KEV listing and no EPSS score yet":
        "no confirmed exploitation and no EPSS score yet",
    "Listed in CISA KEV (exploitation confirmed)":
        "confirmed exploited in the wild (CISA Known Exploited Vulnerabilities)",
    # CARVER v2 category-derived and exploitation rules: keep the popover plain and
    # spell out the acronyms (DR = disaster recovery, KEV = Known Exploited
    # Vulnerabilities).
    "Recoverability from product category DR tier":
        "recoverability estimated from the product category's disaster-recovery (DR) tier",
    "Accessibility from product category exposure":
        "network exposure estimated from the product category",
    "Recognizability from product category discoverability":
        "discoverability estimated from the product category",
    "Confirmed exploitation (CISA KEV)":
        "confirmed exploited in the wild (listed in the CISA Known Exploited "
        "Vulnerabilities catalog)",
    "Confirmed exploitation (Microsoft)":
        "confirmed exploited in the wild (reported by Microsoft)",
    "User interaction required":
        "exploitation needs user interaction (not reported exploited in the wild)",
    "No reported exploitation; best-effort estimate":
        "no reported exploitation, so a best-effort estimate was used",
    "Exploitation requires delivery to a user by email":
        "exploitation requires reaching a user by email (for example phishing)",
    "Exploitation requires a feature to be enabled":
        "exploitation requires a feature to be turned on",
    "Impact not rated in the CVSS vector; default used":
        "the CVSS vector did not rate impact, so a default score was used",
}

# Fixed phrase-for-phrase swaps (after the trailing score math is stripped).
_CLAUSE_PLAIN = {
    "no privileges required": "no privileges needed",
    "high privileges required": "high privileges needed",
    "user interaction required": "needs user interaction",
    "patch reference found": "a patch is available",
    "mitigation reference only, no patch reference": "only a mitigation is available (no patch)",
    "nvd analysis lists no patch or mitigation reference": "no patch or mitigation listed",
    "patch status unknown (nvd analysis pending)": "patch status unknown (NVD analysis still pending)",
    "high integrity impact": "data or systems could be altered",
    "high availability impact": "service could be taken down",
    "impact beyond the vulnerable component": "impact spreads beyond the affected component",
    "low attack complexity": "easy to carry out",
    "public exploit reference": "a public exploit is referenced",
    "kev notes known ransomware use": "CISA KEV notes known ransomware use",
    "listed in cisa kev (exploitation confirmed)":
        "confirmed exploited in the wild (CISA Known Exploited Vulnerabilities)",
    "microsoft reports confirmed exploitation (not yet in cisa kev)":
        "Microsoft reports confirmed exploitation (not yet in CISA KEV)",
    "no kev listing and no epss score yet":
        "no confirmed exploitation and no EPSS score yet",
}

# Tier evidence clauses: "Criticality 8 >= 8" etc, joined by " and ".
_TIER_CMP = re.compile(r"^(Criticality|Effect|total) (\d+) >= (\d+)$")

_MATH_SUFFIX = re.compile(r"\s*(?:=|\+|-)\s*\d+\s*$")
_CVSS_EVIDENCE = re.compile(r"^\s*CVSS\s", re.I)   # "CVSS 3.1: CVSS:3.1/AV:L/..."
# "EPSS 0.0830 (8.3th percentile) on 2026-01-01"
_EPSS_EVIDENCE = re.compile(r"^EPSS ([\d.]+) \(([\d.]+)th percentile\) on (.+)$")


def _join_list(items: list[str]) -> str:
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + ", and " + items[-1]


def _impact_plain(conf: str, integ: str, avail: str) -> str:
    pairs = [("confidentiality", conf), ("integrity", integ), ("availability", avail)]
    highs = [n for n, v in pairs if v == "HIGH"]
    lows = [n for n, v in pairs if v == "LOW"]
    out = []
    if highs:
        out.append("high impact to " + _join_list(highs))
    if lows:
        out.append("partial impact to " + _join_list(lows))
    return "; ".join(out) or "no direct confidentiality, integrity, or availability impact"


def _epss_plain(pct: float) -> str:
    # EPSS percentile is a rank against other CVEs, not a probability. Phrase it as a
    # rank, round down so it never claims 100%, and handle the lowest band.
    p = min(int(pct), 99)
    if p < 1:
        return "among the least likely to be exploited (EPSS, bottom 1%)"
    return f"more likely to be exploited than {p}% of known CVEs (EPSS)"


def _plain_clause(clause: str) -> str:
    c = _MATH_SUFFIX.sub("", clause).strip()
    m = re.match(r"attack vector (\w+)$", c)
    if m:
        return _AV_PLAIN.get(m.group(1).upper(), c)
    m = re.match(r"impact C:(\w+) I:(\w+) A:(\w+)(?: \(sum \d+\))?$", c)
    if m:
        return _impact_plain(*m.groups())
    m = re.match(r"EPSS ([\d.]+)th percentile$", c)
    if m:
        return _epss_plain(float(m.group(1)))
    m = re.match(r"category '(.+)' discoverability$", c)
    if m:
        if m.group(1) == "unclassified":
            return "discoverability default used (no product category matched)"
        return f"discoverability estimated from product category '{m.group(1)}'"
    m = re.match(r"Category '(.+)'$", c)
    if m:
        return f"product role: {m.group(1)}"
    m = re.match(r"Analyst override: category '(.+)'$", c)
    if m:
        return f"analyst set the product category to '{m.group(1)}'"
    return _CLAUSE_PLAIN.get(c.lower(), c)


def plain_rule(rule: str | None) -> str | None:
    """A concise, plain-language version of a scorer rule string for the popover.
    Unknown wording degrades gracefully (score math stripped, text kept)."""
    if not rule:
        return rule
    text = _WHOLE_RULE_PLAIN.get(rule)
    if text is None:
        parts = [_plain_clause(c) for c in rule.split("; ") if c.strip()]
        text = "; ".join(p for p in parts if p)
    return text[:1].upper() + text[1:] if text else text


def _plain_evidence_line(e: str) -> str:
    m = _EPSS_EVIDENCE.match(e.strip())
    if m:
        prob = float(m.group(1)) * 100
        return (f"Estimated {prob:.1f}% chance of exploitation in the next 30 days "
                f"(EPSS, {m.group(3)})")
    # Spell out the bare acronyms the scorers put in evidence, so the popover reads
    # plainly on its own (DR = disaster recovery, KEV = Known Exploited
    # Vulnerabilities, MSRC = Microsoft Security Response Center).
    line = e.replace("KEV date added",
                     "CISA Known Exploited Vulnerabilities (KEV) date added")
    line = line.replace("the DR lookup", "the disaster-recovery (DR) lookup")
    if line.startswith("MSRC:"):
        line = "Microsoft Security Response Center (MSRC):" + line[len("MSRC:"):]
    return line


def popover_evidence(evidence: list[str] | None) -> list[str] | None:
    """Evidence for the popover: drop the raw CVSS vector line (jargon, stays on the
    drill-down) and put the EPSS line in plain words. None when nothing readable is left."""
    if not evidence:
        return evidence
    kept = [_plain_evidence_line(e) for e in evidence if not _CVSS_EVIDENCE.match(e)]
    return kept or None


def plain_tier_evidence(text: str | None) -> str | None:
    """Plain-language tier evidence: turn the "Criticality 8 >= 8" comparison clauses
    into readable text, leaving the confirmed-exploitation wording as is."""
    if not text:
        return text
    out = []
    for clause in text.split(" and "):
        c = clause.strip()
        m = _TIER_CMP.match(c)
        out.append(f"{m.group(1)} {m.group(2)} (threshold {m.group(3)})" if m else c)
    return " and ".join(out)

# NVD metric key and Vulnrichment CVE-5.0 key for each version we surface.
_VERSION_KEYS = {"3.1": ("cvssMetricV31", "cvssV3_1"), "4.0": ("cvssMetricV40", "cvssV4_0")}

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
              nvd_found: bool | None = None, vuln_raw: Any = None,
              vpr: float | None = None, vpr_approx: bool = False) -> dict[str, Any]:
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
        # Tenable VPR (display only; see the vpr table). vpr_approx marks an upper
        # bound read from a multi-CVE plugin. None renders as "-".
        "vpr": vpr,
        "vpr_approx": vpr_approx,
        "rce": rce,
        "remote": remote,
    }


def build_matrix(cohort_ids: list[str], *, assessments: dict[str, dict],
                 kev: dict[str, dict], msrc: dict[str, dict],
                 epss: dict[str, float | None], nvd: dict[str, tuple[Any, bool]],
                 vuln: dict[str, Any],
                 vpr: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Rows for every cohort CVE. `nvd` maps cve -> (raw_json, found). `vpr` maps cve
    -> a row/dict with `status` and `vpr_score` (optional; absent when VPR has not
    been looked up). A CVE missing from a map is absent, never zero."""
    vpr = vpr or {}
    rows = []
    for cve in cohort_ids:
        raw, found = nvd.get(cve, (None, None))
        v = vpr.get(cve)
        vscore, vapprox = None, False
        if v is not None and v["status"] in ("found", "approx") and v["vpr_score"] is not None:
            vscore, vapprox = v["vpr_score"], v["status"] == "approx"
        rows.append(build_row(
            cve, assessment=assessments.get(cve), kev=kev.get(cve), msrc=msrc.get(cve),
            epss=epss.get(cve), nvd_raw=raw, nvd_found=found, vuln_raw=vuln.get(cve),
            vpr=vscore, vpr_approx=vapprox))
    return rows


def row_facts(conn: sqlite3.Connection, cve_ids: Any) -> dict[str, dict[str, Any]]:
    """Matrix-style display fields for an explicit set of CVE ids from the main
    database, keyed by CVE id: the six-dimension-independent columns the CVE Matrix
    proved out (remote code execution verdict, remotely-exploitable, CVSS v3.1/v4.0
    base scores, a KEV flag, EPSS). Used by the live daily lists and the Markdown report
    so they show the same columns without the cohort table and without Tenable VPR
    (deliberately excluded here). Everything is derived from records the daily runs
    already store, so no scoring or pipeline change is involved. The CVE-id list is bound
    via json_each, so the query is one statement regardless of how many CVEs are asked
    for. The one database-reading helper in this module; the rest is pure."""
    ids = [c for c in dict.fromkeys(cve_ids) if c]  # dedupe, drop blanks, keep order
    if not ids:
        return {}
    param = json.dumps(ids)
    in_ids = "IN (SELECT value FROM json_each(?))"
    kev = {r["cve_id"]: dict(r) for r in conn.execute(
        f"SELECT cve_id, vendor_project, product, vulnerability_name, short_description "
        f"FROM kev WHERE cve_id {in_ids}", (param,))} if db.has_table(conn, "kev") else {}
    msrc = {r["cve_id"]: dict(r) for r in conn.execute(
        f"SELECT cve_id, impact FROM msrc WHERE cve_id {in_ids}", (param,))} \
        if db.has_table(conn, "msrc") else {}
    epss = {r["cve_id"]: r["epss"] for r in conn.execute(
        f"SELECT cve_id, epss FROM epss WHERE cve_id {in_ids}", (param,))} \
        if db.has_table(conn, "epss") else {}
    nvd = {r["cve_id"]: (r["raw_json"], bool(r["found"])) for r in conn.execute(
        f"SELECT cve_id, found, raw_json FROM nvd WHERE cve_id {in_ids}", (param,))} \
        if db.has_table(conn, "nvd") else {}
    vuln = {r["cve_id"]: r["raw_json"] for r in conn.execute(
        f"SELECT cve_id, raw_json FROM vulnrichment WHERE cve_id {in_ids} AND found = 1",
        (param,))} if db.has_table(conn, "vulnrichment") else {}
    rows = build_matrix(ids, assessments={}, kev=kev, msrc=msrc, epss=epss, nvd=nvd,
                        vuln=vuln, vpr={})
    keep = ("rce", "remote", "cvss_v31", "cvss_v40", "kev", "epss")
    return {r["cve_id"]: {k: r[k] for k in keep} for r in rows}


#: Shown in a merged same-title row when its CVEs do not share one value for a column.
VARIES = "varies"


def group_summary(members: list[dict[str, Any]]) -> dict[str, Any]:
    """For a merged (same-title) group, the value to show in each column: the shared
    value when every member agrees, else `VARIES`. Per-CVE values live on the members
    themselves; this is only the folded summary row. Each member must already carry its
    `mx` facts (from `row_facts`)."""
    def common(vals: list[Any]) -> Any:
        first = vals[0]
        return first if all(v == first for v in vals) else VARIES
    dims: dict[str, Any] = {}
    for dim in DIMENSION_NAMES:
        scores = [next((d.get("score") for d in (m.get("dimensions") or [])
                        if d.get("dimension") == dim), None) for m in members]
        dims[dim] = common(scores)
    mx = [m.get("mx") or {} for m in members]
    out: dict[str, Any] = {"dims": dims}
    for k in ("rce", "remote", "cvss_v31", "cvss_v40", "kev", "epss"):
        out[k] = common([m.get(k) for m in mx])
    return out
