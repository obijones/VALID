"""Markdown and JSON output for analyst review."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .criticality import ASSUMPTION_LABEL

KEY_TERMS = [
    ("CARVER", "Criticality, Accessibility, Recuperability, Vulnerability, Effect, Recognizability"),
    ("CVE", "Common Vulnerabilities and Exposures"),
    ("CVSS", "Common Vulnerability Scoring System"),
    ("EPSS", "Exploit Prediction Scoring System"),
    ("KEV", "CISA Known Exploited Vulnerabilities catalog"),
    ("CISA", "Cybersecurity and Infrastructure Security Agency"),
    ("NVD", "National Vulnerability Database"),
    ("CNA", "CVE Numbering Authority"),
    ("ADP", "Authorized Data Publisher (here, CISA Vulnrichment)"),
]


def _tier_rank(rubric: dict[str, Any]) -> dict[str, int]:
    return {t["name"]: i for i, t in enumerate(rubric.get("tiers", []))}


def sort_assessments(assessments: list[dict[str, Any]], rubric: dict[str, Any]) -> list[dict[str, Any]]:
    rank = _tier_rank(rubric)
    return sorted(assessments, key=lambda a: (rank.get(a["tier"], 99), -a["total"], a["cve_id"]))


def _cell(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _score_line(a: dict[str, Any]) -> str:
    return " / ".join(str(d["score"]) for d in a["dimensions"])


def _change(a: dict[str, Any]) -> str:
    prev = a.get("previous")
    if not prev:
        return "new"
    if prev["tier"] != a["tier"]:
        return f"tier changed from {prev['tier']}"
    diff = a["total"] - prev["total"]
    return f"{diff:+d}" if diff else "no change"


def render_item(a: dict[str, Any]) -> str:
    f = a["facts"]
    lines = [f"# {a['cve_id']}: {f['title']}", ""]
    lines += [
        f"**Tier:** {a['tier']} ({a['tier_meaning']})  ",
        f"**CARVER total:** {a['total']} of {a['max_total']}  ",
        f"**Scored:** {a['scored_at']} ({_change(a)})",
        "",
    ]
    if a["flags"]:
        lines.append("**Review flags**")
        lines += [f"- {fl}" for fl in a["flags"]]
        lines.append("")

    lines += [
        "## CARVER matrix",
        "",
        f"_{ASSUMPTION_LABEL}_",
        "",
        "| Dimension | Score | Rule applied | Evidence | Confidence |",
        "|---|---|---|---|---|",
    ]
    for d in a["dimensions"]:
        ev = "<br>".join(_cell(e) for e in d["evidence"]) or "None"
        lines.append(
            f"| {d['dimension']} | {d['score']} | {_cell(d['rule'])} | {ev} | {d['confidence']} |"
        )
    lines.append(f"| **Total** | **{a['total']}** | | | |")
    lines.append("")

    lines += ["## Verified facts", ""]
    if f.get("vendor") or f.get("product"):
        lines.append(f"- **Vendor and product:** {f.get('vendor') or '?'} {f.get('product') or ''}".rstrip())
    elif f.get("searchable"):
        lines.append(f"- **Searchable identifiers (from NVD CPE):** {f['searchable']}")
    if f.get("description"):
        lines.append(f"- **Description (NVD or KEV):** {f['description']}")
    if f.get("cvss"):
        c = f["cvss"]
        if c.get("origin") == "vulnrichment":
            src = c.get("source") or "CISA-ADP"
            provenance = f" (from CISA Vulnrichment, {src}; NVD has not published a vector)"
        else:
            provenance = ""
        lines.append(f"- **CVSS {c['version']}:** {c.get('base_score')} `{c['vector']}`{provenance}")
    if f.get("kev"):
        k = f["kev"]
        lines.append(
            f"- **KEV:** added {k['date_added']}, federal due date {k['due_date']}, "
            f"known ransomware use: {k['known_ransomware_use']}"
        )
    else:
        lines.append("- **KEV:** not listed")
    if f.get("epss"):
        e = f["epss"]
        lines.append(f"- **EPSS:** {e['score']:.4f} ({e['percentile'] * 100:.1f}th percentile) on {e['date']}")
    if f.get("nvd_status"):
        lines.append(f"- **NVD status:** {f['nvd_status']}")
    for label, key in (("Patch", "patch_refs"), ("Vendor advisory", "vendor_advisories"), ("Public exploit", "exploit_refs")):
        for url in f.get(key) or []:
            lines.append(f"- **{label}:** {url}")
    lines.append("")

    lines += ["## Source reporting", ""]
    if f["articles"]:
        lines += ["| Source | Reliability | Published | Article |", "|---|---|---|---|"]
        for art in f["articles"]:
            lines.append(
                f"| {_cell(art['source'])} | {_cell(art['reliability'] or 'unrated')} | "
                f"{_cell(art['published'])} | [{_cell(art['title'])}]({art['url']}) |"
            )
    else:
        lines.append("No news articles in the collection window mention this CVE.")
    lines += [
        "",
        "## Essential elements of information",
        "",
        "_Not generated in this version. The Claude extraction and writing stage adds "
        "at most two paragraphs here, built only from the verified facts above._",
        "",
    ]
    return "\n".join(lines)


def render_index(assessments: list[dict[str, Any]], generated: str) -> str:
    lines = [
        "# CARVER assessment summary",
        "",
        f"Generated {generated}. {len(assessments)} items, highest priority first. "
        f"Scores are Criticality / Accessibility / Recuperability / Vulnerability / Effect / "
        f"Recognizability. {ASSUMPTION_LABEL}",
        "",
        "| Tier | CVE | Title | Total | C / A / R / V / E / R | Change | Flags |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in assessments:
        lines.append(
            f"| {a['tier']} | [{a['cve_id']}](items/{a['cve_id']}.md) | {_cell(a['facts']['title'])} | "
            f"{a['total']} | {_score_line(a)} | {_change(a)} | {len(a['flags'])} |"
        )
    lines += ["", "## Key terms", ""]
    lines += [f"- **{abbr}:** {full}" for abbr, full in KEY_TERMS]
    lines.append("")
    return "\n".join(lines)


def write_reports(assessments: list[dict[str, Any]], rubric: dict[str, Any], out_dir: str | Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    run_dir = Path(out_dir) / stamp
    (run_dir / "items").mkdir(parents=True, exist_ok=True)
    ordered = sort_assessments(assessments, rubric)
    for a in ordered:
        (run_dir / "items" / f"{a['cve_id']}.md").write_text(render_item(a), encoding="utf-8")
    (run_dir / "index.md").write_text(render_index(ordered, stamp), encoding="utf-8")
    (run_dir / "assessments.json").write_text(json.dumps(ordered, indent=2, default=str), encoding="utf-8")
    return run_dir
