"""Standalone, self-contained HTML export of a CVE Matrix cohort.

A stakeholder opens the file from disk (no server): the item table is the same as the
live matrix, and clicking a CVE reveals its full drill-down, embedded in the page. All
styling is inlined, navigation is pure CSS (`:target`), and there are no scripts, no
`/static` assets, and no links back to a server.

The data-building (`build_cohort_data`) and the plain-language `why_context` are shared
with the live dashboard (app.py) so the export never drifts from what the site shows.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import db
from ..pipeline import DIMENSION_NAMES
from ..report import load_many_cves, tier_sort_key
from .cvematrix import (DIMENSION_ABBR, DIMENSION_BLURB, build_matrix, plain_rule,
                        plain_tier_evidence, popover_evidence)
from .health import parse_ts
from .view import eei_display, safe_href

_TEMPLATES = Path(__file__).resolve().parent / "templates"


def build_cohort_data(conn: sqlite3.Connection) -> dict[str, Any] | None:
    """Rows, counts and the as-of timestamp for a cohort, from an open read-only
    connection. Returns None when the database holds no cohort. Shared with the live
    matrix page so both render the same rows in the same order."""
    if not db.has_table(conn, "batch_cohort"):
        return None
    cohort = [r["cve_id"] for r in conn.execute("SELECT cve_id FROM batch_cohort")]
    assessments = {
        r["cve_id"]: json.loads(r["data_json"])
        for r in conn.execute(
            "SELECT a.cve_id, a.data_json FROM assessments a "
            "JOIN batch_cohort b ON a.cve_id = b.cve_id "
            "WHERE a.scored_at = (SELECT MAX(scored_at) FROM assessments a2 "
            "WHERE a2.cve_id = a.cve_id)")}
    kev = {r["cve_id"]: dict(r) for r in conn.execute(
        "SELECT k.cve_id, k.vendor_project, k.product, k.vulnerability_name, "
        "k.short_description FROM kev k JOIN batch_cohort b ON k.cve_id = b.cve_id")}
    msrc = {r["cve_id"]: dict(r) for r in conn.execute(
        "SELECT m.cve_id, m.impact FROM msrc m "
        "JOIN batch_cohort b ON m.cve_id = b.cve_id")} if db.has_table(conn, "msrc") else {}
    epss = {r["cve_id"]: r["epss"] for r in conn.execute(
        "SELECT e.cve_id, e.epss FROM epss e JOIN batch_cohort b ON e.cve_id = b.cve_id")}
    nvd = {r["cve_id"]: (r["raw_json"], bool(r["found"])) for r in conn.execute(
        "SELECT n.cve_id, n.found, n.raw_json FROM nvd n "
        "JOIN batch_cohort b ON n.cve_id = b.cve_id")}
    vuln = {r["cve_id"]: r["raw_json"] for r in conn.execute(
        "SELECT v.cve_id, v.raw_json FROM vulnrichment v "
        "JOIN batch_cohort b ON v.cve_id = b.cve_id WHERE v.found = 1")} \
        if db.has_table(conn, "vulnrichment") else {}
    vpr = {r["cve_id"]: r for r in conn.execute(
        "SELECT v.cve_id, v.vpr_score, v.status FROM vpr v "
        "JOIN batch_cohort b ON v.cve_id = b.cve_id")} \
        if db.has_table(conn, "vpr") else {}
    as_of = conn.execute(
        "SELECT MAX(a.scored_at) AS ms FROM assessments a "
        "JOIN batch_cohort b ON a.cve_id = b.cve_id").fetchone()["ms"]
    rows = build_matrix(cohort, assessments=assessments, kev=kev, msrc=msrc,
                        epss=epss, nvd=nvd, vuln=vuln, vpr=vpr)
    rows.sort(key=lambda r: tier_sort_key(
        r["tier"], r["total"], r.get("max_total"), r["cve_id"]))
    counts = {
        "total": len(rows),
        "assessed": sum(1 for r in rows if r["total"] is not None),
        "kev": sum(1 for r in rows if r["kev"]),
        "rce": sum(1 for r in rows if r["rce"] == "Yes"),
        "no_nvd": sum(1 for r in rows if r["status"] == "no-nvd"),
        "rejected": sum(1 for r in rows if r["status"] == "rejected"),
        "vpr_checked": sum(
            1 for v in vpr.values() if v["status"] in ("found", "approx", "none")),
        "vpr_rollup": sum(1 for v in vpr.values() if v["status"] == "approx"),
    }
    return {"rows": rows, "counts": counts, "as_of": as_of}


def why_context(data: dict[str, Any], dimension: str) -> dict[str, Any] | None:
    """Plain-language explanation of one CARVER dimension score (or the literal
    "Tier") for a stored assessment. None when the dimension is not scored. Shared with
    the live why-popover so the wording matches."""
    ctx: dict[str, Any] = {
        "label": dimension, "score": None, "out_of": None, "rule": None,
        "evidence": None, "confidence": None, "blurb": None, "note": None}
    if dimension == "Tier":
        te = data.get("tier_evidence")
        ctx.update(
            label="Tier", score=data.get("tier"), rule=data.get("tier_meaning"),
            evidence=[plain_tier_evidence(te)] if te else None,
            note="Rows sort by tier severity first, then by CARVER total within a "
                 "tier, so the most urgent CVEs are at the top.")
        return ctx
    det = next((d for d in data.get("dimensions", []) or []
                if d.get("dimension") == dimension), None)
    if det is None:
        return None
    max_total = data.get("max_total") or 30
    ctx.update(
        score=det.get("score"), out_of=max(1, int(max_total) // 6),
        rule=plain_rule(det.get("rule")), evidence=popover_evidence(det.get("evidence")),
        confidence=det.get("confidence"), blurb=DIMENSION_BLURB.get(dimension),
        note="The exact scoring rule and evidence are on the drill-down.")
    return ctx


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html", "xml"]))
    env.filters["safe_href"] = safe_href
    return env


def render_matrix_export(
    conn: sqlite3.Connection, *, label: str, cfg: Any, config_dir: str | Path,
    generated_at: datetime | None = None,
) -> str:
    """Render the whole standalone export HTML for one cohort. `conn` is an open
    read-only connection to that cohort's database."""
    data = build_cohort_data(conn)
    if data is None:
        raise ValueError("database has no batch_cohort table")
    # One assessment scan and one claims/EEI attach for the whole cohort, so a large
    # export stays linear rather than re-scanning per item.
    loaded = load_many_cves(
        conn, cfg, config_dir, [r["cve_id"] for r in data["rows"] if r["linkable"]])
    details = []
    for r in data["rows"]:
        a = loaded.get((r["cve_id"] or "").upper()) if r["linkable"] else None
        if a is None:
            details.append({"row": r, "a": None})
            continue
        whys = [w for w in (why_context(a, d) for d in DIMENSION_NAMES) if w]
        details.append({
            "row": r, "a": a, "eei": eei_display(a.get("eei")),
            "whys": whys, "tier_why": why_context(a, "Tier")})
    as_of = data["as_of"]
    local = parse_ts(as_of).astimezone() if as_of else None
    gen = (generated_at or datetime.now(timezone.utc)).astimezone()
    return _env().get_template("export.html").render(
        label=label, rows=data["rows"], counts=data["counts"],
        as_of=local.strftime("%b %d %Y %H:%M") if local else None,
        generated_at=gen.strftime("%Y-%m-%d %H:%M %Z"),
        dimensions=list(DIMENSION_NAMES), dim_abbr=DIMENSION_ABBR,
        details=details, export=True, slug="")
