"""Standalone, self-contained HTML export of a CVE Matrix cohort.

A stakeholder opens the file from disk (no server): the item table is the same as the
live matrix, and clicking a CVE reveals its full drill-down, embedded in the page. All
styling is inlined, navigation is pure CSS (`:target`), and there are no scripts, no
`/static` assets, and no links back to a server.

The data-building (`build_cohort_data`) and the plain-language `why_context` are shared
with the live dashboard (app.py) so the export never drifts from what the site shows.
"""
from __future__ import annotations

import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from .. import db
from ..pipeline import DIMENSION_NAMES
from ..report import load_many_cves, tier_sort_key
from .cvematrix import (DIMENSION_ABBR, DIMENSION_BLURB, DIMENSION_BLURB_V1, build_matrix,
                        nvd_description, plain_rule, plain_tier_evidence, popover_evidence,
                        version_cvss, _as_dict, _nvd_obj)
from .health import parse_ts
from .view import eei_display, safe_href

# Where to read the authoritative record for a CVE: the exact Tenable plugin-list page
# the VPR lookup fetched (not a guessed plugin URL), the NVD detail page, and KEV.
_TENABLE_PLUGINS = "https://www.tenable.com/cve/{cve}/plugins"
_NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/{cve}"

_TEMPLATES = Path(__file__).resolve().parent / "templates"


def _matrix_payload(
    conn: sqlite3.Connection, cve_ids: Any, *, include_vpr: bool,
) -> dict[str, Any]:
    """Matrix rows (in the given id order, UNSORTED), counts and the as-of timestamp for
    an explicit list of CVE ids, every table bound by json_each so each is one statement
    regardless of how many CVEs are asked for. Shared by `build_cohort_data` (the cohort,
    then sorted for the matrix) and `build_window_data` (a daily window, kept in the
    page's order). Tenable VPR is fetched only when `include_vpr`, so the daily lists
    never pull it."""
    ids = [c for c in dict.fromkeys(cve_ids) if c]  # dedupe, drop blanks, keep order
    zero = {"total": 0, "assessed": 0, "kev": 0, "rce": 0, "no_nvd": 0, "rejected": 0,
            "vpr_checked": 0, "vpr_rollup": 0}
    if not ids:
        return {"rows": [], "counts": zero, "as_of": None}
    param = json.dumps(ids)
    j = "IN (SELECT value FROM json_each(?))"
    assessments = {r["cve_id"]: json.loads(r["data_json"]) for r in conn.execute(
        f"SELECT cve_id, data_json FROM assessments a WHERE cve_id {j} "
        f"AND scored_at = (SELECT MAX(scored_at) FROM assessments a2 "
        f"WHERE a2.cve_id = a.cve_id)", (param,))}
    kev = {r["cve_id"]: dict(r) for r in conn.execute(
        f"SELECT cve_id, vendor_project, product, vulnerability_name, short_description "
        f"FROM kev WHERE cve_id {j}", (param,))} if db.has_table(conn, "kev") else {}
    msrc = {r["cve_id"]: dict(r) for r in conn.execute(
        f"SELECT cve_id, impact FROM msrc WHERE cve_id {j}", (param,))} \
        if db.has_table(conn, "msrc") else {}
    epss = {r["cve_id"]: r["epss"] for r in conn.execute(
        f"SELECT cve_id, epss FROM epss WHERE cve_id {j}", (param,))} \
        if db.has_table(conn, "epss") else {}
    nvd = {r["cve_id"]: (r["raw_json"], bool(r["found"])) for r in conn.execute(
        f"SELECT cve_id, found, raw_json FROM nvd WHERE cve_id {j}", (param,))} \
        if db.has_table(conn, "nvd") else {}
    vuln = {r["cve_id"]: r["raw_json"] for r in conn.execute(
        f"SELECT cve_id, raw_json FROM vulnrichment WHERE cve_id {j} AND found = 1",
        (param,))} if db.has_table(conn, "vulnrichment") else {}
    vpr = {r["cve_id"]: r for r in conn.execute(
        f"SELECT cve_id, vpr_score, status FROM vpr WHERE cve_id {j}", (param,))} \
        if (include_vpr and db.has_table(conn, "vpr")) else {}
    as_of = conn.execute(
        f"SELECT MAX(scored_at) AS ms FROM assessments WHERE cve_id {j}",
        (param,)).fetchone()["ms"]
    rows = build_matrix(ids, assessments=assessments, kev=kev, msrc=msrc,
                        epss=epss, nvd=nvd, vuln=vuln, vpr=vpr)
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


def build_cohort_data(conn: sqlite3.Connection) -> dict[str, Any] | None:
    """Rows, counts and the as-of timestamp for a cohort, from an open read-only
    connection. Returns None when the database holds no cohort. Shared with the live
    matrix page so both render the same rows in the same order (sorted by tier)."""
    if not db.has_table(conn, "batch_cohort"):
        return None
    cohort = [r["cve_id"] for r in conn.execute("SELECT cve_id FROM batch_cohort")]
    payload = _matrix_payload(conn, cohort, include_vpr=True)
    payload["rows"].sort(key=lambda r: tier_sort_key(
        r["tier"], r["total"], r.get("max_total"), r["cve_id"]))
    return payload


def build_window_data(
    conn: sqlite3.Connection, cve_ids: Any, *, include_vpr: bool = False,
) -> dict[str, Any]:
    """Matrix rows, counts and as-of for an explicit daily-window CVE-id list, kept in
    the order given (the Review or Today page's own order, already sorted by the caller).
    Tenable VPR is off by default, so the daily export never pulls it."""
    return _matrix_payload(conn, cve_ids, include_vpr=include_vpr)


def row_facts(conn: sqlite3.Connection, cve_ids: Any) -> dict[str, dict[str, Any]]:
    """Matrix-style display fields for an explicit set of CVE ids from the main
    database, keyed by CVE id: the six-dimension-independent columns the CVE Matrix
    proved out (remote code execution verdict, remotely-exploitable, CVSS v3.1/v4.0
    base scores, a KEV flag, EPSS). Used by the live daily lists so they show the same
    columns without the cohort table and without Tenable VPR (deliberately excluded
    here). Everything is derived from records the daily runs already store, so no
    scoring or pipeline change is involved. The CVE-id list is bound via json_each, so
    the query is one statement regardless of how many CVEs the window holds."""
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
    """For a merged (same-title) daily group, the value to show in each column: the
    shared value when every member agrees, else `VARIES`. Per-CVE values and the
    why-popovers live on the members themselves; this is only the folded summary row.
    Each member must already carry its `mx` facts (from `row_facts`)."""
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


def _one_record(cve_id: str, nvd_row: Any, vuln_row: Any, epss_row: Any,
                vpr_row: Any, kev_row: Any) -> dict[str, Any]:
    """The raw source data behind one row, assembled for display. All text is data
    from third-party feeds, rendered escaped by the template."""
    rec: dict[str, Any] = {
        "cve_id": cve_id, "nvd": None, "cwes": [], "references": [], "cvss": [],
        "epss": None, "vpr": None, "kev": None, "raw_json": None,
        "nvd_url": _NVD_DETAIL.format(cve=cve_id),
        "tenable_url": _TENABLE_PLUGINS.format(cve=cve_id)}
    raw = _as_dict(nvd_row["raw_json"]) if nvd_row and nvd_row["raw_json"] else None
    obj = _nvd_obj(raw)
    vuln_obj = _as_dict(vuln_row["raw_json"]) if vuln_row else None
    if obj is not None:
        rec["nvd"] = {
            "found": bool(nvd_row["found"]), "status": obj.get("vulnStatus"),
            "published": obj.get("published"), "last_modified": obj.get("lastModified"),
            "fetched_at": nvd_row["fetched_at"], "description": nvd_description(obj)}
        cwes: list[str] = []
        for w in obj.get("weaknesses") or []:
            for d in w.get("description") or []:
                v = d.get("value")
                if isinstance(v, str) and v.startswith("CWE-") and v not in cwes:
                    cwes.append(v)
        rec["cwes"] = cwes
        # Dedupe references by URL, merging the tags NVD may list under two sources.
        refs: dict[str, set] = {}
        for r in obj.get("references") or []:
            u = r.get("url")
            if not isinstance(u, str) or not u:
                continue
            refs.setdefault(u, set()).update(t for t in (r.get("tags") or []) if t)
        rec["references"] = [{"url": u, "tags": sorted(t)} for u, t in refs.items()]
        # The complete NVD record, pre-escaped for a <pre> text node (quotes left as is
        # for readability; <, > and & escaped so embedded markup cannot break out).
        rec["raw_json"] = Markup(html.escape(
            json.dumps(obj, indent=1, ensure_ascii=False), quote=False))
    elif nvd_row is not None:
        rec["nvd"] = {
            "found": bool(nvd_row["found"]), "status": None, "published": None,
            "last_modified": None, "fetched_at": nvd_row["fetched_at"],
            "description": None}
    for ver in ("3.1", "4.0"):
        cv = version_cvss(ver, obj, vuln_obj)
        if cv:
            rec["cvss"].append({
                "version": cv.version, "vector": cv.vector, "base_score": cv.base_score,
                "attack_vector": cv.attack_vector, "origin": cv.origin})
    if epss_row:
        rec["epss"] = {"epss": epss_row["epss"], "percentile": epss_row["percentile"],
                       "score_date": epss_row["score_date"]}
    if vpr_row and vpr_row["status"] in ("found", "approx", "none"):
        rec["vpr"] = dict(vpr_row)
    if kev_row:
        rec["kev"] = dict(kev_row)
    return rec


def source_records(
    conn: sqlite3.Connection, cve_ids: Any, *, include_vpr: bool = True,
) -> dict[str, dict[str, Any]]:
    """Raw source data (NVD record, references, CVSS, EPSS, Tenable VPR, KEV entry)
    for each CVE, keyed by CVE id. One query per table, bound by json_each over the given
    id list, so the export carries the underlying data behind every row without needing a
    cohort table (the daily export passes its window ids). Export-only; the live page does
    not use this. Tenable VPR is fetched only when `include_vpr`."""
    ids = [c for c in dict.fromkeys(cve_ids) if c]
    if not ids:
        return {}
    param = json.dumps(ids)
    j = "IN (SELECT value FROM json_each(?))"
    def fetch(sql: str) -> dict[str, Any]:
        return {r["cve_id"]: r for r in conn.execute(sql, (param,))}
    nvd = fetch(f"SELECT cve_id, raw_json, found, fetched_at FROM nvd WHERE cve_id {j}") \
        if db.has_table(conn, "nvd") else {}
    vuln = fetch(f"SELECT cve_id, raw_json FROM vulnrichment WHERE cve_id {j} "
                 f"AND found = 1") if db.has_table(conn, "vulnrichment") else {}
    epss = fetch(f"SELECT cve_id, epss, percentile, score_date FROM epss WHERE cve_id {j}") \
        if db.has_table(conn, "epss") else {}
    vpr = fetch(f"SELECT cve_id, vpr_score, vpr_severity, vpr_percentile, status, "
                f"plugin_id, cve_count, checked_at FROM vpr WHERE cve_id {j}") \
        if (include_vpr and db.has_table(conn, "vpr")) else {}
    kev = fetch(f"SELECT cve_id, vendor_project, product, vulnerability_name, date_added, "
                f"short_description, required_action, due_date, known_ransomware_use "
                f"FROM kev WHERE cve_id {j}") if db.has_table(conn, "kev") else {}
    return {cid: _one_record(cid, nvd.get(cid), vuln.get(cid), epss.get(cid),
                             vpr.get(cid), kev.get(cid)) for cid in ids}


def why_context(data: dict[str, Any], dimension: str, *,
                tier_sort_note: bool = True) -> dict[str, Any] | None:
    """Plain-language explanation of one CARVER dimension score (or the literal
    "Tier") for a stored assessment. None when the dimension is not scored. Shared with
    the live why-popover (matrix and daily) and the export so the wording matches. The
    dimension blurb is chosen from the assessment's scale (max_total 30 -> v2 wording,
    else the legacy v1 wording), so a not-yet-re-scored row is never mis-described.
    `tier_sort_note` adds the "rows sort by tier, then total" line to the Tier popover;
    the daily Today view is newest-first, so its route turns it off."""
    ctx: dict[str, Any] = {
        "label": dimension, "score": None, "out_of": None, "rule": None,
        "evidence": None, "confidence": None, "blurb": None, "note": None}
    if dimension == "Tier":
        te = data.get("tier_evidence")
        ctx.update(
            label="Tier", score=data.get("tier"), rule=data.get("tier_meaning"),
            evidence=[plain_tier_evidence(te)] if te else None,
            note=("Rows sort by tier severity first, then by CARVER total within a "
                  "tier, so the most urgent CVEs are at the top." if tier_sort_note
                  else None))
        return ctx
    det = next((d for d in data.get("dimensions", []) or []
                if d.get("dimension") == dimension), None)
    if det is None:
        return None
    max_total = data.get("max_total") or 30
    blurbs = DIMENSION_BLURB if int(max_total) == 30 else DIMENSION_BLURB_V1
    ctx.update(
        score=det.get("score"), out_of=max(1, int(max_total) // 6),
        rule=plain_rule(det.get("rule")), evidence=popover_evidence(det.get("evidence")),
        confidence=det.get("confidence"), blurb=blurbs.get(dimension),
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
    # Raw source data behind every row (including unscored CVEs), so each row in the
    # exported table opens to its underlying NVD/EPSS/VPR/KEV records.
    raw = source_records(conn, [r["cve_id"] for r in data["rows"]])
    details = []
    for r in data["rows"]:
        a = loaded.get((r["cve_id"] or "").upper()) if r["linkable"] else None
        detail = {"row": r, "a": a, "raw": raw.get(r["cve_id"])}
        if a is not None:
            detail["eei"] = eei_display(a.get("eei"))
            detail["whys"] = [w for w in (why_context(a, d) for d in DIMENSION_NAMES) if w]
            detail["tier_why"] = why_context(a, "Tier")
        details.append(detail)
    as_of = data["as_of"]
    local = parse_ts(as_of).astimezone() if as_of else None
    gen = (generated_at or datetime.now(timezone.utc)).astimezone()
    return _env().get_template("export.html").render(
        label=label, rows=data["rows"], counts=data["counts"],
        as_of=local.strftime("%b %d %Y %H:%M") if local else None,
        generated_at=gen.strftime("%Y-%m-%d %H:%M %Z"),
        dimensions=list(DIMENSION_NAMES), dim_abbr=DIMENSION_ABBR,
        details=details, export=True, slug="")


def _scrub_analyst_reasons(a: dict[str, Any]) -> bool:
    """Strip an analyst's free-text override reason from a loaded assessment before it
    goes into a stakeholder export, and report whether this CVE was overridden at all.

    The dashboard stores the typed reason in the overridden dimension's rule ("Analyst
    override...") and appends it to evidence ("analyst reason: ...", "analyst: ..."); a
    Criticality category override also tags Recognizability's evidence ("analyst category:
    ..."). A stakeholder file should show only that an analyst set the score, not the
    internal note (no analyst name is stored, so there is none to remove). So: any
    evidence line beginning "analyst" is dropped from every dimension whatever its rule
    says, an override rule is replaced with a neutral line, and the tier basis is cleaned.
    Mutates `a`; returns True when any override marker was found (the caller then omits the
    EEI briefing, which is written from the dimension rules and could restate the reason)."""
    found = False
    for d in a.get("dimensions") or []:
        ev = d.get("evidence") or []
        kept = [e for e in ev
                if not (isinstance(e, str) and e.startswith("analyst"))]
        if len(kept) != len(ev):
            found = True
            d["evidence"] = kept
        if (d.get("rule") or "").startswith("Analyst override"):
            found = True
            d["rule"] = "Set by an analyst."
    te = a.get("tier_evidence")
    if isinstance(te, str) and te.lstrip("- ").startswith("analyst"):
        a["tier_evidence"] = "Set by an analyst."
    return found


def render_daily_export(
    conn: sqlite3.Connection, cve_ids: list[str], *, label: str, scope: str, cfg: Any,
    config_dir: str | Path, generated_at: datetime | None = None,
) -> str:
    """Render the standalone export HTML for the CVEs of a daily window (the Review or
    Today page), in the order given. Same self-contained file as the matrix export, minus
    Tenable VPR (kept out of the daily runs) and with any analyst override reason scrubbed
    for the stakeholder reader. `scope` is a one-sentence statement of exactly which CVEs
    the file holds and how they are ordered (it differs between Review and Today), shown at
    the top. `conn` is an open read-only connection to the main database."""
    data = build_window_data(conn, cve_ids, include_vpr=False)
    loaded = load_many_cves(
        conn, cfg, config_dir, [r["cve_id"] for r in data["rows"] if r["linkable"]])
    overridden = {cve for cve, a in loaded.items() if _scrub_analyst_reasons(a)}
    raw = source_records(
        conn, [r["cve_id"] for r in data["rows"]], include_vpr=False)
    details = []
    for r in data["rows"]:
        a = loaded.get((r["cve_id"] or "").upper()) if r["linkable"] else None
        detail = {"row": r, "a": a, "raw": raw.get(r["cve_id"])}
        if a is not None:
            # The EEI briefing is written from the dimension rules, so for an overridden
            # CVE it could restate the analyst's reason: withhold it from the export.
            detail["eei"] = (
                {"show": False, "flag": "Analyst briefing withheld from this export "
                 "because an analyst adjusted a score."}
                if (r["cve_id"] or "").upper() in overridden
                else eei_display(a.get("eei")))
            detail["whys"] = [w for w in
                              (why_context(a, d, tier_sort_note=False)
                               for d in DIMENSION_NAMES) if w]
            detail["tier_why"] = why_context(a, "Tier", tier_sort_note=False)
        details.append(detail)
    as_of = data["as_of"]
    local = parse_ts(as_of).astimezone() if as_of else None
    gen = (generated_at or datetime.now(timezone.utc)).astimezone()
    return _env().get_template("export.html").render(
        label=label, rows=data["rows"], counts=data["counts"],
        as_of=local.strftime("%b %d %Y %H:%M") if local else None,
        generated_at=gen.strftime("%Y-%m-%d %H:%M %Z"),
        dimensions=list(DIMENSION_NAMES), dim_abbr=DIMENSION_ABBR,
        details=details, export=True, slug="", daily=True, scope=scope)
