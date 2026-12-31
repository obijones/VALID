"""The FastAPI app for the analyst dashboard.

Reads open their own SQLite connection in `mode=ro` (no migrations, so a read
never changes the database). Analyst actions open a separate `mode=rw`
connection that still never migrates: the pipeline owns the schema, so if the
database predates the analyst_overrides table the dashboard disables its actions
and says to run any `valid` command once, rather than migrate behind the
pipeline's back. FastAPI runs the sync routes in a threadpool, so a per-request
connection is also what keeps SQLite's single-thread rule satisfied.

Writes are guarded against cross-site posting: a loopback-only server with no
auth would otherwise let any page the analyst has open POST to it. Every write
requires the HX-Request header (which a cross-origin form cannot set and no
preflight is allowed for) and a loopback Host (to block DNS rebinding).
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import db
from ..config import ConfigError, load_config, load_item_rubrics
from ..instrument import MODEL_STAGES
from ..item_score import category_names, is_valid_category
from ..pipeline import DIMENSION_NAMES, repatch_cve
from ..report import (
    THREAT_LANDSCAPE,
    _non_cve_ordered,
    assemble_day,
    build_non_cve_items,
    group_by_title,
    load_one_cve,
    non_cve_item_json,
    sort_assessments,
    tier_sort_key,
)
from .health import Thresholds, classify_source, parse_ts
from .cvematrix import (DIMENSION_ABBR, DIMENSION_BLURB, build_matrix, plain_rule,
                        plain_tier_evidence, popover_evidence)
from .ondemand import read_request_mtime, request_state, write_request
from .stats import build_runs_view
from .today import active_stage, build_today_view, run_is_alive, run_state, RUN_LABELS
from .view import eei_display, humanize_hours, humanize_ts, safe_href, trigger_label

_CATALOG_TYPES = {"kev", "msrc"}
# Friendly Type-column labels so the page shows no unexpanded acronym.
_TYPE_LABELS = {
    "rss": "News feed",
    "kev": "Exploited-vulnerability catalog",
    "msrc": "Vendor advisory catalog",
}

_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}
_STATIC = Path(__file__).parent / "static"
_STATS_WINDOW_DAYS = 7  # the Stats run-history table shows runs from this many days back
# Each CVE Matrix tab reads its own cohort database sitting next to the main one (path
# derived from --db, like the on-demand request file), so it needs no unit change and
# never touches production data. Add a dict here to stand up another matrix: give it a
# slug (used in the URL and the active-tab key), a nav label, and the sibling database
# filename its cohort was ingested into.
_CVE_MATRICES = [
    {"slug": "1", "label": "CVE Matrix 1", "db": "batch-b.db"},
    {"slug": "2", "label": "CVE Matrix 2", "db": "batch-m.db"},
]


def _matrix_by_slug(slug: str) -> dict[str, str] | None:
    return next((m for m in _CVE_MATRICES if m["slug"] == slug), None)


def _ro_connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row  # match db.connect, minus the migrations
    conn.execute("PRAGMA busy_timeout=30000")  # wait out a concurrent pipeline write
    return conn


def _rw_connect(db_path: str | Path) -> sqlite3.Connection:
    # mode=rw opens an existing database for writing but, unlike db.connect, runs
    # no SCHEMA and no migrate(): the pipeline owns the schema.
    conn = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=rw", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")  # an override write waits out the pipeline's
    return conn


def _actions_enabled(db_path: str | Path) -> bool:
    conn = _ro_connect(db_path)
    try:
        return db.has_table(conn, "analyst_overrides")
    finally:
        conn.close()


def create_app(
    db_path: str | Path, config_dir: str | Path = "config", default_days: int = 1,
) -> FastAPI:
    app = FastAPI(title="VALID analyst dashboard")
    templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
    templates.env.filters["safe_href"] = safe_href
    templates.env.filters["trigger_label"] = trigger_label
    templates.env.globals["cve_matrices"] = _CVE_MATRICES  # one nav link per matrix
    app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")
    cfg = load_config(config_dir)  # read-only; loaded once at startup
    categories = [c["name"] for c in cfg.criticality.get("categories", [])]
    try:
        item_rubrics = load_item_rubrics(config_dir, cfg.criticality)
    except ConfigError:
        item_rubrics = None  # non-CVE category validation falls back to non-empty

    def _guard_request(request: Request) -> None:
        """Cross-site guard shared by every state-changing POST: require the
        HX-Request header (a cross-origin form cannot set it and no preflight is
        allowed for it) and a loopback Host (to block DNS rebinding)."""
        if request.headers.get("hx-request") != "true":
            raise HTTPException(status_code=403, detail="action requires the dashboard UI")
        host = (request.headers.get("host") or "").rsplit(":", 1)[0]
        if host not in _LOOPBACK:
            raise HTTPException(status_code=403, detail="actions are loopback-only")

    def _guard_write(request: Request) -> None:
        _guard_request(request)
        if not _actions_enabled(db_path):
            raise HTTPException(
                status_code=409,
                detail="actions are disabled: run any `valid` command once to migrate this database",
            )

    def _write(apply: Callable[[sqlite3.Connection], None]) -> None:
        conn = _rw_connect(db_path)
        try:
            apply(conn)
        finally:
            conn.close()

    def _index_context(days: int) -> dict[str, Any]:
        conn = _ro_connect(db_path)
        enabled = db.has_table(conn, "analyst_overrides")
        try:
            assessments, non_cve = assemble_day(conn, cfg, config_dir, days)
            noncve_overrides = (
                [dict(o) for o in db.all_overrides(conn, "non_cve")] if enabled else [])
        finally:
            conn.close()
        ordered = _non_cve_ordered(non_cve)
        cards = []
        for it in ordered:
            card = non_cve_item_json(it)
            card["card_id"] = it.get("card_id")
            card["ack"] = it.get("ack")
            card["category_by_analyst"] = bool(it.get("category_by_analyst"))
            card["category_options"] = (
                category_names(it["type"], item_rubrics, cfg.criticality)
                if item_rubrics else [])
            cards.append(card)
        items = sort_assessments(assessments, cfg.rubric)
        return {
            "active": "review",
            "days": days,
            "items": items,
            "cve_groups": group_by_title(items),
            "non_cve": cards,
            "card_ids": [c["card_id"] for c in cards if c["card_id"]],
            "noncve_overrides": noncve_overrides,
            "actions_enabled": enabled,
        }

    def _detail_context(cve_id: str) -> dict[str, Any] | None:
        conn = _ro_connect(db_path)
        enabled = db.has_table(conn, "analyst_overrides")
        try:
            a = load_one_cve(conn, cfg, config_dir, cve_id)
            overrides = (
                [dict(o) for o in db.get_overrides(conn, "cve", a["cve_id"])]
                if (a and enabled) else []
            )
        finally:
            conn.close()
        if a is None:
            return None
        return {
            "active": "review",
            "a": a,
            "eei": eei_display(a.get("eei")),
            "dimensions": list(DIMENSION_NAMES),
            "categories": categories,
            "overrides": overrides,
            "actions_enabled": enabled,
        }

    def _render_index(request: Request, days: int) -> Any:
        return templates.TemplateResponse(
            request=request, name="index.html", context=_index_context(days))

    def _render_detail(request: Request, cve_id: str) -> Any:
        ctx = _detail_context(cve_id)
        if ctx is None:
            raise HTTPException(status_code=404, detail=f"No assessment for {cve_id}")
        return templates.TemplateResponse(request=request, name="item.html", context=ctx)

    # ---- reads ----

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, days: int = default_days) -> Any:
        return _render_index(request, days)

    @app.get("/cve/{cve_id}", response_class=HTMLResponse)
    def detail(request: Request, cve_id: str) -> Any:
        return _render_detail(request, cve_id)

    # ---- operations tabs (scaffold: empty states until each view is built) ----

    def _render_tab(request: Request, name: str, active: str) -> Any:
        return templates.TemplateResponse(
            request=request, name=name, context={"active": active})

    thresholds = Thresholds.from_config(cfg.defaults.get("health"))

    def _sources_context() -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        conn = _ro_connect(db_path)
        try:
            have_fetch = db.has_table(conn, "source_fetch")
            # VALID's global collection timeline: every article fetched_at plus every
            # SUCCESSFUL source_fetch time, across all sources. This is the only honest
            # signal for when VALID itself was not collecting, so the classifier uses
            # it for outage windows and as the silence-reference fallback. Error
            # fetches are excluded so a run where every source failed does not read as
            # "VALID just collected".
            timeline: list[datetime] = []
            for r in conn.execute("SELECT fetched_at FROM articles"):
                ts = parse_ts(r["fetched_at"])
                if ts is not None:
                    timeline.append(ts)
            if have_fetch:
                for r in conn.execute(
                        "SELECT started_at FROM source_fetch WHERE status = 'ok'"):
                    ts = parse_ts(r["started_at"])
                    if ts is not None:
                        timeline.append(ts)
            timeline.sort()

            rows = []
            for src in cfg.enabled_sources():
                produces = src["type"] not in _CATALOG_TYPES
                articles: list[tuple[datetime | None, datetime]] = []
                if produces:
                    for r in conn.execute(
                        "SELECT published_iso, fetched_at FROM articles WHERE source_id = ?",
                        (src["id"],),
                    ):
                        fetched = parse_ts(r["fetched_at"])
                        if fetched is not None:
                            articles.append((parse_ts(r["published_iso"]), fetched))
                fetches = []
                if have_fetch:
                    for r in conn.execute(
                        """SELECT started_at, status, items_new FROM source_fetch
                           WHERE source_id = ? ORDER BY started_at""",
                        (src["id"],),
                    ):
                        ts = parse_ts(r["started_at"])
                        if ts is None:
                            continue
                        fetches.append(
                            {"started_at": ts, "status": r["status"], "items_new": r["items_new"]})
                h = classify_source(
                    produces_articles=produces, articles=articles,
                    fetches=fetches, collection_timeline=timeline, now=now, thr=thresholds)
                rows.append({
                    "id": src["id"], "name": src["name"],
                    "type_label": _TYPE_LABELS.get(src["type"], src["type"]),
                    "reliability": src.get("reliability"),
                    "status": h.status, "reason": h.reason,
                    "baseline": humanize_hours(h.baseline_hours),
                    "age": humanize_hours(h.age_hours),
                    "last_item": humanize_ts(h.last_item_at, now),
                    "last_fetch": humanize_ts(h.last_fetch_at, now),
                    "last_fetch_status": h.last_fetch_status,
                })
        finally:
            conn.close()
        # Order worst first so trouble surfaces at the top.
        order = {"red": 0, "yellow": 1, "learning": 2, "green": 3}
        rows.sort(key=lambda r: (order.get(r["status"], 9), r["name"].lower()))
        last_collection = timeline[-1] if timeline else None
        banner = None
        if last_collection is None:
            banner = ("No collection has been recorded yet. Health will populate "
                      "after the next run.")
        else:
            idle = (now - last_collection).total_seconds() / 3600.0
            if idle > thresholds.stale_collection_hours:
                banner = (f"VALID has not collected in {humanize_hours(idle)}. "
                          "Source health below may be out of date.")
        return {
            "active": "sources",
            "sources": rows,
            "banner": banner,
            "last_collection": humanize_ts(last_collection, now),
            "counts": {s: sum(1 for r in rows if r["status"] == s)
                       for s in ("red", "yellow", "learning", "green")},
        }

    def _now_and_midnight() -> tuple[datetime, str]:
        """Now (UTC) and the start of the analyst's local day as a UTC ISO string."""
        now = datetime.now(timezone.utc)
        midnight = (now.astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
                    .astimezone(timezone.utc).isoformat())
        return now, midnight

    def _run_summary(run: sqlite3.Row, now: datetime) -> dict[str, Any]:
        """A one-line summary of a past (or crashed) run for the earlier-today list
        and the no-run-today notice."""
        alive = run_is_alive(run["pid"]) if not run["finished_at"] else None
        state = run_state(run, now, alive)
        started = parse_ts(run["started_at"])
        local = started.astimezone() if started else None
        return {"state": state, "state_label": RUN_LABELS[state],
                "trigger": run["trigger"],
                "when": local.strftime("%b %d %H:%M") if local else "",
                "time": local.strftime("%H:%M") if local else ""}

    def _today_run_view() -> dict[str, Any]:
        """The run/stage panel view (no item lists), scoped to the local day: the
        newest run started today, or an older run still in flight; otherwise a
        no-run-today notice carrying the last run's date and outcome."""
        now, midnight = _now_and_midnight()
        conn = _ro_connect(db_path)
        try:
            if not db.has_table(conn, "pipeline_runs"):
                return {"instrumented": False, "has_run": False, "running": False,
                        "run": None, "stages": [], "earlier_runs": [],
                        "no_run_today": False, "last_run": None,
                        "requested": False, "requested_stale": False, "blocked": False}
            runs_today = db.runs_since(conn, midnight)
            latest = db.latest_run(conn)
            chosen = earlier = last_run = None
            if runs_today:
                chosen, earlier = runs_today[0], runs_today[1:]
            elif latest is not None and not latest["finished_at"] \
                    and run_is_alive(latest["pid"]):
                chosen = latest  # began before midnight and is still running
            if chosen is None:
                view = {"has_run": False, "running": False, "run": None,
                        "stages": [], "earlier_runs": []}
                view["no_run_today"] = True
                view["last_run"] = _run_summary(latest, now) if latest else None
            else:
                stages = db.run_stages(conn, chosen["id"])
                alive = run_is_alive(chosen["pid"])
                live = None
                act = active_stage(chosen, stages)
                if act:
                    name, started_iso = act
                    if name == "collect":
                        live = {"stage": "collect",
                                "done": len(db.source_fetches_for_run(conn, chosen["id"])),
                                "total": len(cfg.enabled_sources()), "unit": "sources"}
                    elif name in MODEL_STAGES:
                        live = {"stage": name, "total": None, "unit": "model calls",
                                "done": db.llm_calls_since(conn, started_iso)}
                view = build_today_view(chosen, stages, now, alive=alive, live=live)
                view["earlier_runs"] = [_run_summary(r, now) for r in (earlier or [])]
                view["no_run_today"] = False
                view["last_run"] = None
            # An on-demand request is pending until a run started after it appears.
            latest_started = parse_ts(latest["started_at"]) if latest else None
            view.update(request_state(
                read_request_mtime(db_path), latest_started, now))
        finally:
            conn.close()
        view.setdefault("blocked", False)
        view["instrumented"] = True
        return view

    def _today_context() -> dict[str, Any]:
        view = _today_run_view()
        _, midnight = _now_and_midnight()
        conn = _ro_connect(db_path)
        try:
            # CVEs (re)scored today, newest first (processing time, not the report's
            # publish-activity window): the same shape the board renders.
            cves = db.assessments_scored_since(conn, midnight)
            # Non-CVE items processed today: the override-respecting board cards over
            # all time, kept when a member article was triaged today. This drops
            # analyst-dismissed chatter and reflects recategorize/merge corrections.
            decided = db.article_ids_decided_since(conn, midnight)
            srcs = cfg.sources.get("sources", [])
            names = {s["id"]: s.get("name", s["id"]) for s in srcs}
            reliability = {s["id"]: s.get("reliability") for s in srcs}
            overrides = (db.all_overrides(conn, "non_cve")
                         if db.has_table(conn, "analyst_overrides") else [])
            cards = build_non_cve_items(
                db.triaged_non_cve_items(conn, None), names, reliability,
                rubrics=item_rubrics, criticality=cfg.criticality, overrides=overrides)
        finally:
            conn.close()
        non_cve = []
        for it in _non_cve_ordered([c for c in cards
                                    if c["bucket"] in ("item", THREAT_LANDSCAPE)]):
            if decided & set(it.get("article_ids") or []):
                srcs_ = it.get("sources") or []
                title = (it.get("target") or (srcs_[0]["title"] if srcs_ else "")
                         or it["type"])
                non_cve.append({"title": title, "type": it["type"],
                                "category": it.get("category"), "card_id": it["card_id"]})
        ctx = dict(view)
        ctx.update({"active": "today", "cves": cves,
                    "cve_groups": group_by_title(cves), "non_cve": non_cve})
        return ctx

    @app.get("/today", response_class=HTMLResponse)
    def today(request: Request) -> Any:
        return templates.TemplateResponse(
            request=request, name="today.html", context=_today_context())

    def _keep_polling(view: dict[str, Any]) -> bool:
        """Poll while a run is in flight, or while an on-demand request is pending
        and has not yet gone stale (so the click does not look dead before the run
        row appears)."""
        return bool(view["running"]
                    or (view.get("requested") and not view.get("requested_stale")))

    @app.get("/today/status", response_class=HTMLResponse)
    def today_status(request: Request) -> Any:
        view = _today_run_view()
        resp = templates.TemplateResponse(
            request=request, name="_today_status.html", context=view)
        if not _keep_polling(view):
            # A poll that finds no run active and no pending request triggers one
            # full reload so the item lists refresh; a steady page then renders
            # without polling.
            resp.headers["HX-Refresh"] = "true"
        return resp

    def _run_active() -> bool:
        """True when a pipeline run is in flight right now (started, not finished,
        and its recorded process is alive). An interrupted run (its process gone)
        is not active, so a crash never disables the button."""
        conn = _ro_connect(db_path)
        try:
            if not db.has_table(conn, "pipeline_runs"):
                return False
            latest = db.latest_run(conn)
        finally:
            conn.close()
        return bool(latest and not latest["finished_at"]
                    and run_is_alive(latest["pid"]) is True)

    @app.post("/run", response_class=HTMLResponse)
    def run_now(request: Request) -> Any:
        _guard_request(request)
        # systemd serializes one valid-run.service, so a request during a run is
        # ignored (coalesced), not queued: refusing here gives honest feedback and
        # avoids a request file write that would do nothing.
        blocked = _run_active()
        if not blocked:
            write_request(db_path)
        view = _today_run_view()
        view["blocked"] = blocked
        return templates.TemplateResponse(
            request=request, name="_today_status.html", context=view)

    @app.get("/sources", response_class=HTMLResponse)
    def sources(request: Request) -> Any:
        return templates.TemplateResponse(
            request=request, name="sources.html", context=_sources_context())

    @app.get("/past", response_class=HTMLResponse)
    def past(request: Request) -> Any:
        return _render_tab(request, "past.html", "past")

    def _stats_context() -> dict[str, Any]:
        """Run-history over the last window: each run's times, duration, trigger,
        outcome, and three CVE counts. All reads feature-detect their tables so an
        un-instrumented database renders an empty state rather than erroring."""
        now = datetime.now(timezone.utc)
        # The cutoff is a UTC ISO string: runs_since compares stored ISO strings,
        # which are all UTC, so a UTC bound sorts correctly.
        since = (now - timedelta(days=_STATS_WINDOW_DAYS)).isoformat()
        conn = _ro_connect(db_path)
        try:
            if not db.has_table(conn, "pipeline_runs"):
                return {"active": "stats", "instrumented": False, "runs": [],
                        "window_days": _STATS_WINDOW_DAYS}
            records = []
            for run in db.runs_since(conn, since):
                stages = db.run_stages(conn, run["id"])
                alive = run_is_alive(run["pid"]) if not run["finished_at"] else None
                records.append({"run": run, "stages": stages, "alive": alive})
        finally:
            conn.close()
        return {"active": "stats", "instrumented": True,
                "runs": build_runs_view(records, now),
                "window_days": _STATS_WINDOW_DAYS}

    @app.get("/stats", response_class=HTMLResponse)
    def stats(request: Request) -> Any:
        return templates.TemplateResponse(
            request=request, name="stats.html", context=_stats_context())

    def _adhoc_path(matrix: dict[str, str]) -> Path:
        return Path(db_path).resolve().parent / matrix["db"]

    def _cvematrix_context(matrix: dict[str, str]) -> dict[str, Any]:
        """One row per cohort CVE from this matrix's separate ad-hoc database: CARVER
        scores, KEV, EPSS, CVSS v3.1 and v4.0, and an RCE verdict. Reads only the
        ad-hoc DB; shows an unavailable state until the ingest has populated it."""
        base = {"active": "cve-matrix-" + matrix["slug"], "slug": matrix["slug"],
                "label": matrix["label"], "available": False, "rows": [],
                "dimensions": list(DIMENSION_NAMES), "dim_abbr": DIMENSION_ABBR,
                "counts": {}, "as_of": None}
        adhoc = _adhoc_path(matrix)
        if not adhoc.exists():
            return base
        conn = _ro_connect(adhoc)
        try:
            if not db.has_table(conn, "batch_cohort"):
                return base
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
        finally:
            conn.close()
        rows = build_matrix(cohort, assessments=assessments, kev=kev, msrc=msrc,
                            epss=epss, nvd=nvd, vuln=vuln, vpr=vpr)
        # Worst first, the way the report sorts: by tier severity (spanning both
        # rubric versions), then CARVER total as a fraction of its own maximum;
        # unassessed rows (tier None) rank last.
        rows.sort(key=lambda r: tier_sort_key(
            r["tier"], r["total"], r.get("max_total"), r["cve_id"]))
        counts = {
            "total": len(rows),
            "assessed": sum(1 for r in rows if r["total"] is not None),
            "kev": sum(1 for r in rows if r["kev"]),
            "rce": sum(1 for r in rows if r["rce"] == "Yes"),
            "no_nvd": sum(1 for r in rows if r["status"] == "no-nvd"),
            "rejected": sum(1 for r in rows if r["status"] == "rejected"),
            # VPR proof of concept: how many cohort CVEs have been looked up so far
            # (any completed status), so a "-" is not mistaken for a finished zero.
            "vpr_checked": sum(
                1 for v in vpr.values() if v["status"] in ("found", "approx", "none")),
            # How many of those are rollup (approx) scores: a multi-CVE plugin's value,
            # an upper bound for the individual CVE, called out on the row and here.
            "vpr_rollup": sum(1 for v in vpr.values() if v["status"] == "approx"),
        }
        local = parse_ts(as_of).astimezone() if as_of else None
        base.update({"available": True, "rows": rows, "counts": counts,
                     "as_of": local.strftime("%b %d %H:%M") if local else None})
        return base

    @app.get("/cve-matrix", response_class=HTMLResponse)
    def cve_matrix_index() -> Any:
        # Bare path lands on the first matrix (keeps older /cve-matrix links working).
        return RedirectResponse(url=f"/cve-matrix/{_CVE_MATRICES[0]['slug']}", status_code=307)

    @app.get("/cve-matrix/{slug}", response_class=HTMLResponse)
    def cve_matrix(request: Request, slug: str) -> Any:
        matrix = _matrix_by_slug(slug)
        if matrix is None:
            raise HTTPException(status_code=404, detail=f"No CVE Matrix {slug}")
        return templates.TemplateResponse(
            request=request, name="cve_matrix.html", context=_cvematrix_context(matrix))

    @app.get("/cve-matrix/{slug}/{cve_id}", response_class=HTMLResponse)
    def cve_matrix_detail(request: Request, slug: str, cve_id: str) -> Any:
        matrix = _matrix_by_slug(slug)
        if matrix is None:
            raise HTTPException(status_code=404, detail=f"No CVE Matrix {slug}")
        adhoc = _adhoc_path(matrix)
        if not adhoc.exists():
            raise HTTPException(status_code=404, detail="no ad-hoc cohort database")
        conn = _ro_connect(adhoc)
        try:
            # The ad-hoc DB is a production backup, so it holds assessments outside the
            # cohort. This tab shows only the cohort, so refuse a non-cohort CVE.
            in_cohort = conn.execute(
                "SELECT 1 FROM batch_cohort WHERE cve_id = ?", (cve_id,)).fetchone() \
                if db.has_table(conn, "batch_cohort") else None
            a = load_one_cve(conn, cfg, config_dir, cve_id) if in_cohort else None
        finally:
            conn.close()
        if a is None:
            raise HTTPException(status_code=404, detail=f"{cve_id} not in this cohort")
        return templates.TemplateResponse(request=request, name="item.html", context={
            "active": "cve-matrix-" + matrix["slug"], "matrix_slug": matrix["slug"],
            "matrix_label": matrix["label"], "a": a, "eei": eei_display(a.get("eei")),
            "dimensions": list(DIMENSION_NAMES), "categories": categories,
            "overrides": [], "actions_enabled": False, "readonly": True})

    @app.get("/cve-matrix/{slug}/{cve_id}/why/{dimension}", response_class=HTMLResponse)
    def cve_matrix_why(request: Request, slug: str, cve_id: str, dimension: str) -> Any:
        """Popover fragment: why `cve_id` scored `dimension` (a CARVER dimension name,
        or the literal "Tier"). Reads the same latest cohort assessment the matrix list
        uses, so the number shown here always matches the cell that was clicked."""
        matrix = _matrix_by_slug(slug)
        if matrix is None:
            raise HTTPException(status_code=404, detail=f"No CVE Matrix {slug}")
        if dimension != "Tier" and dimension not in DIMENSION_NAMES:
            raise HTTPException(status_code=404, detail=f"Unknown dimension {dimension}")
        adhoc = _adhoc_path(matrix)
        if not adhoc.exists():
            raise HTTPException(status_code=404, detail="no ad-hoc cohort database")
        conn = _ro_connect(adhoc)
        try:
            in_cohort = conn.execute(
                "SELECT 1 FROM batch_cohort WHERE cve_id = ?", (cve_id,)).fetchone() \
                if db.has_table(conn, "batch_cohort") else None
            row = conn.execute(
                "SELECT data_json FROM assessments WHERE cve_id = ? "
                "ORDER BY scored_at DESC LIMIT 1", (cve_id,)).fetchone() if in_cohort else None
        finally:
            conn.close()
        if row is None:
            raise HTTPException(status_code=404, detail=f"{cve_id} not in this cohort")
        data = json.loads(row["data_json"])
        ctx: dict[str, Any] = {
            "slug": matrix["slug"], "cve_id": cve_id, "label": dimension,
            "score": None, "out_of": None, "rule": None, "evidence": None,
            "confidence": None, "blurb": None, "note": None}
        if dimension == "Tier":
            te = data.get("tier_evidence")
            ctx.update(
                label="Tier", score=data.get("tier"),
                rule=data.get("tier_meaning"),
                evidence=[plain_tier_evidence(te)] if te else None,
                note="Rows sort by tier severity first, then by CARVER total within "
                     "a tier, so the most urgent CVEs are at the top.")
        else:
            det = next((d for d in data.get("dimensions", []) or []
                        if d.get("dimension") == dimension), None)
            if det is None:
                raise HTTPException(status_code=404,
                                    detail=f"{cve_id} has no {dimension} score")
            # The popover shows a plain-language rule and drops the raw CVSS vector
            # line; the exact shorthand and score math stay on the drill-down.
            # Each CARVER dimension is scored out of a sixth of the total maximum
            # (v2 /30 -> 5, legacy v1 /60 -> 10), so a not-yet-re-scored row still
            # shows the right denominator.
            max_total = data.get("max_total") or 30
            ctx.update(
                score=det.get("score"), out_of=max(1, int(max_total) // 6),
                rule=plain_rule(det.get("rule")),
                evidence=popover_evidence(det.get("evidence")),
                confidence=det.get("confidence"), blurb=DIMENSION_BLURB.get(dimension),
                note="The exact scoring rule and evidence are on the drill-down.")
        return templates.TemplateResponse(request=request, name="why.html", context=ctx)

    # ---- CVE actions ----

    def _require_assessed(cve_id: str) -> str:
        conn = _ro_connect(db_path)
        try:
            a = load_one_cve(conn, cfg, config_dir, cve_id)
        finally:
            conn.close()
        if a is None:
            raise HTTPException(status_code=404, detail=f"No assessment for {cve_id}")
        return a["cve_id"]  # canonical casing

    @app.post("/cve/{cve_id}/dimension", response_class=HTMLResponse)
    def cve_dimension(
        request: Request, cve_id: str,
        dimension: str = Form(...), score: int = Form(...), reason: str = Form(...),
    ) -> Any:
        _guard_write(request)
        cve = _require_assessed(cve_id)
        if dimension not in DIMENSION_NAMES:
            raise HTTPException(status_code=422, detail="unknown dimension")
        if not 1 <= score <= 5:
            raise HTTPException(status_code=422, detail="score must be 1 to 5")
        if not reason.strip():
            raise HTTPException(status_code=422, detail="a reason is required")

        def apply(conn: sqlite3.Connection) -> None:
            field = f"dim:{dimension}"
            db.save_override(conn, target_kind="cve", target_id=cve, field=field,
                             value=str(score), reason=reason.strip(), commit=False)
            if dimension == "Criticality":  # one Criticality source at a time
                db.clear_override(conn, target_kind="cve", target_id=cve,
                                  field="criticality_category", commit=False)
            conn.commit()
            repatch_cve(conn, cfg, cve, field)
        _write(apply)
        return _render_detail(request, cve)

    @app.post("/cve/{cve_id}/category", response_class=HTMLResponse)
    def cve_category(
        request: Request, cve_id: str,
        category: str = Form(...), reason: str = Form(...),
    ) -> Any:
        _guard_write(request)
        cve = _require_assessed(cve_id)
        if category not in categories:
            raise HTTPException(status_code=422, detail="unknown Criticality category")
        if not reason.strip():
            raise HTTPException(status_code=422, detail="a reason is required")

        def apply(conn: sqlite3.Connection) -> None:
            db.save_override(conn, target_kind="cve", target_id=cve,
                             field="criticality_category", value=category,
                             reason=reason.strip(), commit=False)
            db.clear_override(conn, target_kind="cve", target_id=cve,
                              field="dim:Criticality", commit=False)
            conn.commit()
            repatch_cve(conn, cfg, cve, "criticality_category")
        _write(apply)
        return _render_detail(request, cve)

    @app.post("/cve/{cve_id}/ack", response_class=HTMLResponse)
    def cve_ack(request: Request, cve_id: str, note: str = Form("")) -> Any:
        _guard_write(request)
        cve = _require_assessed(cve_id)
        _write(lambda conn: db.save_override(
            conn, target_kind="cve", target_id=cve, field="ack", value=note.strip()))
        return _render_detail(request, cve)

    @app.post("/cve/{cve_id}/revert", response_class=HTMLResponse)
    def cve_revert(request: Request, cve_id: str, field: str = Form(...)) -> Any:
        _guard_write(request)
        cve = _require_assessed(cve_id)
        if field not in {f"dim:{n}" for n in DIMENSION_NAMES} | {"criticality_category", "ack"}:
            raise HTTPException(status_code=422, detail="unknown field")

        def apply(conn: sqlite3.Connection) -> None:
            db.clear_override(conn, target_kind="cve", target_id=cve, field=field)
            if field != "ack":
                repatch_cve(conn, cfg, cve, field)
        _write(apply)
        return _render_detail(request, cve)

    # ---- non-CVE actions (read overlay; no re-score needed) ----

    def _article_of(card_id: str) -> int:
        kind, _, rest = card_id.partition(":")
        if kind != "article" or not rest.isdigit():
            raise HTTPException(status_code=422, detail="bad card id")
        aid = int(rest)
        conn = _ro_connect(db_path)
        try:
            if not conn.execute("SELECT 1 FROM articles WHERE id = ?", (aid,)).fetchone():
                raise HTTPException(status_code=404, detail="no such article")
        finally:
            conn.close()
        return aid

    def _card_type(aid: int) -> str | None:
        conn = _ro_connect(db_path)
        try:
            row = conn.execute(
                """SELECT t.type FROM article_triage t JOIN articles a
                   ON a.id = t.article_id AND t.content_hash IS a.content_hash
                   WHERE t.article_id = ?""",
                (aid,),
            ).fetchone()
        finally:
            conn.close()
        return row["type"] if row else None

    @app.post("/noncve/{card_id}/{action}", response_class=HTMLResponse)
    def noncve_action(
        request: Request, card_id: str, action: str,
        reason: str = Form(""), value: str = Form(""), days: int = Form(default_days),
    ) -> Any:
        _guard_write(request)
        if action == "revert":
            field = value  # the field being cleared
            if field not in {"not_relevant", "category", "merge_into", "detach", "ack"}:
                raise HTTPException(status_code=422, detail="unknown field")
            _write(lambda conn: db.clear_override(
                conn, target_kind="non_cve", target_id=card_id, field=field))
            return _render_index(request, days)
        field_for = {"not_relevant": "not_relevant", "category": "category",
                     "merge": "merge_into", "detach": "detach", "ack": "ack"}
        if action not in field_for:
            raise HTTPException(status_code=422, detail="unknown action")
        src = _article_of(card_id)  # also 404s an unknown article
        if action in ("not_relevant", "detach") and not reason.strip():
            raise HTTPException(status_code=422, detail="a reason is required")
        if action == "category":
            if not value.strip():
                raise HTTPException(status_code=422, detail="a category is required")
            typ = _card_type(src)
            valid = category_names(typ, item_rubrics, cfg.criticality) if (item_rubrics and typ) else []
            if valid and not is_valid_category(typ, value.strip(), item_rubrics, cfg.criticality):
                raise HTTPException(
                    status_code=422,
                    detail=f"'{value.strip()}' is not a {typ} category; one of: {', '.join(valid)}")
            if item_rubrics and typ and not valid:
                raise HTTPException(
                    status_code=422, detail=f"{typ} items have no category to set")
        if action == "merge":
            dest = _article_of(value.strip())  # 422/404 if missing
            if dest == src:
                raise HTTPException(status_code=422, detail="cannot merge a card into itself")
        _write(lambda conn: db.save_override(
            conn, target_kind="non_cve", target_id=card_id, field=field_for[action],
            value=value.strip() or None, reason=reason.strip() or None))
        return _render_index(request, days)

    return app
