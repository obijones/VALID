"""The FastAPI app for the read-only analyst dashboard.

Read-only on purpose: each request opens its own SQLite connection in
`mode=ro` (no migrations, so pointing the dashboard at a database never changes
it), and FastAPI runs the sync routes in a threadpool, so a per-request
connection is also what keeps SQLite's single-thread rule satisfied.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from ..config import load_config
from ..report import (
    _non_cve_ordered,
    assemble_day,
    load_one_cve,
    non_cve_item_json,
    sort_assessments,
)
from .view import eei_display, safe_href


def _ro_connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row  # match db.connect, minus the migrations
    return conn


def create_app(
    db_path: str | Path, config_dir: str | Path = "config", default_days: int = 1,
) -> FastAPI:
    app = FastAPI(title="VALID analyst dashboard")
    templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
    templates.env.filters["safe_href"] = safe_href
    cfg = load_config(config_dir)  # read-only; loaded once at startup

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, days: int = default_days) -> Any:
        conn = _ro_connect(db_path)
        try:
            assessments, non_cve = assemble_day(conn, cfg, config_dir, days)
        finally:
            conn.close()
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "days": days,
                "items": sort_assessments(assessments, cfg.rubric),
                "non_cve": [non_cve_item_json(it) for it in _non_cve_ordered(non_cve)],
            },
        )

    @app.get("/cve/{cve_id}", response_class=HTMLResponse)
    def detail(request: Request, cve_id: str) -> Any:
        conn = _ro_connect(db_path)
        try:
            a = load_one_cve(conn, cfg, config_dir, cve_id)
        finally:
            conn.close()
        if a is None:
            raise HTTPException(status_code=404, detail=f"No assessment for {cve_id}")
        return templates.TemplateResponse(
            request=request, name="item.html",
            context={"a": a, "eei": eei_display(a.get("eei"))},
        )

    return app
