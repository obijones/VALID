"""Phase 5 analyst dashboard: a read-only local web view of a day's scored items.

Renders HTML from the same dicts the Markdown report builds (via
`report.assemble_day` / `report.load_one_cve`), so the dashboard and the report
never disagree about what a day contains. Opt-in: needs the `web` extra
(`pip install -e ".[web]"`).
"""
from .app import create_app

__all__ = ["create_app"]
