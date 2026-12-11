"""The operator re-score path: `valid score --rescore` (run_scoring rescore=True)
re-scores CVEs that already have an assessment; the default run skips them."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from valid import db
from valid.pipeline import run_scoring


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def _seed(conn, cve="CVE-2026-7788"):
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (cve, _iso_days_ago(1), '["testfeed"]', _iso_days_ago(1)),
    )
    db.save_nvd(conn, cve, {"id": cve, "vulnStatus": "Analyzed", "descriptions": [],
                            "metrics": {}, "references": [], "configurations": []})
    conn.commit()
    return cve


def test_default_run_scores_once_then_skips(cfg, conn):
    cve = _seed(conn)
    first = run_scoring(conn, cfg, [cve])
    assert [a["cve_id"] for a in first] == [cve]
    # A second ordinary run skips the already-assessed CVE.
    second = run_scoring(conn, cfg, [cve])
    assert second == []
    rows = conn.execute("SELECT COUNT(*) FROM assessments WHERE cve_id = ?", (cve,)).fetchone()[0]
    assert rows == 1


def test_rescore_reassesses_and_records_previous(cfg, conn):
    cve = _seed(conn)
    # A prior assessment, clearly different, scored two days ago.
    db.save_assessment(conn, {
        "cve_id": cve, "scored_at": _iso_days_ago(2), "total": 10, "tier": "Awareness",
    })
    conn.commit()

    out = {a["cve_id"]: a for a in run_scoring(conn, cfg, [cve], rescore=True)}
    assert cve in out, "rescore must re-assess an already-scored CVE"
    a = out[cve]
    # The prior assessment is recorded as `previous`.
    assert a["previous"]["total"] == 10
    assert a["previous"]["tier"] == "Awareness"
    # History is kept: a new row, not a replacement of the old one.
    rows = conn.execute("SELECT COUNT(*) FROM assessments WHERE cve_id = ?", (cve,)).fetchone()[0]
    assert rows == 2
    # The report now reads the fresh assessment, not the stale total of 10.
    latest = {x["cve_id"]: x for x in db.latest_assessments(conn)}
    assert latest[cve]["total"] == a["total"] != 10
