"""End to end on fixtures: collect, enrich, score, report. No network."""

from valid import db
from valid.collectors import run_collectors
from valid.pipeline import item_ids, run_enrichment, run_scoring
from valid.report import write_reports

from .conftest import EDGE_CVE, LIB_CVE, PENDING_CVE


def _run(cfg, conn, client):
    res = run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    return res, {a["cve_id"]: a for a in run_scoring(conn, cfg, ids)}


def test_collection_and_dedup(cfg, conn, client):
    res, _ = _run(cfg, conn, client)
    assert res["cisa-kev"]["new_items"] == 2           # old 2019 entry skipped
    assert res["testfeed"]["new"] == 3                  # 4th item is a URL duplicate
    assert res["testfeed"]["duplicates"] == 1
    assert set(item_ids(conn, None)) == {EDGE_CVE, LIB_CVE, PENDING_CVE}
    assert db.get_kev(conn, "CVE-2019-0001") is not None  # stored for lookups


def test_edge_kev_item_is_emergency(cfg, conn, client):
    # CARVER v2: edge/perimeter, KEV-listed, public exploit, all-HIGH impact -> every
    # dimension 5, total 30, EMERGENCY.
    _, scored = _run(cfg, conn, client)
    a = scored[EDGE_CVE]
    dims = {d["dimension"]: d["score"] for d in a["dimensions"]}
    assert dims["Criticality"] == 5             # edge category 9 -> 5
    assert dims["Recuperability"] == 5          # same DR tier as Criticality
    assert dims["Accessibility"] == 5           # edge category exposure
    assert dims["Vulnerability"] == 5           # public exploit, no user interaction
    assert dims["Effect"] == 5                  # RCE / all-HIGH impact
    assert dims["Recognizability"] == 5         # edge category discoverability 9 -> 5
    assert a["tier"] == "EMERGENCY"
    assert a["total"] == sum(dims.values()) == 30
    assert a["max_total"] == 30 and a["rubric_version"] == "v2.1"
    # NVD's Primary score wins over the vendor's Secondary score
    assert a["facts"]["cvss"]["availability"] == "HIGH"
    assert len(a["facts"]["articles"]) == 1


def test_library_news_item(cfg, conn, client):
    _, scored = _run(cfg, conn, client)
    a = scored[LIB_CVE]
    dims = {d["dimension"]: d["score"] for d in a["dimensions"]}
    assert a["classification"]["category"] == "Developer libraries and components"
    # v2: not KEV-listed, no public exploit reference, and no user-interaction gate
    # -> Vulnerability falls to the best-effort baseline of 3, never 1 (EPSS is not
    # in the v2 score).
    assert dims["Vulnerability"] == 3
    assert a["tier"] in {"MEDIUM", "LOW"}
    assert a["facts"]["kev"] is None


def test_pending_item_flags_and_defaults(cfg, conn, client):
    _, scored = _run(cfg, conn, client)
    a = scored[PENDING_CVE]
    assert a["classification"]["flagged"] is True
    assert any("Awaiting Analysis" in f for f in a["flags"])
    assert any("No CVSS" in f for f in a["flags"])
    rec = next(d for d in a["dimensions"] if d["dimension"] == "Recuperability")
    assert rec["confidence"] == "low"
    # v2: KEV-listed (Vulnerability 4) but unclassified defaults (3 each) and no CVSS
    # (Effect default 3) -> total 19 -> MEDIUM.
    assert a["tier"] == "MEDIUM"


def test_report_rendering(cfg, conn, client, tmp_path):
    _run(cfg, conn, client)
    out = write_reports(db.latest_assessments(conn), cfg.rubric, tmp_path)
    index = (out / "index.md").read_text()
    assert index.index(EDGE_CVE) < index.index(LIB_CVE)   # EMERGENCY sorts first
    item = (out / "items" / f"{EDGE_CVE}.md").read_text()
    assert "Criticality assumes the affected product is deployed." in item
    assert "—" not in index + item                    # no em-dashes
    # assessments.json carries the CVE assessments under cve_items, in index order.
    import json
    d = json.loads((out / "assessments.json").read_text())
    ids = [a["cve_id"] for a in d["cve_items"]]
    assert ids.index(EDGE_CVE) < ids.index(LIB_CVE)   # same sort as the index
    assert d["non_cve_items"] == [] and d["non_cve_audit"] == []


def test_scored_cve_is_not_rescored(cfg, conn, client):
    # Owner decision: a CVE is scored once and not re-scored on a later run.
    _, scored = _run(cfg, conn, client)
    assert scored[PENDING_CVE]["tier"] == "MEDIUM"
    # An override that would flip the tier has no effect once the CVE is scored.
    cfg.criticality["overrides"] = {PENDING_CVE: "Edge and perimeter"}
    rescored = {a["cve_id"]: a for a in run_scoring(conn, cfg, item_ids(conn, None))}
    assert PENDING_CVE not in rescored                    # skipped, not re-scored
    latest = {a["cve_id"]: a for a in db.latest_assessments(conn)}
    assert latest[PENDING_CVE]["tier"] == "MEDIUM"        # stored assessment unchanged
    n = conn.execute(
        "SELECT COUNT(*) FROM assessments WHERE cve_id = ?", (PENDING_CVE,)
    ).fetchone()[0]
    assert n == 1                                         # one row, not a new one


def test_new_cve_on_a_later_run_is_scored(cfg, conn, client):
    _run(cfg, conn, client)
    new = "CVE-2026-55555"
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (new, db.utcnow(), '["testfeed"]', db.utcnow()),
    )
    conn.commit()
    scored = {a["cve_id"]: a for a in run_scoring(conn, cfg, item_ids(conn, None))}
    assert new in scored                                  # not yet assessed: scored now
    assert EDGE_CVE not in scored                         # already scored: skipped
