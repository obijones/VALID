"""End to end on fixtures: collect, enrich, score, report. No network."""

from newscarver import db
from newscarver.collectors import run_collectors
from newscarver.pipeline import item_ids, run_enrichment, run_scoring
from newscarver.report import write_reports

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


def test_edge_kev_item_is_act_now(cfg, conn, client):
    _, scored = _run(cfg, conn, client)
    a = scored[EDGE_CVE]
    dims = {d["dimension"]: d["score"] for d in a["dimensions"]}
    assert dims["Criticality"] == 9
    assert dims["Vulnerability"] == 10
    assert dims["Accessibility"] == 10          # network 8 + no privileges 2
    assert dims["Recuperability"] == 6          # patch 3 + integrity 2 + availability 1
    assert dims["Effect"] == 10                 # all high 9 + ransomware 1
    assert dims["Recognizability"] == 10        # edge 9 + public exploit 1
    assert a["tier"] == "Act now"
    assert a["total"] == sum(dims.values())
    # NVD's Primary score wins over the vendor's Secondary score
    assert a["facts"]["cvss"]["availability"] == "HIGH"
    assert len(a["facts"]["articles"]) == 1


def test_library_news_item(cfg, conn, client):
    _, scored = _run(cfg, conn, client)
    a = scored[LIB_CVE]
    dims = {d["dimension"]: d["score"] for d in a["dimensions"]}
    assert a["classification"]["category"] == "Developer libraries and components"
    assert dims["Vulnerability"] == 5           # EPSS pct 0.61 -> 4, low complexity +1
    assert a["tier"] in {"Routine", "Awareness"}
    assert a["facts"]["kev"] is None


def test_pending_item_flags_and_defaults(cfg, conn, client):
    _, scored = _run(cfg, conn, client)
    a = scored[PENDING_CVE]
    assert a["classification"]["flagged"] is True
    assert any("Awaiting Analysis" in f for f in a["flags"])
    assert any("No CVSS" in f for f in a["flags"])
    rec = next(d for d in a["dimensions"] if d["dimension"] == "Recuperability")
    assert rec["confidence"] == "low"
    # KEV listed but criticality default 5 -> not Act now
    assert a["tier"] == "Prioritize"


def test_rescore_records_change_and_report(cfg, conn, client, tmp_path):
    _run(cfg, conn, client)
    cfg.criticality["overrides"] = {PENDING_CVE: "Edge and perimeter"}
    scored = {a["cve_id"]: a for a in run_scoring(conn, cfg, item_ids(conn, None))}
    a = scored[PENDING_CVE]
    assert a["tier"] == "Act now"
    assert a["previous"]["tier"] == "Prioritize"

    out = write_reports(db.latest_assessments(conn), cfg.rubric, tmp_path)
    index = (out / "index.md").read_text()
    assert index.index(EDGE_CVE) < index.index(LIB_CVE)   # Act now sorts first
    assert "tier changed from Prioritize" in index
    item = (out / "items" / f"{EDGE_CVE}.md").read_text()
    assert "Criticality assumes the affected product is deployed." in item
    assert "—" not in index + item                    # no em-dashes
