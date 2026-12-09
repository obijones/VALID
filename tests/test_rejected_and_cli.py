"""Phase 0 step 3: rejected-CVE handling and the collector exit-code signal."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from valid import db
from valid.collectors import failed_sources, run_collectors
from valid.enrich.nvd import parse_nvd
from valid.pipeline import run_scoring, since_iso


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def test_rejected_cve_is_marked_not_analyzed():
    raw = {
        "id": "CVE-2026-7777", "vulnStatus": "Rejected",
        "descriptions": [{"lang": "en", "value": "** REJECT ** withdrawn."}],
        "metrics": {}, "references": [], "configurations": [],
    }
    info = parse_nvd("CVE-2026-7777", raw)
    assert info.rejected is True
    assert info.analyzed is False


def test_rejected_non_kev_cve_is_not_scored(cfg, conn):
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        ("CVE-2026-7777", _iso_days_ago(1), '["testfeed"]', _iso_days_ago(1)),
    )
    db.save_nvd(conn, "CVE-2026-7777", {"id": "CVE-2026-7777", "vulnStatus": "Rejected",
                                        "descriptions": [], "metrics": {}, "references": [],
                                        "configurations": []})
    conn.commit()
    scored = {a["cve_id"]: a for a in run_scoring(conn, cfg, ["CVE-2026-7777"])}
    assert "CVE-2026-7777" not in scored


def test_rejected_cve_drops_a_stale_assessment_from_the_report(cfg, conn):
    # The CVE was scored while valid, then withdrawn by NVD. Its old assessment
    # must not keep surfacing in the report window.
    cve = "CVE-2026-7777"
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (cve, _iso_days_ago(1), '["testfeed"]', _iso_days_ago(1)),
    )
    db.save_assessment(conn, {
        "cve_id": cve, "scored_at": _iso_days_ago(2), "total": 40, "tier": "Prioritize",
    })
    conn.commit()
    assert cve in {a["cve_id"] for a in db.latest_assessments(conn, since_iso(7))}
    # NVD now withdraws it.
    db.save_nvd(conn, cve, {"id": cve, "vulnStatus": "Rejected", "descriptions": [],
                            "metrics": {}, "references": [], "configurations": []})
    conn.commit()
    assert cve not in {a["cve_id"] for a in db.latest_assessments(conn, since_iso(7))}


def test_kev_listed_rejected_cve_is_scored_but_flagged(cfg, conn):
    cve = "CVE-2026-7777"
    conn.execute(
        "INSERT INTO items (cve_id, first_seen, origins, last_activity) VALUES (?,?,?,?)",
        (cve, _iso_days_ago(1), '["cisa-kev"]', _iso_days_ago(1)),
    )
    db.upsert_kev(conn, {"cveID": cve, "vendorProject": "V", "product": "P",
                         "vulnerabilityName": "n", "dateAdded": _iso_days_ago(1)[:10],
                         "dueDate": _iso_days_ago(1)[:10], "knownRansomwareCampaignUse": "Unknown"})
    db.save_nvd(conn, cve, {"id": cve, "vulnStatus": "Rejected", "descriptions": [],
                            "metrics": {}, "references": [], "configurations": []})
    conn.commit()
    scored = {a["cve_id"]: a for a in run_scoring(conn, cfg, [cve])}
    assert cve in scored  # KEV keeps it in scope
    assert any("Rejected" in f and "KEV" in f for f in scored[cve]["flags"])
    # The misleading "scores may change after analysis" message is not used.
    assert not any("may change after analysis" in f for f in scored[cve]["flags"])
    # It still reaches the report because KEV lists it.
    assert cve in {a["cve_id"] for a in db.latest_assessments(conn, since_iso(7))}


def test_report_renders_non_cve_items_when_there_are_no_cves(tmp_path):
    # The report branch used to exit early when there were no CVE assessments,
    # which would hide triaged non-CVE items. A day with only non-CVE items must
    # still write a report (index.md + non-cve.md).
    from valid.cli import main
    from valid.triage import FactKind, ItemType, StoryFact, Triage, process_triage

    dbpath = tmp_path / "valid.db"
    conn = db.connect(str(dbpath))
    text = "Acme exposed names."
    aid = db.insert_article(
        conn, source_id="testfeed", url="https://x/1", title="t", published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s", full_text=text,
        content_hash="h", kind="feed",
    )
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="", data_sensitivity="", category_rationale="",
               facts=[StoryFact(kind=FactKind.DATA_EXPOSED, value="names", supporting_sentence=text)])
    db.save_triage(conn, aid, process_triage(t, text), content_hash="h", source="model")
    conn.close()

    out = tmp_path / "reports"
    rc = main(["--db", str(dbpath), "--config-dir", "config", "report", "--days", "0", "--out", str(out)])
    assert rc == 0
    assert not db.latest_assessments(db.connect(str(dbpath)), None)  # no CVEs
    assert len(list(out.glob("*/non-cve.md"))) == 1
    assert len(list(out.glob("*/index.md"))) == 1
    # assessments.json carries the non-CVE items even on a CVE-less day.
    import json
    d = json.loads(next(out.glob("*/assessments.json")).read_text())
    assert d["cve_items"] == [] and len(d["non_cve_items"]) == 1
    assert d["non_cve_items"][0]["item_type"] == "vendor_breach"


def test_failed_sources_detects_a_broken_source(cfg, conn, client):
    # The mock transport 404s any host it does not recognize.
    bad = [{"id": "broken", "name": "Broken", "type": "rss", "enabled": True,
            "reliability": None, "url": "https://broken.example/feed",
            "options": {"fetch_full_text": False, "max_items": 5}}]
    results = run_collectors(bad, conn, client, cfg.defaults)
    assert "error" in results["broken"]
    assert failed_sources(results) == ["broken"]


def _config_with_rubric(tmp_path, rubric_text):
    import shutil
    from pathlib import Path
    cfgdir = tmp_path / "cfg"
    shutil.copytree(Path("config"), cfgdir)
    (cfgdir / "item_rubrics.yaml").write_text(rubric_text)
    return str(cfgdir)


def _one_breach_db(tmp_path, name):
    from valid.triage import FactKind, ItemType, StoryFact, Triage, process_triage
    dbpath = tmp_path / name
    conn = db.connect(str(dbpath))
    text = "Acme exposed names."
    aid = db.insert_article(
        conn, source_id="testfeed", url="https://x/1", title="t", published="raw",
        published_iso="2026-12-05T00:00:00+00:00", summary="s", full_text=text,
        content_hash="h", kind="feed",
    )
    t = Triage(type=ItemType.VENDOR_BREACH, target="Acme", category="Identity and access",
               data_sensitivity="", category_rationale="", facts=[StoryFact(kind=FactKind.DATA_EXPOSED, value="names", supporting_sentence=text)])
    db.save_triage(conn, aid, process_triage(t, text), content_hash="h", source="model")
    conn.close()
    return dbpath


def test_report_writes_when_item_rubric_is_broken(tmp_path):
    # A tuning typo in item_rubrics.yaml (unparseable, or valid YAML that fails
    # validation) must not lose the report: non-CVE items render without role
    # scores and the page says so.
    from valid.cli import main
    bad = {
        "unparseable": "vendor_breach:\n  data_sensitivity:\n    - name: X\n  bad: [\n",
        "invalid": "vendor_breach:\n  data_sensitivity:\n    - name: X\n      score: not_a_number\n",
    }
    for i, (label, text) in enumerate(bad.items()):
        cfgdir = _config_with_rubric(tmp_path / label, text)
        dbpath = _one_breach_db(tmp_path, f"valid{i}.db")
        out = tmp_path / f"reports{i}"
        rc = main(["--db", str(dbpath), "--config-dir", cfgdir, "report", "--days", "0", "--out", str(out)])
        assert rc == 0, label
        assert len(list(out.glob("*/index.md"))) == 1, label
        page = next(out.glob("*/non-cve.md")).read_text()
        assert "Role score unavailable" in page, label
