"""The matrix columns (CISA KEV, EPSS, CVSS 3.1/4.0, RCE, Remotely exploitable) on the
Markdown report's index.md table and item pages. No Tenable VPR (daily parity). The
derivation is shared with the dashboard via valid.cvematrix.row_facts, so these tests
exercise it through the real pipeline where possible and cover the degraded paths
(null fields, no facts, a merged row that disagrees, row_facts failing) with synthetic
data."""

import glob
import os
import subprocess
import sys
from pathlib import Path

from valid import db
from valid.collectors import run_collectors
from valid.cvematrix import DIMENSION_NAMES, group_summary, row_facts
from valid.pipeline import item_ids, run_enrichment, run_scoring
from valid.report import _matrix_cells, render_index, render_item, write_reports

from .conftest import EDGE_CVE, LIB_CVE

# The edge fixture's NVD text says "a remote unauthenticated attacker to execute code",
# but the shared, frozen classifier keys on explicit "remote code execution" / "arbitrary
# code execution" phrasing, so a bare "execute code" classifies as No. The scorer uses the
# same classifier, so the report simply surfaces the same verdict the dashboard shows.
_EDGE_RCE = "No"


def _run(cfg, conn, client):
    run_collectors(cfg.enabled_sources(), conn, client, cfg.defaults)
    ids = item_ids(conn, None)
    run_enrichment(conn, client, ids, nvd_api_key=None, sleep=False)
    return {a["cve_id"]: a for a in run_scoring(conn, cfg, ids)}


def _synthetic(cve, tier, title, scores, total, max_total=30):
    """A minimal assessment with just the fields the index table reads. Dimensions carry
    real CARVER names so the merged-row fold renders them in order."""
    return {"cve_id": cve, "tier": tier, "total": total, "max_total": max_total,
            "dimensions": [{"dimension": d, "score": s}
                           for d, s in zip(DIMENSION_NAMES, scores)],
            "facts": {"title": title}, "flags": []}


def _cells(row):
    """The cells of a Markdown table row, by header position."""
    return [c.strip() for c in row.strip().strip("|").split("|")]


def _by_column(index, row):
    header = next(l for l in index.splitlines() if l.startswith("| Tier |"))
    return dict(zip(_cells(header), _cells(row)))


# ----- row_facts against a real, migrated database -----

def test_row_facts_reads_the_db(cfg, conn, client):
    scored = _run(cfg, conn, client)
    facts = row_facts(conn, list(scored))
    edge = facts[EDGE_CVE]
    assert edge["kev"] is True                 # KEV-listed
    assert edge["remote"] == "Yes"             # network attack vector
    assert edge["rce"] == _EDGE_RCE            # pinned (see note above)
    assert isinstance(edge["cvss_v31"], float) or isinstance(edge["cvss_v40"], float)
    assert facts[LIB_CVE]["kev"] is False      # not KEV-listed


def test_row_facts_returns_an_entry_per_id(cfg, conn, client):
    # build_matrix yields a row per id, so a known-to-the-DB CVE is never missing; a
    # record-less CVE comes back as kev False / rce Unknown, not absent.
    scored = _run(cfg, conn, client)
    facts = row_facts(conn, list(scored) + ["CVE-9999-0000"])
    assert set(scored).issubset(facts)
    assert facts["CVE-9999-0000"]["kev"] is False
    assert facts["CVE-9999-0000"]["rce"] == "Unknown"


def test_row_facts_empty_input_is_empty():
    assert row_facts(None, []) == {}


# ----- index.md columns, asserted by column name -----

def test_index_header_has_the_columns_no_vpr(cfg, conn, client):
    scored = _run(cfg, conn, client)
    index = render_index(list(scored.values()), "2026-12-31_000000", None,
                         row_facts(conn, list(scored)))
    header = next(l for l in index.splitlines() if l.startswith("| Tier |"))
    for col in ("CISA KEV", "EPSS", "CVSS 3.1", "CVSS 4.0", "RCE", "Remotely exploitable"):
        assert col in header
    assert "VPR" not in index          # acronym never introduced; no VPR column
    assert "read from the current data" in index


def test_index_edge_row_values_by_column(cfg, conn, client):
    scored = _run(cfg, conn, client)
    facts = row_facts(conn, list(scored))
    index = render_index(list(scored.values()), "2026-12-31_000000", None, facts)
    row = next(l for l in index.splitlines() if EDGE_CVE in l)
    col = _by_column(index, row)
    assert col["CISA KEV"] == "Yes"
    assert col["Remotely exploitable"] == "Yes"
    assert col["RCE"] == _EDGE_RCE
    assert float(col["EPSS"]) >= 0.0
    assert float(col["CVSS 3.1"]) > 0.0
    assert "/" in col["Total"] and "(of" in col["C / A / R / V / E / R"]


def test_index_null_fields_show_dash_per_column():
    a = _synthetic("CVE-9999-0004", "MEDIUM", "Null-field item", [3, 3, 3, 3, 3, 3], 18)
    facts = {"CVE-9999-0004": {"kev": False, "epss": None, "cvss_v31": 7.5,
                               "cvss_v40": None, "rce": "Unknown", "remote": "No"}}
    index = render_index([a], "2026-12-31_000000", None, facts)
    row = next(l for l in index.splitlines() if "CVE-9999-0004" in l)
    col = _by_column(index, row)
    assert col["CISA KEV"] == "No"
    assert col["EPSS"] == "-"           # null -> dash, not 0
    assert col["CVSS 3.1"] == "7.5"
    assert col["CVSS 4.0"] == "-"       # null -> dash
    assert col["RCE"] == "Unknown"
    assert col["Remotely exploitable"] == "No"


def test_index_all_dashes_when_facts_unavailable():
    a = _synthetic("CVE-9999-0001", "HIGH", "A lonely advisory", [5, 4, 3, 2, 5, 4], 23)
    index = render_index([a], "2026-12-31_000000")  # facts omitted entirely
    row = next(l for l in index.splitlines() if "CVE-9999-0001" in l)
    col = _by_column(index, row)
    assert [col[c] for c in ("CISA KEV", "EPSS", "CVSS 3.1", "CVSS 4.0",
                             "RCE", "Remotely exploitable")] == ["-"] * 6
    assert col["Total"] == "23/30" and "(of 5)" in col["C / A / R / V / E / R"]


# ----- merged (same-title) rows -----

def _merged_row(index):
    return next(l for l in index.splitlines() if l.startswith("| ") and "multiple:" in l)


def test_merged_row_disagreement_marks_varies():
    title = "Shared product family advisory"
    a = _synthetic("CVE-9999-0002", "HIGH", title, [5, 5, 5, 5, 5, 5], 30)
    b = _synthetic("CVE-9999-0003", "HIGH", title, [4, 4, 4, 4, 4, 4], 24)
    facts = {
        "CVE-9999-0002": {"kev": True, "epss": 0.5, "cvss_v31": 9.8, "cvss_v40": None,
                          "rce": "Yes", "remote": "Yes"},
        "CVE-9999-0003": {"kev": True, "epss": 0.5, "cvss_v31": 9.8, "cvss_v40": None,
                          "rce": "No", "remote": "Yes"},
    }
    index = render_index([a, b], "2026-12-31_000000", None, facts)
    col = _by_column(index, _merged_row(index))
    assert col["RCE"] == "varies"                 # members disagree
    assert col["CISA KEV"] == "Yes"               # agree -> shared value
    assert col["Remotely exploitable"] == "Yes"
    assert col["CVSS 3.1"] == "9.8"
    assert col["CVSS 4.0"] == "-"                 # both null
    assert "varies" in col["C / A / R / V / E / R"]  # scores differ, so folded to varies
    assert col["Total"] == "24 to 30/30"
    assert "(58" not in index  # sanity: no stray values


def test_merged_row_agreement_shows_shared_scores_not_varies():
    title = "Same scores advisory"
    a = _synthetic("CVE-9999-0005", "HIGH", title, [5, 5, 5, 5, 5, 5], 30)
    b = _synthetic("CVE-9999-0006", "HIGH", title, [5, 5, 5, 5, 5, 5], 30)
    mx = {"kev": True, "epss": 0.5, "cvss_v31": 9.8, "cvss_v40": 9.9,
          "rce": "Yes", "remote": "Yes"}
    facts = {"CVE-9999-0005": dict(mx), "CVE-9999-0006": dict(mx)}
    index = render_index([a, b], "2026-12-31_000000", None, facts)
    row = _merged_row(index)
    col = _by_column(index, row)
    assert "varies" not in row                    # nothing disagrees
    assert col["C / A / R / V / E / R"] == "5 / 5 / 5 / 5 / 5 / 5 (of 5)"
    assert col["RCE"] == "Yes" and col["CVSS 4.0"] == "9.9"
    assert col["Total"] == "30/30"
    assert "(30/30)" in row                       # member links carry the maximum too


def test_group_summary_marks_disagreement():
    members = [
        {"dimensions": [{"dimension": "Criticality", "score": 5}],
         "mx": {"rce": "Yes", "remote": "Yes", "cvss_v31": 9.8, "cvss_v40": None,
                "kev": True, "epss": 0.5}},
        {"dimensions": [{"dimension": "Criticality", "score": 4}],
         "mx": {"rce": "No", "remote": "Yes", "cvss_v31": 9.8, "cvss_v40": None,
                "kev": True, "epss": 0.5}},
    ]
    s = group_summary(members)
    assert s["rce"] == "varies" and s["remote"] == "Yes"
    assert s["kev"] is True and s["cvss_v31"] == 9.8
    assert s["dims"]["Criticality"] == "varies"


def test_matrix_cells_none_is_six_dashes():
    assert _matrix_cells(None) == " - | - | - | - | - | - |"


# ----- item pages carry the derived values so a merged "varies" resolves -----

def test_item_page_shows_labelled_derived_columns(cfg, conn, client):
    scored = _run(cfg, conn, client)
    facts = row_facts(conn, list(scored))
    item = render_item(scored[EDGE_CVE], facts[EDGE_CVE])
    assert f"Remote code execution (RCE), derived from the CVE text:** {_EDGE_RCE}" in item
    assert "Remotely exploitable, derived from the CVSS attack vector:** Yes" in item
    # Both CVSS versions always print (so a null-caused "varies" resolves here).
    assert "CVSS 3.1 base score (current):**" in item
    assert "CVSS 4.0 base score (current):**" in item


def test_item_page_without_mx_is_unchanged(cfg, conn, client):
    scored = _run(cfg, conn, client)
    item = render_item(scored[EDGE_CVE])  # no mx
    assert "derived from the CVSS attack vector" not in item


# ----- the report must still write when the derivation is unavailable -----

def test_write_reports_without_facts_still_writes(cfg, conn, client, tmp_path):
    scored = _run(cfg, conn, client)
    out = write_reports(list(scored.values()), cfg.rubric, tmp_path, facts={})
    index = (out / "index.md").read_text()
    assert "CISA KEV" in index
    assert "| - | - | - | - | - | - |" in index      # all dashed, report intact


def test_cli_report_survives_row_facts_failure(cfg, conn, client, tmp_path, monkeypatch):
    """If row_facts raises mid-run, the report (and the stage after it) must still run,
    with the columns dashed."""
    _run(cfg, conn, client)
    dbfile = tmp_path / "copy.db"
    dst = db.connect(str(dbfile))
    conn.backup(dst)
    dst.close()
    import valid.cli as cli
    config_dir = Path(__file__).resolve().parents[1] / "config"

    def _boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "row_facts", _boom)
    rc = cli.main(["--db", str(dbfile), "--config-dir", str(config_dir),
                   "report", "--out", str(tmp_path / "reports"), "--days", "0"])
    assert rc in (0, None)
    runs = glob.glob(str(tmp_path / "reports" / "*" / "index.md"))
    assert runs, "report should still have been written"
    assert "| - | - | - | - | - | - |" in open(runs[0], encoding="utf-8").read()


# ----- the pipeline import must not require the web extra -----

def test_cli_import_does_not_require_web_extra():
    worktree = Path(__file__).resolve().parents[1]
    prog = (
        "import sys\n"
        "class Block:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name in ('fastapi', 'jinja2') or name.startswith(('fastapi.', 'jinja2.')):\n"
        "            raise ImportError('blocked ' + name)\n"
        "        return None\n"
        "sys.meta_path.insert(0, Block())\n"
        "import valid.cli\n"
        "assert 'valid.dashboard' not in sys.modules, 'valid.dashboard was imported'\n"
        "assert 'fastapi' not in sys.modules and 'jinja2' not in sys.modules\n"
        "print('OK')\n"
    )
    r = subprocess.run(
        [sys.executable, "-c", prog], cwd=str(worktree),
        env={"PYTHONPATH": str(worktree), "PATH": os.environ.get("PATH", "")},
        capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "OK" in r.stdout
