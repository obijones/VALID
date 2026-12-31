"""Ad-hoc CVE Matrix tab: pure CVSS/RCE extraction and the matrix-row builder, then
the /cve-matrix list and read-only drill-down over a SEPARATE cohort database. All
synthetic: no real CVE ids, no production database.
"""
from __future__ import annotations

import html
import json

import pytest

from valid import db
from valid.dashboard.cvematrix import (
    build_matrix, build_row, classify_rce, nvd_description, plain_rule,
    plain_tier_evidence, popover_evidence, remotely_exploitable, version_cvss)

_V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def _nvd(*, v31=None, v40=None, v30=None, desc=None, status="Analyzed", v31_vec=_V31):
    """A flat NVD CVE record (the shape stored in nvd.raw_json)."""
    def entry(score, vec):
        return [{"type": "Primary", "source": "nvd@nist.gov",
                 "cvssData": {"vectorString": vec, "baseScore": score}}]
    metrics = {}
    if v31 is not None:
        metrics["cvssMetricV31"] = entry(v31, v31_vec)
    if v40 is not None:
        metrics["cvssMetricV40"] = entry(v40, _V40)
    if v30 is not None:
        metrics["cvssMetricV30"] = entry(v30, _V31.replace("3.1", "3.0"))
    obj = {"id": "CVE-9999-0000", "vulnStatus": status, "metrics": metrics}
    if desc is not None:
        obj["descriptions"] = [{"lang": "es", "value": "otra"}, {"lang": "en", "value": desc}]
    return obj


def _vuln(*, v31=None, v40=None, container="cna"):
    """A CVE JSON 5.0 Vulnrichment record carrying CVSS in one container."""
    metrics = []
    if v31 is not None:
        metrics.append({"cvssV3_1": {"vectorString": _V31, "baseScore": v31}})
    if v40 is not None:
        metrics.append({"cvssV4_0": {"vectorString": _V40, "baseScore": v40}})
    if container == "cisa":
        return {"containers": {"adp": [
            {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": metrics}]}}
    return {"containers": {"cna": {"metrics": metrics}}}


# ---- pure: CVSS, both versions ----

def test_cvss_both_versions_from_nvd():
    obj = _nvd(v31=8.1, v40=9.3)
    assert version_cvss("3.1", obj, None).base_score == 8.1
    assert version_cvss("4.0", obj, None).base_score == 9.3


def test_cvss_only_v31_leaves_v40_none():
    obj = _nvd(v31=7.5)
    assert version_cvss("3.1", obj, None).base_score == 7.5
    assert version_cvss("4.0", obj, None) is None


def test_cvss_falls_back_to_vulnrichment_per_version():
    # NVD has no scores (2026 CVE); Vulnrichment supplies both.
    obj = _nvd()
    vuln = _vuln(v31=6.5, v40=7.0, container="cisa")
    assert version_cvss("3.1", obj, vuln).base_score == 6.5
    assert version_cvss("4.0", obj, vuln).base_score == 7.0


def test_cvss_prefers_nvd_over_vulnrichment():
    obj = _nvd(v31=9.8)
    vuln = _vuln(v31=1.0)
    assert version_cvss("3.1", obj, vuln).base_score == 9.8


# ---- pure: RCE ----

def test_rce_direct_statement():
    assert classify_rce("Allows remote code execution via a crafted request") == "Yes"


def test_rce_bare_acronym():
    assert classify_rce("A pre-auth RCE in the gateway") == "Yes"


def test_rce_arbitrary_with_network_vector():
    assert classify_rce("allows execution of arbitrary code", "NETWORK") == "Yes"


def test_rce_arbitrary_with_local_vector_is_no():
    assert classify_rce("execute arbitrary code", "LOCAL") == "No"


def test_rce_arbitrary_without_vector_is_unknown():
    assert classify_rce("execution of arbitrary code") == "Unknown"


def test_rce_arbitrary_os_commands_with_network():
    assert classify_rce("allows an attacker to run arbitrary OS commands", "NETWORK") == "Yes"


def test_rce_command_injection_with_network():
    assert classify_rce("an OS command injection flaw", "NETWORK") == "Yes"


def test_rce_arbitrary_sql_is_not_rce():
    # SQL injection wording must not become RCE, even over the network.
    assert classify_rce("execute arbitrary SQL commands", "NETWORK") == "No"


def test_rce_arbitrary_script_and_html_is_not_rce():
    assert classify_rce("inject arbitrary web script or HTML", "NETWORK") == "No"
    assert classify_rce("run arbitrary JavaScript in the viewer", "NETWORK") == "No"


def test_rce_unrelated_is_no():
    assert classify_rce("A cross-site scripting issue in the admin page", "NETWORK") == "No"


def test_rce_msrc_null_impact_no_nvd_is_unknown():
    # An MSRC-tracked CVE with no NVD record and a null impact has no usable text.
    row = build_row("CVE-9999-5000", msrc={"impact": None}, nvd_raw=None, nvd_found=False)
    assert row["rce"] == "Unknown" and row["status"] == "no-nvd"


def test_rce_unknown_without_text():
    assert classify_rce(None) == "Unknown"
    assert classify_rce("   ") == "Unknown"


def test_plain_rule_translates_shorthand():
    # attack vector + modifiers, score math stripped
    assert plain_rule("attack vector LOCAL = 3") == "Needs local access"
    assert plain_rule("attack vector NETWORK = 8; no privileges required +2") == \
        "Reachable over a network; no privileges needed"
    assert plain_rule("attack vector ADJACENT_NETWORK = 5; user interaction required -1") == \
        "Reachable from an adjacent network; needs user interaction"
    assert plain_rule("attack vector PHYSICAL = 1") == "Needs physical access"
    # CVSS impact triad -> words
    assert plain_rule("impact C:HIGH I:HIGH A:HIGH (sum 6) = 9") == \
        "High impact to confidentiality, integrity, and availability"
    assert plain_rule("impact C:HIGH I:NONE A:LOW (sum 3) = 5") == \
        "High impact to confidentiality; partial impact to availability"
    assert plain_rule("impact C:NONE I:NONE A:NONE (sum 0) = 1") == \
        "No direct confidentiality, integrity, or availability impact"
    # Recuperability impact wordings read plainly, not as CVSS codes
    assert plain_rule("patch reference found; high integrity impact +2; "
                      "high availability impact +1") == \
        "A patch is available; data or systems could be altered; service could be taken down"
    # EPSS percentile is a rank, phrased as such; never says 100%, handles the low band
    assert plain_rule("EPSS 0.5th percentile = 2") == \
        "Among the least likely to be exploited (EPSS, bottom 1%)"
    assert plain_rule("EPSS 95.0th percentile = 5; low attack complexity +1") == \
        "More likely to be exploited than 95% of known CVEs (EPSS); easy to carry out"
    assert plain_rule("EPSS 100.0th percentile = 5") == \
        "More likely to be exploited than 99% of known CVEs (EPSS)"
    # category rules and defaults
    assert plain_rule("Category 'Edge and perimeter'") == "Product role: Edge and perimeter"
    assert plain_rule("Analyst override: category 'Identity and access'") == \
        "Analyst set the product category to 'Identity and access'"
    assert plain_rule("category 'unclassified' discoverability = 5") == \
        "Discoverability default used (no product category matched)"
    # confirmed-exploitation wordings, standalone and combined
    assert plain_rule("Listed in CISA KEV (exploitation confirmed)").startswith(
        "Confirmed exploited in the wild")
    assert plain_rule("Microsoft reports confirmed exploitation (not yet in CISA KEV)") == \
        "Microsoft reports confirmed exploitation (not yet in CISA KEV)"
    assert plain_rule("no KEV listing and no EPSS score yet; public exploit reference +1") == \
        "No confirmed exploitation and no EPSS score yet; a public exploit is referenced"
    assert "needs analyst review" in plain_rule(
        "No category matched; default score used. Analyst review needed.")
    # unknown wording degrades gracefully (kept, capitalized)
    assert plain_rule("some novel rule") == "Some novel rule"
    assert plain_rule(None) is None


def test_plain_tier_evidence_translates_thresholds():
    assert plain_tier_evidence("Criticality 8 >= 8") == "Criticality 8 (threshold 8)"
    assert plain_tier_evidence(
        "confirmed exploitation (KEV-listed) and total 49 >= 45") == \
        "confirmed exploitation (KEV-listed) and total 49 (threshold 45)"
    assert ">=" not in plain_tier_evidence("Effect 9 >= 7 and total 50 >= 45")
    assert plain_tier_evidence(None) is None


def test_popover_evidence_drops_cvss_and_plainifies_epss():
    ev = ["Criticality assumes the affected product is deployed.",
          "CVSS 3.1: CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]
    assert popover_evidence(ev) == ["Criticality assumes the affected product is deployed."]
    # evidence that is ONLY the vector line becomes empty -> None (no bullets)
    assert popover_evidence(["CVSS 3.0: CVSS:3.0/AV:N/AC:L/..."]) is None
    # the EPSS evidence line becomes a plain probability with its date
    out = popover_evidence(["EPSS 0.0830 (8.3th percentile) on 2026-01-02"])
    assert out == ["Estimated 8.3% chance of exploitation in the next 30 days "
                   "(EPSS, 2026-01-02)"]
    assert popover_evidence(None) is None


def test_remotely_exploitable():
    assert remotely_exploitable("NETWORK") == "Yes"
    assert remotely_exploitable("ADJACENT") == "No"
    assert remotely_exploitable("LOCAL") == "No"
    assert remotely_exploitable("PHYSICAL") == "No"
    assert remotely_exploitable(None) == "Unknown"


def test_build_row_remote_from_vector():
    # _V31 is AV:N -> remotely exploitable; a local vector -> No.
    net = build_row("CVE-9999-0001", nvd_raw=json.dumps(_nvd(v31=8.1)), nvd_found=True)
    assert net["remote"] == "Yes"
    loc = _nvd(v31=5.5, v31_vec="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert build_row("CVE-9999-0002", nvd_raw=json.dumps(loc), nvd_found=True)["remote"] == "No"
    assert build_row("CVE-9999-0003", nvd_raw=None, nvd_found=False)["remote"] == "Unknown"


def test_description_english_only():
    assert nvd_description(_nvd(desc="Hello world")) == "Hello world"
    assert nvd_description(_nvd()) is None


# ---- pure: build_row / build_matrix ----

def test_build_row_kev_name_drives_rce_when_description_silent():
    # Description doesn't say RCE, but the KEV name does: the row must be "Yes".
    row = build_row("CVE-9999-0001",
                    assessment={"tier": "Act now", "total": 50, "max_total": 60,
                                "dimensions": [{"dimension": "Criticality", "score": 8}],
                                "facts": {"title": "t"}},
                    kev={"vulnerability_name": "Acme Remote Code Execution Vulnerability"},
                    nvd_raw=json.dumps(_nvd(v31=9.8, desc="A flaw in request parsing")),
                    nvd_found=True)
    assert row["rce"] == "Yes"
    assert row["kev"] is True and row["linkable"] is True
    assert row["dimensions"]["Criticality"] == 8
    assert row["dimensions"]["Effect"] is None
    assert row["cvss_v31"] == 9.8


def test_build_matrix_statuses():
    cohort = ["A", "B", "C", "D"]
    assess = {"A": {"tier": "Act now", "total": 50, "dimensions": [], "facts": {}}}
    nvd = {
        "A": (json.dumps(_nvd(v31=8.1)), True),
        "B": (None, False),                                        # no NVD record
        "C": (json.dumps(_nvd(v31=5.0, status="Rejected")), True),  # rejected
        # D: absent from nvd map entirely -> unscored
    }
    rows = {r["cve_id"]: r for r in build_matrix(
        cohort, assessments=assess, kev={}, msrc={}, epss={}, nvd=nvd, vuln={})}
    assert rows["A"]["status"] == "assessed" and rows["A"]["linkable"] is True
    assert rows["B"]["status"] == "no-nvd" and rows["B"]["linkable"] is False
    assert rows["C"]["status"] == "rejected" and rows["C"]["rce"] == "Unknown"
    assert rows["D"]["status"] == "unscored"


# ---- route ----

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from valid.dashboard import create_app  # noqa: E402

from valid.carver import Inputs, score_item  # noqa: E402
from valid.config import load_config  # noqa: E402
from valid.criticality import Classification  # noqa: E402
from valid.cvss import parse_vector  # noqa: E402
from valid.enrich.nvd import NvdInfo  # noqa: E402

from .conftest import ROOT  # noqa: E402

CONFIG = str(ROOT / "config")


def _client(main_db):
    return TestClient(create_app(main_db, config_dir=CONFIG, default_days=7))


def _v2_cohort(path, cve):
    """A cohort DB holding one CVE scored by the real CARVER v2 scorer (not a
    hand-typed assessment), so the popover is exercised against real v2 rules."""
    cfg = load_config(ROOT / "config")
    conn = db.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", (cve, "t", db.utcnow()))
    db.upsert_item(conn, cve, "batch-b")
    cls = Classification(category="Identity and access", criticality=10,
                         recognizability=6, accessibility=4, method="keyword",
                         product_text="sso", matched_keywords=["sso"], weight=2)
    cvss = parse_vector(_V31, 9.8, "nvd", origin="nvd")
    nvd = NvdInfo(cve_id=cve, description="info", published=None, status="Analyzed",
                  cvss=cvss, references=[])
    a = score_item(Inputs(cve_id=cve, nvd=nvd, epss=None, classification=cls,
                          kev={"date_added": "2026-01-01", "known_ransomware_use": "Unknown"}),
                   cfg.rubric)
    a["scored_at"] = db.utcnow(precise=True)
    a["facts"] = {"title": "t"}
    db.save_assessment(conn, a)
    conn.commit()
    conn.close()


def _assessment(cve, *, tier="Act now", total=50):
    return {"cve_id": cve, "tier": tier, "tier_meaning": "act now",
            "tier_evidence": "confirmed exploitation (KEV-listed) and Criticality 8 >= 8",
            "total": total, "max_total": 60,
            "scored_at": db.utcnow(precise=True), "flags": [],
            "dimensions": [{"dimension": "Criticality", "score": 8,
                            "rule": "Category 'Operating systems and browsers'",
                            "evidence": ["Criticality assumes the affected product is deployed.",
                                         "CVSS 3.1: CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
                            "confidence": "High"},
                           {"dimension": "Effect", "score": 9,
                            "rule": "impact C:HIGH I:HIGH A:HIGH (sum 6) = 9",
                            "evidence": ["CVSS 3.1: CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
                            "confidence": "high"}],
            "facts": {"title": f"{cve} title"}}


def _build_adhoc(path):
    conn = db.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    for c in ("CVE-9999-0001", "CVE-9999-0002", "CVE-9999-0003", "CVE-9999-0004"):
        conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", (c, "test", db.utcnow()))
        db.upsert_item(conn, c, "batch-b")  # the ingest seeds items; drill-down joins items
    # 0001: assessed, NVD both CVSS versions, KEV, EPSS, RCE in description.
    db.save_assessment(conn, _assessment("CVE-9999-0001"))
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 ("CVE-9999-0001", db.utcnow(), 1,
                  json.dumps(_nvd(v31=8.1, v40=9.3, desc="allows remote code execution"))))
    conn.execute("INSERT INTO epss (cve_id,fetched_at,epss,percentile,score_date) VALUES (?,?,?,?,?)",
                 ("CVE-9999-0001", db.utcnow(), 0.42, 0.9, "2026-01-01"))
    conn.execute("INSERT INTO kev (cve_id,vulnerability_name,date_added,updated_at) VALUES (?,?,?,?)",
                 ("CVE-9999-0001", "Acme RCE Vulnerability", "2026-01-01", db.utcnow()))
    # 0002: no NVD record, not assessed.
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 ("CVE-9999-0002", db.utcnow(), 0, None))
    # 0003: assessed, NVD carries no CVSS, Vulnrichment supplies both versions.
    db.save_assessment(conn, _assessment("CVE-9999-0003", tier="Prioritize", total=40))
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 ("CVE-9999-0003", db.utcnow(), 1,
                  json.dumps(_nvd(desc="allows execution of arbitrary code"))))
    conn.execute("INSERT INTO vulnrichment (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 ("CVE-9999-0003", db.utcnow(), 1, json.dumps(_vuln(v31=7.5, v40=8.0, container="cisa"))))
    # A CVE assessed in the DB (as if from the production backup) but NOT in the
    # cohort: the drill-down must refuse it, since the tab holds only the cohort.
    db.upsert_item(conn, "CVE-9999-7777", "prod-backup")
    db.save_assessment(conn, _assessment("CVE-9999-7777"))
    conn.commit()
    conn.close()


def _simple_cohort(path, cves):
    conn = db.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    for c in cves:
        conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", (c, "t", db.utcnow()))
        db.upsert_item(conn, c, "t")
        db.save_assessment(conn, _assessment(c))
        conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                     (c, db.utcnow(), 1, json.dumps(_nvd(v31=7.0, desc="x"))))
    conn.commit()
    conn.close()


def test_matrix_bare_path_redirects_to_first(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    r = TestClient(create_app(main, config_dir=CONFIG, default_days=7),
                   follow_redirects=False).get("/cve-matrix")
    assert r.status_code == 307
    assert r.headers["location"] == "/cve-matrix/1"


def test_matrix_unknown_slug_404(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    assert _client(main).get("/cve-matrix/9").status_code == 404


def test_matrix_unavailable_without_adhoc_db(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    r = _client(main).get("/cve-matrix/1")
    assert r.status_code == 200
    assert "No cohort data yet" in r.text
    assert "CVE Matrix 1" in r.text   # renamed label


def test_matrix_unavailable_without_cohort_table(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    db.connect(str(tmp_path / "cve-matrix-1.db")).close()  # exists but no batch_cohort
    r = _client(main).get("/cve-matrix/1")
    assert "No cohort data yet" in r.text


def test_matrix_lists_rows_with_all_columns(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    r = _client(main).get("/cve-matrix/1")
    assert r.status_code == 200
    assert "CVE Matrix 1" in r.text                   # renamed heading
    for cve in ("CVE-9999-0001", "CVE-9999-0002", "CVE-9999-0003", "CVE-9999-0004"):
        assert cve in r.text
    assert "8.1" in r.text and "9.3" in r.text        # NVD both versions (0001)
    assert "7.5" in r.text and "8.0" in r.text        # Vulnrichment fallback (0003)
    assert "0.4200" in r.text                         # EPSS
    assert "no NVD record" in r.text                  # 0002 status
    assert "CISA KEV" in r.text and "EPSS Score" in r.text   # owner's headers
    assert "Remotely exploitable" in r.text                  # new column
    assert 'href="/cve-matrix/1/CVE-9999-0001"' in r.text      # linkable (per-matrix)
    assert 'href="/cve-matrix/1/CVE-9999-0002"' not in r.text  # not linkable (no assessment)
    assert "1 KEV-listed" in r.text
    # full-width page plus a synced top scrollbar over the table
    assert 'class="wide"' in r.text
    assert 'id="matrix-scroll-top"' in r.text and 'id="matrix-wrap"' in r.text
    assert "/static/matrix-scroll.js" in r.text


def _add_vpr(path):
    conn = db.connect(path)
    db.save_vpr(conn, "CVE-9999-0001", status="found", vpr_score=2.2, vpr_severity="low")
    db.save_vpr(conn, "CVE-9999-0002", status="none")
    db.save_vpr(conn, "CVE-9999-0003", status="approx", vpr_score=3.3, cve_count=2)
    # CVE-9999-0004 is left unchecked (no vpr row) -> "-" and not counted as checked.
    conn.commit()
    conn.close()


def test_matrix_vpr_column(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    _build_adhoc(adhoc)
    _add_vpr(adhoc)
    r = _client(main).get("/cve-matrix/1")
    assert r.status_code == 200
    assert ">VPR<" in r.text                       # the new column header
    assert "2.2" in r.text                         # a single-CVE (found) score
    assert "3.3" in r.text and 'class="rollup"' in r.text   # rollup shown, labelled
    assert ">rollup<" in r.text                    # the visible inline label, not a bare ~
    assert "VPR checked 3/4, 1 rollup" in r.text   # 3 completed (1 of them a rollup), 1 not looked up


def test_matrix_renders_without_vpr_table(tmp_path):
    # A cohort DB that predates migration 18 (no vpr table): the column still renders,
    # every cell is "-", and the checked count is 0, with no crash.
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    _build_adhoc(adhoc)
    conn = db.connect(adhoc)
    conn.execute("DROP TABLE vpr")
    conn.commit()
    conn.close()
    r = _client(main).get("/cve-matrix/1")
    assert r.status_code == 200
    assert ">VPR<" in r.text
    assert "VPR checked 0/4" in r.text


def test_matrix_detail_is_readonly(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    r = _client(main).get("/cve-matrix/1/CVE-9999-0001")
    assert r.status_code == 200
    text = html.unescape(r.text)
    assert "CVE-9999-0001" in text
    assert "Analyst actions" not in text              # override forms hidden
    assert 'href="/cve-matrix/1"' in r.text           # back link to this matrix
    # the shorthand (raw rule + CVSS vector) lives on the drill-down, not the popup
    assert "Category 'Operating systems and browsers'" in text
    assert "impact C:HIGH I:HIGH A:HIGH (sum 6) = 9" in text
    assert "CVSS:3.1/AV:L" in text


def test_matrix_detail_404_for_unknown(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    assert _client(main).get("/cve-matrix/1/CVE-9999-9999").status_code == 404
    # 0002 has no assessment: the read-only drill-down must 404, not 500.
    assert _client(main).get("/cve-matrix/1/CVE-9999-0002").status_code == 404
    # 7777 is assessed in the DB but not in the cohort: refuse it.
    assert _client(main).get("/cve-matrix/1/CVE-9999-7777").status_code == 404


def test_why_dimension_fragment(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    r = _client(main).get("/cve-matrix/1/CVE-9999-0001/why/Criticality")
    assert r.status_code == 200
    text = html.unescape(r.text)
    assert "Criticality: 8/10" in text              # score matches the cell
    assert "Product role: Operating systems and browsers" in text   # plain-language rule
    assert "Category 'Operating systems and browsers'" not in text  # shorthand stays on drill-down
    assert "CVSS:3.1/AV:L" not in text               # raw CVSS vector filtered out of popup
    assert "assumes the affected product is deployed" in text        # plain evidence kept
    assert "High" in text                            # confidence
    assert "estimated from its product category" in text   # dimension blurb (scale-matched)
    assert "on the drill-down" in text               # pointer to the full breakdown
    assert 'href="/cve-matrix/1/CVE-9999-0001"' in r.text   # link to full drill-down


def test_why_effect_fragment_is_plain(tmp_path):
    # A real CVSS impact rule: the popup reads plainly with no shorthand or vector.
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    r = _client(main).get("/cve-matrix/1/CVE-9999-0001/why/Effect")
    assert r.status_code == 200
    text = html.unescape(r.text)
    assert "Effect: 9/10" in text
    assert "High impact to confidentiality, integrity, and availability" in text
    assert "C:HIGH" not in text and "(sum 6)" not in text     # no CVSS impact codes
    assert "CVSS:3.1/AV:L" not in text                        # no raw vector
    assert "on the drill-down" in text


def test_v2_popover_rules_are_plain(tmp_path):
    # Built from the real v2 scorer, so the popover renders the actual v2 rules.
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _v2_cohort(str(tmp_path / "cve-matrix-1.db"), "CVE-9999-0001")
    c = _client(main)

    rec = html.unescape(c.get("/cve-matrix/1/CVE-9999-0001/why/Recuperability").text)
    assert "disaster-recovery (DR) tier" in rec                 # acronym spelled out
    assert "product category DR tier" not in rec                # raw shorthand gone

    vul = html.unescape(c.get("/cve-matrix/1/CVE-9999-0001/why/Vulnerability").text)
    assert "Known Exploited Vulnerabilities" in vul             # KEV spelled out
    assert "(CISA KEV)" not in vul                              # bare acronym gone

    acc = html.unescape(c.get("/cve-matrix/1/CVE-9999-0001/why/Accessibility").text)
    assert "Network exposure estimated from the product category" in acc

    crit = html.unescape(c.get("/cve-matrix/1/CVE-9999-0001/why/Criticality").text)
    assert "Criticality: 5/5" in crit                          # 1 to 5 scale denominator
    assert "Product role: Identity and access" in crit


def test_plain_rule_covers_v2_rules():
    # The v2 scorer's rule strings render with no shorthand or bare acronyms.
    assert plain_rule("Recoverability from product category DR tier") == \
        "Recoverability estimated from the product category's disaster-recovery (DR) tier"
    assert plain_rule("Accessibility from product category exposure") == \
        "Network exposure estimated from the product category"
    assert plain_rule("Recognizability from product category discoverability") == \
        "Discoverability estimated from the product category"
    v = plain_rule("Confirmed exploitation (CISA KEV)")
    assert v.startswith("Confirmed exploited") and "Known Exploited Vulnerabilities" in v
    assert plain_rule("No reported exploitation; best-effort estimate") == \
        "No reported exploitation, so a best-effort estimate was used"
    assert plain_rule("Exploitation requires delivery to a user by email") == \
        "Exploitation requires reaching a user by email (for example phishing)"
    assert plain_rule("Exploitation requires a feature to be enabled") == \
        "Exploitation requires a feature to be turned on"
    assert plain_rule("User interaction required") == \
        "Exploitation needs user interaction (not reported exploited in the wild)"
    assert plain_rule("Impact not rated in the CVSS vector; default used") == \
        "The CVSS vector did not rate impact, so a default score was used"


def test_why_tier_fragment(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    r = _client(main).get("/cve-matrix/1/CVE-9999-0001/why/Tier")
    assert r.status_code == 200
    text = html.unescape(r.text)
    assert "Tier: Act now" in text                    # tier name
    assert "act now" in text                           # tier_meaning
    assert "KEV-listed" in text                        # confirmed-exploitation evidence kept
    assert "Criticality 8 (threshold 8)" in text       # comparison shorthand made plain
    assert ">=" not in text                            # no raw comparison operator
    assert "sort by tier severity first" in text        # the ordering note


def test_why_fragment_404s(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    c = _client(main)
    assert c.get("/cve-matrix/9/CVE-9999-0001/why/Criticality").status_code == 404  # bad slug
    assert c.get("/cve-matrix/1/CVE-9999-0001/why/Nope").status_code == 404          # bad dim
    assert c.get("/cve-matrix/1/CVE-9999-9999/why/Criticality").status_code == 404   # unknown cve
    assert c.get("/cve-matrix/1/CVE-9999-7777/why/Criticality").status_code == 404   # not in cohort
    assert c.get("/cve-matrix/1/CVE-9999-0002/why/Criticality").status_code == 404   # unscored cve
    # dimension valid but not present in this CVE's assessment (only Criticality, Effect are)
    assert c.get("/cve-matrix/1/CVE-9999-0001/why/Recognizability").status_code == 404


def test_why_fragment_escapes_evidence(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    cohort = str(tmp_path / "cve-matrix-1.db")
    conn = db.connect(cohort)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", ("CVE-9999-0001", "t", db.utcnow()))
    db.upsert_item(conn, "CVE-9999-0001", "t")
    a = _assessment("CVE-9999-0001")
    a["dimensions"][0]["evidence"] = ["<script>alert(1)</script>"]
    db.save_assessment(conn, a)
    conn.commit(); conn.close()
    r = _client(main).get("/cve-matrix/1/CVE-9999-0001/why/Criticality")
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text


def test_list_scores_are_clickable(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    r = _client(main).get("/cve-matrix/1")
    assert r.status_code == 200
    # assessed CVE: dimension and tier are buttons carrying the dimension name
    assert 'data-cve="CVE-9999-0001" data-dim="Criticality"' in r.text
    assert 'data-cve="CVE-9999-0001" data-dim="Tier"' in r.text
    assert 'id="why-dialog"' in r.text
    # unscored CVE (0002): no why button for it
    assert 'data-cve="CVE-9999-0002"' not in r.text


def test_registered_matrices_include_matrix_2():
    # Guard the real registration (the isolation test monkeypatches its own list).
    import valid.dashboard.app as appmod
    slugs = {m["slug"]: m["db"] for m in appmod._CVE_MATRICES}
    assert slugs.get("1") == "cve-matrix-1.db"
    assert slugs.get("2") == "cve-matrix-2.db"
    assert slugs.get("3") == "cve-matrix-3.db"
    assert {m["label"] for m in appmod._CVE_MATRICES} >= {
        "CVE Matrix 1", "CVE Matrix 2", "CVE Matrix 3"}


def test_two_matrices_are_isolated(tmp_path, monkeypatch):
    import valid.dashboard.app as appmod
    monkeypatch.setattr(appmod, "_CVE_MATRICES", [
        {"slug": "1", "label": "CVE Matrix 1", "db": "m1.db"},
        {"slug": "2", "label": "CVE Matrix 2", "db": "m2.db"}])
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _simple_cohort(str(tmp_path / "m1.db"), ["CVE-9999-1111"])
    _simple_cohort(str(tmp_path / "m2.db"), ["CVE-9999-2222"])
    c = _client(main)
    r1 = c.get("/cve-matrix/1")
    r2 = c.get("/cve-matrix/2")
    # each list shows only its own cohort
    assert "CVE-9999-1111" in r1.text and "CVE-9999-2222" not in r1.text
    assert "CVE-9999-2222" in r2.text and "CVE-9999-1111" not in r2.text
    # nav shows both labels; only the current tab is active
    assert "CVE Matrix 1" in r1.text and "CVE Matrix 2" in r1.text
    assert '/cve-matrix/1" class="active"' in r1.text
    assert '/cve-matrix/2" class="active"' not in r1.text
    assert '/cve-matrix/2" class="active"' in r2.text
    # a drill-down under /2 links back to matrix 2 by name
    d = c.get("/cve-matrix/2/CVE-9999-2222")
    assert d.status_code == 200
    assert 'href="/cve-matrix/2"' in d.text and "back to CVE Matrix 2" in d.text
