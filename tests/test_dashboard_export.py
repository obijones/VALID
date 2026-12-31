"""The self-contained HTML export of a CVE Matrix cohort: the route, the shared
generator, CSS-only navigation, escaping, and that nothing points back at a server."""
import json
import re
import sqlite3
from html.parser import HTMLParser

from fastapi.testclient import TestClient

from valid import db
from valid.dashboard import create_app
from valid.dashboard import export as export_mod

from .test_dashboard_cvematrix import CONFIG, _assessment, _build_adhoc, _nvd


def _client(main_db):
    return TestClient(create_app(main_db, config_dir=CONFIG, default_days=7))


def _ro(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _export_body(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    r = _client(main).get("/cve-matrix/1/export")
    assert r.status_code == 200
    return r


def test_export_returns_attachment(tmp_path):
    r = _export_body(tmp_path)
    assert r.headers["content-disposition"] == 'attachment; filename="cve-matrix-1.html"'
    assert r.text.lstrip().startswith("<!DOCTYPE html>")
    assert "CVE Matrix 1" in r.text


class _SelfContained(HTMLParser):
    """Parse the export and flag anything that would reach a server or run a script."""
    _BANNED = {"script", "img", "iframe", "link", "object", "embed", "source", "audio",
               "video", "track", "form"}

    def __init__(self):
        super().__init__()
        self.tags: list = []
        self.attrs: list = []
        self.hrefs: list = []

    def handle_starttag(self, tag, attrs):
        if tag in self._BANNED:
            self.tags.append(tag)
        for k, v in attrs:
            if k == "src" or k.startswith("on"):
                self.attrs.append(k)
            if k == "href" and v is not None and not (
                    v.startswith("#") or v.startswith("http://") or v.startswith("https://")):
                self.hrefs.append(v)


def _assert_self_contained(body):
    p = _SelfContained()
    p.feed(body)
    assert not p.tags, f"server/script tags present: {p.tags}"
    assert not p.attrs, f"src or on* attributes present: {p.attrs}"
    assert not p.hrefs, f"non-anchor, non-http hrefs present: {p.hrefs}"


def test_export_is_self_contained(tmp_path):
    body = _export_body(tmp_path).text
    _assert_self_contained(body)
    # CSS-only navigation is present.
    assert ".export-item:target" in body
    assert 'id="top"' in body


def test_export_anchors_match_sections(tmp_path):
    body = _export_body(tmp_path).text
    links = set(re.findall(r'href="#(CVE-\d{4}-\d+)"', body))
    ids = set(re.findall(r'<section id="(CVE-\d{4}-\d+)"', body))
    assert links == ids and links, "every CVE link must resolve to a section"
    # Every cohort CVE now opens, scored or not (0002 has no NVD, 0004 is unseeded).
    for cve in ("CVE-9999-0001", "CVE-9999-0002", "CVE-9999-0003", "CVE-9999-0004"):
        assert cve in ids, f"{cve} must have a section"
    # A non-cohort CVE present in the DB must never appear in the export.
    assert "CVE-9999-7777" not in body


def test_export_source_records(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    conn = db.connect(adhoc)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    cve = "CVE-9999-0001"
    conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", (cve, "t", db.utcnow()))
    db.upsert_item(conn, cve, "t")
    db.save_assessment(conn, _assessment(cve))
    raw = _nvd(v31=8.1, desc="a flaw")
    raw["references"] = [
        {"url": "https://example.com/advisory", "source": "x", "tags": ["Patch"]},
        {"url": "https://example.com/advisory", "source": "y", "tags": ["Vendor Advisory"]}]
    raw["weaknesses"] = [{"description": [{"lang": "en", "value": "CWE-79"}]}]
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 (cve, db.utcnow(), 1, json.dumps(raw)))
    conn.execute("INSERT INTO epss (cve_id,fetched_at,epss,percentile,score_date) "
                 "VALUES (?,?,?,?,?)", (cve, db.utcnow(), 0.5, 0.9, "2026-01-01"))
    conn.execute("INSERT INTO kev (cve_id,vendor_project,product,vulnerability_name,"
                 "date_added,updated_at) VALUES (?,?,?,?,?,?)",
                 (cve, "Acme", "Widget", "Acme RCE", "2026-01-01", db.utcnow()))
    conn.execute("INSERT INTO vpr (cve_id,vpr_score,vpr_severity,status,cve_count,checked_at) "
                 "VALUES (?,?,?,?,?,?)", (cve, 7.7, "High", "approx", 4, db.utcnow()))
    conn.commit()
    conn.close()
    body = _client(main).get("/cve-matrix/1/export").text
    assert "Source records" in body
    assert 'href="https://example.com/advisory"' in body     # reference is a working link
    assert body.count('href="https://example.com/advisory"') == 1  # deduped
    assert "Patch" in body and "Vendor Advisory" in body      # tags merged
    assert "CWE-79" in body
    assert "Acme RCE" in body                                 # KEV entry
    assert "Complete NVD record" in body                      # raw JSON disclosure
    assert "upper bound" in body                              # rollup VPR wording
    _assert_self_contained(body)


def test_export_hostile_source_data(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    conn = db.connect(adhoc)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    cve = "CVE-9999-0001"
    conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", (cve, "t", db.utcnow()))
    db.upsert_item(conn, cve, "t")
    db.save_assessment(conn, _assessment(cve))
    raw = _nvd(v31=8.1, desc="</pre><script>alert(1)</script>")
    raw["references"] = [{"url": "javascript:alert(1)", "tags": []}]
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 (cve, db.utcnow(), 1, json.dumps(raw)))
    conn.commit()
    conn.close()
    body = _client(main).get("/cve-matrix/1/export").text
    # The injected markup inside the raw JSON must be escaped, not live.
    assert "<script>alert(1)</script>" not in body
    # The javascript: reference must render as text, never as an href.
    assert 'href="javascript:' not in body
    assert "javascript:alert(1)" in body
    _assert_self_contained(body)


def test_export_escapes_hostile_text(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    conn = db.connect(adhoc)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    cve = "CVE-9999-0001"
    conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", (cve, "t", db.utcnow()))
    db.upsert_item(conn, cve, "t")
    a = _assessment(cve)
    a["facts"] = {"title": "<script>alert('xss')</script>"}
    db.save_assessment(conn, a)
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 (cve, db.utcnow(), 1, json.dumps(_nvd(v31=7.0, desc="x"))))
    conn.commit()
    conn.close()
    body = _client(main).get("/cve-matrix/1/export").text
    assert "<script>alert('xss')</script>" not in body
    assert "&lt;script&gt;alert(" in body


def test_export_vpr_rollup_label(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    _build_adhoc(adhoc)
    conn = db.connect(adhoc)  # applies the vpr migration, then seed one rollup score
    conn.execute(
        "INSERT INTO vpr (cve_id, vpr_score, status, checked_at) VALUES (?,?,?,?)",
        ("CVE-9999-0001", 9.4, "approx", db.utcnow()))
    conn.commit()
    conn.close()
    body = _client(main).get("/cve-matrix/1/export").text
    assert "9.4" in body
    assert ">rollup<" in body


def test_export_handles_null_epss(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    conn = db.connect(adhoc)
    conn.execute("CREATE TABLE IF NOT EXISTS batch_cohort "
                 "(cve_id TEXT PRIMARY KEY, label TEXT, added_at TEXT)")
    cve = "CVE-9999-0001"
    conn.execute("INSERT INTO batch_cohort VALUES (?,?,?)", (cve, "t", db.utcnow()))
    db.upsert_item(conn, cve, "t")
    db.save_assessment(conn, _assessment(cve))
    conn.execute("INSERT INTO nvd (cve_id,fetched_at,found,raw_json) VALUES (?,?,?,?)",
                 (cve, db.utcnow(), 1, json.dumps(_nvd(v31=7.0, desc="x"))))
    # An EPSS row that exists but carries no score must not crash the export.
    conn.execute("INSERT INTO epss (cve_id,fetched_at,epss,percentile,score_date) "
                 "VALUES (?,?,?,?,?)", (cve, db.utcnow(), None, None, None))
    conn.commit()
    conn.close()
    r = _client(main).get("/cve-matrix/1/export")
    assert r.status_code == 200
    assert "Probability unknown" in r.text


def test_export_without_vpr_table(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    _build_adhoc(adhoc)
    conn = db.connect(adhoc)
    conn.execute("DROP TABLE IF EXISTS vpr")  # a cohort never VPR-enriched
    conn.commit()
    conn.close()
    r = _client(main).get("/cve-matrix/1/export")
    assert r.status_code == 200
    assert "Not looked up" in r.text


def test_export_cli_generator_matches_route(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    adhoc = str(tmp_path / "cve-matrix-1.db")
    _build_adhoc(adhoc)
    route = _client(main).get("/cve-matrix/1/export").text
    conn = _ro(adhoc)
    try:
        from valid.config import load_config
        cli = export_mod.render_matrix_export(
            conn, label="CVE Matrix 1", cfg=load_config(CONFIG), config_dir=CONFIG)
    finally:
        conn.close()
    strip = lambda s: re.sub(r"Exported [^<;]+", "Exported X", s)
    assert strip(route) == strip(cli)


def test_export_cli_writes_file(tmp_path):
    from valid import cli
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    _build_adhoc(str(tmp_path / "cve-matrix-1.db"))
    out = str(tmp_path / "export.html")
    rc = cli.main(["--config-dir", CONFIG, "--db", main,
                   "export", "--matrix", "1", "--out", out])
    assert rc == 0
    body = open(out, encoding="utf-8").read()
    assert body.lstrip().startswith("<!DOCTYPE html>")
    assert "CVE-9999-0001" in body
    # unknown slug exits non-zero without writing
    assert cli.main(["--config-dir", CONFIG, "--db", main,
                     "export", "--matrix", "9", "--out", str(tmp_path / "x.html")]) == 2


def test_export_unknown_slug_404(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    assert _client(main).get("/cve-matrix/9/export").status_code == 404


def test_export_no_cohort_db_404(tmp_path):
    main = str(tmp_path / "valid.db")
    db.connect(main).close()
    assert _client(main).get("/cve-matrix/1/export").status_code == 404
