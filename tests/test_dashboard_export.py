"""The self-contained HTML export of a CVE Matrix cohort: the route, the shared
generator, CSS-only navigation, escaping, and that nothing points back at a server."""
import json
import re
import sqlite3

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


def test_export_is_self_contained(tmp_path):
    body = _export_body(tmp_path).text
    # No server links, no static assets, no htmx, no scripts: openable from disk.
    for forbidden in ('href="/', 'src="/', 'src="', "/static/", "hx-", "<script"):
        assert forbidden not in body, f"export still contains {forbidden!r}"
    # CSS-only navigation is present.
    assert ".export-item:target" in body
    assert 'id="top"' in body


def test_export_anchors_match_sections(tmp_path):
    body = _export_body(tmp_path).text
    links = set(re.findall(r'href="#(CVE-\d{4}-\d+)"', body))
    ids = set(re.findall(r'<section id="(CVE-\d{4}-\d+)"', body))
    assert links == ids and links, "every CVE link must resolve to a section"
    # 0001 and 0003 are assessed (linkable); 0002 (no NVD) and 0004 (unseeded) are not.
    assert "CVE-9999-0001" in ids
    assert "CVE-9999-0002" not in ids
    # A non-cohort CVE present in the DB must never appear in the export.
    assert "CVE-9999-7777" not in body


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
