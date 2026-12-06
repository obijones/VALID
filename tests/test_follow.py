"""Phase 2b following stage: select candidates, fetch under guard, store and
link primary sources without ever creating or re-activating a scored CVE."""

from __future__ import annotations

import json

import httpx

from valid import db
from valid.follow import follow_stage
from valid.report import _render_claims

PUBLIC = lambda h: ["93.184.216.34"]  # noqa: E731
HTML = {"content-type": "text/html; charset=utf-8"}
ADVISORY = ("<html><head><title>Vendor advisory</title></head><body><article>"
            "<h1>Vendor advisory for the flaw</h1><p>The vendor has published an "
            "advisory describing the vulnerability and the patch available for "
            "administrators to deploy without delay.</p></article></body></html>")


def _cfg(tmp_path, *, enabled=True, allow=("vendor.test",), cap=20):
    (tmp_path / "primary_sources.yaml").write_text(
        "enabled: {}\nmax_fetch_per_run: {}\ntimeout_seconds: 5\n"
        "polite_delay_seconds: 0\nmax_redirects: 3\nmax_bytes: 200000\n"
        "user_agent: valid-test\nallowlist:\n{}\n".format(
            str(enabled).lower(), cap, "\n".join(f"  - {h}" for h in allow)),
        encoding="utf-8",
    )
    return str(tmp_path)


def _client(routes, *, robots="User-agent: *\nAllow: /\n", contacted=None):
    def handler(request):
        if contacted is not None:
            contacted.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text=robots, headers={"content-type": "text/plain"})
        if request.url.path in routes:
            return routes[request.url.path]()
        return httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def _scored_cve(conn, cve, *, source="news1"):
    db.upsert_item(conn, cve, source)
    db.bump_item_activity(conn, cve)
    conn.execute(
        "INSERT INTO assessments (cve_id, scored_at, total, tier, data_json) VALUES (?,?,?,?,?)",
        (cve, db.utcnow(), 40, "Prioritize", "{}"),
    )


def _feed_article(conn, cve, *, source="news1", links=()):
    aid = db.insert_article(conn, source_id=source, url=f"https://{source}.example/{cve}",
                            title="t", published=None, published_iso=None, summary="s",
                            full_text="f", content_hash=f"h-{cve}-{source}", feed_hash="fh")
    db.set_article_cves(conn, aid, [cve])
    if links:
        db.set_article_links(conn, aid, list(links))
    conn.commit()
    return aid


def test_follow_skips_when_disabled(conn, tmp_path):
    assert follow_stage(conn, 1, config_dir=_cfg(tmp_path, enabled=False)).skipped == "disabled"


def test_follow_fetches_links_and_never_touches_items(conn, tmp_path):
    cve = "CVE-2026-70001"
    _scored_cve(conn, cve)
    _feed_article(conn, cve, links=[("https://vendor.test/adv", "vendor.test")])
    before = conn.execute("SELECT COUNT(*) n FROM items").fetchone()["n"]
    activity = conn.execute("SELECT last_activity FROM items WHERE cve_id=?", (cve,)).fetchone()[0]

    routes = {"/adv": lambda: httpx.Response(200, text=ADVISORY, headers=HTML)}
    stats = follow_stage(conn, 1, config_dir=_cfg(tmp_path),
                         client=_client(routes), resolver=PUBLIC, sleep=False)

    assert stats.fetched == 1 and stats.selected == 1
    prim = conn.execute("SELECT id, kind, source_id FROM articles WHERE url = ?",
                        ("https://vendor.test/adv",)).fetchone()
    assert prim["kind"] == "primary" and prim["source_id"] == "primary"
    linked = {r["cve_id"] for r in conn.execute(
        "SELECT cve_id FROM article_cves WHERE article_id = ?", (prim["id"],))}
    assert linked == {cve}
    # No item created, and no item re-activated: the set and the activity stand.
    assert conn.execute("SELECT COUNT(*) n FROM items").fetchone()["n"] == before
    assert conn.execute("SELECT last_activity FROM items WHERE cve_id=?", (cve,)).fetchone()[0] == activity


def test_follow_links_existing_url_without_fetching(conn, tmp_path):
    cve = "CVE-2026-70002"
    _scored_cve(conn, cve)
    _feed_article(conn, cve, links=[("https://vendor.test/adv", "vendor.test")])
    # The primary source is already stored from a previous run.
    db.add_primary_source(conn, "https://vendor.test/adv", [], title=None,
                          full_text="old", content_hash="old")
    conn.commit()

    contacted = []
    stats = follow_stage(conn, 1, config_dir=_cfg(tmp_path),
                         client=_client({}, contacted=contacted), resolver=PUBLIC, sleep=False)

    assert stats.linked == 1 and stats.fetched == 0
    assert contacted == []  # nothing fetched
    pid = conn.execute("SELECT id FROM articles WHERE url = ?", ("https://vendor.test/adv",)).fetchone()["id"]
    assert conn.execute("SELECT COUNT(*) n FROM article_cves WHERE article_id = ? AND cve_id = ?",
                        (pid, cve)).fetchone()["n"] == 1


def test_follow_uses_nvd_vendor_advisory_references(conn, tmp_path):
    cve = "CVE-2026-70003"
    _scored_cve(conn, cve)
    _feed_article(conn, cve)  # no captured links; the candidate comes from NVD
    # The enrich stage stores the unwrapped NVD cve object, so references and
    # vulnStatus are top level (see enrich/nvd.fetch_nvd).
    raw = json.dumps({"vulnStatus": "Analyzed", "references": [
        {"url": "https://vendor.test/psirt/x", "tags": ["Vendor Advisory"]},
        {"url": "https://off.example/ignore", "tags": ["Vendor Advisory"]},  # not allowlisted
    ]})
    conn.execute("INSERT INTO nvd (cve_id, fetched_at, found, raw_json) VALUES (?,?,1,?)",
                 (cve, db.utcnow(), raw))
    conn.commit()

    routes = {"/psirt/x": lambda: httpx.Response(200, text=ADVISORY, headers=HTML)}
    stats = follow_stage(conn, 1, config_dir=_cfg(tmp_path),
                         client=_client(routes), resolver=PUBLIC, sleep=False)

    assert stats.fetched == 1
    assert conn.execute("SELECT COUNT(*) n FROM articles WHERE kind='primary'").fetchone()["n"] == 1


def test_follow_counts_rejection_reason(conn, tmp_path):
    cve = "CVE-2026-70004"
    _scored_cve(conn, cve)
    _feed_article(conn, cve, links=[("https://vendor.test/adv", "vendor.test")])
    routes = {"/adv": lambda: httpx.Response(200, text=ADVISORY, headers=HTML)}
    stats = follow_stage(conn, 1, config_dir=_cfg(tmp_path),
                         client=_client(routes, robots="User-agent: *\nDisallow: /\n"),
                         resolver=PUBLIC, sleep=False)
    assert stats.fetched == 0 and stats.reasons.get("robots") == 1
    assert conn.execute("SELECT COUNT(*) n FROM articles WHERE kind='primary'").fetchone()["n"] == 0


def test_follow_does_not_refetch_a_redirected_source(conn, tmp_path):
    cve = "CVE-2026-70010"
    _scored_cve(conn, cve)
    _feed_article(conn, cve, links=[("https://vendor.test/go", "vendor.test")])
    cfgdir = _cfg(tmp_path, allow=("vendor.test", "cisa.test"))
    routes = {
        "/go": lambda: httpx.Response(302, headers={"location": "https://cisa.test/adv"}),
        "/adv": lambda: httpx.Response(200, text=ADVISORY, headers=HTML),
    }
    s1 = follow_stage(conn, 1, config_dir=cfgdir, client=_client(routes),
                      resolver=PUBLIC, sleep=False)
    assert s1.fetched == 1
    stored = [r["url"] for r in conn.execute("SELECT url FROM articles WHERE kind='primary'")]
    assert stored == ["https://vendor.test/go"]   # stored under the candidate, not the redirect target

    contacted = []
    s2 = follow_stage(conn, 1, config_dir=cfgdir,
                      client=_client(routes, contacted=contacted), resolver=PUBLIC, sleep=False)
    assert s2.fetched == 0 and s2.linked == 1
    assert contacted == []   # the second run re-fetched nothing


def test_follow_leaves_a_feed_owned_url_untouched(conn, tmp_path):
    x, y = "CVE-2026-70020", "CVE-2026-70021"
    _scored_cve(conn, x)
    _scored_cve(conn, y)
    # A citing news article names both X and Y and links to the advisory URL.
    a = db.insert_article(conn, source_id="news1", url="https://news1.example/both", title="t",
                          published=None, published_iso=None, summary="s", full_text="f",
                          content_hash="h-both", feed_hash="fh")
    db.set_article_cves(conn, a, [x, y])
    db.set_article_links(conn, a, [("https://cisa.test/adv", "cisa.test")])
    # A feed already owns that advisory URL and names only X.
    b = db.insert_article(conn, source_id="cisa-advisories", url="https://cisa.test/adv", title="adv",
                          published=None, published_iso=None, summary="s", full_text="f",
                          content_hash="h-adv", feed_hash="fh2")
    db.set_article_cves(conn, b, [x])
    conn.commit()

    stats = follow_stage(conn, 1, config_dir=_cfg(tmp_path, allow=("cisa.test",)),
                         client=_client({}), resolver=PUBLIC, sleep=False)

    assert stats.fetched == 0 and stats.reasons.get("feed_owned") == 1
    # Y was never linked to the feed-owned advisory, so it is not an extra outlet.
    assert conn.execute("SELECT COUNT(*) n FROM article_cves WHERE article_id=? AND cve_id=?",
                        (b, y)).fetchone()["n"] == 0
    assert db.corroboration_for_cve(conn, y)["outlets"] == 1


def test_follow_uses_the_default_resolver_when_none_is_passed(conn, tmp_path, monkeypatch):
    # The CLI passes resolver=None; prove that reaches the real default, not a crash.
    import valid.collectors.primary as primary
    monkeypatch.setattr(primary, "_default_resolver", lambda h: ["93.184.216.34"])
    cve = "CVE-2026-70030"
    _scored_cve(conn, cve)
    _feed_article(conn, cve, links=[("https://vendor.test/adv", "vendor.test")])
    routes = {"/adv": lambda: httpx.Response(200, text=ADVISORY, headers=HTML)}
    stats = follow_stage(conn, 1, config_dir=_cfg(tmp_path), client=_client(routes), sleep=False)
    assert stats.fetched == 1


def test_stored_primary_source_is_a_claims_candidate(conn, tmp_path):
    cve = "CVE-2026-70040"
    _scored_cve(conn, cve)
    _feed_article(conn, cve, links=[("https://vendor.test/adv", "vendor.test")])
    routes = {"/adv": lambda: httpx.Response(200, text=ADVISORY, headers=HTML)}
    follow_stage(conn, 1, config_dir=_cfg(tmp_path), client=_client(routes),
                 resolver=PUBLIC, sleep=False)
    urls = {r["url"] for r in db.articles_needing_claims(conn, None, 100)}
    assert "https://vendor.test/adv" in urls   # the primary is sent for claim extraction


def _claim(field, value, *, kind, source, url):
    return {"field": field, "value": value, "supporting_sentence": value + ".",
            "label": "fact_unattributed", "attributed_to": None, "drop_reason": None,
            "source": source, "kind": kind, "url": url}


def test_report_marks_and_orders_primary_source_claims():
    claims = {"incomplete": 0, "dropped": [], "kept": [
        _claim("impact", "remote code execution", kind="feed", source="news1", url="https://news1/x"),
        _claim("patch_status", "patch available", kind="primary", source="primary",
               url="https://vendor.test/adv"),
    ]}
    out = "\n".join(_render_claims(claims))
    assert "[primary source]" in out
    assert "(primary: vendor.test)" in out
    # the primary-source claim is rendered before the news-article claim
    assert out.index("patch available") < out.index("remote code execution")
