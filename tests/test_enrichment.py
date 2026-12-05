"""Enrichment robustness: a bad upstream response must not abort the run."""

from __future__ import annotations

import httpx

from newscarver import db
from newscarver.enrich.nvd import enrich_nvd


def test_nvd_non_json_response_is_handled_not_crashed(conn):
    # A 200 with a non-JSON body (maintenance or proxy page) must be counted as
    # an error, not raised out of enrich_nvd and crash the whole run.
    def handler(request):
        return httpx.Response(200, content=b"<html>down for maintenance</html>",
                              headers={"content-type": "text/html"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = enrich_nvd(conn, client, ["CVE-2026-0001"], api_key=None, sleep=False)
    assert stats["errors"] == 1
    assert stats["fetched"] == 0
