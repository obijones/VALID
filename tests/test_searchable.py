"""An unmatched item must still hand the analyst something to look up.

The owner accepts items that match no criticality category, as long as each one
carries a vendor, product or other searchable identifier for internal knowledge
bases. These tests pin that: a Common Platform Enumeration (CPE) identifier is
surfaced when there is no CISA Known Exploited Vulnerabilities (KEV) record, and
an item with neither KEV nor CPE is flagged so the analyst reads the description.
"""

from __future__ import annotations

from valid.carver import Inputs, score_item
from valid.criticality import Classification
from valid.pipeline import facts_for
from valid.report import render_item


def _unclassified(product_text: str) -> Inputs:
    cls = Classification(category=None, criticality=5, recognizability=5,
                         method="unclassified", product_text=product_text)
    return Inputs(cve_id="CVE-2026-9000", kev=None, nvd=None, epss=None, classification=cls)


def test_cpe_identifier_is_surfaced_when_no_kev(conn, cfg):
    inp = _unclassified("synology diskstation manager")
    facts = facts_for(conn, inp, cfg)
    assert facts["searchable"] == "synology diskstation manager"
    assert facts["vendor"] is None and facts["product"] is None

    assessment = score_item(inp, cfg.rubric)
    assessment["scored_at"] = "2026-12-04T00:00:00+00:00"
    assessment["facts"] = facts
    md = render_item(assessment)
    assert "Searchable identifiers" in md
    assert "synology diskstation manager" in md
    # With a handle present, the "no structured vendor or product" flag must not fire.
    assert not any("No structured vendor or product" in fl for fl in assessment["flags"])


def test_item_with_no_kev_and_no_cpe_is_flagged_to_read_the_description(conn, cfg):
    inp = _unclassified("")
    facts = facts_for(conn, inp, cfg)
    assert facts["searchable"] is None

    assessment = score_item(inp, cfg.rubric)
    assert any("No structured vendor or product" in fl for fl in assessment["flags"])
