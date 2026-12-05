"""Phase 0 defect 3: criticality classifier accuracy on a real KEV gold set.

tests/fixtures/classifier_gold.json holds real CISA KEV vendor/product pairs
(with their vulnerability name and short description, the same fields the pipeline
feeds the classifier) and the category each should land in. Keep this green when
tuning criticality.yaml; add rows as the owner confirms more pairs.
"""

from __future__ import annotations

import json
from pathlib import Path

from newscarver.criticality import classify

GOLD = json.loads((Path(__file__).parent / "fixtures" / "classifier_gold.json").read_text())


def _classify(cfg, entry):
    product_texts = [entry["vendorProject"], entry["product"], entry.get("vulnerabilityName") or ""]
    return classify(entry["cveID"], cfg.criticality, product_texts, entry.get("shortDescription"))


def test_gold_set_is_nonempty():
    assert len(GOLD) >= 50  # guard against a truncated or missing fixture


def test_classifier_matches_the_gold_set(cfg):
    misses = []
    for entry in GOLD:
        got = _classify(cfg, entry).category
        if got != entry["expected"]:
            misses.append(f"{entry['vendorProject']} / {entry['product']}: "
                          f"expected {entry['expected']!r}, got {got!r}")
    assert not misses, "classifier regressed on the gold set:\n" + "\n".join(misses)


def _category_of(cfg, vendor_sub, product_sub):
    for entry in GOLD:
        if (vendor_sub in entry["vendorProject"].lower()
                and product_sub in entry["product"].lower()):
            return _classify(cfg, entry).category
    raise AssertionError(f"no gold entry for {vendor_sub!r}/{product_sub!r}")


def test_ios_keyword_disambiguation(cfg):
    # The 'ios' keyword must still send Apple to desktop operating systems, while
    # Cisco's network operating system goes to Edge (the defect 3 misfire).
    assert _category_of(cfg, "apple", "ios and ipados") == "Operating systems and browsers"
    assert _category_of(cfg, "cisco", "ios") == "Edge and perimeter"


def test_network_gear_is_edge_not_consumer_or_desktop(cfg):
    # Carrier and enterprise network gear must not land in consumer IoT or desktop OS.
    assert _category_of(cfg, "mikrotik", "routeros") == "Edge and perimeter"
    assert _category_of(cfg, "juniper", "screenos") == "Edge and perimeter"
    assert _category_of(cfg, "hewlett", "session smart") == "Edge and perimeter"
