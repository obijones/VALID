"""Phase 0 defect 3: criticality classifier accuracy on a real KEV gold set.

tests/fixtures/classifier_gold.json holds real CISA KEV vendor/product pairs
(with their vulnerability name and short description, the same fields the pipeline
feeds the classifier) and the category each should land in. Keep this green when
tuning criticality.yaml; add rows as the owner confirms more pairs.
"""

from __future__ import annotations

import json
from pathlib import Path

from valid.criticality import classify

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


def test_content_management_systems_have_their_own_category(cfg):
    for vendor, product in (("drupal", "core"), ("wordpress", "core"), ("osgeo", "geoserver")):
        assert _category_of(cfg, vendor, product) == "Web applications and content management systems"


def test_network_attached_storage_is_a_file_sharing_platform(cfg):
    # NAS is scored as collaboration (file sharing, Criticality 7), not a consumer device.
    assert _category_of(cfg, "synology", "diskstation") == "Collaboration and messaging servers"
    assert _category_of(cfg, "qnap", "qts") == "Collaboration and messaging servers"


def test_library_referenced_by_a_cms_is_not_miscategorised_as_a_cms(cfg):
    # The KEV text for these components mentions a CMS as a downstream user; the
    # strong product-name match must keep them in developer libraries.
    assert _category_of(cfg, "pear", "archive_tar") == "Developer libraries and components"
    assert _category_of(cfg, "yiiframework", "yii") == "Developer libraries and components"


def test_microsoft_dotnet_aspnet_iis_classification(cfg):
    # The .NET / IIS use case (2026-12-10): these had no keyword and fell to
    # unclassified (flagged, Criticality default). Owner-set placement:
    #   .NET Framework -> developer libraries; ASP.NET -> web applications;
    #   IIS -> edge and perimeter (owner decision, an internet-facing web server).
    def cat(product: str) -> str | None:
        return classify("CVE-0000-0000", cfg.criticality, ["Microsoft", product], "").category

    assert cat("Microsoft .NET Framework") == "Developer libraries and components"
    assert cat("ASP.NET Core") == "Web applications and content management systems"
    assert cat("Internet Information Services (IIS)") == "Edge and perimeter"
    assert cat("IIS") == "Edge and perimeter"
    # The '.net framework' keyword must not swallow modern '.NET' CVEs it does not
    # cover: a bare '.NET 8' product is a known gap, left unclassified on purpose.
    assert cat(".NET 8") is None


def test_iis_aspnet_dotnet_are_strong_text_only(cfg):
    # These keywords match the product name but NOT a passing description mention,
    # so a web app that merely runs on IIS (e.g. Cityworks, a KEV entry whose
    # description names IIS) is not over-escalated into edge/perimeter.
    def classify_desc(product: str, desc: str):
        return classify("CVE-0000-0000", cfg.criticality, ["Trimble", product], desc)

    runs_on_iis = ("A deserialization vulnerability in Cityworks allows an attacker "
                   "to execute code on the Microsoft Internet Information Services (IIS) "
                   "web server. ASP.NET is used for the .NET Framework based UI.")
    res = classify_desc("Cityworks", runs_on_iis)
    assert res.category is None, f"description mention must not classify, got {res.category!r}"
    # But a product named for IIS still classifies (the strong match still fires).
    assert classify("x", cfg.criticality, ["Microsoft", "IIS"], runs_on_iis).category == "Edge and perimeter"
