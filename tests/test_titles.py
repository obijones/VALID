"""Condensing an NVD description into a short report title (valid/titles.py).
Inputs mirror the real description shapes seen on the first live run."""

from __future__ import annotations

from valid.titles import condense_title


def _last_word(title: str) -> str:
    return title.rstrip(".").split()[-1].lower().strip(".,()")


def test_product_first_cuts_before_mechanism():
    # Product named first, so cutting at "in the ..." keeps product and weakness.
    desc = ("OpenEMR before 8.3.0 contains a broken access control and path traversal "
            "vulnerability in the fax/sms module disposeDocument action via an unvalidated "
            "file_path parameter. Authenticated users can read sqlconf.php.")
    assert condense_title(desc, "openemr") == (
        "OpenEMR before 8.3.0 contains a broken access control and path traversal"
    )


def test_article_first_keeps_product_that_comes_later():
    # Starts with "A", so the product is after "in the ..."; must not cut there.
    desc = ("A stored cross-site scripting vulnerability in the Classic Web Client of "
            "Zimbra Collaboration Suite (ZCS) allows an unauthenticated email sender to "
            "execute JavaScript.")
    title = condense_title(desc)                 # no product_text available
    assert "Zimbra Collaboration Suite" in title
    assert title.endswith("(ZCS)")


def test_dangling_fragment_is_rejected_and_next_cut_used():
    # Cutting at "in the" would leave "...contains a"; the guard skips to "where".
    desc = ("NVIDIA GPU Display Driver for Windows and Linux contains a vulnerability in "
            "the open-source kernel module Resource Server where a local user could escalate.")
    title = condense_title(desc)
    # It cut at "where" (not the dangling "in the ...contains a"), then the length
    # cap word-trimmed the tail with an ellipsis. The product is kept; no dangle.
    assert "NVIDIA GPU Display Driver" in title
    assert title.endswith("...")
    assert _last_word(title.rstrip(".")) not in {"a", "an", "the", "contains"}


def test_linux_kernel_uses_subsystem_summary():
    desc = ("In the Linux kernel, the following vulnerability has been resolved:\n\n"
            "scsi: core: Validate MODE SENSE lengths in scsi_cdl_enable()\n\n"
            "scsi_cdl_enable() uses length fields returned by the device.")
    assert condense_title(desc) == "scsi: core: Validate MODE SENSE lengths in scsi_cdl_enable()"


def test_trailing_vulnerability_word_is_dropped():
    desc = "EDK2 contains a stack overflow vulnerability where a user may cause a crash."
    assert condense_title(desc) == "EDK2 contains a stack overflow"


def test_short_description_passes_through_unchanged():
    desc = "Acme Widget Server allows command injection via the admin API."
    # First (only) sentence, cut before "allows"; already short.
    title = condense_title(desc, "acme widget server")
    assert title == "Acme Widget Server"


def test_no_markers_falls_back_to_word_capped_first_sentence():
    desc = ("An issue was discovered in Django 6.1 before 6.1.2, 6.0 before 6.0.9, "
            "and 5.2 before 5.2.18. An incomplete fix for an earlier CVE remains.")
    title = condense_title(desc)
    assert title.startswith("An issue was discovered in Django")
    assert "incomplete fix" not in title          # stopped at the first sentence


def test_long_unbreakable_sentence_is_word_capped_with_ellipsis():
    desc = "Some Product " + "reallylongtokenwithoutspaces " * 12 + "end."
    title = condense_title(desc)
    assert title.endswith("...")
    assert len(title) <= 114


def test_product_guard_prefers_a_cut_that_keeps_the_product():
    # "in the" cut would drop the product; with product_text known, skip to effect.
    desc = ("A deserialization flaw in the plugin loader of BigCorp Portal allows remote "
            "code execution.")
    title = condense_title(desc, "bigcorp portal")
    assert "BigCorp Portal" in title


def test_empty_description():
    assert condense_title("") == ""
    assert condense_title("   ") == ""
