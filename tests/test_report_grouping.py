"""group_by_title folds same-title, same-tier CVEs into one 'multiple' row.

The grouping is purely presentational: every CVE keeps its own score and its own
drill-in, so these tests pin the invariant (each CVE appears exactly once) and the
computed fields both the report and the dashboard templates render.
"""
from valid.report import group_by_title, render_index


def _a(cve, *, tier="Routine", total=30, title=None, flags=None, previous=None):
    d = {
        "cve_id": cve,
        "tier": tier,
        "total": total,
        "flags": flags or [],
        "facts": {"title": title if title is not None else f"{cve} title"},
        "dimensions": [{"score": s} for s in (1, 2, 3, 4, 5, 6)],
    }
    if previous is not None:
        d["previous"] = previous
    return d


def _ids(groups):
    return [[m["cve_id"] for m in g["members"]] for g in groups]


def test_same_title_same_tier_merge():
    gs = group_by_title([_a("A", title="Vim"), _a("B", title="Vim"), _a("C", title="Other")])
    assert _ids(gs) == [["A", "B"], ["C"]]
    assert gs[0]["merged"] is True
    assert gs[1]["merged"] is False


def test_different_tier_same_title_not_merged():
    gs = group_by_title([_a("A", tier="Act now", title="X"), _a("B", tier="Routine", title="X")])
    assert _ids(gs) == [["A"], ["B"]]
    assert all(not g["merged"] for g in gs)


def test_empty_title_never_merges():
    gs = group_by_title([_a("A", title=""), _a("B", title="")])
    assert _ids(gs) == [["A"], ["B"]]


def test_non_consecutive_members_fold_and_keep_first_position():
    gs = group_by_title([
        _a("A", total=35, title="Vim"),
        _a("X", total=34, title="Airflow"),
        _a("B", total=32, title="Vim"),
    ])
    # the Vim group is anchored at A's (first, highest) slot, X stays after it
    assert _ids(gs) == [["A", "B"], ["X"]]


def test_unsorted_input_sorts_members_desc_and_ranges():
    gs = group_by_title([_a("A", total=32, title="Vim"), _a("B", total=35, title="Vim")])
    g = gs[0]
    assert [m["cve_id"] for m in g["members"]] == ["B", "A"]
    assert g["total_min"] == 32 and g["total_max"] == 35
    assert g["total_label"] == "32 to 35"


def test_single_value_total_label_has_no_range():
    gs = group_by_title([_a("A", total=32, title="Vim"), _a("B", total=32, title="Vim")])
    assert gs[0]["total_label"] == "32"


def test_flags_summed_and_change_label_joined():
    gs = group_by_title([
        _a("A", total=35, title="Vim", flags=["f1"],
           previous={"tier": "Routine", "total": 33}),
        _a("B", total=32, title="Vim", flags=["f2", "f3"]),  # no previous -> "new"
    ])
    g = gs[0]
    assert g["flags"] == 3
    assert "+2" in g["change_label"] and "new" in g["change_label"]


def test_every_cve_appears_exactly_once():
    rows = [_a(f"C{i}", title="Vim" if i % 2 else f"t{i}") for i in range(6)]
    gs = group_by_title(rows)
    seen = [m["cve_id"] for g in gs for m in g["members"]]
    assert sorted(seen) == sorted(a["cve_id"] for a in rows)
    assert len(seen) == len(set(seen)) == 6


def test_render_index_merges_same_title_into_one_markdown_row():
    rows = [
        _a("CVE-1", total=35, title="Vim"),
        _a("CVE-2", total=32, title="Vim"),
        _a("CVE-3", total=40, title="Solo"),
    ]
    md = render_index(rows, "stamp")
    # merged cell: plain markdown links (no raw HTML, so PR 5's renderer is safe)
    assert "multiple: [CVE-1](items/CVE-1.md) (35), [CVE-2](items/CVE-2.md) (32)" in md
    assert "<details>" not in md and "<summary>" not in md
    assert "32 to 35" in md
    # the solo CVE keeps an ordinary row
    assert "| [CVE-3](items/CVE-3.md) |" in md
    # every CVE is linked exactly once
    for cve in ("CVE-1", "CVE-2", "CVE-3"):
        assert md.count(f"items/{cve}.md") == 1
    # the heading counts CVEs, not rows
    assert "3 CVE item(s)" in md
