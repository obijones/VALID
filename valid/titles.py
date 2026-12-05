"""Condense an NVD description into a short, accurate report title.

NVD descriptions are written as prose, not headlines: the first sentence often
runs well past a readable title and sometimes starts with boilerplate. This
trims one into a title that keeps the product and the weakness and stops before
the mechanism or impact clause, without ever dropping the affected product or
ending on a dangling word. It is deliberately conservative: when it cannot make
a clean cut it returns the first sentence capped on a word boundary. Genuinely
editorial headlines are a later, model-driven job; this is the deterministic
best effort for the pre-model pipeline.

KEV vulnerability names are curated and authoritative, so the pipeline keeps
those as-is and only sends NVD-derived text through here.
"""

from __future__ import annotations

import re

# Clauses that introduce the impact or mechanism: a title can stop before them.
_EFFECT = (
    " via ", " because ", " due to ", " where ", " that allows", " which allows",
    " allowing ", ", allowing", ", which", " when ", " allows ", " allow ", " that permits ",
)
# Clauses that usually introduce the affected component. Safe to cut before only
# when the sentence names the product first; when it starts with an article the
# product tends to come after "in the ...", so cutting there would drop it.
_LOCATION = (" in the ", " in a ")
_ARTICLES = {"a", "an", "the"}
# A title must not end on one of these (a dangling fragment like "contains a").
_STOP_TAIL = {
    "a", "an", "the", "in", "of", "to", "with", "for", "by", "and", "or", "on", "at",
    "from", "contains", "contain", "is", "are", "allows", "allow", "via", "where",
    "that", "which", "when",
}
_KERNEL_PREFIX = re.compile(
    r"In the Linux kernel, the following vulnerability has been resolved:\s*(.*)",
    re.S,
)
_TRAILING_VULN = re.compile(r"\s+vulnerabilit(?:y|ies)$", re.I)
_CAP = 110


def _wordcap(text: str, cap: int = _CAP) -> str:
    if len(text) <= cap:
        return text
    return text[:cap].rsplit(" ", 1)[0] + "..."


def _product_tokens(product_text: str | None) -> set[str]:
    if not product_text:
        return set()
    return {t for t in re.split(r"[^a-z0-9]+", product_text.lower()) if len(t) >= 3}


def condense_title(description: str, product_text: str | None = None) -> str:
    """A short title for `description`. `product_text` (vendor and product names,
    when known) guards against a cut that would drop the product."""
    desc = description.strip()
    if not desc:
        return desc

    # Linux kernel entries lead with boilerplate; the subsystem summary line that
    # follows it is already a good title, so use that and stop.
    kernel = _KERNEL_PREFIX.match(desc)
    if kernel:
        summary = next((ln.strip() for ln in kernel.group(1).splitlines() if ln.strip()), "")
        if summary:
            return _wordcap(" ".join(summary.split()))

    first = " ".join(desc.split()).split(". ")[0]
    words = first.split()
    starts_article = bool(words) and words[0].lower() in _ARTICLES
    markers = _EFFECT + ((_LOCATION) if not starts_article else ())
    tokens = _product_tokens(product_text)

    lowered = first.lower()
    cut_points = sorted({i for m in markers for i in (lowered.find(m),) if i != -1})
    for idx in cut_points:                       # shortest viable cut first
        cand = _TRAILING_VULN.sub("", first[:idx].strip().rstrip(",").strip()).strip()
        cw = cand.split()
        if len(cw) < 3:
            continue
        if cw[-1].lower().strip(".,()") in _STOP_TAIL:   # no dangling fragment
            continue
        if tokens and not any(tok in cand.lower() for tok in tokens):   # keep the product
            continue
        return _wordcap(cand)

    return _wordcap(first)
