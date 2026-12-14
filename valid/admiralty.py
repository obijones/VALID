"""Admiralty Code ratings for claims (Phase 2c).

The Admiralty Code (also called the NATO System) rates a piece of information on
two independent axes: the reliability of its source, a letter A (completely
reliable) to F (reliability cannot be judged), and the credibility of the
information itself, a number 1 (confirmed) to 6 (truth cannot be judged).

Both are derived in code, never by a model, consistent with the rest of VALID.

Reliability is a property of the source, read live from config: the feed's
configured letter, or the blanket letter for a followed primary source. An
unrated source is F, which is exactly the Admiralty meaning "cannot be judged".

Credibility is derived only from signals VALID can verify, and only where they
are unambiguous:

- A claim the model labelled stated uncertainty is capped at 3 (possibly true);
  it is explicitly unconfirmed, so no signal may raise it.
- CVE-specific confirmation (CISA KEV or Microsoft's confirmed-exploitation flag
  for exploitation, an NVD Patch reference, independent corroboration) is applied
  only when the claim's article names exactly one CVE. On a multi-CVE roundup a
  claim is attached to every CVE the article names, so the claim may not be about
  this one, and confirmation against this CVE would misattribute. Those claims
  stay at 3.
- Confirmed exploitation (1) needs confirmed exploitation of this CVE (CISA KEV,
  or Microsoft's own CVRF Exploited:Yes, the two authoritative sources VALID
  treats alike) and an unattributed claim; an attributed exploitation claim on
  such a CVE is 2, because the source confirms the exploitation but not the named
  attribution. A patch confirmed by an NVD Patch reference, or any claim on a CVE
  corroborated by two or more distinct cited sources (not outlets, and not when
  circular reporting is suspected), is 2.
- Everything else is 3. The 4 (doubtful) and 5 (improbable) rungs need a signal
  that information is contradicted or false; VALID has none that is reliable
  (negation in a claim is far more often hedged uncertainty than a genuine
  contradiction of authoritative data), so they are not assigned.

Corroboration of a claim by a followed primary source (same field, different
source) is a future refinement: done naively it would let a primary source
corroborate itself, so it is deferred rather than approximated here.
"""

from __future__ import annotations

from typing import Any

from .claims import _NEG, normalize

RELIABILITY = {
    "A": "completely reliable", "B": "usually reliable", "C": "fairly reliable",
    "D": "not usually reliable", "E": "unreliable", "F": "reliability cannot be judged",
}
CREDIBILITY = {
    1: "confirmed", 2: "probably true", 3: "possibly true",
    4: "doubtful", 5: "improbable", 6: "truth cannot be judged",
}


def source_letter(
    source_id: str | None, kind: str | None,
    reliability: dict[str, str | None], primary_letter: str | None,
) -> str | None:
    """The configured reliability letter for a claim's source, or None (unrated).
    A followed primary source uses the single blanket primary letter."""
    if kind == "primary":
        return primary_letter
    return reliability.get(source_id or "")


def credibility(
    field: str, value: str, label: str, *,
    unambiguous: bool, in_kev: bool, has_patch: bool, corroborated: bool,
    msrc_exploited: bool = False,
) -> int:
    """The Admiralty credibility number 1 to 3 for a kept claim (see module doc)."""
    if label == "stated_uncertainty":
        return 3
    if unambiguous:
        if (field == "exploitation_status" and (in_kev or msrc_exploited)
                and not _NEG.search(normalize(value))):
            # An authoritative source (CISA KEV or Microsoft) confirms the CVE is
            # exploited (1), but not who did it: an attribution to a named party
            # is not confirmed by it, only the exploitation is, so an attributed
            # claim is probably true (2).
            return 1 if label == "fact_unattributed" else 2
        if field == "patch_status" and has_patch:
            return 2
        if corroborated:
            return 2
    return 3


def rating_code(letter: str | None, number: int) -> str:
    """The two-character Admiralty code, for example B2. An unrated source is F."""
    return f"{letter or 'F'}{number}"


def legend() -> str:
    """One line explaining the code, for the report (acronyms spelled out once)."""
    return ("Admiralty Code: source reliability A (completely reliable) to F "
            "(cannot be judged, which includes a source not yet rated), then "
            "information credibility 1 (confirmed) to 3 (possibly true).")
