"""Remote code execution (RCE) classification from a CVE's text.

Shared by the scorer (Effect dimension) and the dashboard CVE Matrix, so neither
imports the other. Pure: a text string and an optional attack vector in, a
"Yes" / "No" / "Unknown" verdict out.

Rule: "Yes" when the text states remote code execution (or arbitrary code or
command execution with a network attack vector); "No" when it clearly does not;
"Unknown" when there is no text, or arbitrary code/command execution is stated
but no attack vector is known.
"""
from __future__ import annotations

import re

_RCE_DIRECT = re.compile(
    r"\bremote code[\s-]?execution\b|\brce\b|"
    r"remotely\s+execut\w*\s+(?:arbitrary\s+)?code|"
    r"execut\w*\s+(?:arbitrary\s+)?code\s+(?:remotely|over\s+(?:a\s+)?network|across\s+(?:a\s+)?network)",
    re.I)
# "arbitrary <code|commands>" but not "arbitrary SQL/JavaScript/web/HTML/script ..."
# (the standard SQL-injection and cross-site-scripting wording), plus code/command
# injection. Gated on a network attack vector in classify_rce.
_RCE_ARBITRARY = re.compile(
    r"arbitrary\s+(?!sql\b|javascript\b|web\b|html\b|script\b)(?:[\w-]+\s+){0,2}(?:code|commands?)\b"
    r"|\b(?:os\s+|shell\s+)?command\s+injection\b"
    r"|\bcode\s+injection\b",
    re.I)


def classify_rce(text: str | None, attack_vector: str | None = None) -> str:
    """"Yes" / "No" / "Unknown" per the fixed rule in the module docstring."""
    if not text or not text.strip():
        return "Unknown"
    if _RCE_DIRECT.search(text):
        return "Yes"
    if _RCE_ARBITRARY.search(text):
        if attack_vector == "NETWORK":
            return "Yes"
        if attack_vector is None:   # arbitrary code, but we cannot confirm it is remote
            return "Unknown"
        return "No"                 # a known non-network vector: not remote
    return "No"
