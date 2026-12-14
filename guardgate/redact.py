"""Find and mask personal data and secrets in tool arguments and tool results."""
from __future__ import annotations

import re
from typing import Any

# (label, pattern). Order matters: specific patterns run before generic ones.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[bpa]-[A-Za-z0-9\-]{10,})\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")),
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("AADHAAR", re.compile(r"\b\d{4} \d{4} \d{4}\b")),
    ("PHONE", re.compile(r"(?<!\w)(?<!\d\.)(?:\+\d{1,3}[ \-]?)?(?:\(\d{2,4}\)[ \-]?)?\d{3,5}[ \-]\d{3,5}(?:[ \-]\d{3,4})?(?!\w|\.\d)"
                         r"|(?<!\w)(?<!\d\.)\+?\d{1,3}[ \-]?[6-9]\d{9}(?!\w|\.\d)")),
]
_CARD = re.compile(r"\b(?:\d[ \-]?){13,19}\b")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def find_pii(text: str) -> list[str]:
    """Return the labels of every kind of personal data found in ``text``."""
    found = [label for label, pat in _PATTERNS if pat.search(text)]
    if any(_luhn_ok(re.sub(r"\D", "", m.group())) for m in _CARD.finditer(text)):
        found.insert(0, "CARD")
    return found


def redact_text(text: str) -> str:
    """Replace personal data and secrets in ``text`` with ``[LABEL]`` placeholders."""
    def card(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group())
        return "[CARD]" if _luhn_ok(digits) else m.group()

    text = _CARD.sub(card, text)
    for label, pat in _PATTERNS:
        text = pat.sub(f"[{label}]", text)
    return text


def redact_obj(obj: Any) -> Any:
    """Redact every string inside a JSON-like structure (dicts, lists, strings)."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj
