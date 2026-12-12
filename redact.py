"""PII detection and redaction with measured recall.

Creator: Billy Fouts (iDIRECTOR L25 privacy data flywheel).
Detects emails, phone numbers, SSNs, payment cards, and IP
addresses; replaces each with a typed marker. Recall is
measured against a labeled fixture — claimed only when measured.
"""

import re

PATTERNS = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CARD", re.compile(r"\b(?:\d{4}[- ]){3}\d{4}\b")),
    ("PHONE", re.compile(r"\b(?:\+?1[- ]?)?\(?\d{3}\)?[- ]\d{3}[- ]\d{4}\b")),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]


def find_pii(text):
    """All PII spans in text: list of (kind, value)."""
    found = []
    for kind, pattern in PATTERNS:
        for match in pattern.finditer(str(text or "")):
            found.append((kind, match.group(0)))
    return found


def redact_text(text):
    """Replace every detected PII value with a typed marker."""
    out = str(text or "")
    for kind, pattern in PATTERNS:
        out = pattern.sub("[REDACTED:" + kind + "]", out)
    return out


def redact_record(record, fields=("text",)):
    """Copy of record with PII fields redacted; original untouched."""
    clean = dict(record)
    for field in fields:
        if field in clean:
            clean[field] = redact_text(clean[field])
    return clean


def pii_recall(fixture):
    """Measured redaction recall on labeled (text, [pii values]) pairs.

    Recall = fraction of labeled PII values absent after redaction.
    """
    total = 0
    caught = 0
    for text, values in fixture:
        redacted = redact_text(text)
        for value in values:
            total += 1
            if value not in redacted:
                caught += 1
    return (caught / total) if total else 1.0
