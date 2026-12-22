"""PII scanner over generated synthetic streams and repo fixtures (Section 1.5.1)."""

from __future__ import annotations

import re
from pathlib import Path

from watchtower.generator.events import generate

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")


def scan_text(text: str) -> list[str]:
    hits: list[str] = []
    for label, rx in (
        ("email", EMAIL_RE),
        ("ssn", SSN_RE),
        ("card", CARD_RE),
        ("phone", PHONE_RE),
    ):
        for m in rx.findall(text):
            hits.append(f"{label}:{m}")
    return hits


def test_generated_stream_has_zero_pii(tmp_path: Path) -> None:
    meta = generate(7, tmp_path)
    content = Path(meta.events_path).read_text(encoding="utf-8")
    hits = scan_text(content)
    assert hits == [], f"Unexpected PII hits in generated stream: {hits[:5]}"
