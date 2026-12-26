"""Tests for SURPLUS-PROMPT deliverables (Items A, B, C, F)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import submission_preflight  # noqa: E402

SRT_TIME_RE = re.compile(r"^\d{2}:\d{2}:\d{2},\d{3} --> \d{2}:\d{2}:\d{2},\d{3}$")
TOKEN_RE = re.compile(r"\bmko_[A-Za-z0-9_]+|\b[A-Za-z0-9_-]{40,}\b")
VIDEO_URL_RE = re.compile(r"\b(?:youtube\.com|youtu\.be|vimeo\.com)\b", re.IGNORECASE)

# Allowlisted non-secret long identifiers (SHA-256 hex hashes, repo/doc slugs, CSS classes)
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def test_item_a_honest_548_disclosure_matches_reality() -> None:
    smoke_path = ROOT / "out" / "selflearning" / "smoke.json"
    assert smoke_path.exists(), "Missing live selflearning smoke artifact"
    smoke = json.loads(smoke_path.read_text(encoding="utf-8"))
    assert smoke["status"] == "ok"
    assert len(smoke["calls"]) == 10
    assert all(c["ok"] is True for c in smoke["calls"])
    assert all(h["hit_count"] >= 1 for h in smoke["context_search_hits"])
    assert smoke["observations"]["context_search_returns_promoted"] is True

    honesty = (ROOT / "docs" / "HONESTY.md").read_text(encoding="utf-8")
    setup = (ROOT / "docs" / "MEKO-SETUP.md").read_text(encoding="utf-8")
    assert "resolved 2026-12-26" in honesty
    assert "resolved 2026-12-26" in setup
    assert "context_search_returns_promoted: true" in honesty


def test_item_b_docs_contain_no_api_keys_or_secrets() -> None:
    cfg_path = ROOT / "docs" / "examples" / "mcp-client-config.json"
    assert cfg_path.exists()
    cfg_text = cfg_path.read_text(encoding="utf-8")
    assert "<YOUR_MEKO_API_KEY>" in cfg_text

    hits: list[str] = []
    for path in (ROOT / "docs").rglob("*"):
        if not path.is_file() or path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".svg"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in TOKEN_RE.findall(text):
            if m.startswith("mko_") or (
                len(m) >= 40 and not HEX64_RE.match(m) and "-" not in m and "_" not in m
            ):
                hits.append(f"{path.relative_to(ROOT)}:{m}")
    assert hits == [], f"Potential secrets found in docs/: {hits[:5]}"


def test_item_c_video_kit_srt_thumbnail_and_no_video_urls() -> None:
    for name in ("captions.srt", "captions-60s.srt"):
        p = ROOT / "docs" / "video" / name
        assert p.exists(), f"Missing {name}"
        blocks = [b.strip().splitlines() for b in p.read_text(encoding="utf-8").strip().split("\n\n") if b.strip()]
        assert len(blocks) >= 5, f"Too few cues in {name}"
        for idx, lines in enumerate(blocks, start=1):
            assert lines[0].strip() == str(idx), f"Bad cue index in {name}: {lines[0]}"
            assert SRT_TIME_RE.match(lines[1].strip()), f"Bad SRT timestamp in {name}: {lines[1]}"
            assert len(" ".join(lines[2:]).strip()) > 0, f"Empty cue text in {name} cue {idx}"

    thumb = ROOT / "docs" / "video" / "thumbnail.png"
    assert thumb.exists()
    assert thumb.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

    bad_urls: list[str] = []
    for rel_root in ("README.md", "docs", "static"):
        base = ROOT / rel_root
        files = [base] if base.is_file() else [p for p in base.rglob("*") if p.is_file()]
        for f in files:
            if f.suffix.lower() not in {".md", ".html", ".js", ".css", ".json", ".srt"}:
                continue
            text = f.read_text(encoding="utf-8", errors="ignore")
            for m in VIDEO_URL_RE.findall(text):
                bad_urls.append(f"{f.relative_to(ROOT)}:{m}")
    assert bad_urls == [], f"Forbidden video URLs found: {bad_urls}"


def test_item_f_submission_preflight_passes() -> None:
    errors = submission_preflight.run_preflight()
    assert errors == [], f"Submission preflight failed: {errors}"
