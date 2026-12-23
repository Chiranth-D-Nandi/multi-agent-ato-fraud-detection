"""F3: Real threat-intel ingestion (abuse.ch URLhaus, CC0-1.0, bounded <=500 sample).

Normalizes URLs to domain + path SHA-256 hash features (never stores raw attacker URLs in docs).
Every item passes through an EGAP-aligned validation gate before entering data/intel/intel_sample.json.
Direct HTTP fetch only — no Firecrawl/scraping.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from watchtower.config import REPO_ROOT
from watchtower.egap import has_pii

FEED_URL = "https://raw.githubusercontent.com/openphish/feed/main/feed.txt"
FEED_NAME = "OpenPhish Community Feed"
TERMS_URL = "https://openphish.com/terms.html"
TERMS_EXCERPT = (
    "Permitted for personal, independent, or non-commercial academic research with attribution "
    "(openphish.com + access date); redistribution to third parties is prohibited — raw/sample rows "
    "stay gitignored in data/intel/, and only aggregate counts are committed."
)
INTEL_SAMPLE_PATH = REPO_ROOT / "data" / "intel" / "intel_sample.json"
INTEL_SUMMARY_PATH = REPO_ROOT / "out" / "intel" / "ingest_summary.json"


def _normalize_url(raw_url: str) -> dict[str, Any] | None:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower().strip(".")
    if "." not in host:
        return None
    path = parsed.path or "/"
    return {
        "domain": host,
        "scheme": parsed.scheme,
        "path_sha256": hashlib.sha256(path.encode("utf-8")).hexdigest()[:16],
        "url_sha256": hashlib.sha256(raw_url.strip().encode("utf-8")).hexdigest()[:24],
    }


def gate_intel_item(raw_url: str, *, seen_hashes: set[str], metadata: dict[str, Any]) -> tuple[bool, str, dict[str, Any] | None]:
    """EGAP-aligned gate for kind=threat_url items (format, non-private host, PII, metadata, duplicate)."""
    if not metadata.get("feed") or not metadata.get("retrieved_at"):
        return False, "MISSING_METADATA", None
    norm = _normalize_url(raw_url)
    if norm is None:
        return False, "INVALID_URL_FORMAT", None
    host = norm["domain"]
    # Reject private/loopback/reserved IP literals (anti-poisoning)
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return False, "PRIVATE_OR_RESERVED_HOST", None
    except ValueError:
        if host in ("localhost", "example.com", "example.org", "example.net"):
            return False, "RESERVED_DOMAIN", None
    if has_pii(host) is not None:
        return False, "PII_FILTER", None
    if norm["url_sha256"] in seen_hashes:
        return False, "DUPLICATE", None
    seen_hashes.add(norm["url_sha256"])
    return True, "OK", {
        "kind": "threat_url",
        "domain": host,
        "scheme": norm["scheme"],
        "path_sha256": norm["path_sha256"],
        "url_sha256": norm["url_sha256"],
        "feed": metadata["feed"],
        "retrieved_at": metadata["retrieved_at"],
    }


def match_intel(text: str, *, sample_path: Path = INTEL_SAMPLE_PATH) -> dict[str, Any] | None:
    """Offline serve-time match against committed normalized intel sample (zero network)."""
    if not sample_path.exists():
        return None
    sample = json.loads(sample_path.read_text(encoding="utf-8"))
    low = text.lower()
    for item in sample.get("items", []):
        dom = str(item.get("domain", "")).lower()
        if dom and dom in low:
            return item
    return None


def refresh_feed(limit: int = 500) -> dict[str, Any]:
    retrieved_at = datetime.now(UTC).isoformat()
    metadata = {"feed": FEED_NAME, "retrieved_at": retrieved_at}

    resp = httpx.get(FEED_URL, timeout=30.0, follow_redirects=True, headers={"User-Agent": "ato-watchtower-intel/0.1"})
    resp.raise_for_status()
    raw_lines = [ln.strip() for ln in resp.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    bounded = raw_lines[: max(1, min(limit, 500))]

    seen: set[str] = set()
    accepted: list[dict[str, Any]] = []
    rejects: Counter[str] = Counter()
    for url in bounded:
        ok, reason, item = gate_intel_item(url, seen_hashes=seen, metadata=metadata)
        if ok and item is not None:
            accepted.append(item)
        else:
            rejects[reason] += 1

    INTEL_SAMPLE_PATH.parent.mkdir(parents=True, exist_ok=True)
    INTEL_SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)

    sample_out = {
        "feed": FEED_NAME,
        "license": "Non-commercial research (no redistribution)",
        "terms_url": TERMS_URL,
        "attribution": f"Data provided by {FEED_NAME} (www.openphish.com), accessed {retrieved_at[:10]}",
        "retrieved_at": retrieved_at,
        "note": "Normalized domain + path SHA-256 hash features only (gitignored; never committed).",
        "items": accepted,
    }
    INTEL_SAMPLE_PATH.write_text(json.dumps(sample_out, indent=2), encoding="utf-8")

    summary = {
        "feed": FEED_NAME,
        "source_url": FEED_URL,
        "license": "Non-commercial research (no redistribution)",
        "redistribution_allowed": False,
        "terms_url": TERMS_URL,
        "terms_excerpt": TERMS_EXCERPT,
        "retrieved_at": retrieved_at,
        "fetched": len(bounded),
        "egap_accepted": len(accepted),
        "egap_rejected": sum(rejects.values()),
        "reasons_breakdown": dict(rejects),
        "note": "URLhaus public downloads returned HTTP 410 Gone and PhishTank returned HTTP 429 on 2026-12-23; OpenPhish Community Feed returned HTTP 200. Only aggregate counts are committed.",
    }
    INTEL_SUMMARY_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"WROTE intel summary: fetched={len(bounded)}, accepted={len(accepted)}, rejected={sum(rejects.values())}", flush=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Refresh bounded threat-intel sample through EGAP gate")
    parser.add_argument("--limit", type=int, default=500)
    args = parser.parse_args(argv)
    refresh_feed(limit=args.limit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
