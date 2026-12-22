"""Deterministic ID factories matching Section 2.2 fixed formats."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

EVENT_ID_RE = re.compile(r"\bevt_\d+_\d{5}\b")


def event_id(seed: int, seq: int) -> str:
    return f"evt_{seed}_{seq:05d}"


def account_id(n: int) -> str:
    return f"acct_{n:04d}"


def device_id(n: int) -> str:
    return f"dev_{n:04d}"


def signal_id(seed: int, n: int) -> str:
    return f"sig_{seed}_{n:05d}"


def pattern_id(seed: int, n: int) -> str:
    return f"pat_{seed}_{n:03d}"


def decision_id(arm: str, seed: int, seq: int) -> str:
    return f"dec_{arm}_{seed}_{seq:05d}"


def trace_id(arm: str, seed: int, seq: int) -> str:
    return f"trc_{arm}_{seed}_{seq:05d}"


def artifact_id(dec_id: str) -> str:
    return f"card_{dec_id}"


def tombstone_id(n: int) -> str:
    return f"tmb_{n:06d}"


def revocation_id(n: int) -> str:
    return f"rev_{n:05d}"


def approval_id(n: int) -> str:
    return f"apr_{n:05d}"


def feedback_id(seed: int, n: int) -> str:
    return f"fb_{seed}_{n:05d}"


def candidate_id(seed: int, n: int) -> str:
    return f"lc_{seed}_{n:05d}"


def memory_id_from_seed(seed_text: str) -> str:
    digest = hashlib.sha256(seed_text.encode("utf-8")).hexdigest()[:8]
    return f"mem_{digest}"


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_text_hash(text: str) -> str:
    collapsed = " ".join(text.lower().split())
    return sha256_text(collapsed)
