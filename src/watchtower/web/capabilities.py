"""Prompt 15 Phase 4: Macaroon-Chained Capability Tokens (Stdlib-Only).

Implements HMAC-SHA256 chained capability tokens inspired by Macaroons / Biscuit / IETF AAT:
- Root token minted with AGENT_TOKEN_SECRET env (never returned or logged).
- Offline attenuation appends caveats only: sig_{i+1} = HMAC(sig_i, canonical(caveat)).
- Widening is structurally impossible because the verifier intersects ALL caveats in the chain.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

_EPHEMERAL_FALLBACK_SECRET = secrets.token_bytes(32)


def _secret_bytes() -> bytes:
    env = os.getenv("AGENT_TOKEN_SECRET", "").strip()
    return env.encode("utf-8") if env else _EPHEMERAL_FALLBACK_SECRET


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _encode(payload: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(_canonical(payload)).decode("ascii").rstrip("=")


def _decode(token: str) -> dict[str, Any]:
    pad = "=" * (-len(token) % 4)
    raw = base64.urlsafe_b64decode((token + pad).encode("ascii"))
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or "caveats" not in data or "sig" not in data:
        raise ValueError("Malformed capability token structure.")
    return data


def mint_token(
    *,
    role: str,
    datapack: str,
    access: str = "read",
    account: str | None = None,
    ttl_s: int = 3600,
    now: float | None = None,
) -> str:
    """Mint a root capability token bound by HMAC-SHA256 to AGENT_TOKEN_SECRET."""
    ts = time.time() if now is None else float(now)
    root_caveat: dict[str, Any] = {
        "role": str(role),
        "datapack": str(datapack),
        "access": str(access),
        "exp": int(ts + max(1, ttl_s)),
    }
    if account:
        root_caveat["account"] = str(account)
    sig = _hmac_hex(_secret_bytes(), _canonical(root_caveat))
    return _encode({"caveats": [root_caveat], "sig": sig})


def attenuate_token(token: str, added_caveats: dict[str, Any]) -> str:
    """Offline attenuation: append caveat and HMAC-chain signature (cannot widen)."""
    parsed = _decode(token)
    prev_sig = bytes.fromhex(str(parsed["sig"]))
    caveat = dict(added_caveats)
    new_sig = _hmac_hex(prev_sig, _canonical(caveat))
    return _encode({"caveats": [*parsed["caveats"], caveat], "sig": new_sig})


def summarize_chain(token: str) -> dict[str, Any]:
    """Return safe public audit trail (caveats + truncated signature prefix only)."""
    try:
        parsed = _decode(token)
        sig = str(parsed["sig"])
        return {
            "caveat_count": len(parsed["caveats"]),
            "caveats": parsed["caveats"],
            "sig_prefix": sig[:12],
        }
    except Exception:
        return {"caveat_count": 0, "caveats": [], "sig_prefix": "invalid"}


def verify_token(
    token: str,
    *,
    role: str,
    datapack: str,
    access: str,
    account: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify full HMAC chain and intersect every caveat monotonically."""
    ts = time.time() if now is None else float(now)
    try:
        parsed = _decode(token)
        caveats = parsed["caveats"]
        claimed_sig = str(parsed["sig"])
        if not isinstance(caveats, list) or not caveats:
            raise ValueError("Empty caveat list.")
    except Exception as exc:
        return {
            "allowed": False,
            "failed_caveats": [f"malformed_token:{type(exc).__name__}"],
            "capability_chain": {"caveat_count": 0, "caveats": [], "sig_prefix": "invalid"},
        }

    # Recompute chained HMAC from root secret
    cur_sig = _secret_bytes()
    for cav in caveats:
        if not isinstance(cav, dict):
            return {
                "allowed": False,
                "failed_caveats": ["invalid_caveat_entry"],
                "capability_chain": {"caveat_count": len(caveats), "caveats": caveats, "sig_prefix": claimed_sig[:12]},
            }
        cur_sig_hex = _hmac_hex(cur_sig, _canonical(cav))
        cur_sig = bytes.fromhex(cur_sig_hex)

    failed: list[str] = []
    if not hmac.compare_digest(cur_sig.hex(), claimed_sig):
        failed.append("signature_mismatch")

    # Intersect ALL caveats along the chain (widening is impossible)
    for idx, cav in enumerate(caveats):
        if "role" in cav and str(cav["role"]) != str(role):
            failed.append(f"caveat[{idx}].role={cav['role']}!=req:{role}")
        if "datapack" in cav and str(cav["datapack"]) != str(datapack):
            failed.append(f"caveat[{idx}].datapack={cav['datapack']}!=req:{datapack}")
        if "access" in cav:
            allowed_ops = {"read"} if str(cav["access"]) == "read" else {"read", "write"}
            if str(access) not in allowed_ops:
                failed.append(f"caveat[{idx}].access={cav['access']}<req:{access}")
        if "account" in cav and account is not None and str(cav["account"]) != str(account):
            failed.append(f"caveat[{idx}].account={cav['account']}!=req:{account}")
        if "exp" in cav and ts > float(cav["exp"]):
            failed.append(f"caveat[{idx}].expired")

    return {
        "allowed": len(failed) == 0,
        "failed_caveats": failed,
        "capability_chain": {
            "caveat_count": len(caveats),
            "caveats": caveats,
            "sig_prefix": claimed_sig[:12],
        },
    }


def enforcement_enabled() -> bool:
    return os.getenv("CAPABILITY_TOKENS", "off").strip().lower() in ("on", "1", "true")


__all__ = [
    "attenuate_token",
    "enforcement_enabled",
    "mint_token",
    "summarize_chain",
    "verify_token",
]
