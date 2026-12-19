"""Cloud-only helper: create the `signals` and `patterns` datapacks via MekoAdapter."""

from __future__ import annotations

import os
import sys

from watchtower.adapters import get_adapter
from watchtower.config import load_settings


def main() -> int:
    settings = load_settings()
    if settings.meko_mode != "cloud":
        print("MEKO_MODE must be 'cloud' to bootstrap remote datapacks.", file=sys.stderr)
        return 1
    if not os.getenv("MEKO_API_KEY"):
        print("MEKO_API_KEY is required.", file=sys.stderr)
        return 1
    adapter = get_adapter(settings)
    signals_id = adapter.datapack_create("signals", mode="standard")
    patterns_id = adapter.datapack_create("patterns", mode="standard")
    print(f"MEKO_DATAPACK_SIGNALS_ID={signals_id}")
    print(f"MEKO_DATAPACK_PATTERNS_ID={patterns_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
