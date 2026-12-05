"""Thin delegation entrypoint preserving parse_and_route.py compatibility."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT_FOR_IMPORT = str(Path(__file__).resolve().parent.parent.parent)
if _ROOT_FOR_IMPORT not in sys.path:
    sys.path.insert(0, _ROOT_FOR_IMPORT)

from scripts.ci.parse_submission import main

if __name__ == "__main__":
    raise SystemExit(main())
