#!/usr/bin/env python3
"""xtrax - entry point.

Usage: python xtrax.py <command> [options]
       xtrax.cmd <command> [options]
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from xtraxlib.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
