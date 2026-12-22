"""Makes the xtrax package importable when pytest runs from the repo root."""

from __future__ import annotations

import sys
from pathlib import Path

XTRAX = Path(__file__).resolve().parent.parent
if str(XTRAX) not in sys.path:
    sys.path.insert(0, str(XTRAX))
