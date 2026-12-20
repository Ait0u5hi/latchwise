"""Put the module files on sys.path as plain files, the way an app that copies them in imports them."""

from __future__ import annotations

import sys
from pathlib import Path

PYTHON = Path(__file__).resolve().parents[1]
MODULE = PYTHON / "latchwise"
ROOT = PYTHON.parent
for folder in (MODULE, MODULE / "testing", PYTHON / "examples", ROOT / "conformance"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
