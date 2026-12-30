"""The teacher-facing entry point. Errors must never be converted to []."""

import sys
from pathlib import Path

# The package lives under src/ (submission contract). Make ``detect`` importable
# even when the project has not been pip-installed into the active interpreter.
_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from audit_agent.api import detect  # noqa: E402

__all__ = ["detect"]
