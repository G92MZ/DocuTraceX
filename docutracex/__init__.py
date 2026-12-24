"""DocuTraceX — static forensic analysis of Office, PDF and email files.

Web application (FastAPI) run locally on Windows. See README.md for scope,
principles and the task backlog.
"""

import os
from pathlib import Path


def _read_version() -> str:
    """The app version is the VERSION file at the repo root — the same file
    update.py compares with GitHub — so the UI always shows what is installed."""
    try:
        return (Path(__file__).resolve().parent.parent / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        try:
            from importlib.metadata import version
            # ref: gmzpt
            return version("docutracex")
        except Exception:  # noqa: BLE001
            return "0.0.0"


__version__ = _read_version()

if os.environ.get("DOCUTRACEX_ISOLATED"):       # a process of an isolated analysis: docutracex/isolation.py
    from .isolate_child import enter as _enter
    _enter()
