"""The servers of a Formbook / XLoader, out of its loaders: run in ``formbook_worker.py``, asked for here."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from .decrypt import allowed

SECONDS = 180                                  # it takes about one minute; twice that on a slow computer
MAX_SIZE = 2 * 1024 * 1024
_done: dict[str, dict[str, Any]] = {}          # the same program is often in a case more than once


def servers(data: bytes, seconds: int = SECONDS) -> dict[str, Any]:
    """{server, decoys, stage, functions [opened, total], why (nothing was run)}."""
    why = allowed() if len(data) <= MAX_SIZE else "it is too large"
    if why:
        return {"server": "", "decoys": [], "stage": "", "functions": [0, 0], "why": why}
    key = hashlib.sha256(data).hexdigest()
    if key not in _done:
        got: dict[str, Any] = {}
        job = json.dumps({"data": base64.b64encode(data).decode(), "seconds": seconds})
        try:
            p = subprocess.run([sys.executable, "-I", str(Path(__file__).with_name("formbook_worker.py"))], input=job,
                               capture_output=True, text=True, timeout=seconds + 60, check=False)
            got = json.loads(p.stdout or "{}")
        except (subprocess.TimeoutExpired, ValueError, OSError):
            pass
        counts = got.get("functions")
        _done[key] = {"server": str(got.get("server") or "")[:200], "stage": str(got.get("stage") or "no answer")[:200], "why": "",
                      "decoys": [str(x)[:200] for x in (got.get("decoys") or [])[:200]],
                      "functions": [int(x) for x in counts[:2]] if isinstance(counts, list) and len(counts) >= 2 else [0, 0]}
        while len(_done) > 50:
            _done.pop(next(iter(_done)))
    return _done[key]
