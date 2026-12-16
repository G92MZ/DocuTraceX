"""Is there a Python the sandbox image does not have yet?

Bytecode (.pyc, PyInstaller, py2exe, cx_Freeze) only runs on the Python version that compiled it, and
prepare_dtx.sh installs one CPython per version (python-build-standalone, pinned: ``hardening.PY_PINNED``). Next to
the check for a newer DocuTraceX (same switch, same rhythm), the latest python-build-standalone release on GitHub is
read: a final 3.x it ships that the newest image lacks is shown in the Sandbox tab — a version DocuTraceX does not pin
yet ("update DocuTraceX, then prepare_dtx.sh") or one it pins and the image predates ("prepare_dtx.sh again").
Offline, rate-limited or turned off simply means "unknown"; nothing is downloaded or installed from here.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any

from . import hardening

API = "https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest"
CHECK_EVERY_S = 24 * 3600
_ASSET = re.compile(r"^cpython-(\d+)\.(\d+)\.(\d+)\+(\d+)-x86_64-unknown-linux-gnu-install_only")
_LOCK = threading.Lock()
_STATE: dict[str, Any] = {"latest": {}, "release": "", "checked": 0.0, "error": "", "running": False}


def _vt(v: str) -> tuple[int, ...]:
    return tuple(int(x) if x.isdigit() else 0 for x in v.split("."))


def parse(release: dict) -> tuple[str, dict[str, str]]:
    """(release tag, {"3.14": "3.14.6", …}): the final CPython 3.x versions a release ships (no alpha / beta / rc:
    their names have no plain X.Y.Z before the '+')."""
    out: dict[str, str] = {}
    for a in release.get("assets") or []:
        m = _ASSET.match(str(a.get("name") or ""))
        if not m or m.group(1) != "3":
            continue
        minor, full = f"{m.group(1)}.{m.group(2)}", f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
        if minor not in out or _vt(full) > _vt(out[minor]):
            out[minor] = full
    return str(release.get("tag_name") or ""), out


def _fetch() -> dict:
    req = urllib.request.Request(API, headers={"User-Agent": "DocuTraceX-python-check",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:          # noqa: S310 - fixed https URL
        return json.loads(r.read(4 << 20).decode("utf-8"))


def _refresh(fetch: Callable[[], dict]) -> None:
    try:
        tag, latest = parse(fetch())
        if not latest:
            raise ValueError("no CPython 3.x build in the latest python-build-standalone release")
        with _LOCK:
            _STATE.update(latest=latest, release=tag, error="")
    except Exception as exc:  # noqa: BLE001  (offline, rate limit, proxy: unknown)
        with _LOCK:
            _STATE["error"] = str(exc)[:200]
    finally:
        with _LOCK:
            _STATE["checked"] = time.time()
            _STATE["running"] = False


def missing(latest: dict[str, str], image: dict | None) -> list[dict[str, str]]:
    """What the image lacks: [{minor, version, why}] — "new" (DocuTraceX does not pin it yet) or "image" (pinned,
    the image was made before it)."""
    from . import runs
    have = runs.image_pythons(image)
    out = []
    for minor in sorted(set(latest) | set(hardening.PY_PINNED), key=_vt):
        if (_vt(minor) < (3, 8) and minor not in hardening.PY_PINNED) or minor in have:
            continue
        if minor in hardening.PY_PINNED:
            out.append({"minor": minor, "version": hardening.PY_PINNED[minor], "why": "image"})
        else:
            out.append({"minor": minor, "version": latest[minor], "why": "new"})
    return out


def status(image: dict | None, force: bool = False, fetch: Callable[[], dict] | None = None,
           wait: bool = False) -> dict[str, Any]:
    """{enabled, checking, release, latest, missing, error, notes}; starts a background check when stale and
    the update check is on (Settings), or at once with ``force``."""
    from .. import versioninfo
    enabled = versioninfo.check_enabled()
    t = None
    with _LOCK:
        stale = force or time.time() - _STATE["checked"] > CHECK_EVERY_S
        if (force or enabled and stale) and not _STATE["running"]:
            _STATE["running"] = True
            t = threading.Thread(target=_refresh, args=(fetch or _fetch,), name="python-check", daemon=True)
            t.start()
    if t is not None and wait:
        t.join()
    with _LOCK:
        latest, tag, err, running = dict(_STATE["latest"]), _STATE["release"], _STATE["error"], _STATE["running"]
    miss = missing(latest, image) if image else []
    notes = []
    new = [m for m in miss if m["why"] == "new"]
    old = [m for m in miss if m["why"] == "image"]
    if new:
        notes.append(f"Python {', '.join(m['version'] for m in new)} is out (python-build-standalone {tag}) and "
                     "the sandbox image does not have it: bytecode of that version will not run. Update DocuTraceX "
                     "when a version adds it, run prepare_dtx.sh again and create a new image.")
    if old:
        notes.append(f"The newest image has no Python {', '.join(m['minor'] for m in old)}: run prepare_dtx.sh "
                     "again (it installs CPython 3.8–3.14) and create a new image, so bytecode of those versions runs.")
    return {"enabled": enabled, "checking": running, "release": tag, "latest": latest, "missing": miss,
            "error": err, "notes": notes}


def reset() -> None:
    """Tests: forget the last check."""
    with _LOCK:
        _STATE.update(latest={}, release="", checked=0.0, error="", running=False)
