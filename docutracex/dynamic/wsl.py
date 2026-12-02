"""Which WSL distros this machine has.

``wsl.exe -l -v`` prints a table (UTF-16LE unless ``WSL_UTF8=1``) whose headers and states are localised::

      NAME            STATE           VERSION
    * Ubuntu-24.04    Running         2
      dtx-sandbox     Stopped         2

Distro names have no spaces; the state may ("En ejecución"), so the name is the first token, the version the
last and the state what is between. Only WSL 2 distros can be selected: WSL 1 shares the Windows kernel and
filesystem with the host, so a sample run there is not isolated.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable

Runner = Callable[[list[str]], tuple[int, bytes]]

TIMEOUT = 120          # the first start of a distro (checks on a fresh copy) can take a while


def _run(args: list[str]) -> tuple[int, bytes]:
    env = dict(os.environ, WSL_UTF8="1")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    # stdin closed: wsl.exe must never wait on the app's console
    p = subprocess.run(args, capture_output=True, timeout=TIMEOUT, env=env, creationflags=flags, check=False,
                       stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout + p.stderr


def executable() -> str | None:
    """Path of wsl.exe, or None when WSL is not installed (or this is not Windows)."""
    return shutil.which("wsl.exe") or shutil.which("wsl")


def decode(raw: bytes) -> str:
    """wsl.exe writes UTF-16LE (sometimes with a BOM) unless WSL_UTF8=1 took effect."""
    if raw.startswith(b"\xff\xfe") or (len(raw) > 1 and raw.count(b"\x00") > len(raw) // 4):
        text = raw.decode("utf-16-le", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    return text.replace("﻿", "").replace("\x00", "").replace("\r", "")


def parse(text: str) -> list[dict]:
    out = []
    for line in text.split("\n")[1:]:
        if not line.strip():
            continue
        default = line.lstrip().startswith("*")
        tokens = line.replace("*", " ", 1).split() if default else line.split()
        if len(tokens) < 3 or not tokens[-1].isdigit():
            continue
        version = int(tokens[-1])
        out.append({"name": tokens[0], "state": " ".join(tokens[1:-1]), "version": version, "default": default,
                    "selectable": version == 2,
                    "reason": "" if version == 2 else "WSL 1 shares the Windows kernel: convert it with "
                                                      f"wsl --set-version {tokens[0]} 2"})
    return out


def distros(run: Runner | None = None, exe: str | None = None) -> dict:
    """{available, distros, error}: what the Dynamic tab lists. Never changes anything."""
    exe = exe or executable()
    if not exe:
        return {"available": False, "distros": [], "error": "WSL is not installed on this machine (wsl.exe not found)."}
    try:
        code, raw = (run or _run)([exe, "--list", "--verbose"])
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"available": False, "distros": [], "error": f"wsl.exe did not answer: {e}"}
    text = decode(raw)
    rows = parse(text)
    if code != 0 and not rows:
        msg = " ".join(text.split())[:300]
        return {"available": True, "distros": [], "error": msg or f"wsl.exe exited with {code}"}
    return {"available": True, "distros": rows, "error": ""}
