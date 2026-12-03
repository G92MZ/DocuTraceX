"""macOS property lists in an archive (a ZIP, DMG, package payload…): what they make the Mac do.

* A **LaunchAgent / LaunchDaemon** (``Label`` + ``ProgramArguments`` / ``Program``) that starts at login or boot
  (``RunAtLoad``), stays alive (``KeepAlive``) or wakes on a timer / a path: persistence (T1543.001 / .004), with the
  command it runs.
* An app's **Info.plist**: hidden from the Dock and the app switcher (``LSUIElement`` / ``LSBackgroundOnly``), and an
  executable (``Contents/MacOS/<CFBundleExecutable>``) that is a script instead of a Mach-O program — the way
  droppers dress a shell or AppleScript payload as an app.

XML and binary plists both (``plistlib``). The scripts themselves are analysed as children of the archive.
"""
from __future__ import annotations

import plistlib
import re
from pathlib import Path, PurePosixPath
from typing import Any

MAX_PLIST = 4 * 1024 * 1024
_MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
_RISKY = re.compile(r"(?i)(?:^|[\s/])(?:sh|bash|zsh|osascript|python3?|perl|curl|wget|nohup)(?:\s|$)|/tmp/|"
                    r"/Users/Shared/|/private/var/tmp|/\.[^/\s]+|\|\s*(?:ba|z)?sh\b|base64\s+-[dD]")


def _load(path: str | None) -> Any:
    if not path:
        return None
    try:
        p = Path(path)
        if p.stat().st_size > MAX_PLIST:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if not (data.startswith(b"bplist0") or b"<plist" in data[:4096] or b"<!DOCTYPE plist" in data[:4096]):
        return None
    try:
        return plistlib.loads(data)
    except Exception:  # noqa: BLE001  (a broken plist is not ours to report)
        return None


def _command(d: dict) -> str:
    args = d.get("ProgramArguments")
    if isinstance(args, list) and args:
        return " ".join(str(a) for a in args)
    return str(d.get("Program") or "")


def findings(entries: list[tuple[str, str | None]], where: str) -> list[dict[str, Any]]:
    """Findings for an archive's entries (``(name inside it, local file)``)."""
    out: list[dict[str, Any]] = []
    by_name = {n.replace("\\", "/").lstrip("./").lower(): f for n, f in entries}
    for name, f in entries:
        n = name.replace("\\", "/")
        if not n.lower().endswith(".plist"):
            continue
        d = _load(f)
        if not isinstance(d, dict):
            continue
        low = n.lower()
        if "Label" in d and ("ProgramArguments" in d or "Program" in d):
            starts = [k for k in ("RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval", "WatchPaths",
                                  "QueueDirectories") if d.get(k)]
            daemon = "launchdaemons" in low
            where_to = "LaunchDaemons (as root, at boot)" if daemon else \
                "LaunchAgents (at login)" if "launchagents" in low else "a launchd job"
            cmd = _command(d)
            risky = bool(_RISKY.search(cmd))
            if starts or "launch" in low:
                out.append({"tool": "macplist", "rule": "macos_launch_persistence",
                            "severity": "high" if (risky or "launchagents" in low or daemon) and starts else "medium",
                            "detail": f"launchd job '{d.get('Label')}' for {where_to}: runs {cmd[:300]!r}"
                                      + (f" ({', '.join(starts)})" if starts else "")
                                      + (" — a shell / interpreter / hidden or temporary path" if risky else ""),
                            "location": f"{where}:{n}", "evidence": cmd[:2000],
                            "attack": "T1543.004" if daemon else "T1543.001"})
        if PurePosixPath(low).name == "info.plist" and ("CFBundleExecutable" in d or "CFBundleIdentifier" in d):
            app = str(d.get("CFBundleName") or d.get("CFBundleIdentifier") or n)
            if d.get("LSUIElement") in (True, "1", 1) or d.get("LSBackgroundOnly") in (True, "1", 1):
                out.append({"tool": "macplist", "rule": "macos_app_hidden", "severity": "medium",
                            "detail": f"app '{app}' hides from the Dock and the app switcher "
                                      f"({'LSUIElement' if d.get('LSUIElement') else 'LSBackgroundOnly'})",
                            "location": f"{where}:{n}", "evidence": "", "attack": "T1564"})
            exe = str(d.get("CFBundleExecutable") or "")
            if exe:
                contents = str(PurePosixPath(n).parent).lower().lstrip("./")
                path = by_name.get(f"{contents}/macos/{exe.lower()}")
                head = b""
                if path:
                    try:
                        with open(path, "rb") as fh:
                            head = fh.read(256)
                    except OSError:
                        head = b""
                if head and not head.startswith(_MACHO):
                    kind = "AppleScript" if b"osascript" in head or head.startswith(b"FasdUAS") else \
                        "a script" if head.startswith(b"#!") else "not a Mach-O program"
                    out.append({"tool": "macplist", "rule": "macos_app_script_executable", "severity": "high",
                                "detail": f"app '{app}': its executable {exe} is {kind}, not a Mach-O program "
                                          "(a payload dressed as an app)",
                                "location": f"{where}:{n}",
                                "evidence": head.decode("utf-8", "replace").strip()[:200], "attack": "T1036"})
            out.append({"tool": "macplist", "rule": "macos_app_info", "severity": "info",
                        "detail": f"macOS app '{app}'" + (f" ({d['CFBundleIdentifier']})" if d.get("CFBundleIdentifier") else "")
                                  + (f", executable {exe}" if exe else ""),
                        "location": f"{where}:{n}", "evidence": ""})
    return out
