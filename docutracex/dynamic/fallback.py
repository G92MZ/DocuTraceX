"""When a run gets nowhere inside a script interpreter, the script is resolved statically instead.

Malware often ships a legitimate interpreter (LuaJIT, Python, AutoIt3, Node, PHP…) and a script. In the emulator
the interpreter runs instruction by instruction, so a decoder written in the script can need far more than the
run's time. If the run timed out or stopped on a loop and the files run together hold such an interpreter and its
script, the script goes through DocuTraceX's static evaluator (no execution): what it decodes becomes dumps of the
run (YARA, C2, then Nested like any dump) and the trace says so. Generic: any language the static analysis
resolves, nothing per family.
"""

from __future__ import annotations

import base64
import re
import tempfile
from pathlib import Path
from typing import Any

from .. import aside

# (interpreter file or module name, its label, the script extensions it runs, the extension to analyse as)
INTERPRETERS: list[tuple[re.Pattern[str], str, tuple[str, ...], str]] = [
    (re.compile(r"(?i)^(?:lua5\d*|luajit[\w.-]*|lua|wlua\d*)\.(?:dll|exe)$"), "Lua", (".lua", ".luac"), ".lua"),
    (re.compile(r"(?i)^(?:python3?\d*|pythonw)\.(?:dll|exe)$"), "Python", (".py", ".pyw"), ".py"),
    (re.compile(r"(?i)^autoit3(?:_x64)?\.exe$"), "AutoIt", (".au3", ".a3x"), ".au3"),
    (re.compile(r"(?i)^autohotkey[\w-]*\.exe$"), "AutoHotkey", (".ahk",), ".ahk"),
    (re.compile(r"(?i)^node\.exe$"), "JavaScript (Node)", (".js", ".mjs", ".cjs"), ".js"),
    (re.compile(r"(?i)^(?:php[\w-]*\.exe|php\d+(?:ts)?\.dll)$"), "PHP", (".php", ".phtml"), ".php"),
    (re.compile(r"(?i)^(?:perl\d*\.(?:exe|dll))$"), "Perl", (".pl", ".pm"), ".pl"),
    (re.compile(r"(?i)^(?:rubyw?\.exe|[\w-]*ruby\d+\.dll)$"), "Ruby", (".rb",), ".rb"),
    (re.compile(r"(?i)^(?:tclsh\d*\.exe|wish\d*\.exe|tcl\d+t?\.dll)$"), "Tcl", (".tcl",), ".tcl"),
]
STATES = ("timeout", "stopped")
MAX_SCRIPT = 8 * 1024 * 1024


def _names(t: dict, files: list[tuple[str, bytes]]) -> list[str]:
    out = [Path(n.replace("\\", "/")).name for n, _ in files]
    out += [str(m.get("path") or m.get("name") or "").replace("\\", "/").rsplit("/", 1)[-1] for m in t.get("modules") or []]
    for c in t.get("calls") or []:
        if "LoadLibrary" in str(c.get("api")) and c.get("args"):
            out.append(str(c["args"][0]).replace("\\", "/").rsplit("/", 1)[-1])
    return [n for n in out if n]


def interpreter(t: dict, files: list[tuple[str, bytes]]) -> tuple[str, tuple[str, ...], str] | None:
    for n in _names(t, files):
        for rx, label, exts, ext in INTERPRETERS:
            if rx.match(n):
                return label, exts, ext
    return None


def _binary(data: bytes) -> bool:
    return data[:2] == b"MZ" or data[:4] == b"\x7fELF" or b"\0" in data[:4096] and not data.startswith(b"\x1bLua")


def script(files: list[tuple[str, bytes]], exts: tuple[str, ...], arguments: str) -> tuple[str, bytes] | None:
    """The script among the files: the one the command line names, else one with the interpreter's extension,
    else the biggest file that is not a program."""
    cands = [(Path(n.replace("\\", "/")).name, d) for n, d in files if d and len(d) <= MAX_SCRIPT]
    low = (arguments or "").lower()
    named = [c for c in cands if c[0].lower() in low and not _binary(c[1])]
    if named:
        return named[0]
    by_ext = [c for c in cands if c[0].lower().endswith(exts)]
    if by_ext:
        return by_ext[0]
    text = [c for c in cands if not _binary(c[1]) and not any(rx.match(c[0]) for rx, *_ in INTERPRETERS)]
    return max(text, key=lambda c: len(c[1])) if text else None


@aside.apart(timeout=600)
def _analyse(name: str, data: bytes, ext: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="dtx-fallback-") as d:
        p = Path(d) / (Path(name).stem[:60] + ext)
        p.write_bytes(data)
        if ext == ".js":
            from ..parsers import javascript
            (Path(d) / "x").mkdir()
            return javascript.analyze(p, Path(d) / "x", {}, run_sandbox=False)
        from ..parsers import genscript
        return genscript.analyze(p)


def run(t: dict, result: dict, files: list[tuple[str, bytes]] | None, state: str, dump) -> None:
    """Resolve the interpreter's script statically when the run got nowhere; ``dump(t, data, name, source)``."""
    if not files or not (state in STATES or result.get("stuck")):
        return
    found = interpreter(t, files)
    if not found:
        return
    label, exts, ext = found
    sc = script(files, exts, str(result.get("arguments") or t.get("arguments") or ""))
    if not sc:
        return
    name, data = sc
    try:
        r = _analyse(name, data, ext)
    except Exception as e:  # noqa: BLE001 - a fallback never breaks the trace
        t["static_fallback"] = {"interpreter": label, "script": name, "error": repr(e)[:300]}
        return
    stages, downloads = 0, []
    for s in r.get("scripts") or []:
        for i, st in enumerate(s.get("decoded_stages") or [], 1):
            raw = base64.b64decode(st.get("data_b64") or "") if st.get("data_b64") else b""
            if raw:
                stages += 1
                dump(t, raw, f"static_{Path(name).stem}_{i}{st.get('ext') or '.bin'}",
                     f"static analysis of {name} ({label} script): {st.get('sink') or 'decoded stage'}")
        downloads += [d.get("url") for d in ((s.get("resolution") or {}).get("downloads") or []) if d.get("url")]
    rules = sorted({f.get("rule") for f in r.get("findings") or [] if f.get("rule")})
    t["static_fallback"] = {"interpreter": label, "script": name, "stages": stages, "downloads": downloads[:20],
                            "findings": rules}
    why = "stopped on a loop" if result.get("stuck") else "ran out of time"
    t["highlights"].append({"cat": "emulator", "i": None,
                            "text": f"the run {why} inside the {label} interpreter: its script {name} was resolved "
                                    f"statically instead (no execution) — {stages} decoded stage(s) as dumps, "
                                    f"{len(downloads)} download(s), {len(rules)} finding(s)"
                                    + ("; to see what it does, run the script itself in Dynamic (extended mode: "
                                       "winmock)" if label in ("Lua", "Python") else "")})
