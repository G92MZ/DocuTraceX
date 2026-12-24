"""An MSI in Dynamic: its custom actions, read on the host, run with the runners Dynamic already has.

msiexec is not in the sandbox (it is a Windows program), so the package is read here, like the static analysis does
(``parsers.msidb`` for the tables, olefile for the ``Binary.*`` and file streams, 7-Zip for files inside a CAB). Its
custom actions are what an installer runs on purpose:

- scripts (types 5 / 6 from the Binary table, 21 / 22 installed with the product, 37 / 38 inline, 53 / 54 from a
  property) → the own VBScript / JScript evaluators (kind ``msica``), with msiexec's ``Session`` standing in
  (``Session.Property`` answers from the Property table, what type-51 actions set and ``CustomActionData``) and the
  entry function called as msiexec calls it;
- programs (2 / 18 an EXE, 1 / 17 a DLL and its entry point, 50 an EXE named by a property) → speakeasy, with the
  package's other files next to them;
- command lines (34) → recorded as the process msiexec starts, then on the batch evaluator.

One custom action runs per run, like the file a victim opens in a container: the riskiest (the scripts and commands
that look like what malware does first, then programs; the installer builders' own DLLs last), or the one named in
the run's arguments. What msiexec itself does (copy the files, write the Registry table, services, shortcuts, nested
installations) does not happen: that stays in the static analysis and in Not covered.
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path
from typing import Any

from .. import aside

MAX_FILES = 64
MAX_BYTES = 128 << 20
SCRIPTS = {5: "js", 6: "vbs", 21: "js", 22: "vbs", 37: "js", 38: "vbs", 53: "js", 54: "vbs"}
PROGRAMS = {1: "dll", 2: "exe", 17: "dll", 18: "exe", 50: "exe"}
NOT_RUN = {7: "a nested installation (msiexec)", 23: "a nested installation (msiexec)",
           39: "a nested installation (msiexec)", 19: "an error message that ends the installation",
           35: "sets a directory", 51: "sets a property"}
_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def is_msi(data: bytes, name: str) -> bool:
    return Path(name or "").suffix.lower() == ".msi" and data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _streams(path: Path) -> dict[str, bytes]:
    """Every data stream of the package by its decoded name (Binary.X, a file key, a CAB…), within the bounds."""
    import olefile
    from ..parsers.msi import decode_streamname
    out: dict[str, bytes] = {}
    total = 0
    with olefile.OleFileIO(str(path)) as ole:
        for entry in ole.listdir(streams=True, storages=False):
            name, is_table = decode_streamname(entry[-1])
            if is_table or name.startswith(("\x05", "_")) or len(out) >= 4 * MAX_FILES:
                continue
            size = ole.get_size(entry)
            if total + size > MAX_BYTES:
                continue
            out[name] = ole.openstream(entry).read()
            total += size
    return out


def _cab_files(path: Path) -> dict[str, bytes]:
    """Files inside the package's CAB(s), by 7-Zip (as the static analysis extracts them); {} without 7-Zip."""
    from .. import unlock
    out: dict[str, bytes] = {}
    with tempfile.TemporaryDirectory(prefix="dtx-msi-") as d:
        try:
            rec = unlock.extract_msi(path, Path(d) / "x", name=path.name)
        except Exception:  # noqa: BLE001
            return {}
        for e in rec.get("entries") or []:
            if e.get("file") and Path(e["file"]).is_file():
                out[Path(str(e["name"])).name] = Path(e["file"]).read_bytes()
    return out


@aside.apart(timeout=900, mem_mb=4096)
def plan(data: bytes, name: str) -> dict[str, Any]:
    """{"actions": [{action, type, base, what, kind, runs, severity, sequence, entry, file, code?}], "props",
    "files": {name: bytes}, "error"}: what an install would run, nothing run."""
    from ..parsers import msidb
    from ..parsers.msi import _CA_BASE, _LOLBIN, _STD_CA_DLL, _SUSP, _resolve
    with tempfile.TemporaryDirectory(prefix="dtx-msi-") as d:
        p = Path(d) / (Path(name).name or "package.msi")
        p.write_bytes(data)
        t = msidb.read_tables(p, ("CustomAction", "Property", "File", "Binary", "InstallExecuteSequence",
                                  "InstallUISequence"))
        if not t:
            return {"actions": [], "props": {}, "files": {}, "error": "not a Windows Installer database it can read"}
        streams = _streams(p)
        files_by_key = {str(r.get("File") or ""): str(r.get("FileName") or "").split("|")[-1] for r in t.get("File") or []}
        wanted = [k for k in files_by_key if k not in streams]
        cab = _cab_files(p) if wanted else {}
    props = {str(r.get("Property") or ""): str(r.get("Value") or "") for r in t.get("Property") or []}
    for r in t.get("CustomAction") or []:            # type 51 / 35: what an action sets, before the others run
        if (int(r.get("Type") or 0) & 0x3F) in (51, 35) and r.get("Source"):
            props.setdefault(str(r["Source"]), _resolve(str(r.get("Target") or ""), props, files_by_key))
    seq = {}
    for tab in ("InstallUISequence", "InstallExecuteSequence"):
        for r in t.get(tab) or []:
            try:
                seq[str(r.get("Action") or "")] = int(r.get("Sequence") or 0)
            except (TypeError, ValueError):
                pass

    def binary(src: str) -> bytes:
        return streams.get(f"Binary.{src}") or streams.get(src) or b""

    def installed(key: str) -> tuple[str, bytes]:
        fname = files_by_key.get(key, key)
        return fname, streams.get(key) or cab.get(key) or cab.get(fname) or b""

    actions = []
    for i, r in enumerate(t.get("CustomAction") or []):
        typ = int(r.get("Type") or 0)
        base = typ & 0x3F
        act, src, tgt = str(r.get("Action") or ""), str(r.get("Source") or ""), str(r.get("Target") or "")
        a: dict[str, Any] = {"action": act, "type": typ, "base": base, "what": _CA_BASE.get(base, f"type {typ}"),
                             "sequence": seq.get(act, 100000 + i), "kind": "", "runs": "", "entry": "", "file": ""}
        if base in SCRIPTS:
            if base in (5, 6):
                code, a["file"] = binary(src), f"Binary.{src}"
            elif base in (21, 22):
                a["file"], code = installed(src)
            elif base in (37, 38):
                code = tgt.encode("utf-8", "replace")
            else:
                code = props.get(src, "").encode("utf-8", "replace")
            text = code.decode("utf-16-le" if code[1:2] == b"\0" else "utf-8", "replace").lstrip("﻿")
            a.update(kind="msica", code=text, lang=SCRIPTS[base], entry=tgt if base in (5, 6, 21, 22) else "",
                     runs=f"{a['file'] or 'inline'}" + (f" :: {tgt}" if base in (5, 6, 21, 22) and tgt else ""))
            a["severity"] = "high" if text.strip() else "info"
        elif base in PROGRAMS:
            if base in (1, 2):
                a["file"], blob = f"Binary.{src}", binary(src)
            elif base in (17, 18):
                a["file"], blob = installed(src)
            else:                                  # 50: the EXE is a property's value (a path)
                exe = _resolve(f"[{src}]", props, files_by_key)
                a["file"], blob = exe, b""
                for k, (fname) in files_by_key.items():
                    if fname and exe.lower().rstrip('"').endswith(fname.lower()):
                        a["file"], blob = installed(k)
                        break
            a["blob"] = blob
            a.update(kind=PROGRAMS[base], entry=_resolve(tgt, props, files_by_key),
                     runs=f"{a['file']} {_resolve(tgt, props, files_by_key)}".strip())
            std = base in (1, 2) and _STD_CA_DLL.match(src)
            a["severity"] = "info" if std or not blob[:2] == b"MZ" else (
                "high" if _SUSP.search(a["runs"]) or _LOLBIN.search(a["runs"]) else "medium")
        elif base == 34:
            a.update(kind="cmd", runs=_resolve(tgt, props, files_by_key))
            a["severity"] = "high" if _SUSP.search(a["runs"]) or _LOLBIN.search(a["runs"]) else "medium"
            if re.search(r"(?i)\bmsiexec(?:\.exe)?\W+/[ix]\s", a["runs"]):
                a["severity"] = "low"
        else:
            a.update(runs=f"{src} {tgt}".strip(), severity="info", why=NOT_RUN.get(base, "not something Dynamic runs"))
        actions.append(a)
    actions.sort(key=lambda a: (_RANK[a["severity"]], 0 if a["kind"] in ("msica", "cmd") else 1, a["sequence"]))
    files: dict[str, bytes] = {}
    total = 0
    for k in list(files_by_key):                     # the package's files, for programs that need them
        fname, blob = installed(k)
        if blob and len(files) < MAX_FILES and total + len(blob) <= MAX_BYTES:
            files[fname or k] = blob
            total += len(blob)
    for n, blob in streams.items():
        if n.startswith("Binary.") and len(files) < MAX_FILES and total + len(blob) <= MAX_BYTES:
            files[n[len("Binary."):]] = blob
            total += len(blob)
    return {"actions": actions, "props": props, "files": files, "error": ""}


def pick(actions: list[dict], wanted: str = "") -> dict | None:
    """The custom action to run: the one named (case-insensitive), else the riskiest that can run."""
    runnable = [a for a in actions if a["kind"] and (a["kind"] in ("msica", "cmd") and (a.get("code") or a["runs"])
                                                     or a.get("blob", b"")[:2] == b"MZ")]
    if wanted:
        return next((a for a in actions if a["action"].lower() == wanted.strip().lower()), None)
    return runnable[0] if runnable else None


def job(a: dict, props: dict[str, str]) -> tuple[bytes, str, dict]:
    """(sample, name, extra _execute arguments) for one custom action."""
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", a["action"])[:60] or "action"
    if a["kind"] == "msica":
        payload = {"action": a["action"], "lang": a["lang"], "code": a["code"], "entry": a["entry"],
                   "props": {**props, "CustomActionData": props.get(a["action"], props.get("CustomActionData", ""))}}
        return json.dumps(payload).encode(), f"{stem}.msica", {}
    if a["kind"] == "cmd":                         # recorded as msiexec's process, then on the batch evaluator
        return json.dumps({"action": a["action"], "lang": "cmd", "code": a["runs"]}).encode(), f"{stem}.msica", {}
    fname = Path(str(a["file"]).replace("\\", "/")).name or stem
    if a["kind"] == "dll":
        name = fname if fname.lower().endswith(".dll") else f"{Path(fname).stem or stem}.dll"
        return a["blob"], name, {"export": re.sub(r"[^\w@?$.]", "", a["entry"])[:100]}
    name = fname if fname.lower().endswith(".exe") else f"{Path(fname).stem or stem}.exe"
    return a["blob"], name, {"arguments": a["entry"]}


def summary(actions: list[dict]) -> list[dict]:
    """The custom actions as the result shows them (no code / bytes)."""
    return [{k: a.get(k) for k in ("action", "type", "what", "runs", "severity", "sequence", "why") if a.get(k) is not None}
            | {"runnable": bool(a["kind"])} for a in actions[:100]]
