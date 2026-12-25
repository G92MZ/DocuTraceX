"""ViperMonkey: VBA emulation (runs on the PyPy 2.7 portable).

olevba/mraptor read the macro source and spot keywords; ViperMonkey *emulates*
it — no Office, nothing touches the host — and records what the macro would do:
commands it would run, URLs it would fetch, files it would write, COM objects it
would create. That resolves the usual obfuscation (Chr() arithmetic,
StrReverse, Replace chains, payloads read from document variables / form fields
/ cells) into concrete actions and IOCs.

ViperMonkey is Python 2 only, so it runs on a separate PyPy 2.7 interpreter
under ``tools/pypy/``. It works on a copy of the file inside a temporary folder
(it writes "artifacts" next to its input); artifacts are then moved under the
case's extracted/ folder.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .. import toolrun
from ..config import settings
from ..logging_config import get_logger
from ..config import tmo

log = get_logger(__name__)

EMULATION_MINUTES = 5          # ViperMonkey's own time limit (it discards a partial emulation)
PROCESS_TIMEOUT = tmo(10 * 60)     # hard limit for the whole run (parsing + 5 min of emulation)
_MAX_ACTIONS = 500

# action keyword -> (rule, severity, label); first match wins.
_ACTION_RULES: list[tuple[tuple[str, ...], str, str, str]] = [
    (("execute command", "shell", "run", "wscript.shell", "exec"),
     "vm_execute", "high", "would execute a command"),
    (("download", "url", "http", "xmlhttp", "open url", "winhttp"),
     "vm_network", "high", "would access the network"),
    (("write file", "dropped file", "savetofile", "save file", "file write"),
     "vm_write_file", "high", "would write a file"),
    (("powershell", "cmd.exe", "mshta", "regsvr32", "rundll32", "certutil", "bitsadmin"),
     "vm_lolbin", "high", "uses a LOLBin"),
    (("createobject", "getobject", "object.method"),
     "vm_com_object", "medium", "creates/uses a COM object"),
    (("registry", "regwrite"), "vm_registry", "high", "would modify the registry"),
]
_IGNORED_ACTIONS = ("found entry point", "found heuristic entry point", "display message")


def vipermonkey_status() -> dict[str, Any]:
    """Is the PyPy 2.7 interpreter present and does ViperMonkey import in it?"""
    exe = settings.pypy_python()
    if exe is None:
        return {"available": False, "detail": "PyPy 2.7 not provisioned under tools/pypy/"}
    rec = toolrun.run([str(exe), "-c", "import vipermonkey.vmonkey"], "import vipermonkey",
                      timeout=tmo(120))
    if rec.get("returncode") == 0:
        return {"available": True, "detail": f"ViperMonkey importable on {exe}"}
    err = (rec.get("stderr") or rec.get("error") or "").strip().splitlines()
    return {"available": False,
            "detail": f"PyPy present but ViperMonkey not importable: {err[-1] if err else '?'}"}


# ViperMonkey's own reasons for stopping, said plainly (it discards the partial emulation then)
_KNOWN_STOPS = (
    ("emulation time limit was exceeded", f"time limit ({EMULATION_MINUTES} min) reached — ViperMonkey discards a "
                                          "partial emulation, so nothing was reported (long loops / delays)"),
    ("Emulation time exceeded", f"time limit ({EMULATION_MINUTES} min) reached — ViperMonkey discards a partial "
                                "emulation, so nothing was reported (long loops / delays)"),
    ("recursion depth will be exceeded", "recursion limit reached (deep or endless recursion in the macro)"),
    ("VBA looks corrupted", "the VBA looks corrupted (stomped or garbled), not emulated"),
    ("Parsing failed", "ViperMonkey could not parse the VBA"),
)
_PY_ERROR = re.compile(r"^[A-Za-z_][\w.]*(?:Error|Exception|Exit)\b:?")


def _no_result_reason(rec: dict[str, Any]) -> str:
    """Why ViperMonkey produced nothing: no macros, a known stop, or its last logged error.

    Only ViperMonkey's own log lines (``ERROR    …``) and a Python traceback's last line
    count: its output also echoes the macro, and VBA such as ``On Error GoTo 0`` is not a reason."""
    out = str(rec.get("output") or rec.get("stdout") or "")   # toolrun keeps stdout as "output"
    err = str(rec.get("stderr") or "")
    if "No VBA macros found" in out:
        return "no VBA macros found"
    both = err + "\n" + out
    for needle, said in _KNOWN_STOPS:
        if needle in both:
            return said
    for text in (err, out):
        lines = [x.strip() for x in text.splitlines() if x.strip()]
        logged = [x for x in lines if x.startswith("ERROR")]
        if logged:
            return " ".join(logged[-1][5:].split())[:300]
        tb = [x for x in lines if _PY_ERROR.match(x)]
        if tb and any(x.startswith("Traceback") for x in lines):
            return tb[-1][:300]
    if rec.get("returncode") not in (None, 0):
        return f"ViperMonkey exited with code {rec['returncode']}"
    return "ViperMonkey stopped without a result"


def _classify(action: str, params: str) -> tuple[str, str, str] | None:
    text = f"{action} {params}".lower()
    if action.lower() in _IGNORED_ACTIONS:
        return None
    for keys, rule, sev, label in _ACTION_RULES:
        if any(k in text for k in keys):
            return rule, sev, label
    return "vm_action", "low", "emulated action"


def analyze(original_path: Path, extracted_dir: Path | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "module": "vipermonkey", "available": False, "status": "ok",
        "actions": [], "potential_iocs": [], "vba_builtins": [], "shellcode": [],
        "artifacts": [], "findings": [],
    }
    exe = settings.pypy_python()
    # iOA1JtNL0m
    if exe is None:
        result["error"] = "PyPy 2.7 / ViperMonkey not provisioned"
        return result
    result["available"] = True

    work = Path(tempfile.mkdtemp(prefix="dtx_vm_"))
    try:
        target = work / original_path.name
        shutil.copyfile(original_path, target)
        out_json = work / "vmonkey.json"
        # ViperMonkey only writes its JSON when the emulation gets to the end, then reads the file
        # back unconditionally: without it, a sample it cannot emulate ends in "IOError: No such
        # file … vmonkey.json" and hides the real reason. An empty object keeps it going.
        out_json.write_text("{}", encoding="utf-8")
        # through a launcher that maps ViperMonkey's hard-coded /tmp/… paths to a real temp folder
        launcher = work / "_dtx_vmonkey.py"
        shutil.copyfile(Path(__file__).with_name("_vmonkey_launch.py"), launcher)
        vtmp = work / "tmp"
        vtmp.mkdir()
        # The file goes with "/": ViperMonkey looks for one to know its folder. With "\" alone the folder for what a macro
        # drops became ".//C:\…", that Windows does not allow, and the whole emulation was lost.
        rec = toolrun.run(
            [str(exe), str(launcher), "-s", "-c", "-t", str(EMULATION_MINUTES),
             "-l", "warning", "-o", str(out_json), target.as_posix()],
            f"vmonkey -s -c -t {EMULATION_MINUTES} {original_path.name}",
            timeout=PROCESS_TIMEOUT, cwd=work, extra_env={"DTX_VM_TMP": str(vtmp)})
        result["tool"] = rec
        data: dict[str, Any] = {}
        if out_json.is_file():
            try:
                data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
            except ValueError:
                data = {}
        if not data:
            result["status"] = "error" if rec.get("error") or rec.get("returncode") else "ok"
            if rec.get("error"):
                result["error"] = rec["error"]
            why = _no_result_reason(rec)
            result["emulation"] = "no_vba" if why == "no VBA macros found" else "no_result"
            if result["status"] == "ok":
                result["step_note"] = f"no emulation result: {why}"
            elif "error" not in result:
                result["error"] = why
        result["actions"] = [
            {"action": str(a.get("action", "")), "parameters": str(a.get("parameters", "")),
             "description": str(a.get("description", ""))}
            for a in (data.get("actions") or [])[:_MAX_ACTIONS]]
        result["potential_iocs"] = [str(x) for x in data.get("potential_iocs") or []][:200]
        result["vba_builtins"] = [str(x) for x in data.get("vba_builtins") or []][:200]
        result["shellcode"] = [str(x)[:500] for x in data.get("shellcode") or []][:20]

        # Artifacts (files the emulated macro "dropped") -> extracted/vipermonkey/.
        art_dir = work / f"{target.name}_artifacts"
        if art_dir.is_dir() and extracted_dir is not None:
            dest_root = extracted_dir / "vipermonkey"
            for f in sorted(art_dir.rglob("*")):
                if f.is_file():
                    dest = dest_root / f.relative_to(art_dir)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(f, dest)
                    result["artifacts"].append(dest.relative_to(extracted_dir.parent).as_posix())
    finally:
        shutil.rmtree(work, ignore_errors=True)

    _findings(result)
    result["counts"] = {"findings": len(result["findings"]), "actions": len(result["actions"])}
    if result["findings"]:
        result["status"] = "ok_with_findings"
    return result


def _findings(result: dict[str, Any]) -> None:
    seen: set[tuple[str, str]] = set()
    for a in result["actions"]:
        cls = _classify(a["action"], a["parameters"])
        if cls is None:
            continue
        rule, sev, label = cls
        key = (rule, a["parameters"])
        # rev: gmzpt
        if key in seen:
            continue
        seen.add(key)
        result["findings"].append({
            "tool": "vipermonkey", "rule": rule, "severity": sev,
            "detail": f"Emulated macro {label}: {a['action']} — {a['parameters'][:300]}",
            "location": "vba-emulation",
            "evidence": f"{a['action']} | {a['parameters']} | {a['description']}"[:1000],
        })
    if result["shellcode"]:
        result["findings"].append({
            "tool": "vipermonkey", "rule": "vm_shellcode", "severity": "high",
            "detail": f"Emulation produced {len(result['shellcode'])} shellcode-like byte array(s)",
            "location": "vba-emulation", "evidence": result["shellcode"][0][:400]})
    if result["artifacts"]:
        result["findings"].append({
            "tool": "vipermonkey", "rule": "vm_artifacts", "severity": "high",
            "detail": f"Emulation dropped {len(result['artifacts'])} file(s)",
            "location": "vba-emulation", "evidence": "\n".join(result["artifacts"][:10])})
    iocs = [i for i in result["potential_iocs"] if "schemas.openxmlformats.org" not in i
            and "schemas.microsoft.com" not in i]
    if iocs:
        result["findings"].append({
            "tool": "vipermonkey", "rule": "vm_potential_iocs", "severity": "medium",
            "detail": f"{len(iocs)} potential IOC(s) assembled in VBA variables during emulation",
            "location": "vba-emulation", "evidence": "\n".join(iocs[:15])})
