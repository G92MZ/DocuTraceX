"""box-ps: PowerShell behavioural sandbox (runs on the portable PowerShell Core).

Our PowerShell analysis so far was static (layered deobfuscation + rules). box-ps
(GPL-3.0, provisioned under ``tools/boxps/`` and invoked through the portable
``pwsh`` under ``tools/pwsh/``) overrides the dangerous cmdlets and *emulates* the
script, recording what it would do — network fetches, dropped files, commands,
decoded layers — without executing anything real. It is to PowerShell what the
STPyV8 sandbox is to JavaScript and ViperMonkey is to VBA.

``analyze(code)`` runs box-ps on one PowerShell command/script and returns its
actions, indicators, dropped artifacts, the deobfuscated layers and findings.
Degrades gracefully: when pwsh/box-ps are not provisioned it returns
``available=False`` and nothing else runs.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .. import isolation, toolrun
from ..config import settings
from ..logging_config import get_logger
from ..config import tmo

log = get_logger(__name__)

PROCESS_TIMEOUT = tmo(90)
_MAX_ACTIONS = 300
_MAX_LAYERS_FILE = 4_000_000

# behaviour keyword -> (rule, severity, label); first match wins.
_BEHAVIOUR_RULES: list[tuple[tuple[str, ...], str, str, str]] = [
    (("network", "download", "http", "webclient", "webrequest", "uri"),
     "boxps_network", "high", "would access the network"),
    (("file_system", "file write", "savetofile", "writeallbytes", "dropped", "outfile"),
     "boxps_file", "high", "would write a file"),
    (("code_execution", "start_process", "command", "shell", "invoke", "iex"),
     "boxps_exec", "high", "would execute a command / process"),
    (("code_import", "reflection", "assembly", "add-type", "dllimport"),
     "boxps_inject", "high", "loads code in memory"),
    (("registry",), "boxps_registry", "high", "would modify the registry"),
    (("scheduled", "persistence"), "boxps_persist", "high", "would set up persistence"),
]


def boxps_status() -> dict[str, Any]:
    """Is pwsh present and box-ps provisioned?"""
    pwsh = settings.pwsh_executable()
    box = settings.boxps_script()
    if pwsh is None:
        return {"available": False, "detail": "PowerShell Core not provisioned under tools/pwsh/"}
    if box is None:
        return {"available": False, "detail": "box-ps not provisioned under tools/boxps/"}
    return {"available": True, "detail": f"box-ps ready on {pwsh}"}


def _classify(text: str) -> tuple[str, str, str] | None:
    low = text.lower()
    for keys, rule, sev, label in _BEHAVIOUR_RULES:
        if any(k in low for k in keys):
            return rule, sev, label
    return None


_LAYER_LINE = re.compile(r"(?m)^\*{100}\r?$")
_LAYER_HEAD = re.compile(r"\A\s*\$FAKE_LOOP__ = 0\s*")       # box-ps puts it at the top of everything it runs


def squeeze(code: str) -> str:
    """A script without its white space: whether two are the same one, however box-ps wrote them."""
    return re.sub(r"\s+", "", code)


def split_layers(text: str) -> list[str]:
    """layers.ps1 as the scripts in it. box-ps writes each one between two lines of asterisks, and the first is always the
    script it was given: not a layer. Read as one text, that frame made a "new" script of any script, with its own frame
    the next time, and so on."""
    if not _LAYER_LINE.search(text):
        return [text.strip()] if text.strip() else []
    parts = [_LAYER_HEAD.sub("", p).strip() for p in _LAYER_LINE.split(text)]
    parts = [p for p in parts if p]
    out: list[str] = []
    seen = {squeeze(p) for p in parts[:1]}
    for p in parts[1:]:
        k = squeeze(p)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


def _load_report(out: Path) -> dict[str, Any]:
    """Read box-ps output defensively: a report.json (or any json) holding the
    actions, plus layers.ps1 with the deobfuscated script."""
    report: dict[str, Any] = {"actions": [], "layers": [], "raw": None}
    # Deobfuscated layers.
    for name in ("layers.ps1", "Layers.ps1"):
        f = out / name
        if f.is_file():
            try:
                report["layers"] = split_layers(f.read_text(encoding="utf-8", errors="replace")[:_MAX_LAYERS_FILE])
            except OSError:
                pass
            break
    # Actions / report JSON.
    candidates = [out / "report.json", out / "actions.json"] + sorted(out.glob("*.json"))
    for f in candidates:
        if not f.is_file():
            continue
        try:
            data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        actions = data.get("Actions") if isinstance(data, dict) else (data if isinstance(data, list) else None)
        if isinstance(actions, list):
            report["actions"] = actions[:_MAX_ACTIONS]
            report["raw"] = data if isinstance(data, dict) else {"Actions": actions}
            break
    return report


def _unfinished(work: Path) -> dict[str, Any]:
    """What box-ps had written of a script that never ends (one that waits for a server, say), before its report."""
    report: dict[str, Any] = {"actions": [], "layers": [], "raw": None}
    for d in work.glob("working_*"):
        with contextlib.suppress(OSError):
            report["layers"] = split_layers((d / "layers.ps1").read_text(encoding="utf-8", errors="replace")[:_MAX_LAYERS_FILE])
        with contextlib.suppress(OSError, ValueError):
            text = (d / "actions.json").read_text(encoding="utf-8", errors="replace")
            text = text[:text.rfind("},") + 1] if "}," in text else ""      # one after another, with a comma each
            report["actions"] = [a for a in json.loads(f"[{text}]") if isinstance(a, dict)][:_MAX_ACTIONS]
    return report


_FAKE_DRIVE = re.compile(r"^/([A-Za-z])_DRIVE(?=/|$)")


def indicators(raw: Any) -> list[dict[str, str]]:
    """The addresses and the paths box-ps found in what the script ran: [{kind: network | file, value}]. Its report has
    them in two lists, ``PotentialIndicators`` = {network, file_system}; the host of an address already there is left out."""
    lists = raw.get("PotentialIndicators") if isinstance(raw, dict) else None
    out: list[dict[str, str]] = []
    for key, kind in (("network", "network"), ("file_system", "file")):
        got = lists.get(key) if isinstance(lists, dict) else None
        values = list(dict.fromkeys(str(v)[:400] for v in ([got] if isinstance(got, str) else got or []) if v))
        for v in values:
            if kind == "network" and any(v != o and re.search(rf"://(?:[^/@]*@)?{re.escape(v)}(?=[:/?#]|$)", o) for o in values):
                continue
            drive = _FAKE_DRIVE.match(v) if kind == "file" else None          # box-ps's own stand-in for C:\\
            if drive:
                v = (drive[1].upper() + ":" + v[drive.end():]).replace("/", "\\")
            out.append({"kind": kind, "value": v})
    return out


def analyze(code: str, location: str = "powershell") -> dict[str, Any]:
    result: dict[str, Any] = {"available": False, "actions": [], "iocs": [], "indicators": [],
                              "artifacts": [], "layers": [], "findings": [], "error": None}
    pwsh = settings.pwsh_executable()
    box = settings.boxps_script()
    if pwsh is None or box is None:
        result["error"] = "pwsh / box-ps not provisioned"
        return result
    if not code or not code.strip():
        return result
    result["available"] = True

    work = Path(tempfile.mkdtemp(prefix="dtx_boxps_"))
    try:
        infile = work / "in.ps1"
        outdir = work / "out"
        infile.write_text(code, encoding="utf-8")
        opts = {"POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off"}
        there = work
        if isolation.inside():
            moved = [isolation.on_drive(p) for p in (Path(pwsh), Path(box), work)]
            if None in moved:
                result["error"] = "PowerShell has no drive to work on in the isolated analysis"
                return result
            pwsh, box, there = moved
            opts["PATH"] = str(pwsh.parent) + os.pathsep + os.environ.get("PATH", "")
        rec = toolrun.run(
            [str(pwsh), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(box),
             "-InFile", str(there / infile.name), "-OutDir", str(there / outdir.name)],
            f"box-ps {location}", timeout=PROCESS_TIMEOUT, cwd=there,         # it writes where it is started
            extra_env=opts)
        result["tool"] = rec
        report = _load_report(outdir) if outdir.is_dir() else _unfinished(work)
        if rec.get("timed_out"):
            result["error"] = f"the script did not end in {PROCESS_TIMEOUT} s: this is what it had done until then"
        result["layers"] = report.get("layers") or []
        for a in report.get("actions") or []:
            if not isinstance(a, dict):
                continue
            behaviours = a.get("Behaviors") or a.get("Behaviours") or a.get("behaviors") or []
            text = " ".join(str(b) for b in behaviours) + " " + json.dumps(a, default=str)[:400]
            line = str(a.get("Line") or a.get("line") or "")[:300]
            result["actions"].append({"behaviours": [str(b) for b in behaviours], "line": line})
            cls = _classify(text)
            if cls:
                rule, sev, label = cls
                result["findings"].append({
                    "tool": "boxps", "rule": rule, "severity": sev,
                    "detail": f"PowerShell sandbox (box-ps): {label}",
                    "location": location, "evidence": line or text[:400]})
        result["indicators"] = indicators(report.get("raw"))
        result["iocs"] = [i["value"] for i in result["indicators"]]
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    # Dedupe findings.
    seen: set[tuple[str, str]] = set()
    uniq = []
    for f in result["findings"]:
        k = (f["rule"], f["evidence"][:120])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    result["findings"] = uniq
    return result
