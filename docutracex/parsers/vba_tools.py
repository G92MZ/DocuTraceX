"""VBA / OLE structure tools for Office documents.

Runs alongside oletools (olevba, oleid, ...) and ViperMonkey:

- Own p-code reader (vba_pcode): the source written back from the compiled code,
  and what it has that the source of the document does not show (VBA stomping).
  pcodedmp (the instructions) and pcode2code (the source) run next to it and are
  compared.
- Didier Stevens' oledump plugins: VBA summary, Declare/CreateObject lines
  (plugin_vba_dco), routines, HTTP-looking strings in obfuscated code
  (plugin_http_heuristics), generic stream objects and BIFF/XLM records.
- oletools oletimes / olemeta / oledir: per-stream timestamps (timeline),
  SummaryInformation metadata and the directory tree.
- Own checks: EvilClippy tricks (modules hidden from the VBA editor, locked
  projects), VBA source removed while p-code remains, and data hidden after
  the last OLE sector.

All tools run as separate processes with time limits; their raw output is kept.
For OOXML files the OLE tools work on the extracted vbaProject.bin.
"""

from __future__ import annotations

import re
import shutil
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from .. import quiet, toolrun
from ..logging_config import get_logger
from .didier import didier_dir
from ..config import tmo

log = get_logger(__name__)

_VBA_SPECIAL = {"dir", "_vba_project", "projectwm", "project"}
_RISKY_DECLARE = ("urldownloadtofile", "shellexecute", "winexec", "createprocess", "virtualalloc",
                  "rtlmovememory", "createthread", "writeprocessmemory", "loadlibrary", "getprocaddress",
                  "internetopen", "callwindowproc", "enumsystemcodepages")


def _finding(rule: str, severity: str, detail: str, location: str, evidence: str = "") -> dict:
    return {"tool": "vbatools", "rule": rule, "severity": severity, "detail": detail,
            "location": location, "evidence": evidence[:2000]}


def _py(target: str, args: list[str], shown: str, script: bool = False, timeout: int = tmo(180),
        cwd: Path | None = None) -> dict[str, Any]:
    return toolrun.run(quiet.python_tool_cmd(target, args, script), shown, timeout=timeout,
                       cwd=cwd, extra_env=toolrun.with_package_path())


def _vba_ole_path(original: Path, work: Path) -> tuple[Path | None, str]:
    """The OLE file holding the VBA project: the document itself (legacy OLE) or
    the vbaProject.bin extracted from an OOXML package."""
    if zipfile.is_zipfile(original):
        with zipfile.ZipFile(original) as zf:
            names = [n for n in zf.namelist() if n.lower().endswith("vbaproject.bin")]
            if not names:
                return None, ""
            dest = work / "vbaProject.bin"
            dest.write_bytes(zf.read(names[0]))
            return dest, names[0]
    return original, "document"


def _project_checks(ole_path: Path, location: str, res: dict[str, Any]) -> None:
    """EvilClippy-style hiding and protection, from the PROJECT stream."""
    try:
        import olefile
        ole = olefile.OleFileIO(str(ole_path))
    except Exception:  # noqa: BLE001
        return
    try:
        entries = ["/".join(e) for e in ole.listdir()]
        for proj in [e for e in entries if e.split("/")[-1].upper() == "PROJECT"]:
            prefix = proj[: -len("PROJECT")]
            text = ole.openstream(proj).read().decode("latin-1", "replace")
            listed = {m.group(2) for m in re.finditer(
                r"^(Module|Document|Class|BaseClass)=([^/\r\n]+)", text, re.MULTILINE)}
            streams = {e[len(prefix) + 4:] for e in entries
                       if e.startswith(prefix + "VBA/") and "/" not in e[len(prefix) + 4:]}
            modules = {s for s in streams if s.lower() not in _VBA_SPECIAL
                       and not s.lower().startswith("__srp_")}
            hidden = sorted(modules - listed)
            res["project"] = {"listed_modules": sorted(listed), "module_streams": sorted(modules),
                              "hidden_modules": hidden}
            if hidden:
                res["findings"].append(_finding(
                    "vba_hidden_module", "high",
                    f"VBA module(s) hidden from the VBA editor (EvilClippy): {', '.join(hidden)}",
                    location, "Present in the VBA storage but not listed in the PROJECT stream"))
            m = re.search(r'^DPB="([0-9A-Fa-f]*)"', text, re.MULTILINE)
            if m and len(m.group(1)) >= 40:
                res["project"]["locked"] = True
                res["findings"].append(_finding(
                    "vba_project_locked", "medium",
                    "VBA project is password-protected / locked for viewing",
                    location, f'DPB="{m.group(1)[:60]}..."'))
            if not re.search(r"^ID=", text, re.MULTILINE) or "[Host Extender Info]" not in text:
                res["findings"].append(_finding(
                    "vba_project_stream_tampered", "medium",
                    "PROJECT stream lacks standard sections (tampered / generated by a tool)",
                    location, text[:300]))
    finally:
        ole.close()


def _trailing_data(ole_path: Path, location: str, res: dict[str, Any]) -> None:
    """Data hidden after the last sector used by the compound file."""
    try:
        import olefile
        ole = olefile.OleFileIO(str(ole_path))
    except Exception:  # noqa: BLE001
        return
    try:
        used = [i for i, v in enumerate(ole.fat) if v != 0xFFFFFFFF]
        if used:
            end = (max(used) + 2) * ole.sectorsize
            size = ole_path.stat().st_size
            if size - end > ole.sectorsize:
                res["findings"].append(_finding(
                    "ole_trailing_data", "medium",
                    f"{size - end} bytes after the last allocated OLE sector (hidden data)",
                    location, f"file size {size}, last allocated byte {end}"))
    except Exception:  # noqa: BLE001
        pass
    finally:
        ole.close()


_LISTING_MAX = 400_000
_INSTRUCTION = re.compile(r"^\t([A-Za-z]\w*)", re.MULTILINE)


def _pcode(path: Path, location: str, res: dict[str, Any]) -> None:
    """The compiled code of every module, read by DocuTraceX, against the source it goes with."""
    from . import vba_pcode
    own = vba_pcode.read(path)
    theirs = (res["tools"].get("pcodedmp") or {}).get("output") or ""
    if theirs and own["modules"]:
        # the instructions both read, one by one (the names pcodedmp gives are not compared: its numbering is off in VBA 7)
        a = Counter(x.replace("DoUnitil", "DoUntil") for x in _INSTRUCTION.findall(theirs))
        b = Counter(x for m in own["modules"] for x in _INSTRUCTION.findall(m["listing"]))
        own["compare"] = {"both": [], "both_count": sum((a & b).values()),
                          "only_pcodedmp": [f"{k} x{n}" for k, n in sorted((a - b).items())][:50],
                          "only_docutracex": [f"{k} x{n}" for k, n in sorted((b - a).items())][:50]}
    for m in own["modules"]:
        m["listing"], m["listing_truncated"] = m["listing"][:_LISTING_MAX], len(m["listing"]) > _LISTING_MAX
        m["code"], m["code_truncated"] = m["code"][:_LISTING_MAX], len(m["code"]) > _LISTING_MAX
        extra, gone = m["only_pcode"], m["only_source"]
        m["only_pcode_count"], m["only_source_count"] = len(extra), len(gone)
        if m["source_lines"] and extra:
            res["findings"].append(_finding(
                "vba_stomping", "high" if len(extra) >= 3 else "medium",
                f"VBA stomping (T1564.007): {len(extra)} line(s) of the compiled code of {m['name']} are not in its source"
                + (f", and {len(gone)} of the source are not in the compiled code" if gone else ""),
                location, "\n".join(x.strip() for x in extra[:20])))
        m["only_pcode"], m["only_source"] = extra[:200], gone[:200]
    res["pcode"] = own


def _pcode_checks(res: dict[str, Any], olevba_modules: list[dict[str, Any]]) -> None:
    """VBA source removed (or replaced by blanks) while the p-code still exists."""
    mods = (res.get("pcode") or {}).get("modules") or []
    bare = [m for m in mods if m["lines"] >= 3 and not m["source_lines"]]
    pcode_lines, where = sum(m["lines"] for m in bare), ""
    evidence = "\n".join(x.strip() for m in bare for x in m["only_pcode"][:20])
    if bare and len(bare) < sum(1 for m in mods if m["lines"]):
        where = f" in {', '.join(m['name'] for m in bare)}"
    if not mods:                                     # not read here: by what the tools say
        dis = (res["tools"].get("pcodedmp") or {}).get("output", "")
        pcode_lines = len(re.findall(r"^Line #\d+:\s*\n\s+\S", dis, re.MULTILINE))
        src = "\n".join(m.get("code") or "" for m in olevba_modules if m.get("stream") != "VBA P-code")
        if any(ln.strip() and not ln.strip().lower().startswith("attribute ") for ln in src.splitlines()):
            return
    if pcode_lines >= 3:
        res["findings"].append(_finding(
            "vba_source_removed", "high",
            "VBA p-code present but the source code is empty (stomped / stripped source, T1564.007)" + where,
            "vba", f"{pcode_lines} p-code line(s), 0 source lines" + (f"\n{evidence}" if evidence else "")))


# the libraries that come with Windows or Office, which any macro may declare; the rest come with the document
_WINDOWS_LIBS = re.compile(r"(?i)^(?:kernel32|kernelbase|user32|gdi32|gdiplus|advapi32|shell32|shlwapi|ole32|oleaut32|oleacc|olepro32|comdlg32|comctl32|winmm|wininet|winhttp|urlmon|ws2_32|wsock32|"
                           r"ntdll|psapi|dbghelp|imagehlp|version|mpr|netapi32|secur32|crypt32|bcrypt|ncrypt|cryptui|wintrust|iphlpapi|dnsapi|icmp|setupapi|userenv|wtsapi32|uxtheme|dwmapi|msimg32|imm32|"
                           r"winspool(?:\.drv)?|hhctrl(?:\.ocx)?|msvbvm\d+|vbe\d*|msvcr\w*|msvcrt|ucrtbase|cabinet|msi|odbc32|odbccp32|mapi32|xlcall32|libc|libobjc|/.*|.*\.dylib)(?:\.dll)?$")
_DECLARE = re.compile(r"""(?im)^[ \t]*(?:(?:Public|Private)[ \t]+)?Declare[ \t]+(?:PtrSafe[ \t]+)?(?:Function|Sub)[ \t]+(\w+)[ \t]+Lib[ \t]+"([^"\n]{1,260})"(?:[ \t]+Alias[ \t]+"([^"\n]{1,200})")?""")
_DLL_PLACE = ("setdefaultdlldirectories", "adddlldirectory", "setdlldirectory")


def _own_library(modules: list[dict[str, Any]], res: dict[str, Any]) -> None:
    """A macro that loads a DLL of its own by declaring it: first it tells Windows to look for libraries where it has just left it."""
    text = "\n".join(str(m.get("code") or "") for m in modules)[:4_000_000]
    found = list(dict.fromkeys((m[1], m[2], m[3] or "") for m in _DECLARE.finditer(text)))
    place = [f'{n} = {a or n} ({lib})' for n, lib, a in found if (a or n).lower().rstrip("aw") in _DLL_PLACE]
    own = [f'{n} ({lib})' for n, lib, a in found if not _WINDOWS_LIBS.match(re.split(r"[\\/]", lib)[-1])]
    libs = list(dict.fromkeys(lib for _n, lib, _a in found if not _WINDOWS_LIBS.match(re.split(r"[\\/]", lib)[-1])))
    if place and own:
        res["findings"].append(_finding("vba_loads_own_dll", "high", f"The macro tells Windows where to look for libraries and calls a DLL "
                                        f"that is not of Windows ({', '.join(libs[:5])[:200]}): the program it leaves runs inside Office, without starting anything (T1129)", "vba", "\n".join(own[:10] + place)))


def _plugin_findings(res: dict[str, Any]) -> None:
    dco = (res["tools"].get("oledump plugin_vba_dco") or {}).get("output", "")
    risky = [ln.strip() for ln in dco.splitlines()
             if "declare" in ln.lower() and any(k in ln.lower() for k in _RISKY_DECLARE)]
    if risky:
        res["findings"].append(_finding("vba_risky_api_declare", "high",
                                        f"{len(risky)} Windows API declaration(s) often used by droppers",
                                        "vba", "\n".join(risky[:10])))
    http = (res["tools"].get("oledump plugin_http_heuristics") or {}).get("output", "")
    urls = sorted({u for u in re.findall(r"https?://[^\s'\"<>]+", http)})
    if urls:
        res["findings"].append(_finding("vba_hidden_url", "high",
                                        f"{len(urls)} URL(s) recovered from obfuscated strings "
                                        "(oledump plugin_http_heuristics)", "vba", "\n".join(urls[:10])))
    biff = (res["tools"].get("oledump plugin_biff -x") or {}).get("output", "")
    vh = [ln.strip() for ln in biff.splitlines() if "very hidden" in ln.lower()]
    if any("macro" in ln.lower() for ln in vh):
        res["findings"].append(_finding("xlm_very_hidden_macrosheet", "high",
                                        "Excel 4.0 macro sheet set to 'very hidden' (BIFF)",
                                        "Workbook", "\n".join(vh[:5])))


def analyze(original_path: Path, family: str, vba_present: bool,
            olevba_modules: list[dict[str, Any]] | None = None,
            is_excel_binary: bool = False) -> dict[str, Any]:
    res: dict[str, Any] = {"module": "vbatools", "status": "ok", "tools": {}, "findings": []}
    work = Path(tempfile.mkdtemp(prefix="dtx_vba_"))
    try:
        ole_path, location = _vba_ole_path(original_path, work)
        name = original_path.name
        d = didier_dir()
        oledump = d / "oledump.py"

        if vba_present and ole_path is not None:
            res["tools"]["pcodedmp"] = _py("pcodedmp.pcodedmp", ["-n", str(original_path)],
                                           f"pcodedmp -n {name}")
            res["tools"]["pcode2code"] = _py("pcode2code.pcode2code", [str(original_path)],
                                             f"pcode2code {name}")
            # rev: gmzpt
            _project_checks(ole_path, location, res)
            try:
                _pcode(original_path, location, res)
            except Exception as exc:  # noqa: BLE001  (never let the reader break the rest)
                log.warning("own p-code reader failed on %s: %s", name, exc)
            _pcode_checks(res, olevba_modules or [])
            _own_library(olevba_modules or [], res)
            if oledump.is_file():
                for plugin in ("plugin_vba_summary.py", "plugin_vba_dco.py",
                               "plugin_vba_routines.py", "plugin_http_heuristics.py"):
                    if (d / plugin).is_file():
                        res["tools"][f"oledump {plugin[:-3]}"] = _py(
                            str(oledump), ["-p", str(d / plugin), str(original_path)],
                            f"oledump.py -p {plugin} {name}", script=True)
        if is_excel_binary and oledump.is_file() and (d / "plugin_biff.py").is_file():
            res["tools"]["oledump plugin_biff -x"] = _py(
                str(oledump), ["-p", str(d / "plugin_biff.py"), "--pluginoptions", "-x",
                               str(original_path)], f"oledump.py -p plugin_biff.py -x {name}",
                script=True)
        if ole_path is not None:
            target = str(ole_path)
            shown_target = name if ole_path == original_path else f"{name}:{location}"
            for tool in ("oletimes", "olemeta", "oledir"):
                if tool == "olemeta" and ole_path != original_path:
                    continue  # vbaProject.bin carries no SummaryInformation
                res["tools"][tool] = _py(f"oletools.{tool}", [target], f"{tool} {shown_target}")
            _trailing_data(ole_path, location, res)
        # ref: gmzpt
        _plugin_findings(res)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    res["counts"] = {"findings": len(res["findings"])}
    if res["findings"]:
        res["status"] = "ok_with_findings"
    return res
