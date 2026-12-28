"""Turn a run's raw report (speakeasy or Qiling) into what the Dynamic tab and the report show.

``build(result, run_dir)`` returns the trace (every API call with its arguments and return value, grouped by
category, the highlights, files / registry / network / processes / modules, the APIs resolved with
GetProcAddress, in-memory strings, exceptions and errors), writes the **dumps** (code generated at run time,
PE images found in memory, files the sample wrote) to ``run_dir/dumps/`` and runs YARA and the C2 extractors on
them. IOCs come from what the emulation actually saw (network, arguments, strings) and are tagged so.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile
import zlib
from pathlib import Path
from typing import Any

MAX_DUMP = 64 << 20
MAX_DUMPS_TOTAL = 256 << 20
MAX_STRINGS = 5000

# category → API name fragments (lowercase, matched on the function name)
CATS: list[tuple[str, tuple[str, ...]]] = [
    ("injection", ("writeprocessmemory", "virtualallocex", "createremotethread", "queueuserapc", "setthreadcontext",
                   "unmapviewofsection", "ntwritevirtualmemory", "rtlcreateuserthread", "ntqueueapcthread",
                   "mapviewofsection")),
    ("process", ("createprocess", "shellexecute", "winexec", "openprocess", "terminateprocess", "toolhelp32",
                 "process32", "ntcreateuserprocess", "resumethread", "suspendthread", "createthread")),
    ("network", ("internet", "http", "winhttp", "urldownload", "socket", "connect", "send", "recv", "gethostbyname",
                 "getaddrinfo", "wsastartup", "dnsquery", "inet_addr", "wsasocket", "bind", "listen", "accept")),
    ("registry", ("reg", "ntsetvaluekey", "ntopenkey", "ntcreatekey", "ntqueryvaluekey")),
    ("file", ("createfile", "writefile", "readfile", "deletefile", "copyfile", "movefile", "findfirstfile",
              "findnextfile", "gettemppath", "createdirectory", "setfileattributes", "ntcreatefile", "ntwritefile",
              "getfileattributes", "getmodulefilename")),
    ("memory", ("virtualalloc", "virtualprotect", "heapalloc", "rtlmovememory", "ntallocatevirtualmemory",
                "ntprotectvirtualmemory", "virtualfree")),
    ("loading", ("loadlibrary", "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress", "getmodulehandle")),
    ("crypto", ("crypt", "bcrypt", "ncrypt", "rtldecompress")),
    ("anti-analysis", ("isdebuggerpresent", "checkremotedebugger", "gettickcount", "queryperformancecounter",
                       "sleep", "ntqueryinformationprocess", "outputdebugstring", "ntdelayexecution",
                       "globalmemorystatus", "getsysteminfo", "ntsetinformationthread")),
    ("service", ("openscmanager", "createservice", "startservice", "openservice", "changeserviceconfig")),
    ("sync", ("mutex", "createevent", "openevent", "semaphore")),
    ("discovery", ("getcomputername", "getusername", "getversion", "getnativesysteminfo", "getadaptersinfo",
                   "getvolumeinformation", "getlocaleinfo", "getkeyboardlayout", "netwkstagetinfo")),
]
EVENT_CAT = {"process_create": "process", "thread_inject": "injection", "thread_create": "process",
             "mem_alloc": "memory", "mem_write": "memory", "mem_protect": "memory", "mem_read": "memory",
             "mem_free": "memory", "module_load": "loading", "exception": "exceptions"}
HIGHLIGHT = {"injection", "process", "network", "service", "crypto", "anti-analysis"}
RUN_KEY = re.compile(r"\\(Run|RunOnce|Winlogon|Image File Execution Options|Services)\b", re.IGNORECASE)


# C runtime: whole names (without the leading "_"), as the fragments above would misread them
# ("_register_onexit_function" is not the registry)
_CRT_MOD = re.compile(r"^(?:msvcr(?:t|\d+)d?|ucrtbased?|crtdll|api-ms-win-crt-.+)$")
_CRT_CATS = {
    "file": frozenset("""fopen wfopen fopen_s wfopen_s fsopen wfsopen freopen wfreopen freopen_s fdopen fclose fcloseall feof
        fread fread_s fwrite fgets fgetws fputs fputws fgetc fgetwc fputc fputwc fseek fseeki64 ftell ftelli64 rewind
        open wopen sopen sopen_s wsopen wsopen_s creat wcreat read write close lseek lseeki64 remove wremove unlink wunlink
        rename wrename mkdir wmkdir rmdir wrmdir access waccess access_s waccess_s chmod wchmod tmpfile tmpnam tempnam
        findfirst findnext wfindfirst wfindnext findfirst64i32 findnext64i32 wfindfirst64i32 wfindnext64i32""".split()),
    "process": frozenset("""system wsystem popen wpopen execl execle execlp execlpe execv execve execvp execvpe
        wexecl wexecv wexecve wexecvp spawnl spawnle spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe
        wspawnl wspawnv wspawnve wspawnvp beginthread beginthreadex""".split()),
    "anti-analysis": frozenset(("sleep",)),
}


def category(api: str) -> str:
    fn = api.split(".")[-1].lower()
    mod = api.split(".")[0].lower() if "." in api else ""
    if _CRT_MOD.match(mod):
        return next((cat for cat, names in _CRT_CATS.items() if fn.lstrip("_") in names), "other")
    if mod in ("ws2_32", "wsock32", "wininet", "winhttp", "urlmon", "dnsapi"):
        return "network"
    for cat, frags in CATS:
        if any(f in fn for f in frags):
            return cat
    return "other"


def _data(report: dict, ref: str | None) -> bytes:
    a = (report.get("data") or {}).get(ref or "")
    if not a:
        return b""
    try:
        raw = base64.b64decode(a.get("data", ""))
        return zlib.decompress(raw) if a.get("compression") == "zlib" else raw
    except (ValueError, zlib.error):
        return b""


def _hx(v: Any) -> str:
    if isinstance(v, int):
        return hex(v)
    return "" if v is None else str(v)


def _speakeasy(report: dict, t: dict) -> None:
    cut = False
    for e in report.get("errors") or []:
        t["errors"].append({"type": e.get("type"), "message": e.get("message") or e.get("context_summary"),
                            "pc": _hx(e.get("pc")), "api": e.get("api_name") or e.get("last_api")})
    for pi, run in enumerate(report.get("runs") or []):
        t["summary"]["instructions"] += run.get("instruction_count") or 0
        t["runs"].append({"type": run.get("type"), "name": run.get("name"), "start": _hx(run.get("start_address")),
                          "instructions": run.get("instruction_count"), "api_calls": run.get("api_call_count"),
                          "return": _hx(run.get("return_value")), "error": (run.get("error") or {}).get("message")})
        e = run.get("error") or {}
        if e.get("type") == "per_run_time_limit" and run.get("type") == "thread" and any(
                str(c["api"]).endswith("ExitProcess") for c in t["calls"]):
            # the runner gives the threads left after ExitProcess a short grace, as the process ends with it
            cut = True
            t["highlights"].append({"cat": "emulator", "i": None,
                                    "text": f"the program called ExitProcess; a thread still running ({_hx(run.get('start_address'))}, "
                                            f"{run.get('api_call_count') or 0} API calls, {run.get('instruction_count') or 0} "
                                            "instructions) was cut after a short grace period, as Windows ends the threads "
                                            "with the process"})
        elif run.get("error"):
            e = run["error"]
            if e.get("type") == "per_run_time_limit" and not run.get("api_call_count"):
                t["highlights"].append({"cat": "emulator", "i": None,
                                        "text": f"the run used up its time without a single API call "
                                                f"({run.get('instruction_count') or 0:,} instructions, last at "
                                                f"{_hx(e.get('pc'))}): a busy loop (anti-emulation stall) or a very "
                                                "long decoding routine"})
            t["errors"].append({"type": e.get("type"), "message": e.get("message") or e.get("context_summary"),
                                "pc": _hx(e.get("pc")), "api": e.get("api_name") or e.get("last_api")})
        for ev in run.get("events") or []:
            kind = ev.get("event", "api")
            pos = ev.get("pos") or {}
            if kind == "api" or "api_name" in ev:
                api = ev.get("api_name", "?")
                args = [a.get("display") if isinstance(a, dict) else str(a) for a in ev.get("args") or []]
                call = {"i": len(t["calls"]), "run": pi, "api": api, "args": args, "ret": _hx(ev.get("return_value")),
                        "pc": _hx(pos.get("pc")), "ra": _hx(ev.get("return_address")), "pid": pos.get("pid"),
                        "tid": pos.get("tid"), "calls": ev.get("calls") or 1, "cat": category(api)}
                t["calls"].append(call)
                if call["api"].lower().endswith(("getprocaddress", "ldrgetprocedureaddress")) and len(args) > 1:
                    t["resolved"].append(str(args[1]).strip('"'))
                continue
            cat = EVENT_CAT.get(kind) or {"reg": "registry", "net": "network", "directory": "file"}.get(
                kind.split("_")[0], kind.split("_")[0])
            row = {k: (_hx(v) if isinstance(v, int) and k in ("base", "start_address", "address", "handle") else v)
                   for k, v in ev.items() if k not in ("pos", "event", "registers", "stack", "data_ref")}
            row.update(op=kind, i=len(t["calls"]))
            if kind.startswith(("file_", "directory_")):
                if kind == "file_write" and ev.get("data_ref"):
                    row["sample"] = _data(report, ev["data_ref"])[:256].decode("latin-1")
                t["files"].append(row)
            elif kind.startswith("reg_"):
                if kind == "reg_write_value" and ev.get("data_ref"):
                    row["data"] = _data(report, ev["data_ref"])[:512].decode(
                        "utf-16-le" if b"\x00" in _data(report, ev["data_ref"])[:4] else "latin-1", "replace").rstrip("\x00")
                t["registry"].append(row)
            elif kind.startswith("net_"):
                if ev.get("data_ref"):
                    row["data"] = _data(report, ev["data_ref"])[:1024].decode("latin-1")
                t["network"].append(row)
            elif kind in ("process_create", "thread_inject", "thread_create"):
                t["processes"].append(row)
            elif kind == "module_load":
                t["modules"].append(row)
            elif kind == "exception":
                t["exceptions"].append(row)
            else:
                t["memory"].append(row)
            t["categories"][cat] = t["categories"].get(cat, 0) + 1
        for dc in run.get("dynamic_code") or []:
            for n, c in enumerate(dc.get("contents") or []):
                _dump(t, _data(report, c.get("data_ref")), f"dyncode_{_hx(dc.get('region'))}_{n}.bin",
                      f"code generated at run time (region {_hx(dc.get('region'))}, {dc.get('tag') or ''})")
        for r in (run.get("memory") or {}).get("layout") or []:
            d = _data(report, r.get("data_ref"))
            if d[:2] == b"MZ" and not r.get("module"):
                _dump(t, d, f"mem_{_hx(r.get('base'))}.bin", f"PE image in memory ({r.get('tag') or 'region'} {_hx(r.get('base'))})")
        for f in run.get("dropped_files") or []:
            _dump(t, _data(report, f.get("data_ref")), Path(str(f.get("path", "dropped")).replace("\\", "/")).name,
                  f"file written by the sample: {f.get('path')}")
    if cut:                                     # that limit is the grace running out, not a failure of the run
        t["errors"] = [e for e in t["errors"] if e.get("type") != "per_run_time_limit"]
    s = report.get("strings") or {}
    mem = s.get("in_memory") or {}
    t["strings"] = {"ansi": [x for x in mem.get("ansi") or [] if not _emulator_string(x)][:MAX_STRINGS],
                    "unicode": [x for x in mem.get("unicode") or [] if not _emulator_string(x)][:MAX_STRINGS]}
    for p in report.get("processes") or []:
        t["processes"].append({"op": "process", "pid": p.get("pid"), "parent_pid": p.get("parent_pid"),
                               "path": p.get("path"), "command_line": p.get("command_line")})


_SYSCALL = re.compile(r"^(?:0x[0-9a-f]+:\s*)?(\w+)\((.*)\)\s*=\s*(\S+)", re.IGNORECASE)
_QL_CAT = {"open": "file", "openat": "file", "read": "file", "write": "file", "unlink": "file", "rename": "file",
           "socket": "network", "connect": "network", "sendto": "network", "recvfrom": "network", "send": "network",
           "execve": "process", "fork": "process", "clone": "process", "kill": "process", "ptrace": "anti-analysis",
           "mmap": "memory", "mprotect": "memory", "nanosleep": "anti-analysis", "clock_nanosleep": "anti-analysis"}


def _qiling(result: dict, t: dict) -> None:
    for line in result.get("syscalls") or []:
        m = _SYSCALL.match(line.strip())
        if not m:
            t["log"].append(line)
            continue
        name = m.group(1)
        t["calls"].append({"i": len(t["calls"]), "run": 0, "api": name, "args": [m.group(2)], "ret": m.group(3),
                           "pc": "", "ra": "", "pid": None, "tid": None, "calls": 1,
                           "cat": _QL_CAT.get(name.lower(), "other")})


_SHELL_CRT = {"system", "_wsystem", "_popen", "_wpopen", "_spawnl", "_execl", "_spawnlp", "_execlp"}
_BOXJS_CAT = {"Run": "process", "UrlFetch": "network", "FileWrite": "file", "ADODBStream": "file", "FileRead": "file",
              "Environ": "discovery", "Sleep": "anti-analysis", "NewActiveXObject": "loading", "WMI": "discovery",
              "Registry": "registry", "RegWrite": "registry", "RegRead": "registry", "Exec": "process",
              "ShellExecute": "process", "Download": "network"}
_BOXPS_CAT = {"network": "network", "file_system": "file", "process": "process", "file_exec": "process",
              "script_exec": "process", "code_import": "loading", "code_create": "loading", "binary_import": "loading",
              "memory": "memory", "environment_probe": "discovery", "new_object": "other"}


def _short(v: Any, n: int = 300) -> str:
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s if len(s) <= n else s[:n] + "…"


def _wsh(events: list, t: dict) -> None:
    """The own WSH / ActiveX model's events (js_sandbox): objects created, calls, URLs, files written."""
    for e in events if isinstance(events, list) else []:
        if not isinstance(e, dict):
            continue
        kind, name, args = str(e.get("kind") or "?"), str(e.get("name") or ""), e.get("args") or []
        if kind == "drop_b64":
            args = [f"{len(str(args[0])) * 3 // 4} bytes"] if args else []
        low = name.lower()
        cat = ("network" if kind == "url" or "xmlhttp" in low or "winhttp" in low
               else "file" if kind in ("drop", "drop_b64") or "filesystemobject" in low or "adodb" in low
               else "process" if re.search(r"\.(run|exec|shellexecute|create)$", low)
               else "registry" if ".reg" in low
               else "discovery" if "wmi" in low or "environment" in low
               else "loading" if kind == "activex" else "other")
        n = len(t["calls"])
        t["calls"].append({"i": n, "run": 0, "api": f"wsh.{name or kind}", "args": [_short(a) for a in args][:6],
                           "ret": "", "pc": "", "ra": "", "pid": None, "tid": None, "calls": 1, "cat": cat, "note": kind})
        if cat == "process" and kind == "call" and args:
            t["processes"].append({"op": "process_create", "i": n, "command_line": str(args[0])})
        elif kind in ("drop", "drop_b64"):
            t["files"].append({"op": "file_write", "i": n, "path": name,
                               "sample": str(args[0])[:256] if kind == "drop" and args else ""})
        elif kind == "url":
            t["network"].append({"op": "http_request", "i": n, "url": str(args[1] if len(args) > 1 else (args or [""])[0]),
                                 "server": "", "query": ""})


def _boxjs(iocs: list, t: dict) -> None:
    """box-js IOC.json: what the script did, in order (files it wrote, commands it ran, URLs it fetched…)."""
    for i in iocs if isinstance(iocs, list) else []:
        if not isinstance(i, dict) or i.get("type") in ("Sample Name", "NewResource"):
            continue
        typ, v = str(i.get("type") or "?"), i.get("value")
        if typ == "ADODBStream" and not isinstance(v, dict):
            continue                                    # the stream's bytes: the FileWrite that follows has the file
        cat = _BOXJS_CAT.get(typ) or ("registry" if "reg" in typ.lower() else "network" if "url" in typ.lower() else "other")
        n = len(t["calls"])
        args = [_short(v.get(k)) for k in ("command", "url", "file", "name", "key", "value") if isinstance(v, dict) and v.get(k)] \
            if isinstance(v, dict) else [_short(v)]
        t["calls"].append({"i": n, "run": 0, "api": f"box-js.{typ}", "args": args or [_short(v)],
                           "ret": "", "pc": "", "ra": "", "pid": None, "tid": None, "calls": 1, "cat": cat,
                           "note": i.get("description") or ""})
        if typ == "Run" and isinstance(v, dict):
            t["processes"].append({"op": "process_create", "i": n, "command_line": v.get("command")})
        elif typ == "FileWrite" and isinstance(v, dict):
            t["files"].append({"op": "file_write", "i": n, "path": v.get("file"),
                               "sample": str(v.get("contents") or "")[:256]})
        elif cat == "network":
            url = v.get("url") if isinstance(v, dict) else v
            t["network"].append({"op": "http_request", "i": n, "url": url, "server": "", "query": ""})
        elif cat == "registry":
            t["registry"].append({"op": "reg_write_value" if "write" in typ.lower() else "reg_open_key", "i": n,
                                  "path": (v.get("key") if isinstance(v, dict) else v), "data": _short(
                                      v.get("value") if isinstance(v, dict) else "")})


def _winmock(events: list, t: dict) -> None:
    """winmock: the script ran with its own interpreter; every call into Windows, as the model answered it."""
    for e in events if isinstance(events, list) else []:
        if not isinstance(e, dict):
            continue
        n = len(t["calls"])
        t["calls"].append({"i": n, "run": 0, "api": str(e.get("api") or "?"), "args": list(e.get("args") or []),
                           "ret": e.get("ret") or "", "pc": "", "ra": "", "pid": None, "tid": None, "calls": 1,
                           "cat": e.get("cat") or "other", "note": e.get("note") or ""})
        op = e.get("op")
        if str(e.get("api") or "").endswith("evaluator.error"):
            t["highlights"].append({"cat": "emulator", "i": n, "text": f"the evaluator stopped: "
                                    f"{_short(str((e.get('args') or [''])[0]), 300)}"})
        if op == "process_create":
            t["processes"].append({"op": op, "i": n, "command_line": e.get("command_line")})
        elif op in ("file_write", "file_create", "file_delete", "file_read"):
            t["files"].append({"op": op, "i": n, "path": e.get("path") or str((e.get("args") or [""])[0])})
        elif op in ("http_request", "connect"):
            t["network"].append({"op": op, "i": n, "url": e.get("url"), "server": "", "query": ""})
        elif op in ("reg_write_value", "reg_open_key", "reg_delete"):
            t["registry"].append({"op": "reg_delete_value" if op == "reg_delete" else op, "i": n, "path": e.get("path"),
                                  "data": e.get("data") or ""})
        first = str((e.get("args") or [""])[0])
        if e.get("api") == "script" and first.startswith("error:"):
            # its own error, or something of Windows the model lacks: what comes after was not seen
            t["errors"].append({"type": "script", "message": first[7:]})
            t["highlights"].append({"cat": "emulator", "i": n, "text": f"the script stopped with an error, what comes after it was "
                                    f"not seen: {_short(first[7:], 300)}"})
        if e.get("note") and e.get("op") != "process_create" \
                and not re.match(r"would run \(recorded, not run\)", e["note"]) \
                and any(w in e["note"] for w in ("would run", "into another process", "hollowing", "made executable")):
            # a launch's "would run (recorded, not run)" is the process highlight already, not code in memory
            t["highlights"].append({"cat": "memory" if "run" in e["note"] else "process", "i": n,
                                    "text": f"{e.get('api')}: {e['note']}"})


def _listed(v) -> list:
    """A box-ps property as a list: it writes a lone value as a string, not as a list of one."""
    return list(v) if isinstance(v, (list, tuple)) else [v] if v else []


def _boxps_path(v: str) -> str:
    """``/C_DRIVE/Users/victim/x.exe`` (box-ps's stand-in for the disk) → ``C:\\Users\\victim\\x.exe``."""
    m = re.match(r"[\\/]([A-Za-z])_DRIVE(?=[\\/]|$)(.*)", str(v), re.S)
    return f"{m.group(1).upper()}:" + m.group(2).replace("/", "\\") if m else str(v)


def _boxps_command(a: dict) -> str:
    """What Start-Process launches, with its values; the line of the script (variables and all) when unknown."""
    par = a.get("Parameters") if isinstance(a.get("Parameters"), dict) else {}
    exe = _boxps_path(par.get("FilePath") or "")
    if not exe:
        return _short(a.get("Line") or "")
    args = " ".join(_boxps_path(x) for x in _listed(par.get("ArgumentList")))
    return _short((f'"{exe}"' if " " in exe else exe) + (f" {args}" if args else ""))


def _boxps(report: dict, t: dict) -> None:
    """box-ps report.json: every action of the script (cmdlet / .NET call), with the line that did it."""
    for a in (report or {}).get("Actions") or []:
        if not isinstance(a, dict):
            continue
        beh = list(a.get("Behaviors") or [])
        sub = list(a.get("SubBehaviors") or [])
        props = a.get("BehaviorProps") or {}
        cat = next((_BOXPS_CAT[b] for b in beh if b in _BOXPS_CAT), "other")
        n = len(t["calls"])
        args = [_short(a.get("Line") or "")]
        for k in ("uri", "paths", "processes", "files", "script", "code"):
            if props.get(k):
                vals = [_boxps_path(x) if k in ("paths", "processes", "files") else x for x in _listed(props[k])]
                args.append(_short(vals[0] if len(vals) == 1 else vals))
        t["calls"].append({"i": n, "run": 0, "api": str(a.get("Actor") or "?"), "args": args, "ret": "", "pc": "",
                           "ra": "", "pid": None, "tid": None, "calls": 1, "cat": cat,
                           "note": ", ".join(beh + sub)})
        if "network" in beh:
            for u in _listed(props.get("uri")):
                t["network"].append({"op": "http_request", "i": n, "url": u, "server": "", "query": ""})
        if "file_system" in beh and ("file_write" in sub or "file_delete" in sub):
            for pth in _listed(props.get("paths")):
                t["files"].append({"op": "file_write" if "file_write" in sub else "file_delete", "i": n,
                                   "path": _boxps_path(pth)})
        if beh and set(beh) & {"process", "file_exec", "script_exec"} and "start_process" in sub + beh:
            t["processes"].append({"op": "process_create", "i": n, "command_line": _boxps_command(a)})
    probes = (report or {}).get("EnvironmentProbes") or {}
    if probes:
        t["log"].append("environment probes: " + _short(probes, 1000))


def _dump(t: dict, data: bytes, name: str, source: str) -> None:
    if not data or len(data) > MAX_DUMP or t["_dump_bytes"] + len(data) > MAX_DUMPS_TOTAL:
        return
    sha = hashlib.sha256(data).hexdigest()
    if any(d["sha256"] == sha for d in t["dumps"]) or sha in t.get("_made", ()):
        return
    name = re.sub(r"[^\w.\-]", "_", name)[:80] or "dump.bin"
    if any(d["name"] == name for d in t["dumps"]):
        name = f"{sha[:8]}_{name}"
    t["_pending"].append((name, data))
    t["_dump_bytes"] += len(data)
    t["dumps"].append({"name": name, "source": source, "size": len(data), "sha256": sha,
                       "pe": data[:2] == b"MZ", "yara": [], "c2": []})


_COMPILED: list = []


def _yara():
    if not _COMPILED:
        try:
            from .. import yara_engine
            _COMPILED.append(yara_engine.compile_rules()[0])
        except Exception:  # noqa: BLE001
            _COMPILED.append(None)
    return _COMPILED[0]


def _scan_file(p: Path, d: dict) -> None:
    """YARA rules and C2 configurations of one dumped file, into ``d``."""
    compiled = _yara()
    if compiled is not None:
        try:
            from .. import yara_engine
            d["yara"] = sorted({m["rule"] for m in yara_engine.scan_path(compiled, p, set())})
        except Exception:  # noqa: BLE001, S110
            pass
    try:
        from .. import c2
        d["c2"] = [{"family": c.get("family"), "c2": c.get("c2") or []} for c in c2.scan_object(p, p.read_bytes())]
    except Exception:  # noqa: BLE001, S110
        pass


def _scan_dumps(t: dict, ddir: Path) -> None:
    if not t["dumps"]:
        return
    ddir.mkdir(parents=True, exist_ok=True)
    for name, data in t["_pending"]:
        (ddir / name).write_bytes(data)
    for d in t["dumps"]:
        _scan_file(ddir / d["name"], d)


MEMDUMP_DIR = "memdump"
_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def _region_strings(data: bytes, limit: int = 4000) -> list[str]:
    out = [m.group().decode() for m in _ASCII.finditer(data)][:limit]
    out += [m.group().decode("utf-16-le") for m in _WIDE.finditer(data)][:limit]
    return out


def _memdump(t: dict, zdata: bytes, run_dir: Path) -> None:
    """The sample's process memory (memdump.zip from the runner): each region on disk under memdump/, with
    YARA, C2 and the strings that feed the IOCs."""
    try:
        z = zipfile.ZipFile(io.BytesIO(zdata))
        idx = json.loads(z.read("index.json"))
    except (zipfile.BadZipFile, KeyError, ValueError, OSError):
        t["memdump"] = {"regions": [], "skipped": ["memdump.zip could not be read"]}
        return
    mdir = run_dir / MEMDUMP_DIR
    mdir.mkdir(parents=True, exist_ok=True)
    regions = []
    for r in idx.get("regions") or []:
        name = re.sub(r"[^\w.\-]", "_", str(r.get("file", "")))[:80]
        try:
            data = z.read(r["file"])
        except (KeyError, OSError, zipfile.BadZipFile):
            continue
        p = mdir / name
        p.write_bytes(data)
        row = {**{k: r.get(k) for k in ("tag", "base", "size", "origin", "perms", "pid")}, "file": name,
               "sha256": hashlib.sha256(data).hexdigest(), "yara": [], "c2": []}
        _scan_file(p, row)
        if r.get("unchanged"):
            # a module image exactly as it was loaded: its strings are the file's (static analysis has them),
            # not something the run produced; YARA / C2 still look at it
            row["unchanged"] = True
            row["origin"] = f"{row.get('origin') or 'image'} (as loaded)"
        else:
            t["_memstrings"] += [s for s in _region_strings(data) if not _emulator_string(s) and s not in t["_static"]]
        regions.append(row)
    t["memdump"] = {"regions": regions, "skipped": idx.get("skipped") or []}


# speakeasy gives the process a fake environment (user speakeasy_user, host speakeasy_host…): not the sample's
_ENV_KEYS = {"comspec", "systemroot", "windir", "temp", "tmp", "userprofile", "systemdrive", "allusersprofile",
             "programdata", "programfiles", "programfiles(x86)", "commonprogramfiles", "public", "appdata",
             "localappdata", "homedrive", "homepath", "username", "computername", "path", "pathext", "os",
             "number_of_processors", "processor_architecture", "userdomain", "logonserver", "sessionname"}


def _emulator_string(s: str) -> bool:
    low = s.strip().lower()
    if "speakeasy" in low or sum(ch.isalnum() for ch in low) < 4:
        return True
    key = low.split("=", 1)[0]
    return "=" in low and key in _ENV_KEYS


# the addresses speakeasy answers DNS queries with (its default network config): made up, not the sample's
EMULATOR_IPS = {"10.1.2.3"}


def _iocs(t: dict) -> None:
    texts = []
    from urllib.parse import urlsplit
    # hosts of the URLs the sample used: in its network events (box-js / box-ps) or in the API calls' arguments
    # (speakeasy puts the URL in InternetOpenUrl / URLDownloadToFile, not in its net_http event)
    seen_urls = [str(n.get("url")) for n in t["network"] if n.get("url")]
    for c in t["calls"]:
        seen_urls += re.findall(r"(?i)\bhttps?://[^\s\"'<>]+", " ".join(str(a) for a in c.get("args") or []))
    url_hosts = set()
    for u in seen_urls:
        try:
            url_hosts.add((urlsplit(u).hostname or "").lower())
        except ValueError:
            continue
    for n in t["network"]:
        texts.append(" ".join(str(n.get(k) or "") for k in ("query", "server", "headers", "url", "data")
                              + (() if n.get("op") == "net_dns" else ("response",))))
        # host:port of a raw connection; not when the sample's own URL to that host is already there
        if n.get("server") and str(n["server"]).lower() not in url_hosts:
            texts.append(f"{n.get('proto') or 'tcp'}://{n['server']}:{n.get('port')}/")
    # what the sample did, not the emulator's own environment (in-memory strings list its fake user / paths)
    # (box-ps: the script's line and the values it used apart, or both would read as one command that never ran)
    texts += [("\n" if t.get("tool") == "box-ps" else " ").join(str(a) for a in c["args"]) for c in t["calls"]]
    texts += [" ".join(str(x.get(k) or "") for k in ("path", "value_name", "data", "sample", "command_line"))
              for x in t["files"] + t["registry"] + t["processes"]]
    try:
        from .. import ioc
        sources = [{"module": "dynamic", "location": "seen in emulation", "text": "\n".join(texts)}]
        if t["_memstrings"]:
            sources.append({"module": "dynamic", "location": "seen in emulation (process memory dump)",
                            "text": "\n".join(t["_memstrings"][:200000])})
        found = ioc.extract(sources)
    except Exception:  # noqa: BLE001
        found = {"iocs": []}
    # the emulator's own image path and hex renderings of buffers are not indicators
    own = {str(p.get("path") or "").lower() for p in t["processes"] if p.get("path")}
    # a value only in the arguments we gave (the command line) is ours, not the sample's: kept only if the sample used it
    # in a network, file, registry or process call
    arg = str(t.get("arguments") or "").lower()
    used = " ".join([str(v) for n in t["network"] for v in n.values()]
                    + [" ".join(map(str, c["args"])) for c in t["calls"]
                       if c["cat"] in ("network", "file", "registry", "process")]).lower()
    found["iocs"] = [i for i in found.get("iocs") or []
                     if not (arg and str(i.get("value", "")).lower() in arg and str(i.get("value", "")).lower() not in used)]
    t["iocs"] = [dict(i, seen_in_emulation=True) for i in found.get("iocs") or []
                 if i.get("type") != "hash_like" and str(i.get("value", "")).lower() not in own
                 # a line with its variables unread: the values are in the trace (URL, path, command line)
                 and not (t.get("tool") == "box-ps" and i.get("type") == "command"
                          and re.search(r"\$\{?[A-Za-z_]", str(i.get("value"))))
                 and not (i.get("type") == "ipv4" and str(i.get("value")) in EMULATOR_IPS)]


_SANDBOX_TMP = re.compile(r"^/tmp/(?:dtx-[A-Za-z0-9_]+/)?(?=[^/])")


def windows_temp(path: object) -> object:
    """``/tmp/dtx-xxxx/a/b.txt`` (the sandbox's temp folder) → ``%TEMP%\\a\\b.txt``; anything else as it is."""
    if not isinstance(path, str) or not _SANDBOX_TMP.match(path):
        return path
    return "%TEMP%\\" + _SANDBOX_TMP.sub("", path).replace("/", "\\")


ESCAPE = "possible escape attempt / activity outside the emulator"
_LOOP4 = re.compile(r"^127\.\d+\.\d+\.\d+:\d+$")


def runner_loopback(sock: dict) -> bool:
    """box-js's own helper: its synchronous downloads (sync-rpc) start a second node that listens on 127.0.0.1
    and is called from the first. A TCP socket of node on 127.0.0.0/8, listening or connected to 127.0.0.0/8, is
    that, not the script (it runs in box-js's VM, with no sockets of its own); the namespace has no other
    interface, so nothing of it can leave. Anything else (another tool, UDP, 0.0.0.0, a remote address) stays a
    possible escape."""
    local, remote = str(sock.get("local") or ""), str(sock.get("remote") or "")
    return (str(sock.get("comm") or "") in ("node", "nodejs") and str(sock.get("proto")) == "tcp"
            and bool(_LOOP4.match(local))
            and (bool(_LOOP4.match(remote)) or (remote == "0.0.0.0:0" and sock.get("state") == "listen")))


_SYNC_RPC_NC = re.compile(r"^nc 127\.\d+\.\d+\.\d+ \d+$")


def runner_ping(proc: dict) -> bool:
    """sync-rpc's liveness check: node runs ``nc 127.0.0.1 <port>`` to ping its own helper (box-js)."""
    return (str(proc.get("comm") or "") == "nc" and str(proc.get("parent") or "") in ("node", "nodejs")
            and bool(_SYNC_RPC_NC.match(str(proc.get("cmdline") or "").strip())))


_BOXPS_CMD = re.compile(r"^(?:/usr/bin/)?timeout --foreground \d+ pwsh -noni \./working_\d+/harnessed_script\.ps1$")


def runner_boxps(proc: dict) -> bool:
    """box-ps starting the script it has instrumented (``timeout … pwsh … harnessed_script.ps1``): that is the run."""
    return (str(proc.get("comm") or "") == "timeout" and str(proc.get("parent") or "") == "pwsh"
            and bool(_BOXPS_CMD.match(str(proc.get("cmdline") or "").strip())))


def watch_split(watch: dict) -> tuple[dict, list]:
    """The watch without the runner's own loopback traffic (box-js's sync-rpc helper, the nc that pings it), and
    those apart (informational)."""
    procs = [p for p in (watch or {}).get("processes") or [] if isinstance(p, dict)]
    pings = [p for p in procs if runner_ping(p)]
    pings += [p for p in procs if runner_boxps(p)][:1]           # it starts it once: a second one is not box-ps
    ping_pids = {p.get("pid") for p in pings}
    socks = [k for k in (watch or {}).get("sockets") or [] if isinstance(k, dict)]
    own = [k for k in socks if runner_loopback(k) or (k.get("pid") in ping_pids and k.get("comm") == "nc"
                                                     and _LOOP4.match(str(k.get("local") or ""))
                                                     and _LOOP4.match(str(k.get("remote") or "")))]
    rest = {k: v for k, v in (watch or {}).items() if k not in ("sockets", "processes")}
    rest["processes"] = [p for p in procs if p not in pings]
    rest["sockets"] = [k for k in socks if k not in own]
    return {k: v for k, v in rest.items() if v}, own + [dict(p, proto="process") for p in pings]


_ARGV_API = re.compile(r"(?i)(?:GetCommandLine[AW]|CommandLineToArgvW|__w?getmainargs|__p___w?argv|_[aw]cmdln)$")
_ARG_KIND = ((re.compile(r"(?i)<\s*url\b|\burl\b|https?://"), "http://test.example/"),
             (re.compile(r"(?i)<\s*(?:ip|addr\w*)\b"), "192.0.2.1"),
             (re.compile(r"(?i)<\s*(?:host|domain|server)\b"), "test.example"),
             (re.compile(r"(?i)<\s*port\b"), "8080"),
             (re.compile(r"(?i)<\s*(?:file|path|input|dir\w*)\b"), "sample.bin"),
             (re.compile(r"(?i)\b(?:number|integer|unsigned|decimal|hex\w*)\b"), "1"))


def _usage_hint(t: dict, result: dict) -> None:
    """A program that reads its command line, writes to the console and ends in a few calls with a non-zero
    ExitProcess ran its usage message: what it does with arguments is not in this run (given no arguments), or it
    did not accept the ones it got (given some). The hint says so, with the argument its own usage text (strings of
    the sample: the ``usage`` line and the lines that describe each argument) points to when it names one."""
    if t["errors"]:
        return
    given = str(result.get("arguments") or "")
    calls = t["calls"]
    names = [str(c["api"]).rsplit(".", 1)[-1] for c in calls]
    if not 0 < len(calls) <= 40 or not any(_ARGV_API.search(n) for n in names):
        return
    if not any(n in ("WriteFile", "WriteConsoleA", "WriteConsoleW") for n in names):
        return
    ends = [c for c, n in zip(calls, names) if n in ("ExitProcess", "exit", "_exit")]
    try:
        code = int(str(ends[-1]["args"][0]), 0) if ends and ends[-1]["args"] else 0
    except ValueError:
        code = 0
    if not code or (t["summary"].get("instructions") or 0) > 200000:
        return
    usage = next((x for x in t["_static"] if re.match(r"(?i)\s*usage\b", x)), "")
    # "  x: 32-bit unsigned number": the lines that describe the arguments
    ctx = usage + " " + " ".join(x for x in t["_static"] if re.match(r"\s{1,6}[\w<-]+:\s", x))
    sug = next((v for rx, v in _ARG_KIND if rx.search(ctx) and v != given), "")
    t["usage_hint"] = {"exit_code": code, "calls": len(calls), "usage": usage[:200], "suggested": sug,
                       "given": bool(given)}
    t["summary"]["needs_arguments"] = True                  # the runs list shows a chip with it
    first = ("the program read its command line, wrote to the console and ended with exit code "
             f"{code} after only {len(calls)} API calls: ")
    first += (f"it printed its usage although it was given arguments ({given[:80]!r}): it did not accept them, so what "
              "it really does is not in this run. Run it again with others" if given else
              "it probably printed its usage because it got no arguments, so what it really does is not in this run. "
              "Run it again with arguments")
    t["highlights"].append({"cat": "emulator", "i": None,
                            "text": first + (f" (its own usage line: {usage[:120]!r}; try {sug})" if sug and usage else
                                             f" (try {sug})" if sug else
                                             f" (its own usage line: {usage[:120]!r})" if usage else "")})


def build(result: dict | None, run_dir: Path, dropped_zip: bytes = b"", memdump_zip: bytes = b"",
          static: list[bytes] | None = None, files: list[tuple[str, bytes]] | None = None,
          state: str = "") -> dict:
    """``static``: the sample and its files as on disk; strings they already carry are not reported as seen in
    emulation (static analysis has them), only what the run produced. ``files`` (name, bytes) and the run's
    ``state``: a run that got nowhere inside a script interpreter has its script resolved statically."""
    result = result or {}
    t: dict[str, Any] = {"tool": result.get("tool"), "summary": {"instructions": 0}, "categories": {},
                         "calls": [], "highlights": [], "files": [], "registry": [], "network": [], "processes": [],
                         "modules": [], "memory": [], "resolved": [], "strings": {}, "exceptions": [], "errors": [],
                         "runs": [], "dumps": [], "iocs": [], "log": [], "memdump": None,
                         "_pending": [], "_dump_bytes": 0, "_memstrings": [], "_static": set()}
    for blob in static or []:
        t["_static"].update(_region_strings(blob, limit=200000))
    # inert files the sandbox made to answer a download: not the sample's, so not dumps for Nested
    t["_made"] = {s.get("sha256") for s in result.get("served") or [] if s.get("builtin")}
    if result.get("tool") == "speakeasy":
        _speakeasy(result.get("report") or {}, t)
    elif result.get("tool") == "qiling":
        _qiling(result, t)
    elif result.get("tool") == "box-js":
        _boxjs(result.get("report") or [], t)
    elif result.get("tool") == "wsh-model":
        _wsh(result.get("report") or [], t)
    elif result.get("tool") == "box-ps":
        _boxps(result.get("report") or {}, t)
    elif result.get("tool") in ("winmock", "evaluator", "dotnet", "java"):
        _winmock(result.get("report") or [], t)
    if result.get("tool") in ("box-js", "box-ps", "winmock", "evaluator", "dotnet", "java") and result.get("log"):
        t["log"] += [ln for ln in str(result["log"]).splitlines() if ln.strip()][-200:]
    if result.get("wsh_model_error"):
        t["errors"].append({"type": "tool", "message": str(result["wsh_model_error"])})
    if result.get("tool") == "box-js" and result.get("exit_code") not in (0, None) and not t["calls"]:
        lines = [ln.strip() for ln in str(result.get("log") or "").splitlines() if re.match(r"\s*\w*Error\b", ln)]
        t["errors"].append({"type": "tool", "message": "box-js stopped before running the script"
                            + (f": {lines[0][:300]}" if lines else f" (exit code {result.get('exit_code')})")})
    if result.get("tool_error"):
        t["errors"].append({"type": "tool", "message": str(result["tool_error"]) + ": nothing it did was recorded"})
    if dropped_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(dropped_zip)) as z:
                for info in z.infolist():
                    if not info.is_dir() and info.file_size <= MAX_DUMP and info.filename != "speakeasy_manifest.json":
                        _dump(t, z.read(info), Path(info.filename).name,
                              (result.get("origins") or {}).get(info.filename) or f"file written by the sample: {info.filename}")
        except (zipfile.BadZipFile, OSError, RuntimeError):
            pass
    if result.get("tool") in ("winmock", "dotnet", "java", "evaluator"):
        # the sample asked Python / .NET / Java for its temp folder and got the sandbox's (Linux) one: shown as
        # Windows would have it; the real path stays in the call
        for f in t["files"]:
            win = windows_temp(f.get("path"))
            if win != f.get("path"):
                f["sandbox_path"], f["path"] = f.get("path"), win
    for c in t["calls"]:
        fn = c["api"].rsplit(".", 1)[-1].lower()
        if fn in _SHELL_CRT and c["args"]:
            # the C runtime's own way to start a command (not run by the emulator: shown as what it asked for)
            c["cat"] = "process"
            t["processes"].append({"op": "process_create", "i": c["i"], "command_line": str(c["args"][0]),
                                   "path": f"via {c['api']}"})
    for c in t["calls"]:
        t["categories"][c["cat"]] = t["categories"].get(c["cat"], 0) + c["calls"]
        if c["cat"] in HIGHLIGHT:
            t["highlights"].append({"cat": c["cat"], "i": c["i"], "text": f"{c['api']}({', '.join(map(str, c['args']))[:300]})"})
    for r in t["registry"]:
        if r["op"] in ("reg_write_value", "reg_create_key", "reg_delete_key", "reg_delete_value"):
            persist = bool(RUN_KEY.search(str(r.get("path", ""))))
            t["highlights"].append({"cat": "persistence" if persist else "registry", "i": r["i"],
                                    "text": f"{r['op']} {r.get('path')} {r.get('value_name') or ''} {r.get('data') or ''}".strip()})
    for f in t["files"]:
        if f["op"] in ("file_write", "file_delete", "file_create"):
            start = f["op"] != "file_delete" and re.search(r"(?i)\\Start Menu\\Programs\\Startup\\[^\\]+$", str(f.get("path") or ""))
            t["highlights"].append({"cat": "persistence" if start else "file", "i": f["i"], "text": f"{f['op']} {f.get('path')}"
                                    + (" (Startup folder: runs at every sign-in)" if start else "")})
    lit = {(h["cat"], h["i"]) for h in t["highlights"] if h.get("i") is not None}
    for n in t["network"]:
        if ("network", n["i"]) in lit:
            continue                             # the call's own highlight already says it (with its URL)
        t["highlights"].append({"cat": "network", "i": n["i"], "text": f"{n['op']} "
                                f"{n.get('query') or n.get('server') or n.get('url') or ''}"
                                f"{':' + str(n['port']) if n.get('port') else ''}".strip()})
    if t["resolved"]:
        t["highlights"].append({"cat": "loading", "i": None, "text": f"{len(set(t['resolved']))} APIs resolved with GetProcAddress"})
    t["highlights"].sort(key=lambda h: (h["i"] is None, h["i"] or 0))
    t["resolved"] = sorted(set(t["resolved"]))
    if result.get("tool") == "speakeasy":
        _usage_hint(t, result)
    from . import fallback
    fallback.run(t, result, files, state, _dump)
    _scan_dumps(t, run_dir / "dumps")
    if memdump_zip:
        _memdump(t, memdump_zip, run_dir)
    comps = result.get("companions") or []
    if comps:
        loaded_names = {str(r.get("name") or "").lower() for r in t["runs"]} | {
            str(m.get("path") or m.get("name") or "").lower().rsplit("\\", 1)[-1] for m in t["modules"]}
        # files of the set the sample opened or read next to itself (its configuration, its payload)
        folder = {str(p.get("path") or "").lower().rpartition("\\")[0] for p in t["processes"] if p.get("op") == "process"}
        used: dict[str, dict] = {}
        for f in t["files"]:
            p = str(f.get("path") or "").lower()
            if f.get("op") == "file_read":
                for d in folder:                  # next to the sample or in a sub-folder (its path from there)
                    if d and p.startswith(d + "\\"):
                        used.setdefault(p[len(d) + 1:], f)
        t["companions"] = []
        for c in comps:
            n = c["name"].lower().replace("/", "\\")
            read = used.get(n)
            n = n.rpartition("\\")[2]
            stem = n.removesuffix(".dll")
            loaded = stem in loaded_names or n in loaded_names
            t["companions"].append({**c, "loaded": loaded, "read": bool(read)})
            if read:
                t["highlights"].append({"cat": "file", "i": read.get("i"), "text": f"{c['name']} read by the sample from its own folder"
                                        + (f" ({read['size']} bytes)" if read.get("size") else "")})
            if loaded and n.endswith(".dll"):
                t["highlights"].append({"cat": "loading", "i": None,
                                        "text": f"{c['name']} loaded from the sample's own folder (side-loading)"})
        t["highlights"].sort(key=lambda h: (h["i"] is None, h["i"] or 0))
    if result.get("note"):
        t["log"].append(str(result["note"]))
    watch, own_socks = watch_split(result.get("watch") or {})
    for k in own_socks:
        if k.get("proto") == "process":
            t["log"].append(f"the runner's own {k.get('cmdline')} (pid {k.get('pid')}, started by {k.get('parent')}): "
                            + ("box-ps starting the instrumented script" if runner_boxps(k) else
                               "box-js pinging its download helper on loopback") + ", not the sample")
            continue
        t["log"].append(f"the runner's own {k.get('proto')} socket on loopback {k.get('local')} ({k.get('comm')}, "
                        f"pid {k.get('pid')}): the tool talking to itself inside the namespace, not the sample")
    if watch:                                    # the runner's own watch: nothing of this should ever happen
        t["watch"] = watch
        for p in watch.get("processes") or []:
            t["highlights"].append({"cat": "escape", "i": None,
                                    "text": f"{ESCAPE}: process {p.get('comm')} (pid {p.get('pid')}, started by "
                                            f"{p.get('parent')}, {p.get('t')} s into the run) "
                                            f"{_short(p.get('cmdline') or '', 300)}"})
        for k in watch.get("sockets") or []:
            t["highlights"].append({"cat": "escape", "i": None,
                                    "text": f"{ESCAPE}: {k.get('proto')} socket {k.get('local')} → {k.get('remote')}"
                                            f"{(' ' + k['state']) if k.get('state') else ''} held by {k.get('comm')} "
                                            f"(pid {k.get('pid')}, {k.get('t')} s into the run)"})
    stubbed = result.get("stubbed") or {}
    if stubbed:
        t["stubbed"] = stubbed
        native = any(re.match(r"(?i)ntdll[^.]*\.(?:Nt|Zw)", k) for k in stubbed)
        how = "answered blindly (1; ntdll Nt* / Zw*: STATUS_NOT_IMPLEMENTED)" if native else "answered 1 blindly"
        t["highlights"].append({"cat": "emulator", "i": None,
                                "text": f"{len(stubbed)} API(s) with no emulation {how} ("
                                        + ", ".join(f"{k} ×{v}" for k, v in sorted(stubbed.items())[:12])
                                        + "): what the sample did after them may not be what it does for real"})
        unwind = sorted(k for k in stubbed if re.search(r"(?i)\bRtl(?:Unwind|VirtualUnwind|LookupFunctionEntry|"
                                                        r"CaptureContext|RestoreContext)", k))
        if unwind:
            t["highlights"].append({"cat": "emulator", "i": None,
                                    "text": f"exception unwinding is not emulated ({', '.join(unwind)}): an error "
                                            "raised inside the program (a C++ exception, a Lua error in x64 LuaJIT — "
                                            "pcall / error) goes wrong from here; what follows in the trace is not "
                                            "what the program does"})
    for u in result.get("unstuck") or []:
        t["highlights"].append({"cat": "emulator", "i": None,
                                "text": f"the sample went round {u['api']} (no emulation) {u['after']} times with the "
                                        f"same arguments: it answered {u['answer']} (a failure) from then on, and the "
                                        "sample moved on — what follows depends on that answer"})
    stuck = result.get("stuck")
    if stuck:
        t["stuck"] = stuck
        why = ("an API the emulator does answer, so probably a check that never passes here (a wait, a "
               "condition on the machine)") if stuck.get("emulated") else \
              "an API with no emulation, even after answering it a failure"
        t["highlights"].append({"cat": "emulator", "i": None,
                                "text": f"run stopped: no progress — {stuck['api']} called {stuck['calls']} times from "
                                        f"{stuck['return_address']} with the same arguments and no new call in "
                                        f"between ({why}); the rest of the program was not reached"})
    served = result.get("served") or []
    if served:
        t["served"] = served
    if result.get("responses") or served:
        t["responses"] = list(result.get("responses") or [])
        mine = [s for s in served if not s.get("builtin")]
        made = [s for s in served if s.get("builtin")]
        if mine:
            t["highlights"].append({"cat": "network", "i": None,
                                    "text": f"{len(mine)} download(s) answered with your files ("
                                            + ", ".join(f"{s['url']} ← {s['file']}" for s in mine[:6])
                                            + "): what the sample did next follows from them"})
        if made:
            t["highlights"].append({"cat": "network", "i": None,
                                    "text": f"{len(made)} download(s) answered with a built-in inert file ("
                                            + ", ".join(f"{s['url']} ← {s['file'][len('built-in: '):]}" for s in made[:6])
                                            + "): not what the server sends; give your own file for a real one"})
        if not served:
            t["highlights"].append({"cat": "network", "i": None,
                                    "text": "simulated responses were given but the sample asked for no URL they "
                                            "answer (or downloaded nothing)"})
    if result.get("rescued"):
        t["partial"] = str(result["rescued"])
    if result.get("arguments"):
        t["arguments"] = result["arguments"]
    if result.get("renamed"):
        t["renamed"] = list(result["renamed"])
    ex = result.get("exports")
    if ex:
        t["exports"] = ex
        if ex.get("not_run") and not ex.get("requested"):
            t["highlights"].append({"cat": "loading", "i": None,
                                    "text": f"{ex['functions']} exported functions: ran {len(ex.get('ran') or [])} (likely ones first), "
                                            f"{ex['not_run']} not run: pick one with 'export' to run it"})
    if result.get("memdump_error"):
        t["memdump"] = {"regions": [], "skipped": [f"memory dump failed: {result['memdump_error']}"]}
    _iocs(t)
    for d in t["dumps"]:
        if d["source"].startswith(("code generated at run time", "PE image in memory")):
            t["highlights"].append({"cat": "memory", "i": None, "text": f"{d['source']} → dump {d['name']}"})
    if t["memdump"] and t["memdump"]["regions"]:
        hits = [r for r in t["memdump"]["regions"] if r["c2"] or r["yara"]]
        for r in hits:
            t["highlights"].append({"cat": "memory", "i": None, "text": f"process memory {r['base']} ({r['origin']}): "
                                    + "; ".join([*(f"C2 {c['family']}" for c in r["c2"]), *(f"YARA {y}" for y in r["yara"])])})
    t["summary"].update(calls=sum(c["calls"] for c in t["calls"]), unique_apis=len({c["api"] for c in t["calls"]}),
                        highlights=len(t["highlights"]), dumps=len(t["dumps"]), iocs=len(t["iocs"]),
                        errors=len(t["errors"]), elapsed=result.get("elapsed"), stopped=result.get("stopped"),
                        memdump_regions=len((t["memdump"] or {}).get("regions") or []))
    from . import timeline                        # what it did, in order, as Sysmon / Windows events
    t["timeline"] = timeline.build(t)
    t.pop("_pending")
    t.pop("_memstrings")
    t.pop("_static")
    t.pop("_made", None)
    t.pop("_dump_bytes")
    return t
