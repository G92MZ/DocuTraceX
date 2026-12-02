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


def category(api: str) -> str:
    fn = api.split(".")[-1].lower()
    mod = api.split(".")[0].lower() if "." in api else ""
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
    for e in report.get("errors") or []:
        t["errors"].append({"type": e.get("type"), "message": e.get("message") or e.get("context_summary"),
                            "pc": _hx(e.get("pc")), "api": e.get("api_name") or e.get("last_api")})
    for pi, run in enumerate(report.get("runs") or []):
        t["summary"]["instructions"] += run.get("instruction_count") or 0
        t["runs"].append({"type": run.get("type"), "name": run.get("name"), "start": _hx(run.get("start_address")),
                          "instructions": run.get("instruction_count"), "api_calls": run.get("api_call_count"),
                          "return": _hx(run.get("return_value")), "error": (run.get("error") or {}).get("message")})
        if run.get("error"):
            e = run["error"]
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
    s = report.get("strings") or {}
    mem = s.get("in_memory") or {}
    t["strings"] = {"ansi": (mem.get("ansi") or [])[:MAX_STRINGS], "unicode": (mem.get("unicode") or [])[:MAX_STRINGS]}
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


def _dump(t: dict, data: bytes, name: str, source: str) -> None:
    if not data or len(data) > MAX_DUMP or t["_dump_bytes"] + len(data) > MAX_DUMPS_TOTAL:
        return
    sha = hashlib.sha256(data).hexdigest()
    if any(d["sha256"] == sha for d in t["dumps"]):
        return
    name = re.sub(r"[^\w.\-]", "_", name)[:80] or "dump.bin"
    if any(d["name"] == name for d in t["dumps"]):
        name = f"{sha[:8]}_{name}"
    t["_pending"].append((name, data))
    t["_dump_bytes"] += len(data)
    t["dumps"].append({"name": name, "source": source, "size": len(data), "sha256": sha,
                       "pe": data[:2] == b"MZ", "yara": [], "c2": []})


def _scan_dumps(t: dict, ddir: Path) -> None:
    if not t["dumps"]:
        return
    ddir.mkdir(parents=True, exist_ok=True)
    for name, data in t["_pending"]:
        (ddir / name).write_bytes(data)
    try:
        from .. import yara_engine
        compiled, _rep = yara_engine.compile_rules()
    except Exception:  # noqa: BLE001
        compiled = None
    for d in t["dumps"]:
        p = ddir / d["name"]
        if compiled is not None:
            try:
                d["yara"] = sorted({m["rule"] for m in yara_engine.scan_path(compiled, p, set())})
            except Exception:  # noqa: BLE001, S110
                pass
        try:
            from .. import c2
            d["c2"] = [{"family": c.get("family"), "c2": c.get("c2") or []} for c in c2.scan_object(p, p.read_bytes())]
        except Exception:  # noqa: BLE001, S110
            pass


def _iocs(t: dict) -> None:
    texts = []
    for n in t["network"]:
        texts.append(" ".join(str(n.get(k) or "") for k in ("query", "response", "server", "headers", "url", "data")))
        if n.get("server"):
            texts.append(f"{n.get('proto') or 'tcp'}://{n['server']}:{n.get('port')}/")
    # what the sample did, not the emulator's own environment (in-memory strings list its fake user / paths)
    texts += [" ".join(str(a) for a in c["args"]) for c in t["calls"]]
    texts += [" ".join(str(x.get(k) or "") for k in ("path", "value_name", "data", "sample", "command_line"))
              for x in t["files"] + t["registry"] + t["processes"]]
    try:
        from .. import ioc
        found = ioc.extract([{"module": "dynamic", "location": "seen in emulation", "text": "\n".join(texts)}])
    except Exception:  # noqa: BLE001
        found = {"iocs": []}
    # the emulator's own image path and hex renderings of buffers are not indicators
    own = {str(p.get("path") or "").lower() for p in t["processes"] if p.get("path")}
    t["iocs"] = [dict(i, seen_in_emulation=True) for i in found.get("iocs") or []
                 if i.get("type") != "hash_like" and str(i.get("value", "")).lower() not in own]


def build(result: dict | None, run_dir: Path, dropped_zip: bytes = b"") -> dict:
    result = result or {}
    t: dict[str, Any] = {"tool": result.get("tool"), "summary": {"instructions": 0}, "categories": {},
                         "calls": [], "highlights": [], "files": [], "registry": [], "network": [], "processes": [],
                         "modules": [], "memory": [], "resolved": [], "strings": {}, "exceptions": [], "errors": [],
                         "runs": [], "dumps": [], "iocs": [], "log": [], "_pending": [], "_dump_bytes": 0}
    if result.get("tool") == "speakeasy":
        _speakeasy(result.get("report") or {}, t)
    elif result.get("tool") == "qiling":
        _qiling(result, t)
    if dropped_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(dropped_zip)) as z:
                for info in z.infolist():
                    if not info.is_dir() and info.file_size <= MAX_DUMP and info.filename != "speakeasy_manifest.json":
                        _dump(t, z.read(info), Path(info.filename).name, f"file written by the sample: {info.filename}")
        except (zipfile.BadZipFile, OSError, RuntimeError):
            pass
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
            t["highlights"].append({"cat": "file", "i": f["i"], "text": f"{f['op']} {f.get('path')}"})
    for n in t["network"]:
        t["highlights"].append({"cat": "network", "i": n["i"], "text": f"{n['op']} {n.get('query') or n.get('server') or ''}"
                                                                     f"{':' + str(n['port']) if n.get('port') else ''}"})
    if t["resolved"]:
        t["highlights"].append({"cat": "loading", "i": None, "text": f"{len(set(t['resolved']))} APIs resolved with GetProcAddress"})
    t["highlights"].sort(key=lambda h: (h["i"] is None, h["i"] or 0))
    t["resolved"] = sorted(set(t["resolved"]))
    _scan_dumps(t, run_dir / "dumps")
    _iocs(t)
    t["summary"].update(calls=sum(c["calls"] for c in t["calls"]), unique_apis=len({c["api"] for c in t["calls"]}),
                        highlights=len(t["highlights"]), dumps=len(t["dumps"]), iocs=len(t["iocs"]),
                        errors=len(t["errors"]), elapsed=result.get("elapsed"), stopped=result.get("stopped"))
    t.pop("_pending")
    t.pop("_dump_bytes")
    return t
