"""A run's timeline, in Sysmon's terms: what the sample did, in order, as the events Windows would have logged.

There is no Windows (and no event log) in the sandbox: the timeline is built from the trace, which keeps the order
of every call and event. Each entry carries the Sysmon EventID it stands for (1 process, 3 network, 7 image load,
8 / 10 injection, 11 file, 12 / 13 registry, 22 DNS, 23 delete) or the Windows log one for what Sysmon does not
log (4104 PowerShell script block, 4698 scheduled task, 7045 service), with Sysmon's field names, so it reads like
(and can be exported next to) the EVTX of a real case. Times are not real: the emulator runs on its own clock, so
entries carry their order (``Sequence``) and the run's start, never a made-up time of day.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .trace import RUN_KEY

MAX_EVENTS = 20000
_INJECT_THREAD = ("createremotethread", "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc", "ntqueueapcthread",
                  "setthreadcontext")
_INJECT_WRITE = ("writeprocessmemory", "ntwritevirtualmemory", "virtualallocex", "mapviewofsection",
                 "unmapviewofsection")
# the current-process pseudo handle (GetCurrentProcess() = -1) or the model's "self": not another process,
# so not what Sysmon 8 / 10 report
_SELF = {"self", "-1", "0xffffffff", "0xffffffffffffffff", "4294967295", "18446744073709551615"}
_SCHTASK = re.compile(r"(?i)\bschtasks(?:\.exe)?\b.*?/create\b|Register-ScheduledTask|New-ScheduledTask")
_SERVICE = re.compile(r"(?i)\bsc(?:\.exe)?\s+create\b|New-Service\b")
NAMES = {1: "Process create", 3: "Network connection", 7: "Image loaded", 8: "CreateRemoteThread",
         10: "Process access / remote write", 11: "File created", 12: "Registry key created / deleted",
         13: "Registry value set", 22: "DNS query", 23: "File deleted", 4104: "PowerShell script block",
         4698: "Scheduled task created", 7045: "Service installed"}


def _s(v: Any, n: int = 2000) -> str:
    s = "" if v is None else v if isinstance(v, str) else json.dumps(v, default=str)
    return s if len(s) <= n else s[:n] + "…"


def build(t: dict, image: str = "") -> list[dict]:
    """The timeline of a trace (``trace.build``'s output), ordered as the run did it."""
    ev: list[tuple[float, dict]] = []

    def add(i: Any, eid: int, fields: dict, tags: tuple[str, ...] = ()) -> None:
        try:
            pos = float(i)
        except (TypeError, ValueError):
            pos = float("inf")                       # no position in the trace: after the rest
        ev.append((pos, {"EventID": eid, "Event": NAMES.get(eid, ""), "Image": image,
                         **{k: _s(v) for k, v in fields.items() if v not in (None, "")},
                         **({"Tags": list(tags)} if tags else {})}))

    for p in t.get("processes") or []:
        op = p.get("op")
        if op == "process_create":
            cmd = p.get("command_line") or ""
            tags = ("persistence",) if _SCHTASK.search(cmd) or _SERVICE.search(cmd) else ()
            add(p.get("i"), 1, {"TargetImage": p.get("path") or p.get("app"), "CommandLine": cmd,
                                "ProcessId": p.get("pid")}, tags)
            if _SCHTASK.search(cmd):
                add(p.get("i"), 4698, {"CommandLine": cmd}, ("persistence",))
            elif _SERVICE.search(cmd):
                add(p.get("i"), 7045, {"CommandLine": cmd}, ("persistence",))
        elif op == "thread_inject":
            add(p.get("i"), 8, {"TargetProcessId": p.get("pid"), "StartAddress": p.get("start_address")},
                ("injection",))
    for f in t.get("files") or []:
        op = f.get("op")
        if op in ("file_write", "file_create"):
            add(f.get("i"), 11, {"TargetFilename": f.get("path"), "Size": f.get("size")})
        elif op == "file_delete":
            add(f.get("i"), 23, {"TargetFilename": f.get("path")})
    for r in t.get("registry") or []:
        op, path = r.get("op") or "", str(r.get("path") or "")
        tags = ("persistence",) if RUN_KEY.search(path) else ()
        target = path + ("\\" + str(r["value_name"]) if r.get("value_name") else "")
        if op == "reg_write_value":
            add(r.get("i"), 13, {"EventType": "SetValue", "TargetObject": target, "Details": r.get("data")}, tags)
        elif op in ("reg_create_key", "reg_delete_key", "reg_delete_value"):
            add(r.get("i"), 12, {"EventType": {"reg_create_key": "CreateKey", "reg_delete_key": "DeleteKey"}.get(
                op, "DeleteValue"), "TargetObject": target}, tags)
    for n in t.get("network") or []:
        op = str(n.get("op") or "")
        if "dns" in op:
            add(n.get("i"), 22, {"QueryName": n.get("query") or n.get("server")})
        else:
            add(n.get("i"), 3, {"DestinationHostname": n.get("server") or n.get("query"), "DestinationPort": n.get("port"),
                                "Protocol": n.get("proto"), "Url": n.get("url")})
    for m in t.get("modules") or []:
        add(m.get("i"), 7, {"ImageLoaded": m.get("path") or m.get("name")})
    for c in t.get("calls") or []:
        fn = str(c.get("api") or "").rsplit(".", 1)[-1].lower()
        if (c.get("args") or [None])[0] is not None and str(c["args"][0]).strip().lower() in _SELF \
                and fn in _INJECT_THREAD + _INJECT_WRITE:
            continue                                 # its own memory: the trace has it, Sysmon would not
        if fn in _INJECT_THREAD:
            add(c.get("i"), 8, {"Function": c.get("api"), "Arguments": ", ".join(map(str, c.get("args") or []))},
                ("injection",))
        elif fn in _INJECT_WRITE:
            add(c.get("i"), 10, {"Function": c.get("api"), "Arguments": ", ".join(map(str, c.get("args") or []))},
                ("injection",))
    # PowerShell the run produced (box-ps layers, a stage the script hands to powershell): a script block each, at
    # the call that made it when the trace names it
    notes = [(c.get("i"), str(c.get("note") or "")) for c in t.get("calls") or []]
    for d in t.get("dumps") or []:
        name = str(d.get("name") or "")
        if name.lower().endswith((".ps1", ".psm1")):
            at = next((i for i, note in notes if name.split("_", 1)[-1] in note), None)
            add(at, 4104, {"ScriptBlockFile": name, "Source": d.get("source"), "Hash": d.get("sha256")})
    ev.sort(key=lambda x: x[0])
    out = []
    for n, (pos, e) in enumerate(ev[:MAX_EVENTS], 1):
        out.append({"Sequence": n, "TraceIndex": None if pos == float("inf") else int(pos), **e})
    return out


MAX_SCRIPT_BLOCK = 64 << 10


def jsonl(events: list[dict], run_id: str = "", start: str = "", tool: str = "", image: str = "",
          scripts: dict[str, str] | None = None) -> str:
    """One JSON object per line, Sysmon field names; ``UtcTime`` is the run's time for every event (the order is
    ``Sequence``): emulated time, not a time of day. ``image``: the sample (Sysmon's ``Image`` of what it does, the
    ``ParentImage`` of what it starts); ``scripts``: dump name → its text, as the 4104 ``ScriptBlockText`` (what
    Sigma's ps_script rules read). WinHound loads this file next to a case's EVTX."""
    lines = []
    for e in events:
        rec = {"UtcTime": start or None, "TimeIsSimulated": True, "Channel": "DocuTraceX/Dynamic",
               "RunId": run_id, "Tool": tool, **e}
        if image and not rec.get("Image"):
            rec["Image"] = image
        if rec.get("EventID") == 4104 and scripts and rec.get("ScriptBlockFile") in scripts:
            rec["ScriptBlockText"] = scripts[rec["ScriptBlockFile"]][:MAX_SCRIPT_BLOCK]
        lines.append(json.dumps(rec, ensure_ascii=False))
    return "\n".join(lines) + ("\n" if lines else "")
