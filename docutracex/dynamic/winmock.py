"""winmock: run a script with its own interpreter, its calls into Windows answered by one model.

Malware that ships an interpreter (LuaJIT, Python…) talks to Windows through the language's native bridge (LuaJIT
``ffi``, Python ``ctypes``, PowerShell ``Add-Type`` P/Invoke, Node ``koffi`` / ``ffi-napi``). Inside the sandbox those bridges are replaced by adapters to a single model of the
Windows API: memory (allocations, copies, protections), threads and callbacks (code is never run: the bytes it
would run become dumps), processes (CreateProcess, hollowing, remote writes), the registry, files and downloads
(recorded, the network is not there). The script runs at native speed, so a decoder that would take hours
instruction by instruction in the emulator finishes in seconds; what it does is recorded in order.

Python: ``urllib.request.urlopen`` / ``socket.create_connection`` / ``subprocess`` / ``os.system`` / ``open`` for
writing are recorded (no network, no process, the file kept), and the script finds the Windows it expects
(:class:`PyWindows`): a drive C:, the environment, winreg and, when PyInstaller froze it, ``sys._MEIPASS``.

Usage (inside the sandbox only): ``python3 winmock.py <lua|py|ps|node> <script> <out dir>`` → ``<out>/events.json`` and
``<out>/files/*`` (+ ``origins.json``). A language adds an adapter, never its own model.
"""

from __future__ import annotations

import builtins
import hashlib
import json
import opcode
import os
import re
import sys
import time

MAX_EVENTS = 20000
MAX_FILES = 64 << 20
EXEC_APIS = {"createthread", "createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread",
             "queueuserapc", "ntqueueapcthread", "enumsystemlocales", "enumsystemlocalesex", "enumwindows",
             "enumchildwindows", "enumdesktopwindows", "enumdatetimeformats", "enumtimeformats", "enumfonts",
             "enumfontfamilies", "callwindowproc", "certenumsystemstore", "enumsystemgeoid", "enumuilanguages",
             "settimer", "createtimerqueuetimer", "createfiber", "switchtofiber", "convertthreadtofiber",
             "etwregister"}


class Win:
    """The model: fake memory (addresses are numbers of this model), handles and every call in order."""

    def __init__(self, out: str) -> None:
        out = os.path.abspath(out)                    # the script may change the current folder
        self.out, self.events, self.files, self.size = out, [], [], 0
        self.asks = 0
        self.mem: dict[int, bytearray] = {}
        self.next = 0x10000000
        self.handles = 0x400
        self.procs: dict[int, str] = {-1 & 0xFFFFFFFFFFFFFFFF: "self", 0xFFFFFFFF: "self"}
        self.funcs: dict[int, tuple[str, str]] = {}
        self.mods: dict[str, int] = {}
        self.tick = 1000
        self._open, self._replace = open, os.replace

    # -- memory
    def alloc(self, size: int) -> int:
        size = max(1, min(int(size or 1), 256 << 20))
        base = self.next
        self.next += (size + 0xFFFF) & ~0xFFFF
        self.mem[base] = bytearray(size)
        return base

    def where(self, addr: int) -> tuple[int, int] | None:
        for base, buf in self.mem.items():
            if base <= addr < base + len(buf):
                return base, addr - base
        return None

    def write(self, addr: int, data: bytes) -> bool:
        w = self.where(addr)
        if not w:
            return False
        buf = self.mem[w[0]]
        end = min(len(buf), w[1] + len(data))
        buf[w[1]:end] = data[:end - w[1]]
        return True

    def read(self, addr: int, n: int | None = None) -> bytes:
        w = self.where(int(addr or 0))
        if not w:
            return b""
        buf = self.mem[w[0]]
        return bytes(buf[w[1]:] if n is None else buf[w[1]:w[1] + int(n)])

    def text(self, v, wide: bool = False) -> str:
        """A string argument: bytes, a str, or a model address holding a NUL-terminated string."""
        if isinstance(v, (bytes, bytearray)):
            b = bytes(v)
        elif isinstance(v, str):
            return v
        elif isinstance(v, int) and self.where(v):
            b = self.read(v, 4096)
        else:
            return ""
        if wide or (len(b) > 1 and b[1:2] == b"\0" and b[:1] != b"\0"):
            b = b[: next((i for i in range(0, len(b) - 1, 2) if b[i:i + 2] == b"\0\0"), len(b))]
            return b.decode("utf-16-le", "replace")
        return b.split(b"\0", 1)[0].decode("latin-1")

    def data(self, v, n: int | None = None) -> bytes:
        if isinstance(v, (bytes, bytearray)):
            return bytes(v)[: n if n is not None else None]
        if isinstance(v, int):
            return self.read(v, n)
        return b""

    # -- what happened
    def event(self, api: str, args: list, ret, cat: str = "other", **kw) -> None:
        if len(self.events) < MAX_EVENTS:
            self.events.append({"api": api, "args": [_short(a) for a in args], "ret": _short(ret), "cat": cat, **kw})

    def keep(self, data: bytes, name: str, origin: str) -> None:
        if not data or self.size + len(data) > MAX_FILES:
            return
        sha = hashlib.sha256(data).hexdigest()
        if any(f["sha256"] == sha for f in self.files):
            return
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:60] or "data.bin"
        arc = f"winmock/{sha[:8]}_{name}"
        os.makedirs(os.path.join(self.out, "files"), exist_ok=True)
        with open(os.path.join(self.out, "files", arc.split("/", 1)[1]), "wb") as f:
            f.write(data)
        self.files.append({"arc": arc, "origin": origin, "sha256": sha})
        self.size += len(data)

    def run_code(self, api: str, addr: int, args: list) -> int:
        """Code is never run: the bytes at ``addr`` (to the end of its allocation) are kept as what would run."""
        if addr in self.funcs:                         # a function pointer from GetProcAddress: that API
            dll, name = self.funcs[addr]
            return self.call(dll, name, args)
        code = self.read(addr)
        self.event(api, [hex(addr), *args], 1, "memory", note=f"would run {len(code)} bytes of code")
        if code.strip(b"\0"):
            ext = ".exe" if code[:2] == b"MZ" else ".bin"
            self.keep(code.rstrip(b"\0") or code, f"code_at_{addr:x}{ext}", f"code the script runs through {api}")
        return 1

    # -- the API
    def call(self, dll: str, name: str, args: list):
        api = f"{_nodll(dll or 'C')}.{name}"
        n = name.lower()
        key = n[:-1] if n.endswith(("a", "w")) and n[:-1] in _KNOWN else n
        a = list(args) + [0] * 12
        if key in ("virtualalloc", "localalloc", "globalalloc"):
            ret = self.alloc(int(a[1] or 0))
            self.event(api, args, hex(ret), "memory")
            return ret
        if key in ("virtualallocex", "virtualalloc2"):
            ret = self.alloc(int(a[2] or 0))
            self.event(api, args, hex(ret), "memory", note=f"in process {self.procs.get(a[0], hex(a[0] or 0))}")
            return ret
        if key in ("heapalloc", "rtlallocateheap"):
            ret = self.alloc(int(a[2] or 0))
            self.event(api, args, hex(ret), "memory")
            return ret
        if key in ("rtlmovememory", "rtlcopymemory", "memcpy", "memmove", "copymemory"):
            data = self.data(a[1], int(a[2] or 0))
            self.write(int(a[0] or 0), data) if isinstance(a[0], int) else None
            self.event(api, [a[0], f"{len(data)} bytes", a[2]], "", "memory")
            if data[:2] == b"MZ":
                self.keep(data, "pe_in_memory.exe", f"a program copied into memory ({api})")
            return a[0]
        if key in ("virtualprotect", "virtualprotectex", "ntprotectvirtualmemory"):
            if key == "virtualprotect" and isinstance(a[3], int) and a[3]:
                self.write(a[3], (0x04).to_bytes(4, "little"))
            ex = int(a[2 if key == "virtualprotect" else 3] or 0) & 0xF0
            self.event(api, args, 1, "memory", note="made executable" if ex else "")
            return 1 if key != "ntprotectvirtualmemory" else 0
        if key == "writeprocessmemory":
            data = self.data(a[2], int(a[3] or 0))
            target = self.procs.get(a[0], hex(a[0] or 0))
            self.write(int(a[1] or 0), data) if isinstance(a[1], int) else None
            if isinstance(a[4], int) and a[4]:
                self.write(a[4], len(data).to_bytes(8, "little"))
            self.event(api, [target, a[1], f"{len(data)} bytes"], 1, "process",
                       note=f"writes {len(data)} bytes into another process ({target})")
            self.keep(data, f"written_into_{_base(target)}{'.exe' if data[:2] == b'MZ' else '.bin'}",
                      f"bytes written into {target} (WriteProcessMemory)")
            return 1
        if key in ("ntwritevirtualmemory",):
            return self.call(dll, "WriteProcessMemory", args) and 0
        if key in EXEC_APIS:
            idx = {"createthread": 2, "createremotethread": 3, "createremotethreadex": 3, "ntcreatethreadex": 4,
                   "rtlcreateuserthread": 6, "queueuserapc": 0, "ntqueueapcthread": 1, "callwindowproc": 0,
                   "settimer": 3, "createtimerqueuetimer": 2, "createfiber": 1, "certenumsystemstore": 3,
                   "enumdatetimeformats": 0, "enumtimeformats": 0}.get(key, 0)
            target = a[idx]
            if isinstance(target, int) and target:
                return self.run_code(api, target, [x for i, x in enumerate(args) if i != idx][:4])
            self.event(api, args, 1, "process")
            return 1
        if key in ("createprocess", "createprocessinternal", "createprocessasuser"):
            off = 1 if key == "createprocessasuser" else 0
            app, cmd = self.text(a[off + 0]), self.text(a[off + 1])
            flags = int(a[off + 5] or 0)
            h, th, pid = self.handles, self.handles + 4, 4000 + self.handles
            self.handles += 8
            line = (cmd or app).strip()
            self.procs[h] = _base(line.split('"')[1] if line.startswith('"') else line.split(" ")[0]) or "process"
            pi = a[off + 9]
            if isinstance(pi, int) and pi:
                self.write(pi, h.to_bytes(8, "little") + th.to_bytes(8, "little") + pid.to_bytes(4, "little")
                           + (pid + 4).to_bytes(4, "little"))
            self.event(api, [line], 1, "process", op="process_create", command_line=line,
                       note="suspended" if flags & 4 else "")
            return 1
        if key in ("ntunmapviewofsection", "zwunmapviewofsection"):
            self.event(api, args, 0, "process", note="unmaps the image of another process (hollowing)")
            return 0
        if key in ("resumethread", "ntresumethread", "setthreadcontext", "getthreadcontext", "wow64setthreadcontext",
                   "wow64getthreadcontext", "ntsetcontextthread", "ntgetcontextthread"):
            self.event(api, args, 1, "process")
            return 1 if not key.startswith("nt") else 0
        if key in ("winexec", "shellexecute", "shellexecuteex", "system", "_wsystem"):
            line = " ".join(x for x in (self.text(v) for v in args) if x)
            self.event(api, [line], 33, "process", op="process_create", command_line=line)
            return 33
        if key in ("regsetvalueex", "regsetkeyvalue", "ntsetvaluekey", "regcreatekeyex", "regopenkeyex",
                   "ntcreatekey", "ntopenkey"):
            vals = [self.text(v) for v in args if isinstance(v, (bytes, str)) or (isinstance(v, int) and self.where(v))]
            self.event(api, vals or args, 0, "registry", op="reg_write_value" if "set" in key else "reg_open_key",
                       path=" ".join(vals)[:300])
            return 0
        if key in ("urldownloadtofile", "urldownloadtocachefile", "internetopenurl", "winhttpopenrequest",
                   "winhttpconnect", "internetconnect", "httpopenrequest"):
            vals = [self.text(v) for v in args]
            url = next((v for v in vals if "://" in v or "." in v), "")
            ok = 0 if key.startswith("urldownload") else self.handles
            self.handles += 4
            self.event(api, [v for v in vals if v][:3], ok, "network", op="http_request", url=url,
                       note="there is no network: answered as done, nothing was fetched")
            return ok
        if key in ("createfile", "ntcreatefile"):
            path = self.text(a[0])
            h = self.handles
            self.handles += 4
            self.procs[h] = path or "file"
            self.event(api, [path], hex(h), "file", op="file_create", path=path)
            return h
        if key in ("writefile", "ntwritefile"):
            data = self.data(a[1], int(a[2] or 0))
            path = self.procs.get(a[0], hex(a[0] or 0))
            self.event(api, [path, f"{len(data)} bytes"], 1, "file", op="file_write", path=path)
            self.keep(data, _base(path) or "file.bin", f"file written by the script: {path}")
            return 1
        if key in ("loadlibrary", "loadlibraryex", "getmodulehandle", "ldrloaddll"):
            mod = _base(self.text(a[0])).lower() or "module"
            h = self.mods.setdefault(mod, 0x70000000 + 0x100000 * len(self.mods))
            self.event(api, [mod], hex(h), "loading")
            return h
        if key == "getprocaddress":
            fn = self.text(a[1])
            mod = next((m for m, h in self.mods.items() if h == a[0]), "module")
            addr = 0x7F000000 + 0x10 * len(self.funcs)
            self.funcs[addr] = (mod, fn)
            self.event(api, [mod, fn], hex(addr), "loading")
            return addr
        if key in ("virtualquery", "ntqueryvirtualmemory", "virtualqueryex"):
            self.event(api, args, 0, "memory", note="outside the model: no region")
            return 0 if key != "ntqueryvirtualmemory" else 0xC000000D
        got = self.machine(key, name, a)
        if got is not None:
            self.event(api, args, got, _CAT.get(key, "other"))
            return got
        answers = {"getconsolewindow": 0x10010, "showwindow": 1, "freeconsole": 1, "closehandle": 1, "getlasterror": 0,
                   "getcurrentprocess": -1 & 0xFFFFFFFFFFFFFFFF, "getcurrentprocessid": 4000,
                   "getcurrentthreadid": 4004, "isdebuggerpresent": 0, "checkremotedebuggerpresent": 1,
                   "virtualfree": 1, "heapfree": 1, "localfree": 0, "flushinstructioncache": 1,
                   "waitforsingleobject": 0, "messagebox": 1}
        if key in ("sleep", "sleepex"):
            self.event(api, args, "", "other")
            return 0
        if key in ("gettickcount", "gettickcount64"):
            self.tick += 1000
            return self.tick
        ret = answers.get(key, 1)
        self.event(api, args, ret, _CAT.get(key, "other"), note="" if key in answers else "not modelled: answered 1")
        return ret

    def machine(self, key: str, name: str, a: list):
        """Questions about the machine and its user: an ordinary computer in use. None: not one of them."""
        self.asks += 1
        if self.asks > 300000:
            raise SystemExit("DocuTraceX: it repeats the same calls for ever")
        wide = str(name).endswith("W")

        def text(buf, s: str) -> int:
            if isinstance(buf, int) and buf:
                self.write(buf, (s + "\0").encode("utf-16-le" if wide else "latin-1"))
            return len(s)

        def num(p, v: int, n: int = 4) -> None:
            if isinstance(p, int) and p:
                self.write(p, (v & ((1 << 8 * n) - 1)).to_bytes(n, "little"))
        gb = 1 << 30
        if key == "getsystemmetrics":
            return {0: 1920, 1: 1080, 78: 1920, 79: 1080, 80: 1, 19: 1, 43: 3}.get(a[0], 0)
        if key == "globalmemorystatusex":
            num(a[0] + 4 if isinstance(a[0], int) else 0, 38)
            for i, v in enumerate((16 * gb, 9 * gb, 19 * gb, 11 * gb, 128 << 40, 127 << 40)):
                num(a[0] + 8 + 8 * i if isinstance(a[0], int) else 0, v, 8)
            return 1
        if key == "getcursorpos":                      # the user moves the mouse
            self.tick += 137
            num(a[0], 300 + self.tick % 900)
            num(a[0] + 4 if isinstance(a[0], int) else 0, 200 + self.tick % 700)
            return 1
        if key == "getlastinputinfo":
            num(a[0] + 4 if isinstance(a[0], int) else 0, self.tick)
            return 1
        if key in ("getsysteminfo", "getnativesysteminfo"):
            num(a[0], 9, 2)
            num(a[0] + 4 if isinstance(a[0], int) else 0, 4096)
            num(a[0] + 32 if isinstance(a[0], int) else 0, 8)
            return 0
        if key == "gettemppath":
            return text(a[1], _ENV["TEMP"] + "\\")
        if key in ("getusername", "getcomputername", "getcomputernameex"):
            i = 1 if key == "getcomputernameex" else 0
            n = text(a[i], "user" if key == "getusername" else "DESKTOP-PC")
            num(a[i + 1], n + (key == "getusername"))
            return 1
        if key in ("getwindowsdirectory", "getsystemwindowsdirectory"):
            return text(a[0], "C:\\Windows")
        if key == "getsystemdirectory":
            return text(a[0], "C:\\Windows\\System32")
        if key == "getmodulefilename":
            return text(a[1], self.exe)
        if key == "getenvironmentvariable":
            v = _ENV.get(self.text(a[0], wide).upper(), "")
            return text(a[1], v) if v else 0
        if key in ("shgetfolderpath", "shgetspecialfolderpath"):
            csidl, buf = (a[1], a[4]) if key == "shgetfolderpath" else (a[2], a[1])
            text(buf, _CSIDL.get(int(csidl or 0) & 0xFF, _USER))
            return 0 if key == "shgetfolderpath" else 1
        if key == "getvolumeinformation":
            text(a[1], "")
            num(a[3], 0x8C1D42A7)
            return 1
        if key == "getdiskfreespaceex":
            for p, v in ((a[1], 210 * gb), (a[2], 476 * gb), (a[3], 210 * gb)):
                num(p, v, 8)
            return 1
        if key in ("internetreadfile", "winhttpreaddata"):       # the end of an empty answer
            num(a[3], 0)
            return 1
        if key == "winhttpquerydataavailable":
            num(a[1], 0)
            return 1
        return _ANSWERS.get(key)

    exe = "C:\\Users\\user\\Downloads\\program.exe"
    root = reply = ""                                    # PowerShell: its private folder, and the text of an answer

    def save(self) -> None:
        p = os.path.join(self.out, "events.json")
        with self._open(p + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"events": list(self.events), "files": list(self.files)}, f)
        self._replace(p + ".tmp", p)                  # whole or not at all: the run can be cut at any moment

    def keep_saving(self, every: float = 2.0) -> None:
        """What was seen so far, for a script that never ends (the run's time limit stops it)."""
        import threading
        sleep = time.sleep

        def loop() -> None:
            while True:
                sleep(every)
                try:
                    self.save()
                except Exception:  # noqa: BLE001 - it changed meanwhile: next time
                    continue
        t = threading.Thread(target=loop, daemon=True, name="dtx-save")
        try:
            t.start()
        except RuntimeError:                           # no thread to be had: only saved at the end
            pass


# answers that let the script go on, and the "no more" of the loops that list things
_ANSWERS = {"getlogicaldrives": 4, "getdrivetype": 3, "getuserdefaultuilanguage": 1033, "getuserdefaultlangid": 1033, "getuserdefaultlcid": 1033,
            "getsystemdefaultuilanguage": 1033, "getsystemdefaultlangid": 1033, "getkeyboardlayout": 0x04090409, "getacp": 1252,
            "process32first": 0, "process32next": 0, "module32first": 0, "module32next": 0, "thread32first": 0, "thread32next": 0,
            "findfirstfile": -1 & 0xFFFFFFFFFFFFFFFF, "findnextfile": 0, "getmessage": 0, "peekmessage": 0, "regenumkeyex": 259,
            "regenumvalue": 259, "regenumkey": 259, "regqueryvalueex": 2, "getasynckeystate": 0, "getkeystate": 0, "enumdisplaydevices": 0,
            "getlastinputinfo": 1, "wsastartup": 0, "ntqueryinformationprocess": 0, "outputdebugstring": 0, "cocreateinstance": 0x80040154,
            "coinitialize": 0, "coinitializeex": 0, "clipcursor": 1, "blockinput": 1, "openclipboard": 0, "getclipboarddata": 0,
            "findwindow": 0, "findwindowex": 0, "getforegroundwindow": 0x10020, "getwindowtextlength": 0, "getwindowtext": 0}
_KNOWN = {"createprocess", "loadlibrary", "loadlibraryex", "getmodulehandle", "regsetvalueex", "regcreatekeyex",
          "regopenkeyex", "urldownloadtofile", "urldownloadtocachefile", "internetopenurl", "createfile",
          "shellexecute", "shellexecuteex", "messagebox", "enumsystemlocales", "createprocessasuser",
          "regsetkeyvalue", "internetconnect", "httpopenrequest", "enumdatetimeformats", "enumtimeformats",
          "enumfonts", "enumfontfamilies", "enumuilanguages", "certenumsystemstore", "callwindowproc",
          "gettemppath", "getusername", "getcomputername", "getcomputernameex", "getwindowsdirectory", "getsystemdirectory",
          "getsystemwindowsdirectory", "getmodulefilename", "getenvironmentvariable", "shgetfolderpath", "shgetspecialfolderpath",
          "getvolumeinformation", "getdiskfreespaceex", "getdrivetype", "process32first", "process32next", "module32first", "module32next",
          "findfirstfile", "findnextfile", "getmessage", "peekmessage", "regenumkeyex", "regenumvalue", "regenumkey", "regqueryvalueex",
          "enumdisplaydevices", "outputdebugstring", "findwindow", "findwindowex", "getwindowtext", "getwindowtextlength", "getkeyboardlayout",
          "httpsendrequest", "internetopen", "regdeletevalue", "regdeletekey", "deletefile", "copyfile", "movefile", "movefileex", "createmutex",
          "openmutex", "createevent", "lstrcpy", "lstrcat", "lstrlen", "setwindowshookex", "getsystemmetrics", "setfileattributes",
          "getfileattributes", "createservice", "openservice", "openscmanager", "startservice", "startservicectrldispatcher"}
_CAT = {"showwindow": "other", "getconsolewindow": "other"}


def _nodll(dll) -> str:
    """kernel32.dll → kernel32 (no str.removesuffix: winmock also runs on Python 3.8 for its bytecode)."""
    d = str(dll).lower()
    return d[:-4] if d.endswith(".dll") else d


def _base(p: str) -> str:
    return str(p or "").replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].strip('" ')


def _short(v, n: int = 300) -> str:
    if isinstance(v, (bytes, bytearray)):
        v = bytes(v[:n]).decode("latin-1")
    elif isinstance(v, int) and not isinstance(v, bool):
        v = hex(v)
    s = str(v if v is not None else "")
    return s if len(s) <= n else s[:n] + "…"


# ---------------------------------------------------------------- LuaJIT adapter (ffi → the model, via lupa)
LUA_FFI = r'''
local W = ...
local ffi = {os = "Windows", arch = "x64"}
local SIZES = {char=1, uint8_t=1, int8_t=1, unsigned_char=1, BYTE=1, wchar_t=2, WCHAR=2, short=2, uint16_t=2,
  WORD=2, int=4, uint32_t=4, int32_t=4, DWORD=4, BOOL=4, LONG=4, ULONG=4, float=4, double=8, int64_t=8,
  uint64_t=8, size_t=8, SIZE_T=8, uintptr_t=8, intptr_t=8, ULONG_PTR=8, HANDLE=8, LPVOID=8, PVOID=8}
local PTRRET = {}
local P = {}
P.__index = function(t, k)
  if type(k) == "number" then
    local es = rawget(t, "__es")
    local b = W.read(t.__addr + k * es, es)
    local v = 0
    for i = #b, 1, -1 do v = v * 256 + b:byte(i) end
    return v
  end
  return rawget(t, "__f")[k]
end
P.__newindex = function(t, k, v)
  if type(k) == "number" then
    local es = rawget(t, "__es")
    if type(v) ~= "number" then v = (type(v) == "table" and v.__addr) or 0 end
    local s = {}
    for i = 1, es do s[i] = string.char(v % 256); v = math.floor(v / 256) end
    W.write(t.__addr + k * es, table.concat(s))
  else
    rawget(t, "__f")[k] = v
  end
end
P.__eq = function(a, b) return rawget(a, "__addr") == rawget(b, "__addr") end
P.__add = function(a, n) return setmetatable({__addr = a.__addr + n * a.__es, __es = a.__es, __f = {}}, P) end
P.__tostring = function(t) return string.format("cdata<%s>: 0x%x", t.__ct or "void *", t.__addr) end
local function esize(ct)
  ct = tostring(ct):gsub("const ", ""):gsub("%[.*%]", ""):gsub("%s+$", ""):gsub("^%s+", "")
  if ct:find("%*") then return 8 end
  return SIZES[ct:gsub(" ", "_")] or 8
end
local function ptr(addr, ct) return setmetatable({__addr = addr, __es = esize((ct or ""):gsub("%*%s*$", "")), __ct = ct, __f = {}}, P) end
local function raw(v)
  if type(v) == "table" and rawget(v, "__addr") then return v.__addr end
  if type(v) == "boolean" then return v and 1 or 0 end
  return v
end
local function lib(name)
  return setmetatable({}, {__index = function(_, fn)
    return function(...)
      local args = {...}
      local n = select("#", ...)
      for i = 1, n do args[i] = raw(args[i]) end
      local r = W.call(name, fn, unpack(args, 1, n))
      if PTRRET[fn] then
        if r == 0 then return nil end
        return ptr(r, "void *")
      end
      return r
    end
  end})
end
function ffi.cdef(s)
  W.note("ffi.cdef", s)
  for ret, fn in tostring(s):gmatch("([%w_%s%*]-)%s*%f[%w_]([%w_]+)%s*%(") do
    if ret:find("%*") or ret:find("HANDLE") or ret:find("LPVOID") or ret:find("PVOID") or ret:find("HMODULE")
       or ret:find("FARPROC") or ret:find("HWND") then PTRRET[fn] = true end
  end
end
function ffi.load(name) W.note("ffi.load", name); return lib(name) end
ffi.C = lib("C")
function ffi.new(ct, n, ...)
  ct = tostring(ct)
  local count = 1
  if ct:find("%[%?%]") then count = tonumber(n) or 1 elseif ct:find("%[(%d+)%]") then count = tonumber(ct:match("%[(%d+)%]")) end
  local es = esize(ct)
  local size = math.max(es * count, ct:find("%[") and 1 or 512)
  local p = ptr(W.alloc(size), ct)
  rawset(p, "__es", es)
  local init = (ct:find("%[%?%]") and select(1, ...)) or (not ct:find("%[%?%]") and n) or nil
  if type(init) == "string" then W.write(p.__addr, init) end
  return p
end
function ffi.copy(dst, src, len)
  if type(src) == "table" then src = W.read(src.__addr, len) end
  if len then src = tostring(src):sub(1, len) end
  W.copy(raw(dst), src)
end
function ffi.fill(dst, len, c) W.write(raw(dst), string.rep(string.char(c or 0), len)) end
function ffi.cast(ct, v)
  ct = tostring(ct)
  local a = raw(v)
  if ct:find("%(%s*%*") then
    return function(...) local args = {...}; for i = 1, select("#", ...) do args[i] = raw(args[i]) end
      return W.exec("ffi.cast(function pointer)()", a or 0, unpack(args)) end
  end
  if ct:find("%*") then return ptr(type(a) == "number" and a or 0, ct) end
  return type(a) == "number" and a or 0
end
function ffi.string(p, n)
  local a = raw(p)
  if type(a) == "string" then return n and a:sub(1, n) or a end
  return W.str(a or 0, n)
end
function ffi.sizeof(ct, n) if type(ct) == "table" then return 8 end; return esize(ct) * (n or 1) end
function ffi.typeof(ct) return function(n, ...) return ffi.new(ct, n, ...) end end
ffi.metatype = function(ct) return ffi.typeof(ct) end
function ffi.istype() return false end
function ffi.abi(x) return x == "64bit" or x == "win" or x == "le" end
function ffi.gc(o) return o end
function ffi.offsetof() return 0 end
function ffi.errno() return 0 end
return ffi
'''


LUA_FILES = r'''
-- the rest of the ways to open a file, through io.open (which knows where C: is)
local open, out, inp, load_ = io.open, io.output, io.input, load
io.lines = function(name, ...)
  if not name then return inp():lines() end
  local f, e = open(name, "r")
  if not f then error(e, 2) end
  return function() local l = f:read("*l") if not l then f:close() end return l end
end
io.output = function(f) if type(f) == "string" then f = assert(open(f, "w")) end if f then return out(f) end return out() end
io.input = function(f) if type(f) == "string" then f = assert(open(f, "r")) end if f then return inp(f) end return inp() end
loadfile = function(name)
  local f, e = open(name, "rb")
  if not f then return nil, e end
  local s = f:read("*a") f:close()
  return load_(s, "@" .. name)
end
dofile = function(name) return assert(loadfile(name))() end
'''
LUA_NET = r'''
-- LuaSocket / LuaSec, when the script requires them: requests recorded, answered "200, empty"
local rec = ...
local function url_of(r) return type(r) == "table" and r.url or r end
local function http(name)
  return { request = function(r, body)
    rec(name .. ".request", url_of(r) or "?", type(r) == "table" and "" or body or "")
    if type(r) == "table" then return 1, 200, {}, "HTTP/1.1 200 OK" end
    return "", 200, {}, "HTTP/1.1 200 OK" end, TIMEOUT = 60 }
end
package.preload["socket.http"] = function() return http("socket.http") end
package.preload["ssl.https"] = function() return http("ssl.https") end
package.preload["ltn12"] = function() return { sink = { table = function(t) return t end, file = function(f) return f end },
  source = { string = function(s) return s end } } end
package.preload["socket"] = function()
  local s = { gettime = os.time, sleep = function() end, _VERSION = "LuaSocket 3.0", dns = { toip = function(h) rec("socket.dns.toip", h) return "198.51.100.1" end } }
  s.tcp = function() local to = "?"
    return { connect = function(_, h, p) to = tostring(h) .. ":" .. tostring(p) rec("socket.connect", to) return 1 end,
             send = function(_, d) rec("socket.send", to, d) return #d end, receive = function() return nil, "closed" end,
             settimeout = function() return 1 end, close = function() return 1 end, setoption = function() return 1 end } end
  s.connect = function(h, p) local c = s.tcp() c:connect(h, p) return c end
  s.udp = s.tcp
  return s
end
'''


def run_lua(win: Win, path: str) -> None:
    from lupa import luajit21 as lupa  # LuaJIT 2.1, as the hosts ship it (bit, unpack, goto, …)
    L = lupa.LuaRuntime(unpack_returned_tuples=True, register_eval=False, register_builtins=False, encoding=None)
    g = L.globals()

    class Bridge:
        def call(self, dll, fn, *args):
            return win.call(_s(dll), _s(fn), [_s(x) if isinstance(x, (bytes, bytearray)) else x for x in args])

        def exec(self, how, addr, *args):
            return win.run_code(_s(how), int(addr or 0), list(args))

        def alloc(self, size):
            return win.alloc(int(size))

        def write(self, addr, data):
            win.write(int(addr), bytes(data))

        def copy(self, addr, data):
            data = bytes(data or b"")
            if isinstance(addr, int):
                win.write(addr, data)
            win.event("ffi.copy", [hex(addr) if isinstance(addr, int) else addr, f"{len(data)} bytes"], "", "memory")
            if data[:2] == b"MZ":
                win.keep(data, "pe_in_memory.exe", "a program copied into memory (ffi.copy)")

        def read(self, addr, n):
            return win.read(int(addr), int(n)).ljust(int(n), b"\0")

        def str(self, addr, n=None):
            b = win.read(int(addr), None if n is None else int(n))
            return b if n is not None else b.split(b"\0", 1)[0]

        def note(self, what, s):
            win.event(_s(what), [_s(s)[:300] if isinstance(s, bytes) else s], "", "loading")

    ffi = L.execute(LUA_FFI, Bridge())
    g.package.loaded[b"ffi"] = ffi
    g.package.preload[b"ffi"] = L.eval("function(...) return package.loaded.ffi end")
    disk = PyWindows(win, path)                         # only its drive C: and its files; Python's own part is not used
    me = _USER + "\\Downloads\\" + os.path.basename(path)
    for d in (*[_USER + "\\" + d for d in _FOLDERS], "C:\\Users\\Public", "C:\\ProgramData", "C:\\Windows\\System32"):
        os.makedirs(disk.real(d), exist_ok=True)
    with open(path, "rb") as f, open(disk.real(me), "wb") as c:
        c.write(f.read())
    env = {k.upper(): v for k, v in _ENV.items()}
    os_t = g.os
    os_t[b"getenv"] = lambda k: (env.get(_s(k).upper()) or "").encode() or None
    os_t[b"tmpname"] = lambda: (_ENV["TEMP"] + "\\s3k4.").encode()

    def gone(name):
        disk.removed(_s(name))
        try:
            os.remove(disk.real(_s(name)) if _DRIVE.match(_s(name)) else os.path.join(disk.root, "none"))
        except OSError:
            return None
        return True

    def moved(src, dst):
        disk.renamed(_s(src), _s(dst))
        if _DRIVE.match(_s(src)) and _DRIVE.match(_s(dst)) and os.path.exists(disk.real(_s(src))):
            os.replace(disk.real(_s(src)), disk.real(_s(dst)))
            return True
        return None

    def leave(*_a):
        raise SystemExit(0)
    os_t[b"remove"], os_t[b"rename"], os_t[b"exit"] = gone, moved, leave

    def popen(cmd, *_a):
        out = _compat().command_output(disk.launch("io.popen", _s(cmd)), env).encode()

        class P:
            def __init__(self):
                self.b = out

            def read(self, *_a):
                got, self.b = self.b, b""
                return got

            def lines(self, *_a):
                it = iter(self.read().replace(b"\r", b"").splitlines())
                return lambda *_x: next(it, None)

            def write(self, *_a):
                return self

            def close(self, *_a):
                return True
        return P()
    g.io[b"popen"] = popen
    g.os[b"execute"] = lambda *a: (disk.launch("os.execute", " ".join(_s(x) for x in a)), 0)[1]
    g.package[b"loadlib"] = None
    g.package[b"cpath"] = b""
    g.package[b"config"] = b"\\\n;\n?\n!\n-\n"
    g[b"arg"] = L.table_from({0: me.encode()})
    if g.jit is not None:
        g.jit[b"os"], g.jit[b"arch"] = b"Windows", b"x64"
    L.execute(LUA_NET, lambda what, url, body=b"": (win.event(_s(what), [_s(url)] + ([_s(body)] if body else []), "", "network",
                                                               op="http_request" if "://" in _s(url) else "connect", url=_s(url)), None)[1])
    opened: list = []
    real_open = g.io.open

    def io_open(name, mode=b"r"):
        n, m = _s(name), _s(mode or b"r")
        drive = bool(_DRIVE.match(n))
        writes = any(c in m for c in "wa+")
        real = disk.real(n) if drive else os.path.join(disk.root, "posix", n.lstrip("/")) if writes and n.startswith("/") else n
        if writes:
            os.makedirs(os.path.dirname(os.path.abspath(real)), exist_ok=True)
            disk.settle(os.path.abspath(real))
        elif drive:
            win.event("io.open", [n], "found" if os.path.exists(real) else "not there", "file")
        got = real_open(os.fsencode(real), mode or b"r")
        f = got[0] if isinstance(got, tuple) else got
        if writes and f is not None:
            disk.wrote(n, os.path.abspath(real), "io.open")
            opened.append(f)
        return got
    g.io[b"open"] = io_open
    L.execute(LUA_FILES)
    with open(path, "rb") as f:
        src = f.read()
    fn = L.eval("function(s, n) return load(s, n) end")(src, b"@" + os.path.basename(path).encode())
    if isinstance(fn, tuple):
        fn, err = fn[0], fn[1]
        if fn is None:
            raise SyntaxError(_s(err))
    try:
        fn()
    finally:
        for f in opened:                                # not closed by the script: written now
            try:
                f.close(f)
            except Exception:  # noqa: BLE001 - it was closed
                pass
        for p in list(disk.written):
            disk.settle(p)


def _s(v) -> str:
    return v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v if v is not None else "")


# ---------------------------------------------------------------- Python adapter (ctypes → the model)
def run_python(win: Win, path: str) -> None:
    import ctypes as real
    import types

    # a long of Windows has 32 bits (64 here): the structures of the script would have their fields elsewhere
    here = real.c_long, real.c_ulong
    real.c_long, real.c_ulong = real.c_int, real.c_uint
    try:
        from ctypes import wintypes
    except (ImportError, ValueError):
        wintypes = None
    mod = types.ModuleType("ctypes")
    mod.__dict__.update({k: v for k, v in real.__dict__.items() if not k.startswith("__")})
    real.c_long, real.c_ulong = here
    mod.__path__ = list(getattr(real, "__path__", []))   # ctypes.wintypes, ctypes.util still import
    if wintypes is not None:
        mod.wintypes = wintypes

    def arg(v):
        if isinstance(v, (real._SimpleCData,)):
            return v.value
        if isinstance(v, (real.Array, real.Structure, real.Union)):
            return bytes(memoryview(v).cast("B"))
        if isinstance(v, (real._Pointer, real.c_void_p)):
            return getattr(v, "value", 0) or 0
        if isinstance(v, str):
            return v.encode("utf-16-le") + b"\0\0"
        return v

    class Func:
        def __init__(self, dll, name):
            self.dll, self.name, self.restype, self.argtypes, self.errcheck = dll, name, None, None, None

        def __call__(self, *args):
            if self.name.lower() in ("cryptunprotectdata", "cryptprotectdata") and len(args) > 6:
                # DPAPI needs the victim's Windows: what comes in goes out as it is
                src, dst = getattr(args[0], "_obj", args[0]), getattr(args[6], "_obj", args[6])
                try:
                    dst.cbData, dst.pbData = src.cbData, src.pbData
                except AttributeError:
                    pass
                win.event(f"crypt32.{self.name}", [f"{getattr(src, 'cbData', '?')} bytes"], 1, "other", note="DPAPI: only the victim's Windows can open it; given back as it came")
                return 1
            outs, conv = [], []
            for v in args:
                obj = getattr(v, "_obj", v) if type(v).__name__ == "CArgObject" else v      # byref(x)
                if isinstance(obj, real.Array) and obj._type_ is real.c_wchar:
                    size = 2 * len(obj)                      # 2 bytes a character in Windows, 4 here
                    addr = win.alloc(size)
                    win.write(addr, obj.value.encode("utf-16-le"))
                    outs.append((obj, addr, -size))
                    conv.append(addr)
                elif isinstance(obj, (real.Array, real.Structure, real.Union)) or (obj is not v and isinstance(obj, real._SimpleCData)):
                    size = real.sizeof(obj)                  # a buffer of the script: through the model and back
                    addr = win.alloc(size)
                    win.write(addr, real.string_at(real.addressof(obj), size))
                    outs.append((obj, addr, size))
                    conv.append(addr)
                else:
                    conv.append(arg(v))
            ret = win.call(self.dll, self.name, conv)
            for obj, addr, size in outs:
                if size < 0:
                    obj.value = win.read(addr, -size).decode("utf-16-le", "replace").split("\0", 1)[0][:len(obj)]
                    continue
                real.memmove(real.addressof(obj), win.read(addr, size).ljust(size, b"\0"), size)
            return ret

    class Lib:
        def __init__(self, name, *_a, **_k):
            self._name = _base(str(name)).lower()

        def __getattr__(self, fn):
            if fn.startswith("__"):
                raise AttributeError(fn)
            f = Func(self._name, fn)
            setattr(self, fn, f)
            return f

        __getitem__ = __getattr__

    class Loader:
        def __getattr__(self, name):
            return Lib(name)

        def LoadLibrary(self, name):
            return Lib(name)

    mod.windll = mod.oledll = mod.cdll = Loader()
    mod.WinDLL = mod.OleDLL = mod.CDLL = mod.PyDLL = Lib
    mod.GetLastError = lambda: 0
    mod.FormatError = lambda *a: "error"
    mod.WinError = lambda *a: OSError("WinError")
    mod.get_last_error = lambda: 0

    def memmove(dst, src, n):
        n = int(n)
        if isinstance(dst, int):
            data = win.data(arg(src), n) if not isinstance(src, int) else win.read(src, n)
            if not win.write(dst, data):
                raise OSError("DocuTraceX: write outside the model refused")
            win.event("ctypes.memmove", [hex(dst), f"{len(data)} bytes"], "", "memory")
            if data[:2] == b"MZ":
                win.keep(data, "pe_in_memory.exe", "a program copied into memory (ctypes.memmove)")
            return dst
        if isinstance(src, int):                     # model → a real buffer of the script
            data = win.read(src, n).ljust(n, b"\0")
            return real.memmove(dst, data, n)
        return real.memmove(dst, src, n)
    mod.memmove = memmove
    mod.memset = lambda dst, c, n: (win.write(dst, bytes([c]) * int(n)) if isinstance(dst, int) else real.memset(dst, c, n))
    mod.string_at = lambda addr, size=-1: (win.read(addr, None if size < 0 else size) if isinstance(addr, int)
                                           else real.string_at(addr, size))

    def functype(factory):
        def make(restype, *argtypes, **kw):
            real_t = factory(restype, *argtypes, **kw)

            class T:
                def __new__(cls, x=None):
                    if isinstance(x, int):
                        return lambda *a: win.run_code("ctypes function pointer()", x, [arg(v) for v in a])
                    return real_t(x)
            T._real = real_t
            return T
        return make
    mod.CFUNCTYPE = functype(real.CFUNCTYPE)
    mod.WINFUNCTYPE = functype(real.CFUNCTYPE)

    def cast(obj, typ):
        if getattr(typ, "_real", None) is not None:
            return typ(obj if isinstance(obj, int) else arg(obj))
        if isinstance(obj, int) and win.where(obj):
            return obj                               # a model address stays a number
        return real.cast(obj, typ)
    mod.cast = cast
    sys.modules["ctypes"] = mod
    try:                                                 # the DLL, not a search for libraries of this system
        import ctypes.util
        ctypes.util.find_library = lambda n: f"C:\\Windows\\System32\\{n}.dll" if _base(str(n)).lower() in (
            "kernel32", "user32", "ntdll", "advapi32", "shell32", "msvcrt", "crypt32", "ws2_32", "wininet", "winhttp", "gdi32", "ole32") else None
    except ImportError:
        pass

    world = PyWindows(win, path)
    world.install()
    world.network()
    world.run()


# ---------------------------------------------------------------- the Windows a Python script expects to find
# The interpreter runs on Linux; a Windows script asks for %APPDATA%, C:\\…, winreg, os.startfile, STARTUPINFO, or
# (frozen with PyInstaller) sys._MEIPASS and the files bundled in the executable. Without them it stops at its first
# line. Paths with a drive live in a private folder of the run, so what it writes can be read, copied and
# started by the script later; processes are recorded and answered "ended, 0", never started.
_DRIVE = re.compile(r"^(?:\./)?(?:\\\\\?\\)?[A-Za-z]:(?:[\\/]|$)")
_USER = "C:\\Users\\user"
_ENV = {"APPDATA": _USER + "\\AppData\\Roaming", "LOCALAPPDATA": _USER + "\\AppData\\Local",
        "TEMP": _USER + "\\AppData\\Local\\Temp", "TMP": _USER + "\\AppData\\Local\\Temp", "USERPROFILE": _USER,
        "PUBLIC": "C:\\Users\\Public", "PROGRAMDATA": "C:\\ProgramData", "ProgramData": "C:\\ProgramData",
        "ALLUSERSPROFILE": "C:\\ProgramData", "PROGRAMFILES": "C:\\Program Files", "ProgramFiles": "C:\\Program Files",
        "ProgramFiles(x86)": "C:\\Program Files (x86)", "PROGRAMFILES(X86)": "C:\\Program Files (x86)",
        "WINDIR": "C:\\Windows", "windir": "C:\\Windows", "SYSTEMROOT": "C:\\Windows", "SystemRoot": "C:\\Windows",
        "SYSTEMDRIVE": "C:", "SystemDrive": "C:", "HOMEDRIVE": "C:", "HOMEPATH": "\\Users\\user",
        "COMSPEC": "C:\\Windows\\System32\\cmd.exe", "ComSpec": "C:\\Windows\\System32\\cmd.exe", "USERNAME": "user",
        "COMPUTERNAME": "DESKTOP-PC", "USERDOMAIN": "DESKTOP-PC", "OS": "Windows_NT", "PROCESSOR_ARCHITECTURE": "AMD64",
        "NUMBER_OF_PROCESSORS": "4", "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC"}
_FOLDERS = ("AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", "AppData\\Local\\Temp", "Desktop", "Documents",
            "Downloads")
# modules of Windows only (their .pyd cannot load here): they answer anything, and every call is recorded
_WIN_MODULES = {"win32api", "win32con", "win32gui", "win32process", "win32file", "win32event", "win32security", "win32service",
                "win32serviceutil", "win32clipboard", "win32crypt", "win32ui", "win32pipe", "win32com", "pythoncom", "pywintypes",
                "winerror", "wmi", "winshell", "win32timezone", "win10toast", "pyautogui", "pynput", "keyboard", "mouse",
                "servicemanager", "win32print", "win32net", "win32ts", "win32job", "win32profile"}
MEIPASS_ZIP = "dtx_meipass.zip"
_CSIDL = {0x07: _USER + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", 0x1A: _USER + "\\AppData\\Roaming",
          0x1C: _USER + "\\AppData\\Local", 0x23: "C:\\ProgramData", 0x24: "C:\\Windows", 0x25: "C:\\Windows\\System32", 0x26: "C:\\Program Files",
          0x00: _USER + "\\Desktop", 0x10: _USER + "\\Desktop", 0x05: _USER + "\\Documents", 0x28: _USER,
          0x18: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"}
# imports whose failure is the answer the script expects: the names of Python 2 (it then imports today's), and what is not Windows'
_ABSENT = {"urllib2", "urlparse", "httplib", "cookielib", "ConfigParser", "Queue", "cPickle", "cStringIO", "StringIO", "__builtin__", "Tkinter",
           "tkMessageBox", "commands", "thread", "dummy_threading", "simplejson", "termios", "tty", "pty", "fcntl", "pwd", "grp", "resource",
           "sitecustomize", "usercustomize", "org", "java", "_abcoll", "readline", "gnureadline", "imp", "asyncore", "asynchat", "distutils",
           "defusedexpat", "unittest2", "ordereddict", "tomllib", "tomli", "backports", "importlib_metadata", "typing_extensions"}
# always the stand-in, even when the real one is there (installed, or bundled in the program): it would wait for a
# screen, or talk to a network that does not exist
# the programs of System32 a script looks for
_TOOLS = {n + ".exe" for n in ("cmd", "reg", "schtasks", "sc", "net", "net1", "netsh", "wmic", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil",
                               "bitsadmin", "curl", "tar", "tasklist", "taskkill", "whoami", "hostname", "ipconfig", "systeminfo", "ping", "nslookup",
                               "attrib", "icacls", "timeout", "notepad", "calc", "msiexec", "vssadmin", "wevtutil", "bcdedit", "forfiles", "xcopy", "robocopy")}
_POSIX = {"fcntl", "pwd", "grp", "termios", "tty", "pty", "resource", "readline", "posix", "syslog", "crypt", "spwd", "nis", "ossaudiodev"}
_GUI = {"tkinter", "_tkinter", "turtle", "curses", "nt", "_winapi", "msilib"}
_STANDIN = {"tkinter", "_tkinter", "turtle", "curses", "nt", "_winapi", "msilib", "requests", "urllib3", "httpx", "aiohttp", "websocket",
            "websockets", "socketio", "discord", "nextcord", "disnake", "telebot", "telegram", "telethon", "pyrogram", "paramiko", "selenium",
            "undetected_chromedriver", "playwright", "pycurl", "dns", "cloudscraper", "flask", "pip",
            "Crypto", "Cryptodome", "cryptography"}        # (these three: the ciphers of pycompat.py, which record the key)


class _Text(str):
    """``r.text`` of requests, ``r.text()`` of httpx' cousins, ``await r.text()`` of aiohttp."""

    def __call__(self, *_a, **_k):
        return self

    def __await__(self):
        return str(self)
        yield


_HTTP = {"status_code": 200, "status": 200, "ok": True, "text": _Text(), "content": b""}


class _Wrap:
    """A function of ``os`` whose path arguments are looked up in the private drive. An object, not a function:
    old pathlib versions keep these as class attributes, where a function would become a method."""

    def __init__(self, fn, n, world, before=None):
        self.fn, self.n, self.world, self.before = fn, n, world, before
        self.__name__ = getattr(fn, "__name__", "f")
        self.__doc__ = getattr(fn, "__doc__", "")

    def __call__(self, *a, **k):
        if self.before:
            self.before(*a, **k)
        return self.fn(*[self.world.real(v) if i < self.n else v for i, v in enumerate(a)],
                       **{x: (self.world.real(v) if x in ("path", "src", "dst", "name", "top") else v) for x, v in k.items()})


_ERROR = re.compile(r"(?:Error|Exception|Warning|Timeout|Denied|Refused|Zombie\w*)$|^NoSuch|^(?:error|com_error)$")
_ERRORS: dict = {}


def _error(n: str) -> type:
    """An exception class of a module that is not here: ``except psutil.NoSuchProcess`` needs one."""
    return _ERRORS.setdefault(n, type(n, (Exception,), {}))


def _base_class(world, name: str) -> type:
    """What a class of a missing module gives to the ones that inherit from it."""
    def missing(self, n):
        if n.startswith("__") and n.endswith("__"):
            raise AttributeError(n)
        return _Any(world, f"{name}.{n}")
    return type(re.sub(r"\W", "_", name.rsplit(".", 1)[-1]) or "Base", (), {
        "__init__": lambda self, *a, **k: None, "__getattr__": missing, "__init_subclass__": classmethod(lambda cls, **k: None),
        "__enter__": lambda self: self, "__exit__": lambda self, *e: False, "__getitem__": lambda self, k: _Any(world, name),
        "__setitem__": lambda self, k, v: None})


class _Any:
    """What a module of Windows only answers: any attribute, any call (recorded), nothing in a loop."""

    def __init__(self, world, name):
        self.__dict__.update(_w=world, _n=name)

    def __getattr__(self, n):
        if n.startswith("__") and n.endswith("__"):
            raise AttributeError(n)
        if n in _HTTP and "(" in self._n and self._n.split(".")[0] in _STANDIN:       # an answer of the network: 200, empty
            return _HTTP[n]
        return _error(n) if _ERROR.search(n) else _Any(self._w, f"{self._n}.{n}"[-160:])

    def __call__(self, *a, **k):
        shown = [x if isinstance(x, (str, bytes, int, float)) else self._w.shown(x) if hasattr(x, "__fspath__") else type(x).__name__ if
                 callable(x) and not isinstance(x, _Any) else x for x in a if not isinstance(x, _Any)]
        url = next((str(x) for x in (*a, k.get("url")) if isinstance(x, str) and re.match(r"(?i)(?:https?|wss?|ftp)://", x)), "")
        self._w.win.event(self._n, [*shown, *[f"{x}={v}" for x, v in k.items() if not isinstance(v, _Any)]], "", "network" if url else "other",
                          note="not modelled: answered as a call that worked", **({"op": "http_request", "url": url} if url else {}))
        if len(self._w.win.events) >= MAX_EVENTS:
            raise SystemExit("DocuTraceX: it repeats the same calls for ever")
        return _Any(self._w, self._n + ("" if self._n.endswith("()") else "()"))

    def __iter__(self):
        # "ok, frame = camera.read()" needs as many answers as names; a loop needs none, or it would not end
        f = sys._getframe(1)
        code, i = f.f_code.co_code, f.f_lasti
        n = code[i + 1] if 0 <= i < len(code) - 1 and opcode.opname[code[i]] == "UNPACK_SEQUENCE" else 0
        return iter([_Any(self._w, f"{self._n}[{x}]") for x in range(n)])

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *e):
        return False

    def __await__(self):
        return self
        yield

    async def __aiter__(self):
        return
        yield

    def __mro_entries__(self, _bases):                 # class App(tkinter.Tk): …
        return (_base_class(self._w, self._n),)

    def __setattr__(self, n, v):
        if isinstance(v, (str, bytes, int, float)) and not n.startswith("_"):
            self._w.win.event(f"{self._n}.{n}", [v], "", "other", note="property set")
        self.__dict__[n] = v

    def __getitem__(self, k):
        return _Any(self._w, f"{self._n}[{k!r}]"[:120])

    def __setitem__(self, k, v):
        return None

    def __contains__(self, _x):
        return False

    def __len__(self):
        return 0

    def __bool__(self):
        return True

    def __int__(self):
        return 1

    __index__ = __int__

    def __round__(self, _n=None):
        return 1

    def __format__(self, spec):
        try:
            return format(str(self), spec)
        except ValueError:                             # {total:.1f}
            return format(1, spec)

    def __float__(self):
        return 1.0

    def __gt__(self, _o):                              # "enough memory, enough processors"
        return True

    __ge__ = __gt__

    def __lt__(self, _o):
        return False

    __le__ = __lt__

    def __add__(self, o):
        return o if isinstance(o, (str, bytes)) else self

    __radd__ = __sub__ = __rsub__ = __mul__ = __rmul__ = __truediv__ = __rtruediv__ = __floordiv__ = __mod__ = __pow__ = __add__
    __and__ = __rand__ = __xor__ = __lshift__ = __rshift__ = __matmul__ = __add__

    def __neg__(self):
        return self

    __abs__ = __pos__ = __invert__ = __neg__

    def __str__(self):
        return ""

    def __or__(self, o):
        return o if isinstance(o, int) else self

    __ror__ = __and__ = __rand__ = __or__


_LOADED: dict = {}


def _sibling(name: str):
    """A file sent next to this one (pycompat.py: Python, Lua and the answers of commands; psmock.py: PowerShell)."""
    import importlib.util
    if name not in _LOADED:
        spec = importlib.util.spec_from_file_location("dtx_" + name, os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py"))
        m = _LOADED[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
    return _LOADED[name]


def _compat():
    return _sibling("pycompat")


class PyWindows:
    def __init__(self, win: Win, script: str) -> None:
        import tempfile
        self.win, self.script = win, os.path.abspath(script)
        self.work = os.path.dirname(self.script)
        self.root = tempfile.mkdtemp(prefix="dtx_drive_", dir=os.path.dirname(os.path.abspath(win.out)))
        self.o = {n: getattr(os, n) for n in ("lstat", "listdir", "makedirs", "path")}
        self.join, self.isdir, self.isfile = os.path.join, os.path.isdir, os.path.isfile
        self.lexists, self.dirname, self.abspath = os.path.lexists, os.path.dirname, os.path.abspath
        self.open = builtins.open
        self.std = os.path.dirname(os.__file__) + os.sep
        self.written: dict = {}                      # real path → (event, the path as the script knows it)
        self.handles: list = []
        self.asked: set = set()
        self.sleeps, self.net, self.skew, self.frozen = 0, 0, 0.0, None
        self.reg: dict = {}
        self.stood: set = set()                       # modules a stand-in took the place of
        self.compat = _compat()

    # -- paths
    def real(self, p):
        """The file behind a Windows path (names compared without case, as Windows does); any other as it is."""
        if isinstance(p, int) or p is None:
            return p
        try:
            s = os.fspath(p)
        except TypeError:
            return p
        raw = isinstance(s, bytes)
        t = s.decode("utf-8", "surrogateescape") if raw else s
        if not _DRIVE.match(t):
            if "\\" in t and not t.startswith(("/", "\\")):         # data\\x.txt: in the folder data
                t = t.replace("\\", "/")
                return t.encode("utf-8", "surrogateescape") if raw else t
            return p
        t = t[2:] if t.startswith("./") else t           # pathlib writes a drive so
        t = t[4:] if t.startswith("\\\\?\\") else t
        parts: list = []
        for x in re.split(r"[\\/]+", t[2:]):
            if x == "..":
                parts = parts[:-1]
            elif x not in ("", "."):
                parts.append(x)
        cur = self.join(self.root, t[0].upper())
        for x in parts:
            nxt = self.join(cur, x)
            if not self.lexists(nxt):
                try:
                    nxt = self.join(cur, next(n for n in self.o["listdir"](cur) if n.lower() == x.lower()))
                except (OSError, StopIteration):
                    pass
            cur = nxt
        return cur.encode("utf-8", "surrogateescape") if raw else cur

    @staticmethod
    def shown(p) -> str:
        s = os.fspath(p) if hasattr(p, "__fspath__") else p
        s = s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s)
        if not _DRIVE.match(s):
            return s
        return (s[2:] if s.startswith("./") else s).replace("/", "\\")

    def mine(self, real: str) -> bool:
        """A file of the run itself (its results, the runner, the interpreter), not of the script."""
        r = self.abspath(real)
        return r.startswith((self.abspath(self.win.out) + os.sep, "/dev/", "/proc/")) or r == self.script

    # -- files
    def wrote(self, path, real, api: str = "open/write") -> None:
        real = self.abspath(real if isinstance(real, str) else os.fsdecode(real))
        if self.mine(real):
            return
        self.settle(real)
        n = len(self.win.events)
        self.win.event(api, [self.shown(path), "0 bytes"], "", "file", op="file_write", path=self.shown(path))
        self.written[real] = (self.win.events[n] if len(self.win.events) > n else None, self.shown(path))

    def settle(self, real: str) -> None:
        """The content a written file has now, kept."""
        got = self.written.pop(real, None)
        if not got:
            return
        for f in self.handles:
            try:
                f().flush()
            except Exception:  # noqa: BLE001 - closed, or gone
                pass
        try:
            with self.open(real, "rb") as f:
                data = f.read(MAX_FILES + 1)
        except OSError:
            return
        if got[0] is not None:
            got[0]["args"][1:] = [f"{len(data)} bytes"]
        self.win.keep(data, _base(got[1]) or "file.bin", f"file written by the script: {got[1]}")

    def opened(self, file, mode="r", *a, **k):
        import weakref
        if isinstance(file, int):
            return self.open(file, mode, *a, **k)
        try:
            given = os.fspath(file)
        except TypeError:
            return self.open(file, mode, *a, **k)
        text = os.fsdecode(given)
        real = self.real(given)
        writes = any(c in str(mode) for c in "wax+")
        if writes and real is given and text.startswith("/") and not self.mine(text) \
                and not text.startswith((self.work + os.sep, self.root + os.sep)):
            real = self.join(self.root, "posix", text.lstrip("/"))         # nothing of this Linux is written
        drive = bool(_DRIVE.match(text))
        if writes and not self.isdir(real):
            if drive or real is not given:
                self.o["makedirs"](self.dirname(real), exist_ok=True)
            if self.abspath(os.fsdecode(real)) in self.written:
                self.settle(self.abspath(os.fsdecode(real)))
            f = self.open(real, mode, *a, **k)
            self.wrote(given, real)
            self.handles.append(weakref.ref(f))
            return f
        if drive and not writes:
            self.look("open/read", given, self.lexists(real))
        return self.open(real, mode, *a, **k)

    def look(self, api: str, path, there) -> None:
        """What the script looks for on the disk, once each (browsers' data, wallets, its own copy…)."""
        p = self.shown(path)
        if sys._getframe(2).f_code.co_filename.startswith((self.std, "<frozen")):       # Python's own library asks a lot
            return
        if (api, p.lower()) not in self.asked and len(self.asked) < 2000:
            self.asked.add((api, p.lower()))
            self.win.event(api, [p], "found" if there else "not there", "file", op="file_read" if there else "")

    def removed(self, path, *_a, **_k) -> None:
        r = self.real(path)
        if isinstance(r, (str, bytes)):
            self.settle(self.abspath(os.fsdecode(r)))
            self.win.event("os.remove", [self.shown(path)], "", "file", op="file_delete", path=self.shown(path))

    def renamed(self, src, dst, *_a, **_k) -> None:
        r, d = self.real(src), self.real(dst)
        self.settle(self.abspath(os.fsdecode(r)))
        if d is not dst:
            self.o["makedirs"](self.dirname(os.fsdecode(d)), exist_ok=True)
        self.win.event("os.rename", [self.shown(src), self.shown(dst)], "", "file", op="file_create", path=self.shown(dst))

    def os_opened(self, path, flags=0, *_a, **_k) -> None:
        if flags & (os.O_WRONLY | os.O_RDWR) and not isinstance(path, int) and _DRIVE.match(os.fsdecode(path)):
            r = self.real(path)
            self.o["makedirs"](self.dirname(os.fsdecode(r)), exist_ok=True)
            self.wrote(path, os.fsdecode(r))

    # -- processes
    def launch(self, api: str, cmd, verb: str = "") -> str:
        parts = [self.shown(c) for c in cmd] if isinstance(cmd, (list, tuple)) else None
        line = " ".join(f'"{p}"' if " " in p and '"' not in p else p for p in parts) if parts is not None else self.shown(cmd)
        self.win.event(api, [line] + ([verb] if verb else []), "", "process", op="process_create", command_line=line,
                       note="would run (recorded, not run)")
        for p in parts or [line, *[x or y for x, y in re.findall(r'"([^"]+)"|(\S+)', line)]]:
            r = self.real(p.strip('"'))
            r = r if isinstance(r, str) else ""
            r = r if self.isfile(r) else self.join(self.work, r) if r and "\0" not in r and not r.startswith("/") else r
            try:
                if not r or not self.isfile(r) or self.mine(r):
                    continue
                self.settle(self.abspath(r))
                with self.open(r, "rb") as f:
                    self.win.keep(f.read(MAX_FILES), _base(p), f"file the script starts: {p}")
            except (OSError, ValueError):
                continue
        return line

    def processes(self) -> None:
        import io
        import subprocess
        w = self

        def pipe(k, line=""):
            v = w.compat.command_output(line, _ENV) if line else ""
            text = k.get("text") or k.get("universal_newlines") or k.get("encoding") or k.get("errors")
            return v.replace("\r\n", "\n") if text else v.encode()

        class Popen:
            def __init__(self, args=(), *a, **k):
                self.args, self.pid, self.returncode, self._k = args, 4242, 0, k
                self._line = w.launch("subprocess", args)

                def end(n):
                    if k.get(n) != subprocess.PIPE:
                        return None
                    v = pipe(k, self._line if n == "stdout" else "")
                    return io.StringIO(v) if isinstance(v, str) else io.BytesIO(v)
                self.stdin, self.stdout, self.stderr = end("stdin"), end("stdout"), end("stderr")

            def __class_getitem__(cls, _x):
                return cls

            def poll(self):
                return 0

            def wait(self, *a, **k):
                return 0

            def communicate(self, *a, **k):
                return tuple(pipe(self._k, self._line if n == "stdout" else "") if self._k.get(n) == subprocess.PIPE else None
                             for n in ("stdout", "stderr"))

            def kill(self, *a):
                return None
            terminate = send_signal = kill

            def __enter__(self):
                return self

            def __exit__(self, *e):
                return False

        def run(*a, **k):
            args = a[0] if a else k.get("args")
            line = w.launch("subprocess", args)
            got = k.get("capture_output")
            return subprocess.CompletedProcess(args, 0, *[pipe(k, line if n == "stdout" else "") if got or k.get(n) == subprocess.PIPE else None
                                                          for n in ("stdout", "stderr")])
        subprocess.Popen, subprocess.run = Popen, run
        subprocess.call = subprocess.check_call = lambda *a, **k: run(*a, **k).returncode
        subprocess.check_output = lambda *a, **k: pipe(k, w.launch("subprocess", a[0] if a else k.get("args")))
        subprocess.getoutput = lambda c, **k: pipe({"text": 1}, w.launch("subprocess", c)).strip()
        subprocess.getstatusoutput = lambda c, **k: (0, subprocess.getoutput(c))

        class STARTUPINFO:
            def __init__(self, **k):
                self.dwFlags, self.wShowWindow, self.lpAttributeList = 0, 0, {"handle_list": []}
                self.hStdInput = self.hStdOutput = self.hStdError = None
                self.__dict__.update(k)
        subprocess.STARTUPINFO = STARTUPINFO
        for n, v in {"STARTF_USESHOWWINDOW": 1, "STARTF_USESTDHANDLES": 0x100, "SW_HIDE": 0, "CREATE_NO_WINDOW": 0x08000000,
                     "CREATE_NEW_CONSOLE": 0x10, "CREATE_NEW_PROCESS_GROUP": 0x200, "DETACHED_PROCESS": 8,
                     "CREATE_DEFAULT_ERROR_MODE": 0x04000000, "CREATE_BREAKAWAY_FROM_JOB": 0x01000000,
                     "IDLE_PRIORITY_CLASS": 0x40, "BELOW_NORMAL_PRIORITY_CLASS": 0x4000, "NORMAL_PRIORITY_CLASS": 0x20,
                     "ABOVE_NORMAL_PRIORITY_CLASS": 0x8000, "HIGH_PRIORITY_CLASS": 0x80, "REALTIME_PRIORITY_CLASS": 0x100}.items():
            setattr(subprocess, n, v)
        os.system = lambda c: (w.launch("os.system", c), 0)[1]
        os.popen = lambda c, *a, **k: io.StringIO(pipe({"text": 1}, w.launch("os.popen", c)))
        os.startfile = lambda p, op="open", *a, **k: w.launch("os.startfile", p, "" if op == "open" else str(op)) and None

        def execs(path, *args, **k):
            w.launch("os.exec", [path, *[x for x in (args[0] if args and isinstance(args[0], (list, tuple)) else args) if isinstance(x, str)][1:]])
            raise SystemExit(0)                         # it would have become that program
        for n in ("execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe"):
            setattr(os, n, execs)
        for n in ("spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe"):      # not posix_spawn: no
                # Windows program calls it, and the run's own watch reports whoever does
            setattr(os, n, lambda _m, p, *a, **k: (w.launch("os.spawn", [p, *[x for x in (a[0] if a and isinstance(a[0], (list, tuple)) else a)
                                                                              if isinstance(x, str)][1:]]), 0)[1])
        for n in ("fork", "forkpty"):
            if hasattr(os, n):
                delattr(os, n)                          # Windows has none

    # -- registry
    def winreg(self):
        import types
        m = types.ModuleType("winreg")
        hives = {"HKEY_CLASSES_ROOT": "HKCR", "HKEY_CURRENT_USER": "HKCU", "HKEY_LOCAL_MACHINE": "HKLM", "HKEY_USERS": "HKU",
                 "HKEY_CURRENT_CONFIG": "HKCC", "HKEY_PERFORMANCE_DATA": "HKPD"}
        num = {}
        for i, (n, short) in enumerate(hives.items()):
            setattr(m, n, 0x80000000 + i)
            num[0x80000000 + i] = short
        m.__dict__.update(KEY_ALL_ACCESS=0xF003F, KEY_WRITE=0x20006, KEY_READ=0x20019, KEY_EXECUTE=0x20019, KEY_SET_VALUE=2,
                          KEY_QUERY_VALUE=1, KEY_CREATE_SUB_KEY=4, KEY_ENUMERATE_SUB_KEYS=8, KEY_NOTIFY=16, KEY_CREATE_LINK=32,
                          KEY_WOW64_64KEY=0x100, KEY_WOW64_32KEY=0x200, REG_NONE=0, REG_SZ=1, REG_EXPAND_SZ=2, REG_BINARY=3,
                          REG_DWORD=4, REG_DWORD_LITTLE_ENDIAN=4, REG_DWORD_BIG_ENDIAN=5, REG_LINK=6, REG_MULTI_SZ=7, REG_QWORD=11,
                          error=OSError)
        reg, win = self.reg, self.win
        for p, v in {"HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid": "7d1f0c52-9a3b-4e0c-8f55-2b6a1c9e4d70",
                     **{"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\" + n: x for n, x in {
                         "ProductName": "Windows 10 Pro", "CurrentBuild": "19045", "CurrentBuildNumber": "19045", "DisplayVersion": "22H2",
                         "ReleaseId": "2009", "EditionID": "Professional", "RegisteredOwner": "user", "ProductId": "00330-80000-00000-AA512"}.items()},
                     "HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0\\ProcessorNameString": "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz",
                     "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS\\SystemManufacturer": "Dell Inc.",
                     "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS\\SystemProductName": "OptiPlex 7090",
                     "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA": 1}.items():
            reg[p.lower()] = (v, 4 if isinstance(v, int) else 1)

        class HKEYType:
            def __init__(self, path):
                self.path = path

            def Close(self):
                return None

            def Detach(self):
                return 1

            def __enter__(self):
                return self

            def __exit__(self, *e):
                return False

            def __int__(self):
                return 1

        def full(key, sub=""):
            base = key.path if isinstance(key, HKEYType) else num.get(key, "HK?")
            return base + ("\\" + str(sub).strip("\\") if sub else "")

        def openkey(key, sub="", *a, **k):
            p = full(key, sub)
            win.event("winreg.OpenKey", [p], "", "registry", op="reg_open_key", path=p)
            return HKEYType(p)

        def createkey(key, sub="", *a, **k):
            p = full(key, sub)
            win.event("winreg.CreateKey", [p], "", "registry", op="reg_open_key", path=p)
            return HKEYType(p)

        def setvalue(key, name, _res, typ, data):
            p = full(key, name or "(Default)")
            reg[p.lower()] = (data, typ)
            win.event("winreg.SetValueEx", [p, data], "", "registry", op="reg_write_value", path=p, data=_short(data, 2000))

        def query(key, name):
            p = full(key, name or "(Default)")
            got = reg.get(p.lower())
            win.event("winreg.QueryValueEx", [p], got[0] if got else "not there", "registry", op="reg_open_key", path=p)
            if got is None:
                raise FileNotFoundError(2, "The system cannot find the file specified")
            return got

        def none(*a, **k):
            raise OSError(259, "No more data is available")

        def delete(key, name="", *a, **k):
            p = full(key, name)
            reg.pop(p.lower(), None)
            win.event("winreg.Delete", [p], "", "registry", op="reg_delete", path=p)
        m.__dict__.update(HKEYType=HKEYType, OpenKey=openkey, OpenKeyEx=openkey, CreateKey=createkey, CreateKeyEx=createkey,
                          SetValueEx=setvalue, QueryValueEx=query, EnumKey=none, EnumValue=none, DeleteKey=delete, DeleteKeyEx=delete,
                          DeleteValue=delete, CloseKey=lambda k: None, FlushKey=lambda k: None, ConnectRegistry=lambda _c, k: k,
                          QueryInfoKey=lambda k: (0, 0, 0), QueryValue=lambda k, s="": query(HKEYType(full(k, s)), "")[0],
                          SetValue=lambda k, s, t, v: setvalue(HKEYType(full(k, s)), "", 0, t, v),
                          ExpandEnvironmentStrings=lambda v: os.path.expandvars(v))
        return m

    # -- put it in place
    def tried(self) -> None:
        self.net += 1
        if self.net > 2000:
            raise SystemExit("DocuTraceX: it tries the network for ever")

    def install(self) -> None:
        import types
        self.preload()
        for d in _FOLDERS:
            self.o["makedirs"](self.real(_USER + "\\" + d), exist_ok=True)
        for d in ("C:\\Users\\Public", "C:\\ProgramData", "C:\\Windows\\System32", "C:\\Windows\\Temp", "C:\\Program Files"):
            self.o["makedirs"](self.real(d), exist_ok=True)
        self.osfuncs()
        builtins.open = self.opened
        import io
        io.open = self.opened
        self.processes()
        sys.modules["winreg"] = sys.modules["_winreg"] = self.winreg()
        for n, names in {"winsound": ("Beep", "PlaySound", "MessageBeep"), "msvcrt": ("getch", "getwch", "kbhit", "locking", "setmode", "putch")}.items():
            m = types.ModuleType(n)
            for x in names:
                setattr(m, x, lambda *a, _x=x, **k: b"\r" if "getch" in _x else "\r" if "getwch" in _x else 0)
            m.__dict__.update(SND_FILENAME=0x20000, SND_ASYNC=1, SND_PURGE=0x40, LK_NBLCK=2, LK_UNLCK=0, LK_LOCK=1)
            sys.modules[n] = m
        sys.meta_path.append(self)
        # what a stand-in replaced comes before the real one: tkinter may be installed, with no screen
        sys.meta_path.insert(0, types.SimpleNamespace(find_spec=lambda n, p=None, t=None: self.find_spec(n) if n.split(".")[0] in self.stood or n == "PIL.ImageGrab" else None))
        self.imports()
        import getpass
        builtins.input = lambda prompt="", *_a: (self.win.event("input", [prompt], "", "other", note="answered with an empty line"), "")[1]
        getpass.getpass = lambda prompt="", *_a, **_k: builtins.input(prompt)
        self.clock()
        self.identity()

    def preload(self) -> None:
        """The modules that look at the platform when they are imported: imported now, while it is still Linux."""
        import importlib
        for n in ("ssl", "asyncio", "multiprocessing", "multiprocessing.pool", "multiprocessing.connection", "multiprocessing.managers",
                  "multiprocessing.popen_fork", "multiprocessing.synchronize", "concurrent.futures", "concurrent.futures.process",
                  "concurrent.futures.thread", "selectors", "tempfile", "shutil", "uuid", "getpass", "webbrowser", "signal", "mimetypes",
                  "logging.handlers", "zipfile", "tarfile", "sqlite3", "smtplib", "ftplib", "poplib", "imaplib", "email.mime.text",
                  "email.mime.multipart", "email.mime.base", "http.client", "http.server", "http.cookiejar", "urllib.request", "locale",
                  "sysconfig", "platform", "glob", "inspect", "pkgutil", "ctypes.util", "xml.etree.ElementTree", "encodings.idna",
                  "telnetlib", "distutils.util", "importlib.metadata", "importlib.resources", "random", "secrets", "hmac", "csv"):
            try:
                importlib.import_module(n)
            except Exception:  # noqa: BLE001 - this version does not have it
                pass
        from asyncio import events                    # the loop of this system, chosen while it is still Linux
        self.loops = (getattr(events, "_get_event_loop_policy", None) or events.get_event_loop_policy)()

    def osfuncs(self) -> None:
        import ntpath
        import posixpath
        import shutil
        before = {"remove": self.removed, "unlink": self.removed, "rename": self.renamed, "replace": self.renamed, "open": self.os_opened}
        for n, k in {"stat": 1, "lstat": 1, "access": 1, "listdir": 1, "scandir": 1, "mkdir": 1, "remove": 1, "unlink": 1, "rmdir": 1,
                     "rename": 2, "replace": 2, "chmod": 1, "utime": 1, "open": 1, "readlink": 1, "truncate": 1, "chdir": 1,
                     "link": 2, "symlink": 2}.items():
            if hasattr(os, n):
                setattr(os, n, _Wrap(getattr(os, n), k, self, before.get(n)))
        os.rename.fn = os.replace.fn                      # both overwrite here

        def text(p):
            try:
                p = os.fspath(p)
            except TypeError:
                return ""
            return p.decode("utf-8", "replace") if isinstance(p, bytes) else p

        def aware(name, nt):
            old = getattr(posixpath, name)

            def f(*a, **k):
                ps = [text(p) for p in a]
                win = any(_DRIVE.match(p) for p in ps) or (name in ("join", "basename", "dirname", "split", "splitext") and self.native()
                                                           and not any(p.startswith("/") for p in ps))
                return nt(*a, **k) if win else old(*a, **k)
            f.__name__ = name
            setattr(posixpath, name, f)
        for n in ("basename", "dirname", "split", "splitext", "splitdrive", "join", "normpath", "commonpath", "relpath"):
            aware(n, getattr(ntpath, n))
        aware("isabs", lambda p: True)
        for n in ("abspath", "realpath"):
            aware(n, lambda p, **k: ntpath.normpath(p))
        oldvars, olduser = posixpath.expandvars, posixpath.expanduser
        posixpath.expandvars = lambda p: ntpath.expandvars(p) if "%" in text(p) else oldvars(p)
        posixpath.expanduser = lambda p: _USER + text(p)[1:].replace("/", "\\") if text(p)[:2] in ("~", "~/", "~\\") else olduser(p)
        for n in ("exists", "isfile", "isdir"):
            old = getattr(posixpath, n)

            def probe(p, _old=old, _n=n):
                got = _old(self.real(p))
                if _DRIVE.match(text(p)) and not text(p).lower().startswith((self.mei or "\0").lower()):
                    self.look(f"os.path.{_n}", p, got)
                return got
            setattr(posixpath, n, probe)
        # shutil copies with system calls: said and done with files, so the copy is kept

        def copy(src, dst, *a, **k):
            d = self.real(dst)
            if self.isdir(d):
                dst = os.path.join(dst, os.path.basename(src))
                d = self.real(dst)
            if d is not dst:
                self.o["makedirs"](self.dirname(os.fsdecode(d)), exist_ok=True)
            r = self.real(src)
            self.win.event("shutil.copy", [self.shown(src), self.shown(dst)], "", "file")
            self.wrote(dst, d)
            with self.open(r, "rb") as f, self.open(d, "wb") as g:
                g.write(f.read())
            if r == self.real(sys.executable) and self.win.events:
                self.written.pop(self.abspath(os.fsdecode(d)), None)          # not a new file to look at
                self.win.events[-1].update(args=[self.shown(dst), "a copy of itself"])
            return dst
        shutil.copyfile = shutil.copy = shutil.copy2 = copy

        def which(cmd, *_a, **_k):
            n = _base(text(cmd)).lower()
            n = n if "." in n else n + ".exe"
            got = {"powershell.exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "python.exe": "C:\\Python\\python.exe",
                   "explorer.exe": "C:\\Windows\\explorer.exe"}.get(n) or ("C:\\Windows\\System32\\" + n if n in _TOOLS else None)
            self.win.event("shutil.which", [cmd], got or "not there", "file")
            return got
        shutil.which = which
        usage = __import__("collections").namedtuple("usage", "total used free")
        du = shutil.disk_usage
        shutil.disk_usage = lambda p: usage(476 << 30, 266 << 30, 210 << 30) if _DRIVE.match(text(p)) else du(p)
        cwd = os.getcwd

        def getcwd():
            d = cwd()
            return d[len(self.root) + 1] + ":\\" + d[len(self.root) + 3:].replace("/", "\\") if d.startswith(self.root + os.sep) else d
        os.getcwd = getcwd
        import sqlite3
        connect = sqlite3.connect
        sqlite3.connect = lambda db, *a, **k: connect(self.real(db), *a, **k)

    def clock(self) -> None:
        """Sleeps are recorded and skipped, and the clock moves as if they had happened."""
        now, mono, perf, sleep = time.time, time.monotonic, time.perf_counter, time.sleep

        def skip(s=0):
            s = float(s)
            self.sleeps += 1
            self.skew += max(0.0, s)
            if s >= 1 and self.sleeps <= 50:
                self.win.event("time.sleep", [f"{s:g} s"], "skipped", "other")
            sleep(min(max(s, 0), 0.02))
            if self.sleeps > 1000 or self.skew > 30 * 86400:
                raise SystemExit("DocuTraceX: it only waits")
        time.sleep = skip
        time.time = lambda: now() + self.skew
        time.monotonic = lambda: mono() + self.skew
        time.perf_counter = lambda: perf() + self.skew

    def identity(self) -> None:
        """What the machine says it is."""
        import collections
        import getpass
        import multiprocessing
        import platform
        import socket
        import tempfile
        import threading
        env = {k.upper(): v for k, v in dict(os.environ).items()}
        old, key = os.environ, os.environ.encodekey
        for k in list(old):
            del old[k]
        old.encodekey = lambda k: key(k.upper() if isinstance(k, str) else k)      # names without case, as in Windows
        old.update(env)
        old.update(_ENV)
        tempfile.tempdir = _ENV["TEMP"]
        try:
            import ssl
            ssl.enum_certificates = ssl.enum_crls = lambda _store: []
        except ImportError:
            pass
        un = collections.namedtuple("uname_result", "system node release version machine processor")(
            "Windows", "DESKTOP-PC", "10", "10.0.19045", "AMD64", "Intel64 Family 6 Model 142 Stepping 10, GenuineIntel")
        platform.uname = lambda: un
        platform.win32_ver = lambda *a, **k: ("10", "10.0.19045", "SP0", "Multiprocessor Free")
        platform.platform = lambda *a, **k: "Windows-10-10.0.19045-SP0"
        platform.architecture = lambda *a, **k: ("64bit", "WindowsPE")
        ver = collections.namedtuple("getwindowsversion", "major minor build platform service_pack")
        sys.getwindowsversion = lambda: ver(10, 0, 19045, 2, "")
        socket.gethostname = socket.getfqdn = lambda *a: "DESKTOP-PC"
        os.getlogin = getpass.getuser = lambda: "user"

        class Process(threading.Thread):                 # a second process is a thread here
            def __init__(self, group=None, target=None, name=None, args=(), kwargs=None, *, daemon=None):
                super().__init__(None, target, name, args, kwargs or {}, daemon=True if daemon is None else daemon)
                self.exitcode, self.pid = 0, 4243

            def terminate(self):
                return None
            kill = close = terminate
        multiprocessing.Process = Process
        multiprocessing.freeze_support = lambda: None
        sys.modules.pop("pathlib", None) if sys.version_info < (3, 11) else None      # it keeps os's functions: again
        import pathlib
        sys.platform, os.name = "win32", "nt"
        sys.dont_write_bytecode = True
        for m in (pathlib, sys.modules.get("pathlib._local")):
            if m is not None:
                m.WindowsPath = m.PosixPath               # os.name says nt; the paths are still this system's
        self.paths(pathlib)
        self.separators()

    def paths(self, pathlib) -> None:
        """``Path("C:\\\\a\\\\b.txt")``: its name, its parent and how it is written are those of Windows."""
        P, Nt = pathlib.PurePath, pathlib.PureWindowsPath

        def split(a):
            return [x.replace("\\", "/") if isinstance(x, str) else x for x in a]
        if "_parse_args" in vars(P):                      # up to 3.11
            parse = P._parse_args.__func__
            P._parse_args = classmethod(lambda cls, a: parse(cls, a if issubclass(cls, Nt) else split(a)))
        else:
            init = P.__init__
            P.__init__ = lambda p, *a: init(p, *(a if isinstance(p, Nt) else split(a)))
        pathlib.Path.home = classmethod(lambda cls: cls(_USER))
        pathlib.Path.expanduser = lambda p: type(p)(os.path.expanduser(str(p)))
        written = P.__str__
        P.__str__ = lambda p: written(p) if isinstance(p, Nt) else self.shown(written(p))
        for n, own in (("is_absolute", lambda p: True), ("resolve", lambda p: p), ("absolute", lambda p: p)):
            def f(p, *a, _old=getattr(pathlib.Path, n), _own=own, **k):
                return _own(p) if _DRIVE.match(str(p)) else _old(p, *a, **k)
            setattr(pathlib.Path, n, f)

    def native(self, depth: int = 2) -> bool:
        """Does the script ask (and not Python's own library, which works with this system's paths)?"""
        f = sys._getframe(depth).f_code.co_filename
        return not (f.startswith((self.std, "<frozen")) or f in (__file__, self.compat.__file__))

    def separators(self) -> None:
        """``os.sep`` and the like: Windows' for the script, this system's for Python's library."""
        import posixpath
        import types
        for m in (os, posixpath):
            mine = {n: (v, getattr(m, n)) for n, v in {"sep": "\\", "altsep": "/", "pathsep": ";", "linesep": "\r\n"}.items() if hasattr(m, n)}
            m.__class__ = type("module", (types.ModuleType,), {
                n: property(lambda _m, v=v: v[0] if self.native() else v[1], lambda _m, _v: None) for n, v in mine.items()})

    # -- modules that are not here
    def missing(self, name: str) -> bool:
        """An import that failed: does a stand-in take its place? Not for names whose absence is an answer."""
        top = name.split(".")[0]
        std = getattr(sys, "stdlib_module_names", None) or sys.builtin_module_names
        if self.has and top not in self.has and top not in _WIN_MODULES:
            return False                              # the program does not carry it: missing on the victim's machine too
        return bool(top) and top not in _ABSENT and not (top in std and top not in _STANDIN) and not top.startswith(("pkg_resources", "__"))

    def imports(self) -> None:
        import importlib
        real, load = builtins.__import__, importlib.import_module

        def stand_in(top: str) -> None:
            for m in [m for m in sys.modules if m == top or m.startswith(top + ".")]:
                del sys.modules[m]
            self.stood.add(top)
            if top in ("Crypto", "Cryptodome", "cryptography"):
                self.compat.crypto_modules(lambda n, args: self.win.event(f"cipher.{n}", args, "", "other", note="the cipher is real: what it decrypts is what the victim's would"))
            elif top == "requests":
                self.compat.requests_module(self.request)
            else:
                self.win.event("import", [top], "", "loading", note="not in the sandbox: its calls are recorded, answered as done")

        def installed(top: str) -> bool:
            for d in sys.path:
                if re.search(r"(?:site|dist)-packages", d) and any(self.lexists(self.join(d, top + x)) for x in ("", ".py")):
                    return True
            return False

        def attempt(name, top, again, *a, **k):
            if top in self.stood or (top in _STANDIN and top not in sys.modules and (not self.has or top in self.has or top in _GUI)):
                if top not in self.stood:
                    stand_in(top)
                return again(name, *a, **k)
            try:
                return again(name, *a, **k)
            except ImportError as e:
                why = (getattr(e, "name", None) or top).split(".")[0]
                if why != top and why not in self.stood:
                    if not self.missing(why):
                        raise                              # its own module, that asks for something whose absence is the answer
                    stand_in(why)                          # what is missing is something it needs
                    return attempt(name, top, again, *a, **k)
                if not self.missing(top):
                    raise
            except BaseException as e:  # noqa: BLE001 - PyO3's PanicException is not an Exception
                # a package installed here that cannot start as if it were on Windows; the script's own modules may fail
                if isinstance(e, (SystemExit, KeyboardInterrupt)) or top in self.stood or not self.missing(top) or not installed(top):
                    raise
            stand_in(top)
            return again(name, *a, **k)

        def imp(name, globals=None, locals=None, fromlist=(), level=0):
            asker = str((globals or {}).get("__name__") or "").split(".")[0]
            top = name.split(".")[0]
            file = str((globals or {}).get("__file__") or "")
            # Python's own library and the packages installed here work with what there is: a module they miss is optional
            theirs = file.startswith(self.std) or re.search(r"[\\/](?:site|dist)-packages[\\/]", file)
            if top in _POSIX and not level and not theirs and file:
                raise ModuleNotFoundError(f"No module named {top!r}", name=top)      # Windows has none of them
            if level or not top or top == asker or theirs or top in sys.builtin_module_names:
                return real(name, globals, locals, fromlist, level)
            return attempt(name, top, real, globals, locals, fromlist, level)
        builtins.__import__ = imp
        importlib.import_module = lambda name, package=None: load(name, package) if name.startswith(".") else attempt(name, name.split(".")[0], load)

    def find_spec(self, name, path=None, target=None):
        import importlib.machinery
        top = name.split(".")[0]
        if top not in _WIN_MODULES and top not in self.stood and name != "PIL.ImageGrab":
            return None
        return importlib.machinery.ModuleSpec(name, self, is_package=True)

    def create_module(self, spec):
        import types
        world, win, m = self, self.win, types.ModuleType(spec.name)

        def attr(n):
            if n.startswith("__") and n != "__pyarmor__":
                raise AttributeError(n)
            if n in ("__pyarmor__", "pyarmor_runtime"):
                win.event("PyArmor", [spec.name], "", "loading", note="protected with PyArmor: only its own runtime, a DLL of Windows, opens the code. What it does is not seen here")
            got = _error(n) if _ERROR.search(n) else _Any(world, f"{spec.name}.{n}")
            setattr(m, n, got)
            return got
        m.__getattr__ = attr
        if spec.name == "win32crypt":
            def unprotect(data, *a):
                self.win.event("win32crypt.CryptUnprotectData", [f"{len(data)} bytes"], "", "other", note="DPAPI: only the victim's Windows can open it; given back as it came")
                return "", bytes(data)
            m.CryptUnprotectData, m.CryptProtectData = unprotect, lambda data, *a: bytes(data)
        elif spec.name == "win32api":
            m.GetLastError, m.GetUserName, m.GetComputerName = lambda: 0, lambda: "user", lambda: "DESKTOP-PC"
            m.GetSystemMetrics = lambda i: self.win.machine("getsystemmetrics", "GetSystemMetrics", [i])
            m.GetLogicalDriveStrings = lambda: "C:\\\0"
            m.GetFileVersionInfo = lambda *a: {}
        return m

    def exec_module(self, module) -> None:
        if "." not in module.__name__ and module.__name__ in _WIN_MODULES:
            self.win.event("import", [module.__name__], "", "loading", note="a module of Windows only: its calls are recorded, answered as done")

    # -- the network
    def request(self, method, url, k=None):
        """One HTTP request, with its body: recorded, and answered "200, empty"."""
        k = k or {}
        url = url if isinstance(url, str) else url.decode("latin-1") if isinstance(url, bytes) else str(url)
        body = next((k[n] for n in ("data", "json", "body", "params") if k.get(n)), None)
        if body is not None and not isinstance(body, (str, bytes, bytearray)):
            body = json.dumps(body, default=str) if isinstance(body, (dict, list, tuple)) else str(body)
        args = [str(method), url] + ([body] if body else [])
        files = k.get("files")
        for name, f in (files.items() if isinstance(files, dict) else files or []):
            f = f[1] if isinstance(f, (tuple, list)) and len(f) > 1 else f
            data = f.read() if hasattr(f, "read") else f
            data = data.encode() if isinstance(data, str) else data
            args.append(f"file {name} ({len(data)} bytes)")
            self.win.keep(bytes(data), str(name), f"file sent to {url}")
        self.win.event("http.request", args, "200, empty", "network", op="http_request", url=url, note="there is no network: answered as done, nothing was fetched")
        self.tried()
        return self.compat.Response(url, str(method))

    def network(self) -> None:
        import http.client
        import socket
        import ssl
        import urllib.request
        w, win, Real = self, self.win, socket.socket
        names: dict = {}

        def where(addr) -> str:
            return f"{names.get(addr[0], addr[0])}:{addr[1]}" if isinstance(addr, tuple) and len(addr) > 1 else str(addr)

        class Socket:
            """Connects to anything; what is sent is recorded, and the other end closes without a word."""
            family, type, proto = socket.AF_INET, socket.SOCK_STREAM, 0

            def __init__(self, family=-1, type=-1, proto=-1, fileno=None):
                self._to, self._reads = "", 0

            def connect(self, addr):
                self._to = where(addr)
                win.event("socket.connect", [self._to], "", "network", op="connect", url=self._to)
                w.tried()

            def connect_ex(self, addr):
                self.connect(addr)
                return 0

            def send(self, data, *_a):
                win.event("socket.send", [bytes(data), f"{len(data)} bytes to {self._to}"], "", "network")
                w.tried()
                return len(data)

            def sendall(self, data, *_a):
                self.send(data)

            def sendto(self, data, *a):
                self._to = where(a[-1])
                win.event("socket.sendto", [self._to, bytes(data)], "", "network", op="connect", url=self._to)
                w.tried()
                return len(data)

            def recv(self, *_a, **_k):
                self._reads += 1
                w.tried()
                if self._reads > 20:
                    raise ConnectionResetError(10054, "An existing connection was forcibly closed by the remote host")
                return b""

            def recvfrom(self, *a):
                return self.recv(*a), ("0.0.0.0", 0)

            def recv_into(self, *_a):
                return len(self.recv())

            def bind(self, addr):
                win.event("socket.bind", [where(addr)], "", "network")

            def accept(self):
                raise socket.timeout("timed out")

            def makefile(self, *_a, **_k):
                import io
                return io.BytesIO()

            def getsockname(self):
                return "192.168.1.50", 50123

            def getpeername(self):
                return "0.0.0.0", 0

            def gettimeout(self):
                return None

            def fileno(self):
                return -1

            def detach(self):
                return -1

            def __enter__(self):
                return self

            def __exit__(self, *e):
                return False

            def __getattr__(self, n):
                if n.startswith("__"):
                    raise AttributeError(n)
                return lambda *a, **k: None

        def resolve(host, *_a, **_k):
            host = host.decode() if isinstance(host, bytes) else str(host or "")
            if host.upper().split(".")[0] in ("DESKTOP-PC", "LOCALHOST", ""):
                return "192.168.1.50" if host and host.lower() != "localhost" else "127.0.0.1"
            if re.match(r"^[\d.]+$|:", host):
                return host
            win.event("socket.gethostbyname", [host], "", "network", op="connect", url=host)
            w.tried()
            ip = next((i for i, h in names.items() if h == host), None) or f"198.51.100.{1 + len(names) % 254}"
            names[ip] = host
            return ip

        def pair(*a, **k):
            import _socket
            x, y = _socket.socketpair(*a, **k)
            return tuple(Real(z.family, z.type, z.proto, z.detach()) for z in (x, y))

        def create(addr, *_a, **_k):
            s = Socket()
            s.connect(addr)
            return s
        socket.socketpair = pair
        socket.create_connection, socket.gethostbyname = create, resolve
        socket.gethostbyname_ex = lambda h: (h, [], [resolve(h)])
        socket.gethostbyaddr = lambda ip: (names.get(ip, ip), [], [ip])
        socket.getaddrinfo = lambda h, p, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (resolve(h), p if isinstance(p, int) else 0))]
        socket.socket = Socket
        ssl.SSLContext.load_verify_locations = ssl.SSLContext.load_cert_chain = lambda _c, *a, **k: None
        ssl.SSLContext.wrap_socket = lambda _c, s, *a, **k: s
        ssl.wrap_socket = lambda s, *a, **k: s
        ssl.get_server_certificate = lambda *a, **k: ""

        def opened(_self, url, data=None, *_a, **k):
            u = url if isinstance(url, str) else getattr(url, "full_url", str(url))
            body = data if data is not None else getattr(url, "data", None)
            return w.request(url.get_method() if hasattr(url, "get_method") else "POST" if body else "GET", u, {"data": body})
        urllib.request.OpenerDirector.open = opened
        urllib.request.urlopen = lambda url, data=None, *a, **k: opened(None, url, data)

        def request(self, method, url, body=None, *_a, **_k):
            u = url if "://" in str(url) else f"{'https' if isinstance(self, http.client.HTTPSConnection) else 'http'}://{self.host}{url}"
            self._dtx = w.request(method, u, {"data": body.read() if hasattr(body, "read") else body})
        http.client.HTTPConnection.request = request
        http.client.HTTPConnection.connect = lambda self: None
        http.client.HTTPConnection.getresponse = lambda self, *a, **k: getattr(self, "_dtx", None) or w.compat.Response(f"http://{self.host}/")
        self.compat.mail_and_ftp(win, self.tried)
        self.tasks()

    def tasks(self) -> None:
        """asyncio: its sleeps, its processes and its connections."""
        import asyncio
        import subprocess
        w, rest = self, asyncio.sleep
        asyncio.WindowsSelectorEventLoopPolicy = asyncio.WindowsProactorEventLoopPolicy = type(self.loops)
        asyncio.ProactorEventLoop = asyncio.SelectorEventLoop

        async def sleep(delay, result=None, **_k):
            time.sleep(delay)
            await rest(0)
            return result

        def reader(data=b""):
            r = asyncio.StreamReader()
            r.feed_data(data) if data else None
            r.feed_eof()
            return r

        class Writer:
            def __init__(self, to):
                self.s = __import__("socket").socket()
                self.s._to = to

            def write(self, d):
                self.s.send(d)

            def writelines(self, ds):
                for d in ds:
                    self.s.send(d)

            async def drain(self):
                return None
            wait_closed = drain

            def is_closing(self):
                return False

            def get_extra_info(self, _n, default=None):
                return default

            def close(self):
                return None
            write_eof = close

        class Child:
            pid, returncode = 4242, 0

            def __init__(self, cmd, k):
                line = w.launch("asyncio.subprocess", cmd)
                self._out = w.compat.command_output(line, _ENV).encode()
                self.stdout = reader(self._out) if k.get("stdout") == subprocess.PIPE else None
                self.stderr = reader() if k.get("stderr") == subprocess.PIPE else None
                self.stdin = Writer("the process") if k.get("stdin") == subprocess.PIPE else None

            async def communicate(self, _data=None):
                return (self._out if self.stdout else None), (b"" if self.stderr else None)

            async def wait(self):
                return 0

            def kill(self):
                return None
            terminate = kill

        async def shell(cmd, *_a, **k):
            return Child(cmd, k)

        async def program(*cmd, **k):
            return Child(list(cmd), k)

        async def connection(host=None, port=None, **_k):
            s = __import__("socket").socket()
            s.connect((host, port))
            return reader(), Writer(f"{host}:{port}")
        asyncio.sleep, asyncio.open_connection = sleep, connection
        asyncio.create_subprocess_shell, asyncio.create_subprocess_exec = shell, program

    # -- the program
    mei, itself, has = "", b"", frozenset()

    def unpack(self) -> dict | None:
        """What a frozen program finds in ``sys._MEIPASS``: the files bundled in it, and its modules to import."""
        import zipfile
        z = self.join(self.work, MEIPASS_ZIP)
        if not self.isfile(z):
            return None
        self.mei = _ENV["TEMP"] + "\\_MEI38562"
        pyz = self.join(self.work, "dtx_pyz")
        self.o["makedirs"](self.real(self.mei), exist_ok=True)
        meta: dict = {}
        with zipfile.ZipFile(z) as f:
            for i in f.infolist():
                kind, _, name = i.filename.partition("/")
                parts = [p for p in re.split(r"[\\/]+", name) if p not in ("", ".", "..") and ":" not in p]
                if i.filename == "dtx.json":
                    meta = json.loads(f.read(i))
                    self.has = set(meta.get("has") or ())
                elif i.filename == "dtx.exe":          # a program may read what is appended to itself
                    self.itself = f.read(i)
                elif parts and kind in ("data", "pyz"):
                    dest = self.join(pyz, *parts) if kind == "pyz" else self.real("\\".join([self.mei, *parts]))
                    self.o["makedirs"](self.dirname(dest), exist_ok=True)
                    with self.open(dest, "wb") as g:
                        g.write(f.read(i))
        os.remove.fn(z)
        sys.path.append(pyz)
        return meta

    def run(self) -> None:
        import runpy
        import threading
        import types
        meta = self.unpack()
        sys.path.insert(0, self.work)                    # its own modules next to it (as `python x.py`)
        exe = "C:\\Python\\python.exe"
        if meta is not None:
            exe = _USER + "\\Downloads\\" + (_base(meta.get("exe") or "") or "program.exe")
        self.o["makedirs"](self.dirname(self.real(exe)), exist_ok=True)
        with self.open(self.real(exe), "wb") as f:
            f.write(self.itself or b"MZ (DocuTraceX: the program itself goes here)".ljust(1024, b"\0"))
        sys.executable = self.win.exe = exe
        try:
            if meta is None:
                runpy.run_path(self.script, run_name="__main__")      # a .pyc of this Python's version runs as bytecode
                return
            import marshal
            sys.frozen, sys._MEIPASS, sys.argv = True, self.mei, [exe]
            main = types.ModuleType("__main__")
            main.__file__ = self.mei + "\\" + re.sub(r"\.pyc$", ".py", _base(self.script))
            main.__builtins__ = builtins
            with self.open(self.script, "rb") as f:
                code = marshal.loads(f.read()[16:])
            sys.modules["__main__"] = main
            exec(code, main.__dict__)  # noqa: S102 - the sample, in its sandbox
        finally:
            for t in threading.enumerate():               # what it left working in other threads
                if t is not threading.current_thread() and t.name != "dtx-save":
                    t.join(2 if t.daemon else 20)
            for r in list(self.written):
                self.settle(r)


# ---------------------------------------------------------------- PowerShell adapter (P/Invoke → the model)
# PowerShell reaches Windows through Add-Type C# with [DllImport] externs, and through
# Marshal.GetDelegateForFunctionPointer. The prelude below (run by pwsh) compiles a small bridge, shadows
# Add-Type so every extern it declares becomes a method that asks this model over a pipe, and gives the
# script real memory for its allocations (Marshal.Copy into them works for real); before each call the
# allocations are mirrored into the model, so what a thread would run / a remote write sends is kept as a dump.
WINMOCK_BRIDGE_CS = r'''
using System; using System.IO; using System.Linq; using System.Text; using System.Collections.Generic;
using System.Runtime.InteropServices; using System.Linq.Expressions; using System.Text.Json;
using System.Text.RegularExpressions;
public static class WinMockBridge {
  static StreamWriter W; static StreamReader R;
  static readonly Dictionary<long, long> Allocs = new Dictionary<long, long>();
  static readonly string[] AllocApis = { "virtualalloc", "virtualallocex", "heapalloc", "localalloc", "globalalloc" };
  public static void Init(string req, string resp) {
    W = new StreamWriter(new FileStream(req, FileMode.Open, FileAccess.Write)); W.AutoFlush = true;
    R = new StreamReader(new FileStream(resp, FileMode.Open, FileAccess.Read));
  }
  static object Arg(object a) {
    if (a == null) return 0L;
    if (a is IntPtr p) return p.ToInt64();
    if (a is UIntPtr up) return unchecked((long)up.ToUInt64());
    if (a is byte[] b) return new Dictionary<string, object> { { "b64", Convert.ToBase64String(b) } };
    if (a is string s) return s;
    if (a is StringBuilder sb) return sb.ToString();
    if (a is bool bo) return bo ? 1L : 0L;
    try { return unchecked(Convert.ToInt64(a)); } catch { return a.ToString(); }
  }
  static List<object[]> Mem() {
    var l = new List<object[]>(); long total = 0;
    foreach (var kv in Allocs) {
      if (total + kv.Value > (64L << 20)) break;
      var buf = new byte[kv.Value]; Marshal.Copy(new IntPtr(kv.Key), buf, 0, (int)kv.Value);
      l.Add(new object[] { kv.Key, Convert.ToBase64String(buf) }); total += kv.Value;
    }
    return l;
  }
  static string said = "";
  static long Send(Dictionary<string, object> msg) {
    W.WriteLine(JsonSerializer.Serialize(msg));
    var line = R.ReadLine(); if (line == null) return 0;
    using (var d = JsonDocument.Parse(line)) {
      said = d.RootElement.TryGetProperty("text", out var t) ? t.GetString() : "";
      return d.RootElement.GetProperty("ret").GetInt64(); }
  }
  public static string Ask(string dll, string name, object[] args) { Call(dll, name, args); return said; }
  public static long Call(string dll, string name, object[] args) {
    var n = name.ToLowerInvariant(); var key = (n.EndsWith("a") || n.EndsWith("w")) ? n.Substring(0, n.Length - 1) : n;
    if (AllocApis.Contains(n) || AllocApis.Contains(key)) {
      int idx = (n == "virtualallocex" || n == "heapalloc") ? 2 : 1;
      long size = args.Length > idx ? unchecked(Convert.ToInt64(Arg(args[idx]) is long v ? v : 4096)) : 4096;
      if (size <= 0 || size > (256L << 20)) size = 4096;
      var p = Marshal.AllocHGlobal(new IntPtr(size)); Marshal.Copy(new byte[size], 0, p, (int)size);
      Allocs[p.ToInt64()] = size;
      Send(new Dictionary<string, object> { { "dll", dll }, { "name", name }, { "args", args.Select(Arg).ToList() },
                                            { "real", p.ToInt64() }, { "size", size } });
      return p.ToInt64();
    }
    return Send(new Dictionary<string, object> { { "dll", dll }, { "name", name },
                                                 { "args", args.Select(Arg).ToList() }, { "mem", Mem() } });
  }
  public static long CallPtr(long addr, object[] args) { return Call("ptr", "0x" + addr.ToString("x"), args); }
  public static T As<T>(long v) {
    var t = typeof(T); object r;
    if (t == typeof(IntPtr)) r = new IntPtr(v); else if (t == typeof(UIntPtr)) r = new UIntPtr(unchecked((ulong)v));
    else if (t == typeof(bool)) r = v != 0; else if (t == typeof(int)) r = unchecked((int)v);
    else if (t == typeof(uint)) r = unchecked((uint)v); else if (t == typeof(short)) r = unchecked((short)v);
    else if (t == typeof(ushort)) r = unchecked((ushort)v); else if (t == typeof(byte)) r = unchecked((byte)v);
    else if (t == typeof(ulong)) r = unchecked((ulong)v); else if (t == typeof(long)) r = v;
    else if (t == typeof(string)) r = v.ToString(); else r = default(T);
    return (T)r;
  }
  public static Delegate ForPointer(IntPtr addr, Type t) {
    var inv = t.GetMethod("Invoke");
    var ps = inv.GetParameters().Select(p => Expression.Parameter(p.ParameterType, p.Name)).ToArray();
    var arr = Expression.NewArrayInit(typeof(object), ps.Select(p => (Expression)Expression.Convert(p, typeof(object))));
    Expression call = Expression.Call(typeof(WinMockBridge).GetMethod("CallPtr"), Expression.Constant(addr.ToInt64()), arr);
    Expression body = inv.ReturnType == typeof(void) ? (Expression)Expression.Block(call, Expression.Empty())
      : Expression.Call(typeof(WinMockBridge).GetMethod("As").MakeGenericMethod(inv.ReturnType), call);
    return Expression.Lambda(t, body, ps).Compile();
  }
  // [DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc(IntPtr a, uint s, uint t, uint p);
  //   → public static IntPtr VirtualAlloc(IntPtr a, uint s, uint t, uint p) { … WinMockBridge.Call(…) … }
  static readonly Regex Extern = new Regex(
    @"\[\s*DllImport\s*\(\s*(?:@)?""(?<dll>[^""]+)""(?<opts>[^\]]*)\]\s*(?:\[[^\]]*\]\s*)*(?<mods>(?:(?:public|private|internal|protected|static|extern|unsafe|new)\s+)+)(?<ret>[\w.]+(?:\[\])?)\s+(?<name>\w+)\s*\((?<params>[^)]*)\)\s*;",
    RegexOptions.IgnoreCase | RegexOptions.Singleline);
  public static string Rewrite(string src) {
    return Extern.Replace(src, m => {
      var entry = Regex.Match(m.Groups["opts"].Value, @"EntryPoint\s*=\s*""([^""]+)""");
      string api = entry.Success ? entry.Groups[1].Value : m.Groups["name"].Value;
      string mods = Regex.Replace(m.Groups["mods"].Value, @"\b(extern|unsafe)\b", "").Trim();
      string ret = m.Groups["ret"].Value, raw = Regex.Replace(m.Groups["params"].Value, @"\[[^\]]*\]", "");
      var decl = new List<string>(); var pass = new List<string>(); var outs = new List<string>();
      int i = 0;
      foreach (var part in raw.Split(',')) {
        var p = part.Trim(); if (p.Length == 0) continue;
        var toks = p.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        string mod = (toks[0] == "out" || toks[0] == "ref" || toks[0] == "in") ? toks[0] : "";
        if (mod != "") toks.RemoveAt(0);
        string type = toks[0], pname = toks.Count > 1 ? toks[1] : "p" + i;
        decl.Add((mod != "" ? mod + " " : "") + type + " " + pname);
        if (mod == "out") { outs.Add(pname + " = default(" + type + ");"); pass.Add("null"); } else pass.Add(pname);
        i++;
      }
      string body = string.Join(" ", outs) + " long __r = WinMockBridge.Call(\"" + m.Groups["dll"].Value + "\", \"" + api
                    + "\", new object[] { " + string.Join(", ", pass) + " });"
                    + (ret == "void" ? "" : " return WinMockBridge.As<" + ret + ">(__r);");
      return mods + " " + ret + " " + m.Groups["name"].Value + "(" + string.Join(", ", decl) + ") {" + body + " }";
    });
  }
}
'''

WINMOCK_PS_PRELUDE = r"""
param([string]$Script, [string]$Req, [string]$Resp, [string]$Bridge, [string]$Root, [string]$Original)
$ErrorActionPreference = 'Continue'
$DtxBefore = @((Get-Variable -Scope Script).Name | Where-Object { $_ -notin 'Script', 'Req', 'Resp', 'Bridge', 'Root', 'Original' }) + 'ErrorView'
$ErrorView = 'NormalView'                             # the short one reads the script again, through cmdlets that are replaced here
try { $PSStyle.OutputRendering = 'PlainText' } catch { }
$BridgeDll = $Bridge -replace '\.cs$', '.dll'
$DtxEnvType = [Type]::GetType('System.Environment')
Microsoft.PowerShell.Utility\Add-Type -TypeDefinition (Get-Content -Raw $Bridge) -Language CSharp -OutputAssembly $BridgeDll -IgnoreWarnings -WarningAction SilentlyContinue
Microsoft.PowerShell.Utility\Add-Type -Path $BridgeDll
if (-not ('WinMockBridge' -as [type])) { Write-Output 'RuntimeError: the bridge did not compile in this PowerShell'; exit 97 }
[WinMockBridge]::Init($Req, $Resp)
# Windows' environment (this pwsh runs on Linux, where $env:TEMP is empty and names are case-sensitive), and Join-Path
# with its rules: the cmdlet fails on a drive that does not exist here
foreach ($kv in @{ TEMP = 'C:\Users\user\AppData\Local\Temp'; TMP = 'C:\Users\user\AppData\Local\Temp'
    APPDATA = 'C:\Users\user\AppData\Roaming'; LOCALAPPDATA = 'C:\Users\user\AppData\Local'
    USERPROFILE = 'C:\Users\user'; PUBLIC = 'C:\Users\Public'; PROGRAMDATA = 'C:\ProgramData'
    ALLUSERSPROFILE = 'C:\ProgramData'; PROGRAMFILES = 'C:\Program Files'; WINDIR = 'C:\Windows'
    SYSTEMROOT = 'C:\Windows'; SYSTEMDRIVE = 'C:'; HOMEDRIVE = 'C:'; COMSPEC = 'C:\Windows\System32\cmd.exe'
    USERNAME = 'user'; COMPUTERNAME = 'DESKTOP-PC'; USERDOMAIN = 'DESKTOP-PC'; OS = 'Windows_NT'
    PROCESSOR_ARCHITECTURE = 'AMD64' }.GetEnumerator()) {
  foreach ($n in $kv.Key, $kv.Key.ToLower(), ($kv.Key.Substring(0, 1) + $kv.Key.Substring(1).ToLower())) {
    $DtxEnvType::SetEnvironmentVariable($n, $kv.Value) } }
foreach ($n in 'AppData', 'LocalAppData', 'UserProfile', 'ProgramData', 'ProgramFiles', 'WinDir', 'SystemRoot', 'SystemDrive',
               'ComSpec', 'UserName', 'ComputerName') {
  $DtxEnvType::SetEnvironmentVariable($n, $DtxEnvType::GetEnvironmentVariable($n.ToUpper())) }
function global:Join-Path { param([Parameter(Position=0, ValueFromPipeline=$true)][string[]]$Path, [Parameter(Position=1)][string]$ChildPath,
    [Parameter(Position=2, ValueFromRemainingArguments=$true)][string[]]$AdditionalChildPath, [switch]$Resolve, $Credential)
  process { foreach ($p in $Path) {
    if ($p.StartsWith('/')) { $r = $p; foreach ($c in @($ChildPath) + @($AdditionalChildPath)) { if ($c) { $r = $r.TrimEnd('/') + '/' + $c.TrimStart('/', '\') } }; $r }
    else { $r = $p; foreach ($c in @($ChildPath) + @($AdditionalChildPath)) { if ($c) { $r = $r.TrimEnd('\', '/') + '\' + $c.TrimStart('\', '/') } }; $r } } } }
function global:Add-Type {
  [CmdletBinding()] param([string]$Name, [string]$Namespace, [string[]]$MemberDefinition, [Parameter(Position=0, ValueFromPipeline=$true)][string]$TypeDefinition,
        [string[]]$UsingNamespace, [string[]]$AssemblyName, [string[]]$ReferencedAssemblies, [string]$Language,
        [switch]$PassThru, [switch]$IgnoreWarnings, [string[]]$Path, $CompilerOptions)
  $p = @{} + $PSBoundParameters
  if ($AssemblyName) { __Rec 'Add-Type' $AssemblyName; $p.Remove('AssemblyName') }         # its classes have stand-ins, or are here
  if (-not ($MemberDefinition -or $TypeDefinition -or $Path)) { return }
  if ($p.ContainsKey('MemberDefinition')) { $p['MemberDefinition'] = [WinMockBridge]::Rewrite(($MemberDefinition -join "`n")) }
  if ($p.ContainsKey('TypeDefinition')) { $p['TypeDefinition'] = [WinMockBridge]::Rewrite($TypeDefinition) }
  if ($p.ContainsKey('Path')) {
    $p.Remove('Path'); $p['TypeDefinition'] = [WinMockBridge]::Rewrite((Get-Content -Raw $Path) -join "`n")
  }
  if ($p.ContainsKey('CompilerOptions')) { $p.Remove('CompilerOptions') }
  if ($p.ContainsKey('MemberDefinition') -or $p.ContainsKey('TypeDefinition')) {
    $p['ReferencedAssemblies'] = @($ReferencedAssemblies) + @($DtxBridgeDll) | Where-Object { $_ }
  }
  Microsoft.PowerShell.Utility\Add-Type @p
}
function global:__Rec([string]$n, [object[]]$a) { [Dtx]::Rec($n, [object[]]$a) }
#PSMOCK#
[Dtx]::Script = $Script; [Dtx]::Original = $Original; $global:DtxBridgeDll = $BridgeDll; $global:DtxRealTypes = $DtxRealTypes
# no variable of this file is left for the script to find
Get-Variable -Scope Script | Where-Object { $_.Name -notin $DtxBefore -and $_.Name -notmatch '^(Dtx|Maximum)' } | Remove-Variable -Scope Script -Force -ErrorAction SilentlyContinue
. ([Dtx]::Script)
"""

# what the text needs before it runs here (psmock.py does the same with each layer): names without case, the ANSI encoding, $PSHOME
_PS_ENV = re.compile(r"(?<=\benv:)\w+", re.IGNORECASE)
_PS_ENV_NAMES = {k.upper() for k in _ENV}
_PS_DEFAULT = re.compile(r"\[\s*(?:System\.)?Text\.Encoding\s*\]\s*::\s*['\"]?Default['\"]?", re.IGNORECASE)
_PS_HOME = re.compile(r"(?<![`\w])\$(?:pshome\b|\{pshome\})", re.IGNORECASE)
_PS_MARSHAL = re.compile(r"\[\s*(?:System\.)?Runtime\.InteropServices\.Marshal\s*\]\s*::\s*GetDelegateForFunctionPointer",
                         re.IGNORECASE)


def _pwsh() -> str:
    import shutil
    for c in (os.environ.get("WINMOCK_PWSH"), "/opt/dtx/pwsh/pwsh", shutil.which("pwsh")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("PowerShell is not installed in this image: run prepare_dtx.sh again and create a new image")


def run_ps(win: Win, path: str) -> None:
    """Run a PowerShell script with pwsh: its P/Invoke calls answered by the model, its Windows by psmock.py."""
    import tempfile
    mock = _sibling("psmock")
    win.root = tempfile.mkdtemp(prefix="dtx-win-")
    with open(path, "rb") as f:
        raw = f.read()
    folder = os.path.join(win.root, "C", "Users", "user", "Downloads")
    os.makedirs(folder)
    script = os.path.join(folder, re.sub(r"[^\w .()-]", "_", os.path.basename(path)) or "script.ps1")
    code = _decoded(raw)
    fixed = _PS_MARSHAL.sub("[WinMockBridge]::ForPointer", _PS_DEFAULT.sub("[DtxEnc]::Default", _PS_HOME.sub("$DtxHome", _PS_ENV.sub(
        lambda m: m.group(0).upper() if m.group(0).upper() in _PS_ENV_NAMES else m.group(0), code))))
    with open(script, "wb") as f:                        # as it came when nothing had to change; a script reads itself
        f.write(raw if fixed == code and (raw[:3] == b"\xef\xbb\xbf" or raw.isascii()) else b"\xef\xbb\xbf" + fixed.encode("utf-8", "replace"))
    original = os.path.join(win.root, "original.ps1")
    with open(original, "wb") as f:
        f.write(raw)
    env = dict(os.environ, DOTNET_EnableWriteXorExecute="0", POWERSHELL_TELEMETRY_OPTOUT="1", NO_COLOR="1", TERM="dumb",
               DOTNET_CLI_TELEMETRY_OPTOUT="1", POWERSHELL_UPDATECHECK="Off")
    _run_bridged(win, [_pwsh(), "-NoProfile", "-NonInteractive", "-File", "{prelude}", "-Script", script,
                       "-Req", "{req}", "-Resp", "{resp}", "-Bridge", "{bridge}", "-Root", win.root, "-Original", original],
                 {"prelude.ps1": WINMOCK_PS_PRELUDE.replace("#PSMOCK#", mock.PRELUDE), "bridge.cs": WINMOCK_BRIDGE_CS + mock.CS},
                 "powershell", env)


def _decoded(raw: bytes) -> str:
    """A script's text: with its mark, in UTF-8, or in the ANSI of Windows."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _run_bridged(win: Win, argv: list[str], texts: dict[str, str], label: str, env: dict) -> None:
    """Start the interpreter with its prelude and answer its calls (JSON lines over two FIFOs) until it ends."""
    import base64
    import subprocess
    import threading

    out = win.out
    files = {"req": os.path.join(out, "req"), "resp": os.path.join(out, "resp")}
    for n, text in texts.items():
        files[n.split(".")[0]] = os.path.join(out, n)
        with open(files[n.split(".")[0]], "w", encoding="utf-8") as f:
            f.write(text)
    for n in ("req", "resp"):
        os.mkfifo(files[n])
    argv = [a.format(**files) if a.startswith("{") else a for a in argv]
    proc = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    pipes: dict = {}

    def opener() -> None:                          # blocks until the interpreter opens its ends
        pipes["r"] = open(files["req"], encoding="utf-8")  # noqa: SIM115 (kept open for the run)
        pipes["w"] = open(files["resp"], "w", encoding="utf-8")  # noqa: SIM115
    t = threading.Thread(target=opener, daemon=True)
    t.start()
    while t.is_alive() and proc.poll() is None:
        t.join(0.2)
    if "w" in pipes:
        for line in pipes["r"]:
            try:
                msg = json.loads(line)
            except ValueError:
                break
            if msg.get("dll") == "node":
                win.event(f"node.{msg.get('name')}", msg.get("args") or [], "", "loading")
                ret = 0
            elif msg.get("dll") == "ps":
                ret = _ps_record(win, str(msg.get("name") or ""), msg.get("args") or [], base64)
            else:
                ret = _ps_answer(win, msg, base64)
            ret = int(ret) if isinstance(ret, int) else 0
            ret = ret - (1 << 64) if ret >= 1 << 63 else ret
            text, win.reply = win.reply, ""
            pipes["w"].write(json.dumps({"ret": ret, "text": text}) + "\n")
            pipes["w"].flush()
    try:
        so = proc.communicate(timeout=30)[0]
    except subprocess.TimeoutExpired:
        proc.kill()
        so = proc.communicate()[0]
    text = _plain(win, re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", (so or b"").decode("utf-8", "replace")).strip())
    if text:
        win.event(f"{label}.output", [text[-2000:]], "", "other")
    if proc.returncode:
        why = re.findall(r"(?m)^(.+)\nAt (.+?):(\d+) char:", text) if label == "powershell" else ""
        raise RuntimeError(f"{label} exited with code {proc.returncode}" + (f": {why[-1][0].strip()[:300]} (line {why[-1][2]})" if why else ""))


def _plain(win: Win, s: str) -> str:
    """The paths of the private folder, as the script would see them."""
    root = win.root
    if not root or root not in s:
        return s
    return re.sub(re.escape(root) + r"/([A-Za-z])(?![A-Za-z])((?:/[^\s\"'|<>:*?;,]*)?)", lambda m: m.group(1) + ":" + (m.group(2).replace("/", "\\") or "\\"), s)


_PS_CAT = {"Start-Process": "process", "Start-Job": "process", "Invoke-Expression": "loading", "Set-ItemProperty": "registry", "Get-ItemProperty": "registry",
           "Remove-ItemProperty": "registry", "Register-ScheduledTask": "persistence", "Start-Sleep": "anti-analysis", "Add-MpPreference": "defense-evasion",
           "Set-MpPreference": "defense-evasion", "New-Object": "loading", "Assembly.Invoke": "loading", "Assembly.LoadFile": "loading", "Test-Path": "file",
           "New-Item": "file", "Copy-Item": "file", "Move-Item": "file", "Rename-Item": "file", "Remove-Item": "file", "IO.File.Exists": "file", "Expand-Archive": "file",
           "Reflection.GetField": "defense-evasion", "Reflection.SetValue": "defense-evasion", "Clear-EventLog": "defense-evasion", "Invoke-Command": "process",
           "Resolve-DnsName": "network", "Dns.Resolve": "network", "Test-Connection": "network", "Test-NetConnection": "network", "Send-MailMessage": "network",
           "SslStream.AuthenticateAsClient": "network"}


def _ps_record(win: Win, name: str, args: list, base64) -> int:
    """What a PowerShell script asked and did not happen; the files it writes and what it loads are kept as dumps."""
    vals = [base64.b64decode(a["b64"]) if isinstance(a, dict) and "b64" in a else a for a in args]

    def raw(i: int) -> bytes:
        return bytes(vals[i]) if len(vals) > i and isinstance(vals[i], (bytes, bytearray)) else b""
    shown = [_plain(win, str(v)) if not isinstance(v, (bytes, bytearray)) else f"{len(v)} bytes" for v in vals]
    if name == "webbody":
        win.reply = _compat().web_body(shown[0]).decode()
    elif name == "output":
        win.reply = _compat().command_output(shown[0], {k.upper(): v for k, v in _ENV.items()})
    elif name == "http":                                  # which API, address, method, body, and the file or the headers
        body = raw(3)
        note = "there is no network: answered 200, empty"
        win.event(f"powershell.{shown[0]}", [shown[1], shown[2], *([body.decode("utf-8", "replace")[:4000]] if body else []), *([shown[4]] if shown[4] else [])],
                  "200, empty", "network", op="http_request", url=shown[1], note=note)
        if len(body) > 512 or b"\0" in body:
            win.keep(body, "sent.bin", f"sent to {shown[1]}")
    elif name in ("connect", "sent"):
        data = raw(1)
        extra = {"op": "connect", "url": shown[0]} if name == "connect" else {}
        win.event(f"powershell.socket.{name}", [shown[0], *([data[:2000]] if data else [])], "", "network", **extra)
    elif name == "assembly":
        win.event("powershell.Assembly.Load", [f"{len(raw(0))} bytes"], "", "loading", note="a .NET program loaded from memory: kept, not run")
        win.keep(raw(0), "assembly.dll", "a .NET program loaded from memory ([Reflection.Assembly]::Load)")
    elif name == "write":
        how = shown[2] if len(shown) > 2 else "write"
        # the empty file of a download is only a mark: nothing to look at
        win.keep(raw(1), re.split(r"[\\/]", shown[0])[-1] or "written.bin", f"file written by the script: {shown[0]} ({how})")
        win.event(f"powershell.{how}", [shown[0], f"{len(raw(1))} bytes"], "", "file", **({"op": "file_write"} if _DRIVE.match(shown[0]) else {}))
    elif name == "program":
        win.event("powershell.program", [" ".join(shown)], "", "process", op="process_create", command_line=" ".join(shown),
                  note="would run (recorded, not run)")
    elif name == "cmdlet":
        win.event(f"powershell.{shown[0]}", shown[1:], "", "defense-evasion" if re.search(r"(?i)firewall|eventlog|defender|bitlocker|restore|shadow|uac", shown[0]) else "other",
                  note="a cmdlet of Windows that is not here: recorded, answered with nothing")
    else:
        cat = _PS_CAT.get(name) or ("network" if "HTTP" in name.upper() else "registry" if name.lower().endswith(("regwrite", "regread")) else
                                    "process" if name.lower().endswith((".run", ".exec", ".shellexecute", ".create")) else "other")
        low, extra = name.lower(), {}
        if low == "start-process" or low.endswith((".run", ".exec", ".shellexecute", "win32_process.create", ".shell")):
            cat = "process"
            line = " ".join(x for x in (shown[:2] if low.endswith(("start-process", ".shellexecute")) else shown[:1]) if x)
            extra = {"op": "process_create", "command_line": line, "note": "would run (recorded, not run)"}
        elif low == "set-itemproperty" and len(shown) > 2 and re.match(r"HK\w+\\", shown[0]):
            extra = {"op": "reg_write_value", "path": f"{shown[0]}\\{shown[1] or '(default)'}", "data": _short(shown[2], 2000)}
        elif low == "remove-itemproperty":
            extra = {"op": "reg_delete", "path": "\\".join(shown[:2])}
        elif low == "remove-item":
            extra = {"op": "file_delete", "path": shown[0] if shown else ""} if not (shown and shown[0].startswith("HK")) else {"op": "reg_delete", "path": shown[0]}
        elif low in ("dns.resolve", "resolve-dnsname", "test-netconnection"):
            extra = {"op": "connect", "url": shown[0] if shown else ""}
        elif low == "send-mailmessage":
            extra = {"note": "the mail was not sent"}
        win.event(f"powershell.{name}", shown, "", cat, **extra)
    return 0


def _ps_answer(win: Win, msg: dict, base64) -> int:
    args = [base64.b64decode(a["b64"]) if isinstance(a, dict) and "b64" in a else a for a in msg.get("args") or []]
    if "real" in msg:                               # the script got real memory there: the model mirrors it
        addr = int(msg["real"])
        win.mem[addr] = bytearray(int(msg.get("size") or 0))
        win.event(f"{_nodll(msg.get('dll') or 'kernel32')}.{msg.get('name')}", args,
                  hex(addr), "memory")
        return addr
    for addr, b64 in msg.get("mem") or []:
        win.mem[int(addr)] = bytearray(base64.b64decode(b64))
    if msg.get("dll") == "ptr":
        return win.run_code("call through a function pointer", int(msg["name"], 16), args)
    return win.call(str(msg.get("dll") or ""), str(msg.get("name") or ""), args)


# ---------------------------------------------------------------- Node adapter (koffi / ffi-napi → the model)
# A script for Node reaches Windows through an FFI package (koffi, ffi-napi / node-ffi). The prelude makes
# require() of those packages return stand-ins whose functions ask this model over a pipe, synchronously
# (fs.writeSync / readSync on FIFOs). Addresses are the model's: buffers passed to a call are its bytes.
WINMOCK_NODE_PRELUDE = r"""
'use strict';
const fs = require('fs'), Module = require('module'), path = require('path');
const [, , script, reqPath, respPath] = process.argv;
const W = fs.openSync(reqPath, 'w'), R = fs.openSync(respPath, 'r');
let rbuf = '';
function ask(dll, name, args) {
  const conv = a => (a === null || a === undefined) ? 0
    : (typeof a === 'bigint') ? Number(a)
    : Buffer.isBuffer(a) ? { b64: a.toString('base64') }
    : (a instanceof ArrayBuffer || ArrayBuffer.isView(a)) ? { b64: Buffer.from(a.buffer || a).toString('base64') }
    : (typeof a === 'boolean') ? (a ? 1 : 0)
    : (typeof a === 'object') ? JSON.stringify(a) : a;
  fs.writeSync(W, JSON.stringify({ dll, name, args: args.map(conv) }) + '\n');
  const chunk = Buffer.alloc(4096);
  while (rbuf.indexOf('\n') < 0) {
    const n = fs.readSync(R, chunk, 0, chunk.length, null);
    if (n <= 0) return 0;
    rbuf += chunk.toString('utf8', 0, n);
  }
  const i = rbuf.indexOf('\n'), line = rbuf.slice(0, i);
  rbuf = rbuf.slice(i + 1);
  return JSON.parse(line).ret;
}
function lib(dll) {
  dll = String(dll || '');
  const fn = name => (...a) => ask(dll, name, a);
  return {
    // koffi: lib.func('void* __stdcall VirtualAlloc(void*, size_t, uint32, uint32)') or lib.func(name, ret, [args])
    func(decl) { const m = /([A-Za-z_]\w*)\s*\(/.exec(String(decl)); return fn(m && arguments.length === 1 ? m[1] : String(decl)); },
    stdcall(decl) { return this.func(...arguments); }, cdecl(decl) { return this.func(...arguments); },
    unload() {},
  };
}
const koffi = new Proxy({
  load: lib, pointer: () => 'void*', struct: () => ({}), array: () => ({}), alias: () => ({}), opaque: () => ({}),
  proto: () => ({}), register: (f) => f, unregister() {}, sizeof: () => 8, as: (v) => v, out: (t) => t, inout: (t) => t,
  decode: () => 0, encode() {}, address: () => 0, alloc: (t, n) => Buffer.alloc(Math.max(1, Number(n) || 8)),
  free() {}, call: (p, t, ...a) => ask('ptr', '0x' + Number(p).toString(16), a),
}, { get: (o, k) => (k in o ? o[k] : () => ({})) });
const ffi = {
  Library(dll, defs) { const L = {}; for (const k of Object.keys(defs || {})) L[k] = (...a) => ask(String(dll), k, a); return L; },
  Function: () => (p) => (...a) => ask('ptr', '0x' + Number(p).toString(16), a),
  Callback: (r, a, f) => f, DynamicLibrary: function (dll) { return { get: (n) => n }; }, types: {},
};
const ref = new Proxy({ alloc: (t, v) => Buffer.alloc(8), types: {}, refType: (t) => t, NULL: Buffer.alloc(8),
  address: () => 0, deref: (b) => b, readPointer: () => Buffer.alloc(8) }, { get: (o, k) => (k in o ? o[k] : () => ({})) });
const stand = { 'koffi': koffi, 'ffi-napi': ffi, 'ffi': ffi, 'node-ffi': ffi, '@lwahonen/ffi-napi': ffi,
                'ref-napi': ref, 'ref': ref, 'ref-struct-napi': () => function () { return {}; },
                'ref-array-napi': () => function () { return []; } };
const load = Module._load;
Module._load = function (req, parent, isMain) {
  if (Object.prototype.hasOwnProperty.call(stand, req)) {
    ask('node', 'require', [req]);
    return stand[req];
  }
  return load.apply(this, arguments);
};
process.argv = [process.argv[0], script];
require(path.resolve(script));
"""


def _node() -> str:
    import shutil
    for c in (os.environ.get("WINMOCK_NODE"), "/usr/bin/node", shutil.which("node"), shutil.which("nodejs")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("Node is not installed in this image: run prepare_dtx.sh again and create a new image")


def run_node(win: Win, path: str) -> None:
    """Run a Node script with node, its koffi / ffi-napi calls answered by the model."""
    _run_bridged(win, [_node(), "--no-deprecation", "{prelude}", path, "{req}", "{resp}"],
                 {"prelude.js": WINMOCK_NODE_PRELUDE}, "node", dict(os.environ, NODE_OPTIONS=""))



def _at(e: BaseException) -> str:
    """Where the script stopped: the last line of its own code."""
    import traceback
    last = [f for f in traceback.extract_tb(e.__traceback__)
            if f.filename != __file__ and "runpy" not in f.filename and not f.filename.startswith("<frozen")]
    return f" ({_base(last[-1].filename)}, line {last[-1].lineno}, in {last[-1].name})" if last else ""


def main() -> int:
    lang, script, out = sys.argv[1], sys.argv[2], sys.argv[3]
    win = Win(out)
    clock = time.monotonic
    t0 = clock()
    if lang == "py":
        win.keep_saving()
    try:
        {"lua": run_lua, "ps": run_ps, "node": run_node}.get(lang, run_python)(win, script)
        status = "finished"
    except SystemExit:
        status = "exited"
    except BaseException as e:  # noqa: BLE001 - the script's own error ends it, as it would for real
        status = f"error: {type(e).__name__}: {str(e)[:300]}{_at(e)}"
    win.event("script", [status], "", "other", note=f"{clock() - t0:.1f} s")
    win.save()
    print(status)
    return 0


if __name__ == "__main__":
    sys.exit(main())
