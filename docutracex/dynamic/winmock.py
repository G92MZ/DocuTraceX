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
        self.out, self.events, self.files, self.size = out, [], [], 0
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
            self.event(api, [v for v in vals if v][:3], 0x80004005, "network", op="http_request", url=url,
                       note="no network in the sandbox: the download fails")
            return 0x80004005 if key.startswith("urldownload") else 0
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


_KNOWN = {"createprocess", "loadlibrary", "loadlibraryex", "getmodulehandle", "regsetvalueex", "regcreatekeyex",
          "regopenkeyex", "urldownloadtofile", "urldownloadtocachefile", "internetopenurl", "createfile",
          "shellexecute", "shellexecuteex", "messagebox", "enumsystemlocales", "createprocessasuser",
          "regsetkeyvalue", "internetconnect", "httpopenrequest", "enumdatetimeformats", "enumtimeformats",
          "enumfonts", "enumfontfamilies", "enumuilanguages", "certenumsystemstore", "callwindowproc"}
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
    os_t = g.os
    for name in (b"execute", b"remove", b"rename", b"exit", b"tmpname"):
        os_t[name] = L.eval(f"function(...) return nil, 'blocked by DocuTraceX ({name.decode()})' end")

    def popen(cmd, *_a):
        win.event("io.popen", [_s(cmd)], "", "process", op="process_create", command_line=_s(cmd))
    g.io[b"popen"] = popen
    g.os[b"execute"] = lambda *a: (win.event("os.execute", [_s(x) for x in a], "", "process", op="process_create",
                                             command_line=" ".join(_s(x) for x in a)), 0)[1]
    g.package[b"loadlib"] = None
    g.package[b"cpath"] = b""
    real_open = g.io.open

    def io_open(name, mode=b"r"):
        m = _s(mode)
        if any(c in m for c in "wa+"):
            buf = []

            class F:
                def write(self, *parts):
                    buf.extend(bytes(p) if isinstance(p, (bytes, bytearray)) else str(p).encode() for p in parts[1:] or parts)
                    return self

                def close(self, *_a):
                    data = b"".join(buf)
                    win.event("io.open", [_s(name), m, f"{len(data)} bytes"], "", "file", op="file_write",
                              path=_s(name))
                    win.keep(data, _base(_s(name)) or "file.bin", f"file written by the script: {_s(name)}")
                    return True

                def setvbuf(self, *_a):
                    return True

                def flush(self, *_a):
                    return True
            return F()
        return real_open(name, mode)
    g.io[b"open"] = io_open
    with open(path, "rb") as f:
        src = f.read()
    fn = L.eval("function(s, n) return load(s, n) end")(src, b"@" + os.path.basename(path).encode())
    if isinstance(fn, tuple):
        fn, err = fn[0], fn[1]
        if fn is None:
            raise SyntaxError(_s(err))
    fn()


def _s(v) -> str:
    return v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v if v is not None else "")


# ---------------------------------------------------------------- Python adapter (ctypes → the model)
def run_python(win: Win, path: str) -> None:
    import ctypes as real
    import socket
    import types

    try:
        from ctypes import wintypes
    except (ImportError, ValueError):
        wintypes = None
    mod = types.ModuleType("ctypes")
    mod.__dict__.update({k: v for k, v in real.__dict__.items() if not k.startswith("__")})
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
            outs, conv = [], []
            for v in args:
                obj = getattr(v, "_obj", v) if type(v).__name__ == "CArgObject" else v      # byref(x)
                if isinstance(obj, (real.Array, real.Structure, real.Union)):
                    size = real.sizeof(obj)                  # a buffer of the script: through the model and back
                    addr = win.alloc(size)
                    win.write(addr, bytes(memoryview(obj).cast("B")))
                    outs.append((obj, addr, size))
                    conv.append(addr)
                else:
                    conv.append(arg(v))
            ret = win.call(self.dll, self.name, conv)
            for obj, addr, size in outs:
                real.memmove(obj, win.read(addr, size).ljust(size, b"\0"), size)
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

    world = PyWindows(win, path)
    world.install()
    class NoSocket:
        def __init__(self, *a, **k):
            pass

        def connect(self, addr):
            where = f"{addr[0]}:{addr[1]}" if isinstance(addr, tuple) and len(addr) > 1 else str(addr)
            win.event("socket.connect", [where], "", "network", op="connect", url=where)
            world.tried()
            raise OSError("DocuTraceX: no network")

        connect_ex = connect

        def __enter__(self):
            return self

        def __exit__(self, *e):
            return False

        def __getattr__(self, n):
            return lambda *a, **k: None
    socket.socket = NoSocket

    def create_connection(addr, *a, **k):              # urllib / http.client / smtplib… reach the network here
        where = f"{addr[0]}:{addr[1]}" if isinstance(addr, tuple) and len(addr) > 1 else str(addr)
        win.event("socket.create_connection", [where], "", "network", op="connect", url=where)
        world.tried()
        raise OSError("DocuTraceX: no network")
    socket.create_connection = create_connection

    def resolve(host, *a, **k):
        win.event("socket.gethostbyname", [host], "", "network", op="connect", url=str(host))
        world.tried()
        raise socket.gaierror(11001, "getaddrinfo failed")
    socket.gethostbyname = socket.gethostbyname_ex = socket.getaddrinfo = resolve
    import http.client
    import urllib.request as _ur

    def urlopen(url, *a, **k):                         # the whole URL (the connection alone only has the host)
        u = url if isinstance(url, str) else getattr(url, "full_url", str(url))
        body = getattr(url, "data", None) or (a[0] if a else k.get("data"))
        win.event("urllib.request.urlopen", [u] + ([body] if body else []), "", "network", op="http_request", url=u)
        world.tried()
        raise OSError("DocuTraceX: no network")
    _ur.urlopen = urlopen

    def request(self, method, url, body=None, *a, **k):
        u = url if "://" in str(url) else f"{'https' if isinstance(self, http.client.HTTPSConnection) else 'http'}://{self.host}{url}"
        win.event("http.client.request", [method, u] + ([body] if body else []), "", "network", op="http_request", url=u)
        world.tried()
        raise OSError("DocuTraceX: no network")
    http.client.HTTPConnection.request = request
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


class _Any:
    """What a module of Windows only answers: any attribute, any call (recorded), nothing in a loop."""

    def __init__(self, world, name):
        self.__dict__.update(_w=world, _n=name)

    def __getattr__(self, n):
        if n.startswith("__") and n.endswith("__"):
            raise AttributeError(n)
        return _Any(self._w, f"{self._n}.{n}")

    def __call__(self, *a, **k):
        self._w.win.event(self._n, [*a, *[f"{x}={v}" for x, v in k.items()]], "", "other", note="not modelled: answered as a call that worked")
        return _Any(self._w, self._n + "()")

    def __iter__(self):
        return iter(())

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False

    def __len__(self):
        return 0

    def __bool__(self):
        return True

    def __int__(self):
        return 1

    __index__ = __int__

    def __str__(self):
        return ""

    def __or__(self, o):
        return o if isinstance(o, int) else self

    __ror__ = __and__ = __rand__ = __or__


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
    def wrote(self, path, real) -> None:
        real = self.abspath(real if isinstance(real, str) else os.fsdecode(real))
        if self.mine(real):
            return
        self.settle(real)
        n = len(self.win.events)
        self.win.event("open/write", [self.shown(path), "0 bytes"], "", "file", op="file_write", path=self.shown(path))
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

        def pipe(k, v=b""):
            text = k.get("text") or k.get("universal_newlines") or k.get("encoding") or k.get("errors")
            return v.decode() if text else v

        class Popen:
            def __init__(self, args=(), *a, **k):
                self.args, self.pid, self.returncode, self._k = args, 4242, 0, k
                w.launch("subprocess", args)

                def end(n):
                    if k.get(n) != subprocess.PIPE:
                        return None
                    return io.StringIO() if isinstance(pipe(k), str) else io.BytesIO()
                self.stdin, self.stdout, self.stderr = end("stdin"), end("stdout"), end("stderr")

            def __class_getitem__(cls, _x):
                return cls

            def poll(self):
                return 0

            def wait(self, *a, **k):
                return 0

            def communicate(self, *a, **k):
                return tuple(pipe(self._k) if self._k.get(n) == subprocess.PIPE else None for n in ("stdout", "stderr"))

            def kill(self, *a):
                return None
            terminate = send_signal = kill

            def __enter__(self):
                return self

            def __exit__(self, *e):
                return False

        def run(*a, **k):
            args = a[0] if a else k.get("args")
            w.launch("subprocess", args)
            got = k.get("capture_output")
            return subprocess.CompletedProcess(args, 0, *[pipe(k) if got or k.get(n) == subprocess.PIPE else None for n in ("stdout", "stderr")])
        subprocess.Popen, subprocess.run = Popen, run
        subprocess.call = subprocess.check_call = lambda *a, **k: run(*a, **k).returncode
        subprocess.check_output = lambda *a, **k: (run(*a, **k), pipe(k))[1]
        subprocess.getoutput = lambda c, **k: (w.launch("subprocess", c), "")[1]
        subprocess.getstatusoutput = lambda c, **k: (w.launch("subprocess", c), (0, ""))[1]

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
        os.popen = lambda c, *a: (w.launch("os.popen", c), io.StringIO(""))[1]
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
                return nt(*a, **k) if any(_DRIVE.match(text(p)) for p in a) else old(*a, **k)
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
        os.environ.update(_ENV)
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

    # -- the import of a module that only exists on Windows
    def find_spec(self, name, path=None, target=None):
        import importlib.machinery
        if name.split(".")[0] not in _WIN_MODULES:
            return None
        return importlib.machinery.ModuleSpec(name, self, is_package=True)

    def create_module(self, spec):
        import types
        world, m = self, types.ModuleType(spec.name)
        m.__getattr__ = lambda n: (_ for _ in ()).throw(AttributeError(n)) if n.startswith("__") else \
            type(n, (Exception,), {}) if n in ("error", "com_error", "Error") else _Any(world, f"{spec.name}.{n}")
        return m

    def exec_module(self, module) -> None:
        self.win.event("import", [module.__name__], "", "loading", note="a module of Windows only: its calls are recorded, answered as done")

    # -- the program
    mei = ""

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
        self.requests()
        exe = "C:\\Python\\python.exe"
        if meta is not None:
            exe = _USER + "\\Downloads\\" + (_base(meta.get("exe") or "") or "program.exe")
        self.o["makedirs"](self.dirname(self.real(exe)), exist_ok=True)
        with self.open(self.real(exe), "wb") as f:
            f.write(b"MZ (DocuTraceX: the program itself goes here)")
        sys.executable = exe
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

    def requests(self) -> None:
        """``requests`` (bundled in the program): the whole request, not only the host."""
        if not self.isdir(self.join(self.work, "dtx_pyz", "requests")):
            return
        try:
            import requests
        except Exception:  # noqa: BLE001 - it needs something that is not here
            return

        def request(_s, method, url, *a, **k):
            body = k.get("data") or k.get("json") or (a[1] if len(a) > 1 else None)
            self.win.event(f"requests.{str(method).lower()}", [url, *([str(body)] if body else []),
                                                                *([f"files={list(k['files'])}"] if isinstance(k.get("files"), dict) else [])],
                           "", "network", op="http_request", url=str(url))
            self.tried()
            raise requests.exceptions.ConnectionError("DocuTraceX: no network")
        requests.sessions.Session.request = request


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
  static long Send(Dictionary<string, object> msg) {
    W.WriteLine(JsonSerializer.Serialize(msg));
    var line = R.ReadLine(); if (line == null) return 0;
    using (var d = JsonDocument.Parse(line)) return d.RootElement.GetProperty("ret").GetInt64();
  }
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
param([string]$Script, [string]$Req, [string]$Resp, [string]$Bridge)
$ErrorActionPreference = 'Continue'
try { $PSStyle.OutputRendering = 'PlainText' } catch { }
$BridgeDll = [IO.Path]::ChangeExtension($Bridge, '.dll')
Microsoft.PowerShell.Utility\Add-Type -TypeDefinition (Get-Content -Raw $Bridge) -Language CSharp -OutputAssembly $BridgeDll
Microsoft.PowerShell.Utility\Add-Type -Path $BridgeDll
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
    [Environment]::SetEnvironmentVariable($n, $kv.Value) } }
foreach ($n in 'AppData', 'LocalAppData', 'UserProfile', 'ProgramData', 'ProgramFiles', 'WinDir', 'SystemRoot', 'SystemDrive',
               'ComSpec', 'UserName', 'ComputerName') {
  [Environment]::SetEnvironmentVariable($n, [Environment]::GetEnvironmentVariable($n.ToUpper())) }
function global:Join-Path { param([Parameter(Position=0, ValueFromPipeline=$true)][string[]]$Path, [Parameter(Position=1)][string]$ChildPath,
    [Parameter(Position=2, ValueFromRemainingArguments=$true)][string[]]$AdditionalChildPath, [switch]$Resolve, $Credential)
  process { foreach ($p in $Path) {
    if ($p.StartsWith('/')) { $r = $p; foreach ($c in @($ChildPath) + @($AdditionalChildPath)) { if ($c) { $r = [IO.Path]::Combine($r, $c.TrimStart('/', '\')) } }; $r }
    else { $r = $p; foreach ($c in @($ChildPath) + @($AdditionalChildPath)) { if ($c) { $r = $r.TrimEnd('\', '/') + '\' + $c.TrimStart('\', '/') } }; $r } } } }
function global:Add-Type {
  param([string]$Name, [string]$Namespace, [string[]]$MemberDefinition, [string]$TypeDefinition,
        [string[]]$UsingNamespace, [string[]]$AssemblyName, [string[]]$ReferencedAssemblies, [string]$Language,
        [switch]$PassThru, [switch]$IgnoreWarnings, [string[]]$Path, $CompilerOptions)
  $p = @{} + $PSBoundParameters
  if ($p.ContainsKey('MemberDefinition')) { $p['MemberDefinition'] = [WinMockBridge]::Rewrite(($MemberDefinition -join "`n")) }
  if ($p.ContainsKey('TypeDefinition')) { $p['TypeDefinition'] = [WinMockBridge]::Rewrite($TypeDefinition) }
  if ($p.ContainsKey('Path')) {
    $p.Remove('Path'); $p['TypeDefinition'] = [WinMockBridge]::Rewrite((Get-Content -Raw $Path) -join "`n")
  }
  if ($p.ContainsKey('CompilerOptions')) { $p.Remove('CompilerOptions') }
  if ($p.ContainsKey('MemberDefinition') -or $p.ContainsKey('TypeDefinition')) {
    $p['ReferencedAssemblies'] = @($ReferencedAssemblies) + @($BridgeDll) | Where-Object { $_ }
  }
  Microsoft.PowerShell.Utility\Add-Type @p
}
# --- recorders: what a PowerShell stager does (download, run, write, persist, sleep, layer on layer) is logged
# by the model instead of happening; Invoke-Expression runs the next layer the same way (DocuTraceX's own
# replacement for box-ps). Functions win over cmdlets of the same name, and over their aliases (iex, iwr…).
function global:__Rec([string]$n, [object[]]$a) { [void][WinMockBridge]::Call('ps', $n, [object[]]$a) }
function global:Invoke-WebRequest { param([Parameter(Position=0)]$Uri, $OutFile, $Method, $Body, $Headers, $UserAgent,
    $ContentType, $Proxy, $TimeoutSec, [switch]$UseBasicParsing, [switch]$PassThru)
  __Rec 'Invoke-WebRequest' @("$Uri", "$OutFile", "$Method")
  [pscustomobject]@{ StatusCode = 200; Content = ''; RawContent = ''; Headers = @{} } }
function global:Invoke-RestMethod { param([Parameter(Position=0)]$Uri, $OutFile, $Method, $Body, $Headers, $UserAgent,
    $ContentType, $TimeoutSec, [switch]$UseBasicParsing)
  __Rec 'Invoke-RestMethod' @("$Uri", "$OutFile", "$Method"); '' }
function global:Start-BitsTransfer { param([Parameter(Position=0)]$Source, [Parameter(Position=1)]$Destination)
  __Rec 'Start-BitsTransfer' @("$Source", "$Destination") }
function global:Start-Process { param([Parameter(Position=0)]$FilePath, [Parameter(Position=1)]$ArgumentList,
    $WindowStyle, $Verb, $WorkingDirectory, [switch]$Wait, [switch]$PassThru, [switch]$NoNewWindow)
  __Rec 'Start-Process' @("$FilePath", (@($ArgumentList) -join ' '), "$WindowStyle") }
function global:Start-Sleep { param([Parameter(Position=0)]$Seconds, $Milliseconds) __Rec 'Start-Sleep' @("$Seconds", "$Milliseconds") }
function global:Invoke-Expression { param([Parameter(Position=0, ValueFromPipeline=$true)][string]$Command)
  process { __Rec 'Invoke-Expression' @($Command)
    $Command = $Command -replace '(?i)\[\s*(?:System\.)?IO\.File\s*\]\s*::\s*(WriteAllBytes|WriteAllText|WriteAllLines|AppendAllText)\s*\(', '__FileWrite ''$1'' @('
    . ([ScriptBlock]::Create($Command)) } }
function global:__FileWrite([string]$how, [object[]]$a) { __Write "IO.File.$how" $a[0] $a[1] }
function global:__Write([string]$cmd, $path, $value) {
  $v = if ($value -is [psobject]) { $value.psobject.BaseObject } else { $value }
  $b = if ($v -is [byte[]]) { $v } elseif ($v -is [array] -and $v.Count -and $v[0] -is [byte]) { [byte[]]$v }
       else { [Text.Encoding]::UTF8.GetBytes((@($value) | Out-String)) }
  $arr = [object[]]::new(3); $arr[0] = "$path"; $arr[1] = [byte[]]$b; $arr[2] = $cmd
  [void][WinMockBridge]::Call('ps', 'write', $arr) }
function global:Set-Content { param([Parameter(Position=0)]$Path, [Parameter(Position=1, ValueFromPipeline=$true)]$Value,
    $Encoding, $LiteralPath, [switch]$Force, [switch]$NoNewline, [switch]$AsByteStream)
  begin { $all = @() } process { $all += $Value } end { __Write 'Set-Content' "$Path$LiteralPath" $(if ($all.Count -eq 1) { $all[0] } else { $all }) } }
function global:Add-Content { param([Parameter(Position=0)]$Path, [Parameter(Position=1, ValueFromPipeline=$true)]$Value, $Encoding)
  begin { $all = @() } process { $all += $Value } end { __Write 'Add-Content' "$Path" $all } }
function global:Out-File { param([Parameter(Position=0)]$FilePath, [Parameter(ValueFromPipeline=$true)]$InputObject,
    $Encoding, [switch]$Append, [switch]$Force, [switch]$NoNewline)
  begin { $all = @() } process { $all += $InputObject } end { __Write 'Out-File' "$FilePath" $all } }
function global:Set-ItemProperty { param([Parameter(Position=0)]$Path, [Parameter(Position=1)]$Name, [Parameter(Position=2)]$Value,
    $Type, $PropertyType, [switch]$Force) __Rec 'Set-ItemProperty' @("$Path", "$Name", "$Value") }
function global:New-ItemProperty { param([Parameter(Position=0)]$Path, [Parameter(Position=1)]$Name, $Value, $PropertyType,
    [switch]$Force) __Rec 'Set-ItemProperty' @("$Path", "$Name", "$Value") }
function global:Register-ScheduledTask { param([Parameter(Position=0)]$TaskName, $Action, $Trigger, $Principal, $Settings,
    $User, $Description, [switch]$Force) __Rec 'Register-ScheduledTask' @("$TaskName", "$($Action.Execute) $($Action.Arguments)") }
function global:New-ScheduledTaskAction { param($Execute, $Argument, $WorkingDirectory)
  [pscustomobject]@{ Execute = "$Execute"; Arguments = "$Argument" } }
function global:New-ScheduledTaskTrigger { [pscustomobject]@{ Trigger = "$args" } }
function global:Add-MpPreference { __Rec 'Add-MpPreference' @("$args") }
function global:Set-MpPreference { __Rec 'Set-MpPreference' @("$args") }
function global:New-Object { param([Parameter(Position=0)]$TypeName, [Parameter(Position=1)]$ArgumentList, $ComObject,
    $Property, [switch]$Strict)
  if ($ComObject) {
    __Rec 'New-Object' @("COM $ComObject")
    $o = [pscustomobject]@{ ProgID = "$ComObject" }
    foreach ($m in 'Run', 'Exec', 'ShellExecute', 'Open', 'Send', 'SaveToFile', 'RegWrite', 'Create') {
      $o | Add-Member -MemberType ScriptMethod -Name $m -Value ([ScriptBlock]::Create(
        "__Rec '$ComObject.$m' @(`$args | ForEach-Object { `"`$_`" }); 0")) }
    return $o }
  if ("$TypeName" -match '(^|\.)WebClient$') {
    __Rec 'New-Object' @("$TypeName")
    $o = [pscustomobject]@{ Headers = @{}; Proxy = $null; Credentials = $null; Encoding = $null }
    foreach ($m in 'DownloadString', 'DownloadFile', 'DownloadData', 'UploadString', 'UploadData', 'UploadFile',
                   'OpenRead', 'DownloadStringTaskAsync', 'DownloadFileTaskAsync') {
      $o | Add-Member -MemberType ScriptMethod -Name $m -Value ([ScriptBlock]::Create(
        "__Rec 'WebClient.$m' @(`$args | ForEach-Object { `"`$_`" }); if ('$m' -eq 'DownloadData') { ,[byte[]]@() } else { '' }")) }
    return $o }
  Microsoft.PowerShell.Utility\New-Object @PSBoundParameters }
. ([ScriptBlock]::Create((Get-Content -Raw $Script)))
"""

_PS_MARSHAL = re.compile(r"\[\s*(?:System\.)?Runtime\.InteropServices\.Marshal\s*\]\s*::\s*GetDelegateForFunctionPointer",
                         re.IGNORECASE)


# [IO.File]::WriteAllBytes($p, $b) → __FileWrite 'WriteAllBytes' @($p, $b): kept as a dump, not written
_PS_FILE_WRITE = re.compile(r"\[\s*(?:System\.)?IO\.File\s*\]\s*::\s*(WriteAllBytes|WriteAllText|WriteAllLines|AppendAllText)\s*\(",
                            re.IGNORECASE)


def _pwsh() -> str:
    import shutil
    for c in (os.environ.get("WINMOCK_PWSH"), "/opt/dtx/pwsh/pwsh", shutil.which("pwsh")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("PowerShell is not installed in this image: run prepare_dtx.sh again and create a new image")


def run_ps(win: Win, path: str) -> None:
    """Run a PowerShell script with pwsh, its P/Invoke calls answered by the model."""
    with open(path, "rb") as f:
        code = f.read().decode("utf-8-sig", "replace")
    code = _PS_MARSHAL.sub("[WinMockBridge]::ForPointer", code)
    code = _PS_FILE_WRITE.sub(lambda m: f"__FileWrite '{m.group(1)}' @(", code)
    env = dict(os.environ, DOTNET_EnableWriteXorExecute="0", POWERSHELL_TELEMETRY_OPTOUT="1",
               DOTNET_CLI_TELEMETRY_OPTOUT="1", POWERSHELL_UPDATECHECK="Off")
    _run_bridged(win, [_pwsh(), "-NoProfile", "-NonInteractive", "-File", "{prelude}", "-Script", "{script}",
                       "-Req", "{req}", "-Resp", "{resp}", "-Bridge", "{bridge}"],
                 {"prelude.ps1": WINMOCK_PS_PRELUDE, "bridge.cs": WINMOCK_BRIDGE_CS, "script.ps1": code},
                 "powershell", env)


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
            pipes["w"].write(json.dumps({"ret": ret}) + "\n")
            pipes["w"].flush()
    try:
        so = proc.communicate(timeout=30)[0]
    except subprocess.TimeoutExpired:
        proc.kill()
        so = proc.communicate()[0]
    text = (so or b"").decode("utf-8", "replace").strip()
    if text:
        win.event(f"{label}.output", [text[-2000:]], "", "other")
    if proc.returncode:
        raise RuntimeError(f"{label} exited with code {proc.returncode}")


_PS_CAT = {"Invoke-WebRequest": "network", "Invoke-RestMethod": "network", "Start-BitsTransfer": "network",
           "Start-Process": "process", "Invoke-Expression": "loading", "write": "file", "Set-ItemProperty": "registry",
           "Register-ScheduledTask": "persistence", "Start-Sleep": "anti-analysis", "Add-MpPreference": "defense-evasion",
           "Set-MpPreference": "defense-evasion", "New-Object": "loading"}


def _ps_record(win: Win, name: str, args: list, base64) -> int:
    """A PowerShell recorder's event (the cmdlet did not run); files it would write are kept as dumps."""
    vals = [base64.b64decode(a["b64"]) if isinstance(a, dict) and "b64" in a else a for a in args]
    if name == "write":
        path = str(vals[0] if vals else "")
        data = vals[1] if len(vals) > 1 and isinstance(vals[1], (bytes, bytearray)) else str(vals[1:2]).encode()
        win.keep(bytes(data), path.replace("\\", "/").rsplit("/", 1)[-1] or "written.bin",
                 f"file written by the script: {path} ({vals[2] if len(vals) > 2 else 'PowerShell'})")
        win.event(f"powershell.{vals[2] if len(vals) > 2 else 'write'}", [path, f"{len(data)} bytes"], "", "file")
        return 0
    cat = _PS_CAT.get(name) or ("network" if name.startswith("WebClient.") else
                                "process" if name.endswith((".Run", ".Exec", ".ShellExecute", ".Create")) else "other")
    win.event(f"powershell.{name}", [str(v) for v in vals], "", cat)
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
