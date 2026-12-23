# -*- coding: utf-8 -*-
"""winmock for Python 2.7 bytecode: a small recorder in Python 2 syntax (winmock itself is Python 3).

Python 2.7 programs (old PyInstaller / py2exe builds, .pyc files) only run on CPython 2.7, where winmock cannot
run. This shim runs them under the same rules, in winmock's output format: processes (subprocess, os.system,
os.popen), the network (urllib / urllib2 / httplib / socket: there is none), files written (kept), sleeps
(skipped) and calls into Windows through ctypes (``windll.kernel32…``: a small model — memory it allocates and
fills is kept, code it would start in a thread is kept, never run).

Usage (inside the sandbox only): python2.7 -E -s winmock27.py py <script or .pyc> <out dir>
"""
from __future__ import print_function

import hashlib
import json
import os
import re
import sys

OUT = "."
EVENTS = []
FILES = []
KEPT = [0]


def _s(v):
    try:
        if isinstance(v, bytes) and not isinstance(v, str):
            return v.decode("utf-8", "replace")
        if isinstance(v, bytes):
            return v.decode("utf-8", "replace")
        return u"%s" % (v,)
    except Exception:
        return repr(v)


def save():
    try:
        with open(os.path.join(OUT, "events.json"), "w") as f:
            f.write(json.dumps({"events": EVENTS, "files": FILES}))
    except Exception:
        pass


def ev(api, args, cat, op="", note="", **kw):
    if len(EVENTS) >= 20000:
        return
    e = {"api": api, "args": [_s(a)[:4000] for a in args], "cat": cat, "op": op, "note": note}
    for k, v in kw.items():
        e[k] = _s(v)
    EVENTS.append(e)
    save()


def keep(folder, name, data, origin):
    if not data or KEPT[0] + len(data) > (256 << 20):
        return ""
    base = re.sub(r"[^A-Za-z0-9._ -]+", "_", os.path.basename(_s(name).replace("\\", "/"))).strip(" .")[:80] or "data.bin"
    arc = "%s/%s_%s" % (folder, hashlib.sha256(data).hexdigest()[:8], base)
    p = os.path.join(OUT, "files", arc.split("/", 1)[1])
    if not os.path.exists(p):
        if not os.path.isdir(os.path.join(OUT, "files")):
            os.makedirs(os.path.join(OUT, "files"))
        with open(p, "wb") as f:
            f.write(data)
        KEPT[0] += len(data)
        FILES.append({"arc": arc, "origin": origin})
        save()
    return arc


PENDING = []                                   # files opened for writing, recorded when closed (or at the end)


class NoNetwork(IOError):
    pass


def install():
    import socket
    import subprocess
    import time
    try:
        import __builtin__ as builtins
    except ImportError:
        import builtins

    def run(*a, **k):
        cmd = a[0] if a else k.get("args")
        line = cmd if isinstance(cmd, (str, bytes)) else " ".join(_s(c) for c in (cmd or []))
        ev("subprocess", [line], "process", "process_create", "would run (recorded, not run)", command_line=line)
        raise OSError("DocuTraceX: processes are recorded, not started")
    subprocess.Popen = subprocess.call = subprocess.check_call = subprocess.check_output = run
    if hasattr(subprocess, "run"):
        subprocess.run = run
    os.system = lambda c: (ev("os.system", [c], "process", "process_create", command_line=c), 0)[1]
    os.popen = lambda c, *a: (ev("os.popen", [c], "process", "process_create", command_line=c), _Empty())[1]
    time.sleep = lambda s: ev("time.sleep", [s], "anti-analysis", "", "skipped")

    def _connect(self, addr):
        where = "%s:%s" % (addr[0], addr[1]) if isinstance(addr, tuple) and len(addr) > 1 else _s(addr)
        ev("socket.connect", [where], "network", "connect", "the network is not there", url=where)
        raise NoNetwork("DocuTraceX: no network")

    class NoSocket(object):
        def __init__(self, *a, **k):
            pass
        connect = _connect
        connect_ex = _connect

        def __getattr__(self, n):
            return lambda *a, **k: None
    socket.socket = NoSocket
    socket.create_connection = lambda addr, *a, **k: _connect(None, addr)

    def urlopen(url, *a, **k):
        u = url if isinstance(url, (str, bytes)) else (getattr(url, "get_full_url", lambda: _s(url))())
        ev("urlopen", [u], "network", "http_request", "the network is not there: nothing was fetched", url=u)
        raise NoNetwork("DocuTraceX: no network")
    for mod in ("urllib2", "urllib", "urllib.request"):
        try:
            m = __import__(mod, fromlist=["x"])
            m.urlopen = urlopen
            if hasattr(m, "urlretrieve"):
                m.urlretrieve = lambda url, fn=None, *a, **k: (ev("urlretrieve", [url, fn or ""], "network", "http_request",
                                                                   "the network is not there", url=url),
                                                                (_ for _ in ()).throw(NoNetwork("no network")))
        except Exception:
            pass

    real_open = builtins.open

    class Kept(object):
        def __init__(self, path, mode):
            self.path, self.mode, self.buf, self.closed = path, mode, [], False
            PENDING.append(self)

        def write(self, d):
            self.buf.append(d if isinstance(d, bytes) else _s(d).encode("utf-8"))
            return len(d)

        def writelines(self, ls):
            for x in ls:
                self.write(x)

        def close(self):
            if self.closed:
                return
            self.closed = True
            data = b"".join(self.buf)
            arc = keep("written", self.path, data, "file written by the script: %s" % self.path)
            ev("open", [self.path, "%d bytes" % len(data)], "file", "file_write", arc, path=self.path)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()

        def flush(self):
            pass

    def _open(file, mode="r", *a, **k):
        if isinstance(file, (str, bytes)) and any(c in mode for c in "wax+") and not _s(file).startswith(OUT):
            return Kept(_s(file), mode)
        return real_open(file, mode, *a, **k)
    builtins.open = _open
    try:
        import io
        io.open = _open
    except Exception:
        pass
    _ctypes()


class _Empty(object):
    def read(self, *a):
        return ""

    def close(self):
        pass


# --------------------------------------------------------------------------- ctypes.windll: a small Windows model
MEM = {}
NEXT = [0x20000000]


def _n(v):
    v = getattr(v, "value", v)
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _bytes(v, length):
    raw = getattr(v, "raw", None)
    if raw is None:
        raw = v if isinstance(v, bytes) else b""
    return raw[:length] if length else raw


def _write(addr, data):
    for base, buf in MEM.items():
        if base <= addr < base + len(buf):
            off = addr - base
            buf[off:off + len(data)] = data
            return True
    return False


def _read(addr):
    for base, buf in MEM.items():
        if base <= addr < base + len(buf):
            return bytes(buf[addr - base:]).rstrip(b"\0")
    return b""


class _Fn(object):
    def __init__(self, dll, name):
        self.dll, self.name = dll, name
        self.restype, self.argtypes = None, None

    def __call__(self, *a):
        api = "%s.%s" % (self.dll, self.name)
        k = self.name.lower()
        if k[-1:] in ("a", "w") and k[:-1] in ("createprocess", "shellexecute", "winexec", "loadlibrary",
                                                "urldownloadtofile", "regsetvalueex", "getmodulehandle"):
            k = k[:-1]
        x = list(a) + [None] * 12
        if k in ("virtualalloc", "virtualallocex"):
            size = _n(x[1 if k == "virtualalloc" else 2])
            addr = NEXT[0]
            NEXT[0] += max(0x1000, (size + 0xFFF) & ~0xFFF)
            MEM[addr] = bytearray(min(max(size, 1), 64 << 20))
            ev(api, [_n(v) for v in a], "memory", "", "0x%x" % addr)
            return addr
        if k in ("rtlmovememory", "memmove", "memcpy"):
            data = _bytes(x[1], _n(x[2]))
            ok = _write(_n(x[0]), data)
            ev(api, ["0x%x" % _n(x[0]), "%d bytes" % len(data)], "memory", "", "" if ok else "outside the model's memory")
            return _n(x[0])
        if k in ("createthread", "createremotethread"):
            start = _n(x[2 if k == "createthread" else 3])
            code = _read(start)
            arc = keep("ctypes", "code_at_%x.bin" % start, code, "code it would run through %s" % api) if code else ""
            ev(api, ["0x%x" % start], "memory", "", "would run %d bytes of code (not run: kept%s)" % (
                len(code), ", " + arc if arc else ""))
            return 0x100
        if k in ("createprocess", "winexec", "shellexecute"):
            line = " ".join(_s(getattr(v, "value", v)) for v in (a[:2] if k == "createprocess" else a[2:4] if k == "shellexecute" else a[:1]) if v)
            ev(api, [line], "process", "process_create", "would run (recorded, not run)", command_line=line)
            return 1 if k == "createprocess" else 42
        if k == "urldownloadtofile":
            ev(api, [_s(getattr(x[1], "value", x[1])), _s(getattr(x[2], "value", x[2]))], "network", "http_request",
               "the network is not there", url=_s(getattr(x[1], "value", x[1])))
            return 0
        if k == "sleep":
            ev(api, [_n(x[0])], "anti-analysis", "", "skipped")
            return 0
        ev(api, [_s(getattr(v, "value", v)) for v in a], "loading", "", "a Windows call through ctypes: answered by the model")
        return 1


class _Dll(object):
    def __init__(self, name):
        self._name = name.lower().replace(".dll", "")

    def __getattr__(self, n):
        if n.startswith("__"):
            raise AttributeError(n)
        return _Fn(self._name, n)

    def __getitem__(self, n):
        return _Fn(self._name, n)


class _Loader(object):
    def __getattr__(self, n):
        if n.startswith("__"):
            raise AttributeError(n)
        return _Dll(n)

    def LoadLibrary(self, n):
        return _Dll(os.path.basename(_s(n)))


def _ctypes():
    import ctypes
    ctypes.windll = ctypes.oledll = _Loader()
    ctypes.WinDLL = ctypes.OleDLL = lambda n, *a, **k: _Dll(os.path.basename(_s(n)))
    if not hasattr(ctypes, "WINFUNCTYPE"):
        ctypes.WINFUNCTYPE = ctypes.CFUNCTYPE


def meipass(work):
    """A program frozen with PyInstaller finds the files bundled in it in sys._MEIPASS, and its modules."""
    import zipfile
    z = os.path.join(work, "dtx_meipass.zip")
    if not os.path.isfile(z):
        return
    mei, pyz = os.path.join(work, "_MEI38562"), os.path.join(work, "dtx_pyz")
    f = zipfile.ZipFile(z)
    for n in f.namelist():
        kind, _, rel = n.partition("/")
        parts = [p for p in re.split(r"[\\/]+", rel) if p not in ("", ".", "..") and ":" not in p]
        if kind in ("data", "pyz") and parts:
            dest = os.path.join(mei if kind == "data" else pyz, *parts)
            if not os.path.isdir(os.path.dirname(dest)):
                os.makedirs(os.path.dirname(dest))
            with open(dest, "wb") as g:
                g.write(f.read(n))
    f.close()
    if not os.path.isdir(mei):
        os.makedirs(mei)
    sys.path.append(pyz)
    sys.frozen, sys._MEIPASS = True, mei


def main(argv):
    global OUT
    _lang, path, OUT = argv[1], argv[2], argv[3]
    if not os.path.isdir(OUT):
        os.makedirs(OUT)
    save()
    sys.path.insert(0, os.path.dirname(os.path.abspath(path)))
    sys.argv = [path]
    meipass(os.path.dirname(os.path.abspath(path)))
    install()
    import runpy
    try:
        runpy.run_path(path, run_name="__main__")      # a .py of Python 2, or 2.7 bytecode (.pyc)
    except SystemExit:
        pass
    except Exception as e:
        ev("exception", ["%s: %s" % (type(e).__name__, e)], "other", "exception", "the script stopped here")
    for f in PENDING:
        f.close()
    save()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
