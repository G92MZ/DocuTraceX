"""JavaScript deobfuscation sandbox (STPyV8), run as a separate process.

Runs a script inside a bare V8 isolate — no file system, no network, no
processes: the only host objects are *recorders* we provide. It answers "what
does this obfuscated script end up doing?" by:

- hooking ``eval``, ``Function``, ``setTimeout``/``setInterval`` with strings,
  ``String.fromCharCode`` (resolved strings) and the clock (``Date.now``,
  ``getTime``, ``performance.now``: anti-sandbox time-delta checks),
  ``document.write``/``writeln``: each unwrapped layer of code is recorded and
  then executed inside the sandbox, so multi-layer packers unfold;
- stubbing the hosts maldoc scripts expect — Windows Script Host
  (``WScript``, ``ActiveXObject``, ``GetObject``), the browser (``window``,
  ``document``, ``location``, ``navigator``, ``atob``) and Acrobat (``app``,
  ``util``, ``this.exportDataObject``, ``submitForm``...) — with objects that
  only log the calls (``WScript.Shell.Run("powershell ...")``, URLs opened...).

    python -m docutracex.js_sandbox < script.js     -> JSON on stdout

Each recorded event is printed as one JSON line as soon as it happens, so the
caller (which enforces a hard time limit) keeps the log even when it has to
kill a script stuck in an endless loop. ``parse_output`` rebuilds the result.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys

MAX_LOG = 5000                 # events kept (every file written is kept, whatever the count)
MAX_TEXT = 200_000             # characters per argument (a command line, a decoded layer)
MAX_DROP = 16 * 1024 * 1024

_log: list[dict] = []
_CLOCK = [0.0]        # ms added by WScript.Sleep (virtual time, see Recorder)


def _js_str(v) -> str:
    """Readable form of a JS value passed to a host stub (objects -> key=value)."""
    try:
        if hasattr(v, "keys") and not isinstance(v, str):
            return "{" + ", ".join(f"{k}: {v[k]}" for k in v.keys()) + "}"
    except Exception:  # noqa: BLE001
        pass
    return str(v)


def _rec(kind: str, name: str, args: list) -> None:
    """Record one event and stream it at once (one JSON line), so the caller
    keeps everything recorded even if it has to kill an endless script.
    Files the script writes ("drop") keep their whole content (up to
    MAX_DROP): they are the next stage, analysed as nested children."""
    if len(_log) < MAX_LOG or kind in ("drop", "drop_b64"):
        cap = MAX_DROP if kind in ("drop", "drop_b64") else MAX_TEXT
        item = {"kind": kind, "name": name, "args": [_js_str(a)[:cap] for a in args]}
        _log.append(item)
        print(json.dumps({"event": item}), flush=True)


class Recorder:
    """Any attribute is a callable that logs the call and returns a new Recorder."""

    def __init__(self, name: str) -> None:
        self._name = name

    def __getattr__(self, attr: str):
        if attr.startswith("__"):
            raise AttributeError(attr)
        if attr in ("toString", "valueOf", "toJSON"):
            # string coercion (``fso.GetSpecialFolder(2) + "\\x.vbs"``) must
            # yield a primitive, or V8 throws and the script stops there
            return lambda *a: str(self)
        return Recorder(f"{self._name}.{attr}")        # a property (x.Workbooks.Add) or a method: what it is used as

    def __call__(self, *args):
        _rec("call", self._name, list(args))
        return Recorder(self._name if self._name.endswith("()") else self._name + "()")

    def __str__(self) -> str:  # used when scripts concatenate objects
        return f"[{self._name}]"


# --- Windows Script Host emulation ------------------------------------------
# Realistic enough for droppers to carry on: string properties where scripts
# expect strings (ScriptFullName, expanded %TEMP%…), a FileSystemObject that
# returns the script's OWN source when it reads itself (payloads hidden in the
# dropper) and records every file it writes WITH its content ("drop" events,
# which become nested children), ADODB.Stream, XMLHTTP. Nothing touches disk.

SELF_PATH = "C:\\Users\\user\\Downloads\\invoice.js"   # where the emulated script "lives" (not an IOC)
_SELF = {"path": SELF_PATH, "code": ""}
_ENV = {"temp": "C:\\Users\\user\\AppData\\Local\\Temp", "tmp": "C:\\Users\\user\\AppData\\Local\\Temp",
        "appdata": "C:\\Users\\user\\AppData\\Roaming", "localappdata": "C:\\Users\\user\\AppData\\Local",
        "userprofile": "C:\\Users\\user", "username": "user", "computername": "DESKTOP-DTX01",
        "public": "C:\\Users\\Public", "programdata": "C:\\ProgramData", "windir": "C:\\Windows",
        "systemroot": "C:\\Windows", "systemdrive": "C:", "homedrive": "C:", "homepath": "\\Users\\user",
        "userdomain": "WORKGROUP", "os": "Windows_NT", "processor_architecture": "AMD64",
        "comspec": "C:\\Windows\\System32\\cmd.exe"}
_SPECIAL = {0: "C:\\Windows", 1: "C:\\Windows\\System32", 2: _ENV["temp"]}
_FILES: dict[str, str] = {}          # files written during the run (lower-case path -> text)


def _output(cmd) -> str:
    """What a command that only looks at the machine prints (whoami, systeminfo…): the same answers as in the rest of
    Dynamic. The file is next to this one in the sandbox, in dynamic/ in the app."""
    import importlib.util
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "pycompat.py"), os.path.join(here, "dynamic", "pycompat.py")):
        if os.path.isfile(p):
            try:
                spec = importlib.util.spec_from_file_location("dtx_pycompat", p)
                m = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(m)
                return m.command_output(str(cmd), {k.upper(): v for k, v in _ENV.items()})
            except Exception:  # noqa: BLE001
                return ""
    return ""


def _expand(s) -> str:
    import re as _re
    return _re.sub(r"%([^%]+)%", lambda m: _ENV.get(m.group(1).lower(), m.group(0)), str(s))


def _drop(path, content) -> None:
    """A file the script writes. Text is logged as is ("drop"); binary (bytes,
    e.g. a PE decoded through MSXML) as base64 ("drop_b64") so it stays intact."""
    path = str(path)
    if isinstance(content, (bytes, bytearray)):
        data = bytes(content)
        try:
            text = data.decode("utf-8")
            binary = any(ord(c) < 9 for c in text[:4096])
        except UnicodeDecodeError:
            text, binary = data.decode("latin-1"), True
        _FILES[path.lower()] = text
        if binary:
            _rec("drop_b64", path, [base64.b64encode(data).decode()])
            return
        content = text
    content = str(content)
    _FILES[path.lower()] = content
    _rec("drop", path, [content])


def _read(path) -> str:
    p = str(path).lower()
    if p == _SELF["path"].lower() or p.endswith("\\" + _SELF["path"].rsplit("\\", 1)[-1].lower()):
        return _SELF["code"]
    return _FILES.get(p, "")


class _TextStream:
    def __init__(self, path, writing: bool) -> None:
        self._path, self._w, self._buf = str(path), writing, []
        self._data, self._pos = ("" if writing else _read(path)), 0
        self.AtEndOfStream = not self._data
        self.Line = 1

    def Write(self, s):  # noqa: N802
        self._buf.append(str(s))

    def WriteLine(self, s=""):  # noqa: N802
        self._buf.append(str(s) + "\r\n")

    def WriteBlankLines(self, n=1):  # noqa: N802
        self._buf.append("\r\n" * int(n))

    def ReadAll(self):  # noqa: N802
        out, self._pos = self._data[self._pos:], len(self._data)
        self.AtEndOfStream = True
        return out

    def ReadLine(self):  # noqa: N802
        end = self._data.find("\n", self._pos)
        end = len(self._data) if end < 0 else end + 1
        out, self._pos = self._data[self._pos:end].rstrip("\r\n"), end
        self.AtEndOfStream = self._pos >= len(self._data)
        self.Line += 1
        return out

    def Read(self, n):  # noqa: N802
        out = self._data[self._pos:self._pos + int(n)]
        self._pos += len(out)
        self.AtEndOfStream = self._pos >= len(self._data)
        return out

    def Skip(self, n):  # noqa: N802
        self._pos += int(n)

    def SkipLine(self):  # noqa: N802
        self.ReadLine()

    def Close(self):  # noqa: N802
        if self._w and self._buf:
            _drop(self._path, "".join(self._buf))
            self._buf = []


class _File:
    def __init__(self, path) -> None:
        self.Path = str(path)
        self.Name = self.Path.rsplit("\\", 1)[-1]
        self.ParentFolder = self.Path.rsplit("\\", 1)[0] if "\\" in self.Path else ""
        self.Size = len(_read(path))
        self.Attributes = 32
        self.ShortPath = self.Path

    def OpenAsTextStream(self, mode=1, *a):  # noqa: N802
        return _TextStream(self.Path, int(mode) in (2, 8))

    def Delete(self, *a):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.DeleteFile", [self.Path])

    def Copy(self, dest, *a):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.CopyFile", [self.Path, dest])

    def Move(self, dest):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.MoveFile", [self.Path, dest])

    def __str__(self) -> str:
        return self.Path


class _FSO(Recorder):
    def __init__(self) -> None:
        super().__init__("Scripting.FileSystemObject")

    def FileExists(self, p):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.FileExists", [p])
        return str(p).lower() in _FILES or bool(_read(p))

    def FolderExists(self, p):  # noqa: N802
        return True

    def DriveExists(self, p):  # noqa: N802
        return True

    def GetSpecialFolder(self, n):  # noqa: N802
        return _SPECIAL.get(int(n) if str(n).isdigit() else 2, _ENV["temp"])

    def GetTempName(self):  # noqa: N802
        return "rad7A3F1.tmp"

    def BuildPath(self, a, b):  # noqa: N802
        return str(a).rstrip("\\") + "\\" + str(b)

    def GetFileName(self, p):  # noqa: N802
        return str(p).rsplit("\\", 1)[-1]

    def GetBaseName(self, p):  # noqa: N802
        return str(p).rsplit("\\", 1)[-1].rsplit(".", 1)[0]

    def GetExtensionName(self, p):  # noqa: N802
        n = str(p).rsplit("\\", 1)[-1]
        return n.rsplit(".", 1)[-1] if "." in n else ""

    def GetParentFolderName(self, p):  # noqa: N802
        return str(p).rsplit("\\", 1)[0] if "\\" in str(p) else ""

    def GetAbsolutePathName(self, p):  # noqa: N802
        return str(p)

    def GetFile(self, p):  # noqa: N802
        return _File(p)

    def OpenTextFile(self, p, mode=1, create=False, *a):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.OpenTextFile", [p, mode])
        return _TextStream(p, int(mode) in (2, 8))

    def CreateTextFile(self, p, *a):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.CreateTextFile", [p])
        return _TextStream(p, True)

    def CreateFolder(self, p):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.CreateFolder", [p])
        return str(p)

    def CopyFile(self, a, b, *x):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.CopyFile", [a, b])
        if _read(a):
            _drop(b, _read(a))

    def MoveFile(self, a, b):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.MoveFile", [a, b])

    def DeleteFile(self, p, *x):  # noqa: N802
        _rec("call", "Scripting.FileSystemObject.DeleteFile", [p])


class _Lookup:
    """A collection read by name, as a call or with Item: ``env("TEMP")``, ``folders.Item("Startup")``."""

    def __init__(self, get, put=None) -> None:
        self._get, self._put = get, put
        self.length = self.Count = 0

    def Item(self, k, *v):  # noqa: N802
        if v:
            _rec("call", "WScript.Shell.Environment.Item", [k, v[0]])
            return self._put(str(k).lower(), v[0]) if self._put else None
        return self._get(str(k).lower())

    __call__ = Item

    def Remove(self, *a):  # noqa: N802
        return None


class _Shell(Recorder):
    def __init__(self) -> None:
        super().__init__("WScript.Shell")
        self.CurrentDirectory = _SELF["path"].rsplit("\\", 1)[0]

    def ExpandEnvironmentStrings(self, s):  # noqa: N802
        _rec("call", "WScript.Shell.ExpandEnvironmentStrings", [s])
        return _expand(s)

    SpecialFolders = _Lookup(lambda k: {
        "desktop": "C:\\Users\\user\\Desktop",
        "startup": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "allusersstartup": "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "appdata": _ENV["appdata"], "mydocuments": "C:\\Users\\user\\Documents"}.get(k, _ENV["userprofile"]))

    def Environment(self, *a):  # noqa: N802
        return _Lookup(lambda k: _ENV.get(k, ""), lambda k, v: _ENV.__setitem__(k, str(v)))

    def RegRead(self, k):  # noqa: N802
        _rec("call", "WScript.Shell.RegRead", [k])
        return _REG.get(_regkey(k), "")

    def RegWrite(self, k, v="", *a):  # noqa: N802
        _rec("call", "WScript.Shell.RegWrite", [k, v])
        _REG[_regkey(k)] = v

    def RegDelete(self, k):  # noqa: N802
        _rec("call", "WScript.Shell.RegDelete", [k])

    def Run(self, cmd, style=1, wait=False):  # noqa: N802
        _rec("call", "WScript.Shell.Run", [cmd, style, wait])
        return 0

    def Exec(self, cmd):  # noqa: N802
        _rec("call", "WScript.Shell.Exec", [cmd])
        return _ExecObj(_output(cmd))

    def Popup(self, *a):  # noqa: N802
        _rec("call", "WScript.Shell.Popup", list(a))
        return 1

    def AppActivate(self, *a):  # noqa: N802
        return True

    def SendKeys(self, *a):  # noqa: N802
        _rec("call", "WScript.Shell.SendKeys", list(a))

    def CreateShortcut(self, path):  # noqa: N802
        _rec("call", "WScript.Shell.CreateShortcut", [path])
        return _Shortcut(path)

    def LogEvent(self, *a):  # noqa: N802
        return True


class _ExecObj:
    """WScript.Shell.Exec(): finished (scripts poll Status); its output, when it only looks at the machine."""

    def __init__(self, said: str = "") -> None:
        self.Status = 1
        self.ExitCode = 0
        self.ProcessID = 4242
        self.StdOut = _TextStream("<stdout>", False)
        self.StdOut._data, self.StdOut.AtEndOfStream = said, not said
        self.StdErr = _TextStream("<stderr>", False)
        self.StdIn = _TextStream("<stdin>", True)

    def Terminate(self):  # noqa: N802
        pass


class _Shortcut:
    """A .lnk being built: what it points to is recorded on Save (persistence via Startup)."""

    def __init__(self, path) -> None:
        self.FullName = str(path)
        self.TargetPath = self.Arguments = self.WorkingDirectory = self.IconLocation = self.Description = ""
        self.WindowStyle = 1
        self.Hotkey = ""

    def Save(self):  # noqa: N802
        _rec("call", "WScript.Shell.CreateShortcut.Save",
             [self.FullName, f"{self.TargetPath} {self.Arguments}".strip()])


# --- more ActiveX objects (parity with box-js) --------------------------------
_CV = "hklm\\software\\microsoft\\windows nt\\currentversion\\"
_REG: dict = {_CV + "productname": "Windows 10 Pro", _CV + "currentbuild": "19045", _CV + "currentbuildnumber": "19045", _CV + "currentversion": "6.3",
              _CV + "registeredowner": "user", "hklm\\software\\microsoft\\cryptography\\machineguid": "7d1f0c52-9a3b-4e0c-8f55-2b6a1c9e4d70",
              "hklm\\hardware\\description\\system\\bios\\systemmanufacturer": "Dell Inc.",
              "hklm\\hardware\\description\\system\\bios\\systemproductname": "OptiPlex 7090"}


def _regkey(k) -> str:
    return str(k).lower().replace("hkey_local_machine\\", "hklm\\").replace("hkey_current_user\\", "hkcu\\").replace("hkey_classes_root\\", "hkcr\\")


# A request never leaves the sandbox: it is recorded and answered with this inert body,
# so droppers carry on to the write / run step and those are recorded too.
SIMULATED_BODY = b"DocuTraceX sandbox: simulated download (nothing was fetched)\r\n"


class _Http(Recorder):
    """MSXML2.XMLHTTP / ServerXMLHTTP / WinHttp.WinHttpRequest: requests recorded, inert answer."""

    def __init__(self, progid) -> None:
        super().__init__(str(progid))
        self.readyState = 0
        self.status = 0
        self.Status = 0
        self.statusText = ""
        self._url = ""
        self.responseText = ""
        self.ResponseText = ""

    def open(self, method, url, *a):
        self._url = str(url)
        _rec("url", f"{self._name}.open", [method, url])
        self.readyState = 1

    Open = open

    def setRequestHeader(self, *a):  # noqa: N802
        _rec("call", f"{self._name}.setRequestHeader", list(a))

    SetRequestHeader = setRequestHeader

    def setOption(self, *a):  # noqa: N802
        pass

    SetOption = Option = setOption
    SetTimeouts = setOption
    setTimeouts = setOption
    SetProxy = setOption

    def send(self, body=None):
        if body not in (None, ""):
            _rec("call", f"{self._name}.send", [self._url, body])
        self.readyState = 4
        self.status = self.Status = 200
        self.statusText = "OK"
        self.responseText = self.ResponseText = SIMULATED_BODY.decode()
        self.responseBody = self.ResponseBody = _Bin(SIMULATED_BODY)

    Send = send

    def waitForResponse(self, *a):  # noqa: N802
        return True

    WaitForResponse = waitForResponse

    def getResponseHeader(self, *a):  # noqa: N802
        return ""

    def getAllResponseHeaders(self):  # noqa: N802
        return ""


class _WmiObj(Recorder):
    """Win32_Process & co. from WMI: Create() is a command."""

    def Create(self, cmd, *a):  # noqa: N802
        _rec("call", f"{self._name}.Create", [cmd])
        return 0


class _WmiSvc(Recorder):
    def __init__(self, moniker) -> None:
        super().__init__(f"GetObject({moniker})")

    def Get(self, cls, *a):  # noqa: N802
        _rec("call", f"{self._name}.Get", [cls])
        return _WmiObj(f"WMI {cls}")

    def ExecQuery(self, q, *a):  # noqa: N802
        _rec("call", f"{self._name}.ExecQuery", [q])
        return _Empty()                # no AV, no VM processes: the script goes on

    InstancesOf = ExecQuery

    def ExecNotificationQuery(self, q, *a):  # noqa: N802
        _rec("call", f"{self._name}.ExecNotificationQuery", [q])
        return Recorder("WMI event")


class _Empty:
    """An empty WMI / COM collection (length / Count 0, Enumerator at end)."""

    def __init__(self) -> None:
        self.length = 0
        self.Count = 0

    def Item(self, *a):  # noqa: N802
        return None

    def ItemIndex(self, *a):  # noqa: N802
        return None


class _Locator(Recorder):
    """WbemScripting.SWbemLocator: ConnectServer() is a WMI namespace."""

    def ConnectServer(self, *a):  # noqa: N802
        _rec("call", "WbemScripting.SWbemLocator.ConnectServer", list(a))
        return _WmiSvc("winmgmts:" + "\\".join(str(x) for x in a[:2] if x))


class _ShellApp(Recorder):
    def __init__(self) -> None:
        super().__init__("Shell.Application")

    def ShellExecute(self, f, args="", d="", verb="", show=1):  # noqa: N802
        _rec("call", "Shell.Application.ShellExecute", [f"{f} {args}".strip(), verb])

    def Namespace(self, p):  # noqa: N802
        return _Folder(p)

    NameSpace = Namespace


class _Folder(Recorder):
    def __init__(self, p) -> None:
        super().__init__(f"Shell.Application.Namespace({p})")
        self.Self = Recorder(str(p))
        self._path = str(p)

    def CopyHere(self, items, *a):  # noqa: N802
        _rec("call", "Shell.Application.Namespace.CopyHere", [self._path, items])

    def Items(self):  # noqa: N802
        return Recorder(f"{self._path}.Items")


class _Dictionary:
    """Scripting.Dictionary — a real one (scripts keep their decoding tables in it)."""

    def __init__(self) -> None:
        self._d: dict = {}
        self.CompareMode = 0

    def Add(self, k, v):  # noqa: N802
        self._d[_key(k)] = (k, v)

    def Exists(self, k):  # noqa: N802
        return _key(k) in self._d

    def Item(self, k, *v):  # noqa: N802
        if v:
            self._d[_key(k)] = (k, v[0])
            return None
        return self._d.get(_key(k), (k, None))[1]

    __call__ = Item

    def Key(self, k, new=None):  # noqa: N802
        if _key(k) in self._d:
            self._d[_key(new)] = (new, self._d.pop(_key(k))[1])

    def Remove(self, k):  # noqa: N802
        self._d.pop(_key(k), None)

    def RemoveAll(self):  # noqa: N802
        self._d.clear()

    def Keys(self):  # noqa: N802
        return [k for k, _ in self._d.values()]

    def Items(self):  # noqa: N802
        return [v for _, v in self._d.values()]

    @property
    def Count(self):  # noqa: N802
        return len(self._d)


def _key(k):
    return str(k)


class _Network(Recorder):
    def __init__(self) -> None:
        super().__init__("WScript.Network")
        self.ComputerName = "DESKTOP-DTX01"
        self.UserName = "user"
        self.UserDomain = "WORKGROUP"

    def MapNetworkDrive(self, *a):  # noqa: N802
        _rec("call", "WScript.Network.MapNetworkDrive", list(a))


class _TaskDef(Recorder):
    """Schedule.Service task definition: what the task runs is recorded on registration."""

    def __init__(self) -> None:
        super().__init__("Schedule.Service.NewTask")
        self.Actions = _TaskActions()
        self.Triggers = Recorder("Triggers")
        self.Settings = Recorder("Settings")
        self.RegistrationInfo = Recorder("RegistrationInfo")
        self.Principal = Recorder("Principal")


class _TaskAction:
    def __init__(self) -> None:
        self.Path = self.Arguments = self.WorkingDirectory = self.Id = ""


class _TaskActions:
    def __init__(self) -> None:
        self.items: list = []

    def Create(self, kind=0):  # noqa: N802
        a = _TaskAction()
        self.items.append(a)
        return a


class _TaskFolder(Recorder):
    def RegisterTaskDefinition(self, name, td, *a):  # noqa: N802
        acts = [f"{x.Path} {x.Arguments}".strip() for x in getattr(getattr(td, "Actions", None), "items", [])]
        _rec("call", "Schedule.Service.RegisterTaskDefinition", [name, "; ".join(acts)])
        return Recorder("RegisteredTask")


class _Sched(Recorder):
    def __init__(self) -> None:
        super().__init__("Schedule.Service")

    def Connect(self, *a):  # noqa: N802
        return None

    def GetFolder(self, p):  # noqa: N802
        return _TaskFolder(f"Schedule.Service.GetFolder({p})")

    def NewTask(self, *a):  # noqa: N802
        return _TaskDef()


class _Bin:
    """Binary data inside the sandbox (what MSXML's nodeTypedValue or a binary
    ADODB.Stream hold): kept as bytes so a dropped PE comes out intact."""

    def __init__(self, data: bytes) -> None:
        self.data = bytes(data)
        self.length = len(self.data)

    def __str__(self) -> str:
        return self.data.decode("latin-1")


class _XmlNode(Recorder):
    """MSXML element used as a base64/hex codec: dataType = "bin.base64" /
    "bin.hex", then .text <-> .nodeTypedValue."""

    def __init__(self, name) -> None:
        super().__init__(f"XMLElement<{name}>")
        self.dataType = ""
        self.text = ""
        self._bin: bytes | None = None
        self.nodeName = str(name)

    def _get_typed(self):
        dt = str(self.dataType or "").lower()
        if self._bin is not None:
            return _Bin(self._bin)
        raw = str(self.text or "")
        try:
            if dt == "bin.base64":
                data = base64.b64decode("".join(raw.split()) + "===")
            elif dt == "bin.hex":
                data = bytes.fromhex("".join(raw.split()))
            else:
                return raw
        except Exception:  # noqa: BLE001
            return raw
        _rec("decode", f"MSXML {dt}", [f"{len(data)} bytes"])
        return _Bin(data)

    def _set_typed(self, v) -> None:
        data = v.data if isinstance(v, _Bin) else str(v).encode("latin-1", "replace")
        self._bin = data
        dt = str(self.dataType or "").lower()
        self.text = base64.b64encode(data).decode() if dt == "bin.base64" else data.hex() if dt == "bin.hex" else str(v)

    nodeTypedValue = property(_get_typed, _set_typed)


class _XmlDoc(Recorder):
    def __init__(self, progid) -> None:
        super().__init__(str(progid))
        self.async_ = False

    def createElement(self, name):  # noqa: N802
        return _XmlNode(name)

    def loadXML(self, *a):  # noqa: N802
        return True


class _Stream(Recorder):
    """ADODB.Stream: text or binary written, then saved to a file -> a drop
    (binary kept whole: a PE decoded with MSXML comes out intact)."""
    def __init__(self) -> None:
        super().__init__("ADODB.Stream")
        self.Type, self.Charset, self.Position, self.Size = 1, "", 0, 0
        self._buf: list[bytes] = []

    def Open(self, *a):  # noqa: N802
        return None

    def Close(self, *a):  # noqa: N802
        return None

    def _add(self, s) -> None:
        self._buf.append(s.data if isinstance(s, _Bin) else str(s).encode("latin-1", "replace"))
        self.Size = sum(len(b) for b in self._buf)

    def WriteText(self, s, *a):  # noqa: N802
        self._add(s)

    def Write(self, s):  # noqa: N802
        self._add(s)

    def _codec(self) -> str:
        cs = str(self.Charset or "").strip().lower().replace("_", "-")
        if cs in ("utf-8", "utf8", "x-utf-8"):
            return "utf-8"
        if cs in ("unicode", "utf-16", "utf-16le", "unicodefffe"):
            return "utf-16-le"
        if cs in ("unicodefeff", "utf-16be", "bigendianunicode"):
            return "utf-16-be"
        return "latin-1"                     # windows-1252 / us-ascii / iso-8859-1: one byte per character

    def LoadFromFile(self, p):  # noqa: N802
        text = _read(p)
        if text == _SELF["code"]:
            # the script reading itself: on disk it is UTF-8 (how it was read here), whatever it carries —
            # a payload hidden as characters far from ASCII comes back intact through Charset = "utf-8"
            self._buf = [text.encode("utf-8", "surrogatepass")]
        else:
            self._buf = [text.encode("latin-1", "replace")]

    def ReadText(self, *a):  # noqa: N802
        raw = b"".join(self._buf)
        codec = self._codec()
        if codec == "utf-8" and raw[:3] == b"\xef\xbb\xbf":
            raw = raw[3:]
        elif codec.startswith("utf-16") and raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            raw = raw[2:]
        return raw.decode(codec, "replace")

    def Read(self, *a):  # noqa: N802
        return _Bin(b"".join(self._buf))

    def SaveToFile(self, p, *a):  # noqa: N802
        _rec("call", "ADODB.Stream.SaveToFile", [p])
        _drop(p, b"".join(self._buf))


class _Quit(Exception):
    """WScript.Quit: ends the script (surfaces as a JS exception, logged)."""


def _create(progid):
    pid = str(progid).strip().lower()
    if pid == "scripting.filesystemobject":
        return _FSO()
    if pid in ("wscript.shell", "wscript.shell.1"):
        return _Shell()
    if pid == "adodb.stream":
        return _Stream()
    if pid.startswith(("msxml2.domdocument", "microsoft.xmldom", "msxml.domdocument", "msxml2.freethreadeddomdocument")):
        return _XmlDoc(progid)
    if pid.startswith(("msxml2.xmlhttp", "msxml2.serverxmlhttp", "microsoft.xmlhttp", "winhttp.winhttprequest",
                       "msxml2.xmlhttp")):
        return _Http(progid)
    if pid.startswith("shell.application"):
        return _ShellApp()
    if pid == "scripting.dictionary":
        return _Dictionary()
    if pid == "wscript.network":
        return _Network()
    if pid.startswith("schedule.service"):
        return _Sched()
    if pid == "wbemscripting.swbemlocator":
        return _Locator("WbemScripting.SWbemLocator")
    return Recorder(str(progid))


def _get_object(name):
    """GetObject(): WMI monikers are a namespace (Win32_Process.Create is a command)."""
    n = str(name)
    if n.lower().startswith("winmgmts:"):
        if ":win32_process" in n.lower().replace(" ", ""):
            return _WmiObj(f"GetObject({n})")
        return _WmiSvc(n)
    return Recorder(f"GetObject({n})")


class _Named(_Lookup):
    """WScript.Arguments.Named: none was given."""

    def __init__(self) -> None:
        super().__init__(lambda k: "")

    def Exists(self, k):  # noqa: N802
        return False


class _Args:
    """WScript.Arguments: none (scripts that need one usually fall back to a default)."""

    def __init__(self) -> None:
        self.length = 0
        self.Named = _Named()
        self.Unnamed = self

    def Count(self):  # noqa: N802
        return 0

    def Item(self, i):  # noqa: N802
        return ""

    __call__ = Item

    def ShowUsage(self):  # noqa: N802
        return None


class _WScript(Recorder):
    def __init__(self) -> None:
        super().__init__("WScript")
        self.ScriptFullName = _SELF["path"]
        self.ScriptName = _SELF["path"].rsplit("\\", 1)[-1]
        self.Path = "C:\\Windows\\System32"
        self.FullName = "C:\\Windows\\System32\\wscript.exe"
        self.Name = "Windows Script Host"
        self.Version = "5.812"
        self.Interactive = True
        self.Arguments = _Args()
        self.StdOut = _TextStream("<stdout>", True)
        self.StdErr = _TextStream("<stderr>", True)

    def CreateObject(self, progid, *a):  # noqa: N802
        _rec("activex", "WScript.CreateObject", [progid])
        return _create(progid)

    def GetObject(self, *a):  # noqa: N802
        _rec("activex", "WScript.GetObject", list(a))
        return _get_object(a[0] if a else "")

    def Sleep(self, ms=0):  # noqa: N802
        # Anti-sandbox defeat: returns at once but advances the virtual clock
        # that Date/performance read, so before/after-Sleep checks see the time.
        _rec("call", "WScript.Sleep", [ms])
        try:
            _CLOCK[0] += max(0.0, float(ms))
        except (TypeError, ValueError):
            pass

    def Echo(self, *a):  # noqa: N802
        _rec("call", "WScript.Echo", list(a))

    def Quit(self, *a):  # noqa: N802
        _rec("call", "WScript.Quit", list(a))
        raise _Quit("WScript.Quit")


if os.environ.get("DOCUTRACEX_ISOLATED") and os.environ.get("DOCUTRACEX_ISOLATED_TMP"):
    # it keeps a data file in ProgramData or AppData, that the analysis container cannot open: its own copy
    os.environ["PROGRAMDATA"] = os.environ["APPDATA"] = os.environ["DOCUTRACEX_ISOLATED_TMP"]
try:
    import STPyV8
    _Base = STPyV8.JSClass
    _why = ""
except Exception as _exc:  # noqa: BLE001
    STPyV8 = None
    _why = "" if isinstance(_exc, ModuleNotFoundError) else f": {type(_exc).__name__}: {_exc}"
    # tag: gmzpt
    _Base = object


class Host(_Base):
    """Global object: explicit stubs only (no catch-all, so builtins keep working)."""

    def __init__(self) -> None:
        super().__init__()
        self.WScript = _WScript()
        self.app = Recorder("app")
        self.util = Recorder("util")
        self.navigator = Recorder("navigator")
        self.console = Recorder("console")
        self.event = Recorder("event")

    def ActiveXObject(self, progid):  # noqa: N802 (JS API name)
        _rec("activex", "new ActiveXObject", [progid])
        return _create(progid)

    def GetObject(self, name, *a):  # noqa: N802
        _rec("activex", "GetObject", [name, *a])
        return _get_object(name)

    def __rec(self, kind, name, *args):
        _rec(kind, name, list(args))

    def _dtx_log(self, kind, name, value):
        _rec(str(kind), str(name), [value])

    def _dtx_jscript(self, code):
        return _jscript(str(code))

    def _dtx_len(self, c):
        """How many items a list of this model has (a dictionary: its keys); -1: it is not one."""
        return len(c.Keys()) if isinstance(c, _Dictionary) else len(c) if isinstance(c, (list, tuple)) else -1

    def _dtx_at(self, c, i):
        return (c.Keys() if isinstance(c, _Dictionary) else c)[int(i)]

    def _dtx_clock(self):
        return _CLOCK[0]

    def atob(self, s):
        try:
            return base64.b64decode(str(s) + "===").decode("latin-1")
        except Exception:  # noqa: BLE001
            return ""

    def btoa(self, s):
        return base64.b64encode(str(s).encode("latin-1", "replace")).decode()

    # Acrobat document methods reachable through `this` at top level.
    def exportDataObject(self, *a):  # noqa: N802
        _rec("call", "this.exportDataObject", list(a))

    def submitForm(self, *a):  # noqa: N802
        _rec("call", "this.submitForm", list(a))

    def getURL(self, *a):  # noqa: N802
        _rec("url", "this.getURL", list(a))

    def launchURL(self, *a):  # noqa: N802
        _rec("url", "launchURL", list(a))


# Hooks installed in JS before the sample runs.
PRELUDE = r"""
(function(g){
  // JScript's Enumerator over COM collections (WMI results, Drives, Files...)
  if (typeof g.Enumerator === "undefined") g.Enumerator = function(c){
    var items = [];
    try { var k0 = _dtx_len(c); for (var j = 0; j < k0; j++) items.push(_dtx_at(c, j));
          var n = k0 < 0 && c && (c.Count || c.length) || 0;
          for (var i = 0; i < n; i++) items.push(c.Item ? c.Item(i) : c[i]); } catch (e) {}
    var k = 0;
    this.atEnd = function(){ return k >= items.length; };
    this.moveNext = function(){ k++; };
    this.moveFirst = function(){ k = 0; };
    this.item = function(){ return items[k]; };
  };
  // The array of COM: what Dictionary.Keys() or a WMI property gives, before toArray()
  g.VBArray = function(a){ var v = [], n = _dtx_len(a);
    for (var i = 0; i < (n < 0 ? (a && a.length) || 0 : n); i++) v.push(n < 0 ? a[i] : _dtx_at(a, i));
    this.toArray = function(){ return v; }; this.ubound = function(){ return v.length - 1; }; this.lbound = function(){ return 0; };
    this.getItem = function(i){ return v[i]; }; this.dimensions = function(){ return 1; }; };
  g.ScriptEngine = function(){ return 'JScript'; }; g.ScriptEngineMajorVersion = function(){ return 5; };
  g.ScriptEngineMinorVersion = function(){ return 8; }; g.ScriptEngineBuildVersion = function(){ return 16384; };
  g.CollectGarbage = function(){};
  Date.prototype.getVarDate = function(){ return this; };
  // x.Option(4) = 13056 (see _jscript): the property of an object that takes arguments, given a value
  g._dtx_set = function(t, n, a){ return { set v(x){ a.push(x);
    if (n === null) { if (t && t.Item) t.Item.apply(t, a); else t.apply(null, a); } else t[n].apply(t, a); } }; };
  // written here: this V8 has no locale data, and asking for it ends the process
  var _two = function(n){ return (n < 10 ? '0' : '') + n; };
  Date.prototype.toLocaleDateString = function(){ return _two(this.getDate()) + '/' + _two(this.getMonth() + 1) + '/' + this.getFullYear(); };
  Date.prototype.toLocaleTimeString = function(){ return _two(this.getHours()) + ':' + _two(this.getMinutes()) + ':' + _two(this.getSeconds()); };
  Date.prototype.toLocaleString = function(){ return this.toLocaleDateString() + ' ' + this.toLocaleTimeString(); };
  Number.prototype.toLocaleString = function(){ return String(this); };
  String.prototype.localeCompare = function(o){ o = String(o); return this < o ? -1 : this > o ? 1 : 0; };
  String.prototype.toLocaleLowerCase = String.prototype.toLowerCase; String.prototype.toLocaleUpperCase = String.prototype.toUpperCase;
  var _eval = g.eval, _Function = g.Function;
  g.eval = function(c){ _dtx_log('layer', 'eval', String(c)); return _eval(typeof c === 'string' ? _dtx_jscript(c) : c); };
  g.Function = function(){ var a = Array.prototype.slice.call(arguments);
    _dtx_log('layer', 'Function', String(a[a.length - 1])); return _Function.apply(this, a); };
  g.setTimeout = function(f){ if (typeof f === 'string') { _dtx_log('layer', 'setTimeout', f); _eval(f); }
    else if (typeof f === 'function') { try { f(); } catch (e) {} } return 1; };
  g.setInterval = g.setTimeout;
  var el = function(tag){ var o = {tagName: tag, style: {}, children: [], attrs: {},
      setAttribute: function(k, v){ this.attrs[k] = v; _dtx_log('dom', 'setAttribute', k + '=' + v); },
      appendChild: function(c){ this.children.push(c); return c; },
      addEventListener: function(t){ _dtx_log('dom', 'addEventListener', tag + ':' + t); },
      click: function(){ _dtx_log('dom', 'click', (this.href || '') + ' download=' + (this.download || '')); },
      submit: function(){ _dtx_log('dom', 'form.submit', this.action || ''); } };
    return o; };
  var body = el('body');
  g.document = { body: body, documentElement: el('html'), cookie: '', referrer: '', title: '',
    write: function(s){ _dtx_log('layer', 'document.write', String(s)); },
    writeln: function(s){ _dtx_log('layer', 'document.writeln', String(s)); },
    createElement: function(t){ return el(String(t)); },
    getElementById: function(i){ return el('div'); },
    getElementsByTagName: function(t){ return [el(t)]; },
    querySelector: function(){ return el('div'); }, querySelectorAll: function(){ return []; },
    addEventListener: function(){}, location: null };
  var loc = { _h: '', toString: function(){ return this._h; },
    replace: function(u){ _dtx_log('url', 'location.replace', String(u)); },
    assign: function(u){ _dtx_log('url', 'location.assign', String(u)); } };
  Object.defineProperty(loc, 'href', { get: function(){ return this._h; },
    set: function(u){ this._h = u; _dtx_log('url', 'location.href', String(u)); } });
  g.location = loc; g.document.location = loc;
  g.window = g; g.self = g; g.top = g; g.parent = g;
  g.open = function(u){ _dtx_log('url', 'window.open', String(u)); return null; };
  g.fetch = function(u, o){ _dtx_log('url', 'fetch', String(u)); return { then: function(){ return this; } }; };
  g.XMLHttpRequest = function(){ return { open: function(m, u){ _dtx_log('url', 'XMLHttpRequest.open', m + ' ' + u); },
    send: function(d){ _dtx_log('call', 'XMLHttpRequest.send', String(d || '')); }, setRequestHeader: function(){} }; };
  g.FormData = function(){ return { get: function(){ return ''; }, append: function(){} }; };
  g.Blob = function(parts, opts){ _dtx_log('dom', 'new Blob', (opts && opts.type) || ''); this.size = 0; };
  g.URL = { createObjectURL: function(){ _dtx_log('dom', 'URL.createObjectURL', 'blob'); return 'blob:sandbox'; } };
  g.navigator.msSaveOrOpenBlob = function(b, n){ _dtx_log('dom', 'msSaveOrOpenBlob', String(n)); };
  // Strings built with fromCharCode (only meaningful ones, capped so a
  // char-by-char loop cannot flood the log).
  var _fcc = String.fromCharCode, _nf = 0;
  String.fromCharCode = function(){ var r = _fcc.apply(String, arguments);
    if (r.length >= 4 && _nf < 40) { _nf++; _dtx_log('fromcharcode', 'String.fromCharCode', r); } return r; };
  // Clock reads (anti-sandbox time-delta checks), capped.
  var _nt = 0, _tl = function(n){ if (_nt < 8) { _nt++; _dtx_log('timing', n, ''); } };
  // Virtual time: WScript.Sleep(ms) advances _dtx_clock() instead of waiting.
  var _now = Date.now, _gt = Date.prototype.getTime, _vo = Date.prototype.valueOf;
  var _t0 = _now(), _p0 = _t0;
  Date.now = function(){ _tl('Date.now'); return _now() + _dtx_clock(); };
  Date.prototype.getTime = function(){ _tl('Date.getTime'); return _gt.call(this) + _dtx_clock(); };
  Date.prototype.valueOf = function(){ return _vo.call(this) + _dtx_clock(); };
  g.performance = { now: function(){ _tl('performance.now'); return _now() - _p0 + _dtx_clock(); } };
})(this);
"""


def _decoded(raw: bytes) -> str:
    """A script's text, as Windows Script Host reads it: UTF-16 with its mark, UTF-8, or the ANSI of Windows."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace") if raw.count(b"\xc3") + raw.count(b"\xe2") > 8 else raw.decode("cp1252", "replace")


# --- JScript that is not JavaScript --------------------------------------------
_CC = {"@_jscript_version": "5.8", "@_jscript_build": "16384", "@_jscript": "1", "@_win32": "1", "@_x86": "1", "@_win64": "0", "@_win16": "0",
       "@_amd64": "0", "@_mac": "0", "@_alpha": "0", "@_mc680x0": "0", "@_powerpc": "0"}
_TOKENS = re.compile(r"""(?<=[(,=:\[!&|?{};\n])[ \t]*/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[gimsuy]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|/\*@cc_on|/\*@(?=if|set|elif|else|end|\s)|@\*/|//@cc_on|//@(?=if|set|elif|else|end)"""
                     r"""|/\*.*?\*/|//[^\n]*|@(?:if|elif)\b|@else\b|@end\b|@cc_on\b|@set\s+@\w+\s*=\s*(?:\([^()\n]*\)|[\w.@+-]+)|@\w+|(\)\s*=(?![=>]))""", re.S)


def _cc_value(expr: str) -> int | float:
    """An expression of conditional compilation: numbers and comparisons, nothing else."""
    e = re.sub(r"@\w+", lambda m: _CC.get(m.group(0).lower(), "0"), expr)
    e = re.sub(r"\btrue\b", "1", re.sub(r"\bfalse\b", "0", e)).replace("&&", " and ").replace("||", " or ")
    e = re.sub(r"!(?!=)", " not ", e).replace("===", "==").replace("!==", "!=")
    if len(e) > 300 or not re.fullmatch(r"(?:[\d.\s()<>=!+-]|and|or|not)+", e):
        return 0
    try:
        return eval(e, {"__builtins__": {}})  # noqa: S307 - digits, comparisons and the three words above
    except Exception:  # noqa: BLE001
        return 0


def _balanced(s: str, i: int) -> int:
    """``s[i]`` opens a parenthesis: where it closes (-1: it does not)."""
    depth = 0
    for j in range(i, min(len(s), i + 4000)):
        depth += (s[j] == "(") - (s[j] == ")")
        if not depth:
            return j
    return -1


def _callee(s: str, close: int) -> tuple[int, int] | None:
    """The call whose ``)`` is at ``close``: where its expression starts and where its ``(`` is. None: not a call."""
    def back(j: int) -> int:                           # the start of the group that ends at j
        pairs, depth = {")": "(", "]": "["}, 0
        while j >= 0:
            depth += (s[j] in pairs) - (s[j] in "([")
            if not depth:
                return j
            j -= 1
        return -1
    opened = back(close)
    j = opened - 1
    while j > 0 and s[j] in " \t":
        j -= 1
    end = j
    if opened < 1 or not (s[j].isalnum() or s[j] in "_$)]"):
        return None
    while j >= 0:
        if s[j] in ")]" and (j == end or s[j + 1] in ".(["):       # for(…)d(1)=2: the first group is not part of it
            j = back(j) - 1
        elif s[j].isalnum() or s[j] in "_$.":
            j -= 1
        else:
            break
    start = j + 1
    name = re.match(r"[\w$]*", s[start:opened]).group(0)
    return None if name in ("if", "while", "for", "with", "switch", "catch", "function", "return", "typeof", "new", "") else (start, opened)


def _jscript(code: str) -> str:
    """What only JScript understands, written for V8: ``/*@cc_on … @*/`` (code other engines take for a comment: a
    place to hide it), ``@if``, and values given to a property with arguments (``x.Option(4) = 13056``)."""
    if not re.search(r"@cc_on|@if\s*\(|\)\s*=(?![=>])", code):
        return code
    out: list[str] = []
    pos, on, stack = 0, "@cc_on" in code or bool(re.search(r"(?m)^\s*@if\s*\(", code)), []

    def add(s: str) -> None:
        if all(x[0] for x in stack):
            out.append(s)
    for m in _TOKENS.finditer(code):
        if m.start() < pos:
            continue
        t = m.group(0)
        if m.group(1):
            add(code[pos:m.start()])
            pos = m.start()
            done = ""
            while out and len(done) < 4000:                # the last statement is enough, however long the script
                done = out.pop() + done
            out.append(done[:-4000])
            done = done[-4000:] + ")"
            call = _callee(done, len(done) - 1) if all(x[0] for x in stack) else None
            if call:
                a, b = call
                head, args = done[a:b].rstrip(), done[b + 1:-1]
                dot = re.fullmatch(r"(.+)\.\s*([\w$]+)", head, re.S)
                out.append(done[:a] + (f"_dtx_set({dot.group(1)}, '{dot.group(2)}', [{args}]).v =" if dot else f"_dtx_set({head}, null, [{args}]).v ="))
                pos = m.end()
            else:
                out.append(done[:-1])
            continue
        if t[0] in "\"' \t" or not on or (t[0] == "/" and t[1] not in "*/") or (t.startswith(("/*", "//")) and not t.startswith(("/*@", "//@"))):
            add(code[pos:m.end()])
            pos = m.end()
            continue
        low = t.lower()
        if t[0] == "@" and low not in ("@if", "@elif", "@else", "@end", "@cc_on", "@*/") and not low.startswith("@set") and low not in _CC:
            continue
        add(code[pos:m.start()])
        pos = m.end()
        if low in ("@if", "@elif"):
            i = code.find("(", pos)
            j = _balanced(code, i) if i >= 0 and not code[pos:i].strip() else -1
            if j < 0:
                continue
            yes = bool(_cc_value(code[i:j + 1]))
            pos = j + 1
            if low == "@if":
                stack.append([yes, yes])
            elif stack:
                stack[-1] = [yes and not stack[-1][1], yes or stack[-1][1]]
        elif low == "@else" and stack:
            stack[-1] = [not stack[-1][1], True]
        elif low == "@end" and stack:
            stack.pop()
        elif low.startswith("@set"):
            n, _, v = t[4:].partition("=")
            _CC[n.strip().lower()] = str(_cc_value(v))
        elif low in _CC:
            add(_CC[low])
        else:
            add(" ")
    add(code[pos:])
    return "".join(out)


def run(code: str) -> dict:
    out: dict = {"available": STPyV8 is not None, "error": None}
    _SELF["code"] = code
    if STPyV8 is None:
        out["error"] = "STPyV8 not installed" if not _why else f"STPyV8 could not start{_why}"
        return out
    try:
        with STPyV8.JSContext(Host()) as ctx:
            ctx.eval(PRELUDE)
            try:
                own = _jscript(code)
                try:
                    ctx.eval(own)
                except Exception as exc:  # noqa: BLE001
                    if own == code or not str(exc).startswith("SyntaxError"):
                        raise
                    ctx.eval(code)                     # nothing of it ran: as it came
            except Exception as exc:  # noqa: BLE001  (script errors are expected)
                out["error"] = str(exc)[:500] or exc.__class__.__name__
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"sandbox failure: {exc}"[:500]
    return out


def main() -> int:
    if len(sys.argv) > 1:                       # the Dynamic tab's runner passes the script's path
        with open(sys.argv[1], "rb") as f:
            code = _decoded(f.read())
    else:
        code = _decoded(sys.stdin.buffer.read())
    print(json.dumps({"done": run(code)}), flush=True)
    return 0


def parse_output(text: str, timed_out: bool = False) -> dict:
    """Rebuild {log, error, timed_out, available} from the streamed lines."""
    res: dict = {"log": [], "error": None, "timed_out": timed_out, "available": True}
    for line in (text or "").splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if "event" in obj:
            res["log"].append(obj["event"])
        # rev: gmzpt
        elif "done" in obj:
            res["error"] = obj["done"].get("error")
            res["available"] = obj["done"].get("available", True)
    if timed_out:
        res["error"] = "stopped by the time limit (endless loop / heavy computation); partial log kept"
    return res


if __name__ == "__main__":
    raise SystemExit(main())
