"""Scripts, shortcuts, Office macros and Windows "launcher" files in Dynamic: run by DocuTraceX's own evaluators inside the sandbox.

Windows Script Host and cmd.exe do not exist in the Linux copy, and an emulator would only see their interpreters
instruction by instruction. The static analysis already has evaluators for these languages (``resolve.vbs_eval``,
``resolve.bat_eval``) that *run* the script against a model of Windows: loops, functions, ``Execute`` chains,
``set`` / ``for`` / ``call`` and the WSH / ActiveX objects, with launches, downloads, registry and written files
recorded, never done. Here they run in the disposable distro (no network, the sandbox's limits) and what they
record becomes the run's trace and dumps, in winmock's format. A shortcut (``.lnk``) runs the command it holds:
its target and arguments go through the same launcher model (``cmd /c``, ``powershell -enc``, ``mshta``…).

Usage (inside the sandbox only): ``python3 -I evalrun.py <resolve.zip> <vbs|bat|lnk> <file> <out dir>`` →
``<out>/events.json`` and ``<out>/files/*``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

MAX_EVENTS = 20000
MAX_FILES = 64 << 20
MAX_ARG = 4000

_REG = re.compile(r"(?i)regwrite|regdelete|^reg$")
_ASSIGN = re.compile(r"^(?:set|local|my|our|let|var|global)\s+[\w$@%:.\[\]]+$", re.I)   # an assignment
_DISCOVERY = {"wmic", "whoami", "systeminfo", "ipconfig", "net", "find", "findstr", "tasklist", "sc"}


class Recorder:
    def __init__(self, out: str) -> None:
        self.out, self.events, self.files, self.size = out, [], [], 0
        self.ext = ""                               # the language of the script block running now (HTA / WSF)

    def ev(self, api: str, args: list, cat: str, op: str = "", note: str = "", **kw: object) -> None:
        if len(self.events) < MAX_EVENTS:
            self.events.append({"api": api, "args": [str(a)[:MAX_ARG] for a in args], "cat": cat, "op": op,
                                "note": note, **kw})

    def keep(self, folder: str, name: str, data: bytes, origin: str) -> str:
        if not data or self.size + len(data) > MAX_FILES:
            return ""
        base = re.sub(r"[^A-Za-z0-9._ -]+", "_", name.replace("/", "\\").rsplit("\\", 1)[-1]).strip(" .")[:80] or "data.bin"
        arc = f"{folder}/{hashlib.sha256(data).hexdigest()[:8]}_{base}"
        if any(f["arc"] == arc for f in self.files):
            return arc
        os.makedirs(os.path.join(self.out, "files"), exist_ok=True)
        with open(os.path.join(self.out, "files", arc.split("/", 1)[1]), "wb") as f:
            f.write(data)
        self.files.append({"arc": arc, "origin": origin})
        self.size += len(data)
        return arc

    def save(self) -> None:
        with open(os.path.join(self.out, "events.json"), "w", encoding="utf-8") as f:
            json.dump({"events": self.events, "files": self.files}, f)


def _full(value: object) -> str:
    try:
        if getattr(value, "known", False):
            return str(value.as_str())[:MAX_ARG]
        return f"<{getattr(value, 'why', '') or 'computed at run time'}>"
    except Exception:  # noqa: BLE001
        return "?"


_CMD_BUILTINS = {"echo", "set", "cd", "chdir", "type", "copy", "del", "erase", "md", "mkdir", "rd", "rmdir", "ren",
                 "rename", "move", "dir", "cls", "exit", "rem", "if", "for", "pause", "title", "ver", "vol", "pushd",
                 "popd", "setlocal", "endlocal", "goto", "shift", "color", "mklink", "assoc", "ftype", "path", "prompt",
                 "date", "time", "break", "verify", "call"}
_START_OPT = re.compile(r'(?i)^\s*start(?:\s+"[^"]*")?((?:\s+/(?:b|min|max|wait|i|separate|shared|low|normal|high|'
                        r'realtime|abovenormal|belownormal|node\s+\S+|affinity\s+\S+|d\s*(?:"[^"]*"|\S+)))*)\s*')


def _start_target(cmd: str) -> str:
    """``start "" /b "%TEMP%\\x.exe" a`` → ``"%TEMP%\\x.exe" a`` (the program start opens)."""
    m = _START_OPT.match(cmd)
    return cmd[m.end():].strip() if m else cmd


_SC_SINK = re.compile(r"(?i)^ScriptControl\.\w+ \((JScript|VBScript)\)$")
_NESTED = [0]


def hook(sinks_mod: object, rec: Recorder, lang: str) -> None:
    """Every report of the evaluator becomes an event, in the order the script made it."""
    S = sinks_mod.Sinks
    step0, dl0, add0, unres0 = S.step, S.download, S._add, S.unresolved_

    def step(self, line, what, value):  # noqa: ANN001, ANN202
        step0(self, line, what, value)
        w = str(what)
        if w.endswith((" =", "=")) or "= loop" in w or _ASSIGN.match(w):
            return                                  # assignments: the Resolution tab has them
        text = _full(value)
        word = w.split()[0].lower() if w.split() else ""
        if w.endswith(("launches", " runs")) or w.startswith("runs "):
            via = (w.rsplit(" launches", 1)[0] if w.endswith("launches") else w.rsplit(" runs", 1)[0]
                   if w.endswith(" runs") else "run")
            if via == "cmd /c":
                first = text.strip().split(None, 1)[0].lower().strip('"') if text.strip() else ""
                if first == "start":
                    text = _start_target(text)       # start opens its target: that is the new process
                    if not text:
                        return
                elif first in _CMD_BUILTINS:
                    rec.ev(f"{lang}.cmd /c", [text], "other", note="a cmd.exe built-in: runs inside cmd, no new process",
                           line=line)
                    return
            rec.ev(f"{lang}.{'run' if via in ('batch', 'command', lang) else via}", [text], "process",
                   "process_create", "would run (recorded, not run)", command_line=text, line=line)
        elif _REG.search(word) or w.lower().startswith("wscript.shell.reg"):
            write = re.search(r"(?i)\badd\b", text) if word == "reg" else "delete" not in w.lower()
            rec.ev(f"{lang}.{w}", [text], "registry", "reg_write_value" if write else "",
                   path=text.split(" = ", 1)[0], line=line)
        elif word == "schtasks":
            rec.ev(f"{lang}.schtasks", [text], "process", "process_create", "would run (recorded, not run)",
                   command_line=text, line=line)
        elif word in _DISCOVERY:
            rec.ev(f"{lang}.{word}", [text], "discovery", "process_create", "would run (recorded, not run)",
                   command_line=text, line=line)
        else:
            rec.ev(f"{lang}.{w[:60]}", [text], "loading" if "com object" in w.lower() else "other", line=line)

    def download(self, url, method, use, line=None, dest="", then=()):  # noqa: ANN001, ANN202
        n = len(self.downloads)
        dl0(self, url, method, use, line, dest, then)
        if len(self.downloads) == n:
            return                                  # the same download again (an entry point run twice)
        u = _full(url)
        rec.ev(f"{lang}.{method}", [u, use] + ([dest] if dest else []), "network", "http_request",
               "the network is not there: nothing was fetched", url=u, line=line)

    def add(self, st):  # noqa: ANN001, ANN202
        n = len(self.stages)
        add0(self, st)
        if len(self.stages) == n:
            return
        data = st.data if isinstance(st.data, bytes) else str(st.data).encode("utf-8", "replace")
        if st.kind == "write":
            arc = rec.keep("written", st.target or "file.bin", data, f"file written by the script: {st.target}")
            rec.ev(f"{lang}.{st.sink}", [st.target, f"{len(data)} bytes"], "file", "file_write", arc, path=st.target,
                   line=st.line)
        elif st.kind == "load":
            arc = rec.keep("loaded", (st.target or "code") + ".bin", data, f"bytes the script loads ({st.sink})")
            rec.ev(f"{lang}.{st.sink}", [f"{len(data)} bytes"], "memory", "",
                   "bytes it would load and run: kept, never run" + (f" ({arc})" if arc else ""), line=st.line)
        else:
            sink = str(st.sink).lower()
            ext = st.ext or (".ps1" if "powershell" in sink or "pwsh" in sink else ".hta" if "mshta" in sink
                             else rec.ext or {"vbscript": ".vbs", "batch": ".bat"}.get(lang, ".txt"))
            what = "code the script builds and runs" if st.kind == "exec" else "text the script decodes"
            arc = rec.keep("snippets", f"stage{len(self.stages)}{ext}", data, f"{what} ({st.sink})")
            rec.ev(f"{lang}.{st.sink}", [str(st.data)[:300] if isinstance(st.data, str) else f"{len(data)} bytes"],
                   "loading" if st.kind == "exec" else "other", "", what + (f" ({arc})" if arc else ""),
                   line=st.line)
            m = _SC_SINK.match(str(st.sink))
            if st.kind == "exec" and m and _NESTED[0] < 3:
                # MSScriptControl: the macro hands the code to JScript / VBScript, which runs it — so it runs
                # here too, on that evaluator (what it does is recorded like the macro's own calls)
                _NESTED[0] += 1
                try:
                    from docutracex.resolve import js_eval, vbs_eval
                    code = data.decode("utf-8", "replace")
                    objs = {k: v for k, v in (getattr(self, "sc_objects", None) or {}).items()
                            if re.fullmatch(r"[A-Za-z_$][\w$]*", k) and '"' not in v}
                    if m.group(1).lower() == "jscript":      # AddObject's objects, declared as the control has them
                        pre = "".join(f'var {k} = new ActiveXObject("{v}");' for k, v in objs.items())
                        inner = js_eval.resolve(pre + "\n" + code if pre else code)
                    else:
                        pre = "".join(f'Set {k} = CreateObject("{v}")\r\n' for k, v in objs.items())
                        inner = vbs_eval.resolve(pre + code)
                    for e in (getattr(inner, "errors", None) or [])[:5]:
                        rec.ev("evaluator.error", [e], "other", note="the code ScriptControl runs stopped here")
                except Exception as exc:  # noqa: BLE001 - the macro's own trace stands
                    rec.ev("evaluator.error", [f"ScriptControl code: {exc}"[:300]], "other")
                finally:
                    _NESTED[0] -= 1

    def unresolved(self, expr, depends, why, line=None):  # noqa: ANN001, ANN202
        n = len(self.unresolved)
        unres0(self, expr, depends, why, line)
        if len(self.unresolved) > n:
            rec.ev(f"{lang}.unresolved", [expr, depends], "other", "", why, line=line)

    S.step, S.download, S._add, S.unresolved_ = step, download, add, unresolved


def _vbs_source(data: bytes) -> str:
    text = data.decode("utf-8", "replace") if not data.startswith(b"\xff\xfe") else data.decode("utf-16", "replace")
    if "#@~^" in text[:4096]:                       # encoded VBScript (.vbe): decoded by the own decoder
        from docutracex.parsers import script_encoder
        dec = script_encoder.decode(text)
        if dec.strip():
            return dec
    return text


def _bat_source(data: bytes) -> str:
    if data.startswith(b"\xff\xfe"):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def run_lnk(data: bytes, rec: Recorder) -> None:
    from docutracex.parsers import lnk_read
    from docutracex.resolve import commands
    from docutracex.resolve.sinks import Sinks
    d = lnk_read.parse(data)
    for e in d.get("errors") or []:
        rec.ev("lnk.parse", [e], "other", note="the shortcut is damaged: Windows may refuse it")
    tgt = lnk_read.target(d)
    info = d.get("data") or {}
    raw_args = str(info.get("command_line_arguments") or "")
    args = " ".join(raw_args.split())               # padding (blanks that push the command out of sight) gone
    if len(args) < len(raw_args.strip()) - 40:
        rec.ev("lnk.padding", [f"{len(raw_args) - len(args)} blank characters in the arguments"], "anti-analysis",
               note="pushes the real command out of the properties dialog")
    rec.ev("lnk.target", [tgt or "<no target>", args], "process", "",
           "the shortcut's target and arguments, as Explorer would start them",
           line=None)
    for k in ("working_directory", "icon_location", "description"):
        if info.get(k):
            rec.ev(f"lnk.{k}", [" ".join(str(info[k]).split())], "other")
    for a in d.get("anomalies") or []:
        rec.ev("lnk.anomaly", [a], "anti-analysis", note="hides the real arguments from Explorer's properties dialog")
    app = d.get("appended") or {}
    if app and not app.get("zeros"):
        arc = rec.keep("appended", "lnk_appended.bin", data[app["offset"]:], "data appended after the shortcut")
        rec.ev("lnk.appended", [f"{app['size']} bytes at {app['offset']}"], "other", "",
               "data after the shortcut (a payload the command may carve out)" + (f" ({arc})" if arc else ""))
    cmd = (f'"{tgt}" ' if " " in tgt else f"{tgt} ") + args if tgt else args
    if cmd.strip():
        s = Sinks("lnk")
        commands.launch(s, cmd.strip(), ("shortcut",), None, "shortcut")


_SCRIPT = re.compile(r"(?is)<script\b([^>]*)>(.*?)</script\s*>")
_LANG = re.compile(r"""(?i)\blanguage\s*=\s*["']?([\w.]+)|\btype\s*=\s*["']?[\w/]*?(vbscript|javascript|jscript)""")
_SRC = re.compile(r"""(?i)\bsrc\s*=\s*["']?([^"'\s>]+)""")


def run_markup(data: bytes, rec: Recorder, kind: str) -> list:
    """HTA / WSF: every <script> block in order, VBScript on the VBScript evaluator, JScript on the JScript one
    (the same WSH / ActiveX model). Encoded blocks (VBScript.Encode / JScript.Encode) are decoded first. What
    needs the browser engine itself (the page's DOM events, an exploit of mshta / IE) is not there."""
    from docutracex.resolve import js_eval, vbs_eval
    text = _bat_source(data)
    errors, n = [], 0
    for attrs, code in _SCRIPT.findall(text):
        m = _LANG.search(attrs)
        lang = ((m.group(1) or m.group(2)) if m else "jscript").lower()
        src = _SRC.search(attrs)
        if src:
            rec.ev(f"{kind}.script", [src.group(1)], "loading", "",
                   "an external script file: not in the sample, not run (analyse it with the case if you have it)")
        code = re.sub(r"^\s*(?:<!\[CDATA\[|<!--)|(?:\]\]>|-->)\s*$", "", code.strip())
        if not code.strip():
            continue
        if "#@~^" in code[:4096] or lang.endswith(".encode"):
            from docutracex.parsers import script_encoder
            code = script_encoder.decode(code) or code
        n += 1
        vb = lang.startswith("vb")
        rec.ext = ".vbs" if vb else ".js"
        rec.ev(f"{kind}.script", [f"block {n}: {'VBScript' if vb else 'JScript'}, {len(code)} characters"], "loading")
        s = vbs_eval.resolve(code) if vb else js_eval.resolve(code)
        errors += list(getattr(s, "errors", None) or [])
    if not n:
        rec.ev(f"{kind}.script", ["no <script> block with code"], "other", note="nothing for the evaluators to run")
    return errors


# script languages with an evaluator of their own: kind → (module, function or dyn_eval profile, label, stage ext)
LANGS = {"au3": ("au3_eval", None, "autoit", ".au3"), "sh": ("sh_eval", None, "shell", ".sh"),
         "tcl": ("tcl_eval", None, "tcl", ".tcl"), "applescript": ("as_eval", None, "applescript", ".applescript"),
         "php": ("dyn_eval", "PHP", "php", ".php"), "pl": ("dyn_eval", "Perl", "perl", ".pl"),
         "rb": ("dyn_eval", "Ruby", "ruby", ".rb"), "ahk": ("dyn_eval", "AutoHotkey", "autohotkey", ".ahk")}
LABELS = {"msica": "msi", "vbs": "vbscript", "bat": "batch", "lnk": "shortcut", "hta": "hta", "wsf": "wsf", "vba": "vba", "reg": "reg",
          "url": "url", "wsh": "wsh", "inf": "inf", "msc": "msc", "chm": "chm", **{k: v[2] for k, v in LANGS.items()}}


def run_msica(data: bytes, rec: Recorder) -> list:
    """An MSI script custom action: {"action", "lang" (vbs / js), "code", "entry" (the function msiexec calls),
    "props" (the package's properties)}. Run on the VBScript / JScript evaluator with msiexec's Session standing in
    (Session.Property answers from the properties); the entry function is called after the code, as msiexec does."""
    from docutracex.resolve import js_eval, msisession, vbs_eval
    job = json.loads(data.decode("utf-8"))
    if job.get("lang") == "cmd":                     # type 34: msiexec starts the command line as a process
        from docutracex.resolve import bat_eval
        cmd = str(job.get("code") or "")
        rec.ext = ".cmd"
        rec.ev("msiexec.CreateProcess", [str(job.get("action") or ""), cmd], "process", "process_create",
               "a custom action's command line: would run (recorded, not run)", command_line=cmd)
        s = bat_eval.resolve("@echo off\r\n" + cmd + "\r\n")   # what it would start in turn (cmd /c, powershell…)
        return list(getattr(s, "errors", None) or [])
    code, entry, vb = str(job.get("code") or ""), str(job.get("entry") or "").strip(), job.get("lang") == "vbs"
    if entry and re.fullmatch(r"[A-Za-z_]\w{0,80}", entry):
        code += f"\r\nCall {entry}()\r\n" if vb else f"\n;{entry}();\n"
    rec.ext = ".vbs" if vb else ".js"
    rec.ev("msiexec.CustomAction", [str(job.get("action") or ""), f"{'VBScript' if vb else 'JScript'}, {len(code)} "
           f"characters" + (f", calls {entry}()" if entry else "")], "loading", "",
           "a custom action script, run with msiexec's Session standing in (Session.Property from the package)")
    tok = msisession.PROPS.set({str(k): str(v) for k, v in (job.get("props") or {}).items()})
    try:
        s = vbs_eval.resolve(code) if vb else js_eval.resolve(code)
    finally:
        msisession.PROPS.reset(tok)
    return list(getattr(s, "errors", None) or [])


def run_lang(kind: str, data: bytes, rec: Recorder):  # noqa: ANN201
    import importlib
    mod, prof, _label, ext = LANGS[kind]
    m = importlib.import_module(f"docutracex.resolve.{mod}")
    rec.ext = ext
    code = _bat_source(data)
    return m.resolve_lang(code, prof) if prof else m.resolve(code)


_REG_KEY = re.compile(r"^\[(-?)([^\]]+)\]\s*$")
_REG_VAL = re.compile(r'^(@|"(?:[^"\\]|\\.)*")\s*=\s*(.*)$')
_HIVES = {"HKEY_CURRENT_USER": "HKCU", "HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CLASSES_ROOT": "HKCR", "HKEY_USERS": "HKU"}


def _reg_data(v: str) -> str:
    v = v.strip()
    if v.startswith('"'):
        return v[1:-1].replace('\\"', '"').replace("\\\\", "\\") if v.endswith('"') else v[1:]
    m = re.match(r"(?i)dword:([0-9a-f]{1,8})$", v)
    if m:
        return str(int(m.group(1), 16))
    m = re.match(r"(?i)hex(?:\((\w+)\))?:(.*)$", v)
    if m:
        raw = bytes(int(b, 16) for b in re.findall(r"[0-9a-fA-F]{2}", m.group(2)))
        if (m.group(1) or "").lower() in ("2", "7"):              # REG_EXPAND_SZ / REG_MULTI_SZ: UTF-16
            return raw.decode("utf-16-le", "replace").replace("\x00", " ").strip()
        return raw.hex()
    return v


def run_reg(data: bytes, rec: Recorder) -> None:
    """A registry import file (regedit / reg import): every key and value it would write or delete."""
    text = _bat_source(data).replace("\\\r\n", "").replace("\\\n", "")     # continued hex lines
    key, n = "", 0
    for line in text.splitlines():
        line = line.strip()
        m = _REG_KEY.match(line)
        if m:
            hive, _, rest = m.group(2).partition("\\")
            key = _HIVES.get(hive.upper(), hive) + ("\\" + rest if rest else "")
            if m.group(1):
                rec.ev("reg.DeleteKey", [key], "registry", "", path=key)
                key = ""
            continue
        m = _REG_VAL.match(line)
        if key and m:
            name = "(Default)" if m.group(1) == "@" else _reg_data(m.group(1))
            val = m.group(2).strip()
            n += 1
            if val == "-":
                rec.ev("reg.DeleteValue", [f"{key}\\{name}"], "registry", "", path=f"{key}\\{name}")
            else:
                d = _reg_data(val)
                rec.ev("reg.SetValue", [f"{key}\\{name} = {d}"], "registry", "reg_write_value",
                       path=f"{key}\\{name}", data=d)
    if not n:
        rec.ev("reg.parse", ["no value in the file"], "other", note="not a registry import file, or an empty one")


def _ini(text: str) -> dict[str, list[tuple[str, str]]]:
    out: dict[str, list[tuple[str, str]]] = {}
    sec = ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and "]" in line:
            sec = line[1:line.index("]")].strip().lower()
            out.setdefault(sec, [])
            continue
        k, _, v = line.partition("=")
        out.setdefault(sec, []).append((k.strip(), v.strip()) if _ else ("", line))
    return out


def _launch(cmd: str, via: str, kind: str) -> None:
    from docutracex.resolve import commands
    from docutracex.resolve.sinks import Sinks
    commands.launch(Sinks(kind), cmd, (via,), None, via)


def run_url(data: bytes, rec: Recorder) -> None:
    """An Internet shortcut: the URL Explorer opens (a web page, a file on a share / WebDAV, a search-ms: query…)."""
    ini = _ini(_bat_source(data))
    vals = {k.lower(): v for k, v in ini.get("internetshortcut", [])}
    url = vals.get("url", "")
    if re.match(r"(?i)https?://", url):
        rec.ev("url.open", [url], "network", "http_request", "opened in the browser: nothing was fetched", url=url)
    elif url:
        rec.ev("url.open", [url], "process", "process_create",
               "opens or runs what it points to (a file on a share / WebDAV, a protocol handler)", command_line=url)
    for k in ("iconfile", "workingdirectory"):
        if vals.get(k, "").startswith("\\\\") or re.match(r"(?i)(?:https?|file)://", vals.get(k, "")):
            rec.ev(f"url.{k}", [vals[k]], "network", "connect",
                   "a remote path Explorer reads when it shows the file (credential / NTLM leak)", url=vals[k])
    if not url:
        rec.ev("url.parse", ["no URL= in [InternetShortcut]"], "other")


def run_wsh(data: bytes, rec: Recorder) -> None:
    """A WSH settings file: it only names the script Windows Script Host runs."""
    vals = {k.lower(): v for k, v in _ini(_bat_source(data)).get("scriptfile", [])}
    path = vals.get("path", "")
    rec.ev("wsh.run", [path or "<no Path=>"], "process", "process_create" if path else "",
           "runs that script with Windows Script Host (not in the sample: analyse it with the case)",
           command_line=f"wscript.exe {path}" if path else "")


def run_inf(data: bytes, rec: Recorder) -> None:
    """A setup INF (cmstp / InfDefaultInstall / rundll32 setupapi): its commands, the scriptlets it registers and its
    registry entries."""
    ini = _ini(_bat_source(data))
    refs: dict[str, list[str]] = {}
    for sec in ini.values():
        for k, v in sec:
            kl = k.lower()
            if kl in ("runpresetupcommands", "runpostsetupcommands", "registerocxs", "unregisterocxs", "addreg"):
                refs.setdefault(kl, []).extend(x.strip().lower() for x in v.split(",") if x.strip())
    n = 0
    for kl, secs in refs.items():
        for name in secs:
            for k, v in ini.get(name.split(":")[0], []):
                line = (f"{k}={v}" if k else v).strip()
                if not line:
                    continue
                n += 1
                if kl in ("runpresetupcommands", "runpostsetupcommands"):
                    _launch(line.split(";")[0].strip().strip('"'), kl, "inf")   # recorded as it launches
                elif kl in ("registerocxs", "unregisterocxs"):
                    tgt = line.strip('"')
                    rec.ev(f"inf.{kl}", [tgt], "process", "process_create",
                           "registers / unregisters it with regsvr32 (a scriptlet URL runs its code)",
                           command_line=f"regsvr32 /s {tgt}")
                    u = re.search(r"(?i)https?://[^\s,\"']+", tgt)
                    if u:
                        rec.ev("inf.scriptlet", [u.group(0)], "network", "http_request",
                               "the scriptlet regsvr32 / scrobj would fetch and run (Squiblydoo)", url=u.group(0))
                else:
                    parts = [x.strip().strip('"') for x in line.split(",")]
                    if len(parts) >= 2:
                        path = f"{parts[0]}\\{parts[1]}" + (f"\\{parts[2]}" if len(parts) > 2 and parts[2] else "")
                        d = parts[4] if len(parts) > 4 else ""
                        rec.ev("inf.AddReg", [f"{path} = {d}"], "registry", "reg_write_value", path=path, data=d)
    if not n:
        rec.ev("inf.parse", ["no commands, OCX or AddReg section referenced"], "other")


_MSC_SCRIPT = re.compile(r"(?is)\b(javascript|vbscript)\s*:\s*(.+?)(?=[\"'<]|$)")


def run_msc(data: bytes, rec: Recorder) -> list:
    """A Management Console file (.msc): the script it hides in its strings (GrimResource: res://apds.dll redirect
    with a javascript: target, taskpad links) and any <script> block, on the evaluators."""
    import html
    import urllib.parse
    from docutracex.resolve import js_eval, vbs_eval
    text = html.unescape(html.unescape(_bat_source(data)))
    errors, n = [], 0
    for lang, code in _MSC_SCRIPT.findall(text):
        code = urllib.parse.unquote(code).strip()
        if not code:
            continue
        n += 1
        vb = lang.lower() == "vbscript"
        rec.ext = ".vbs" if vb else ".js"
        rec.ev("msc.script", [f"{lang}: {code[:200]}"], "loading", "",
               "script in the console's strings, run when the snap-in loads (GrimResource / taskpad)")
        s = vbs_eval.resolve(code) if vb else js_eval.resolve(code)
        errors += list(getattr(s, "errors", None) or [])
    if "<script" in text.lower():
        errors += run_markup(text.encode("utf-8"), rec, "msc")
    elif not n:
        rec.ev("msc.parse", ["no script in the console"], "other", note="nothing for the evaluators to run")
    return errors


_HHCTRL = re.compile(r"(?is)<object\b[^>]*clsid:adb880a6-d8ff-11cf-9377-00aa003b7a11[^>]*>(.*?)</object\s*>")
_PARAM = re.compile(r"""(?is)<param\b[^>]*\bname\s*=\s*["']?(\w+)["']?[^>]*\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")


def run_chm(data: bytes, rec: Recorder) -> list:
    """A compiled HTML help file's pages: the HTML Help ActiveX control used as a launcher (ShortCut command with
    Item1 = ",program,arguments", clicked by the page's script) and every <script> block, on the evaluators."""
    import html
    pages = json.loads(data.decode("utf-8")).get("pages") or []
    errors = []
    for name, text in pages:
        rec.ev("chm.page", [name], "loading")
        for body in _HHCTRL.findall(text):
            params = {m.group(1).lower(): html.unescape(m.group(2) or m.group(3) or m.group(4) or "")
                      for m in _PARAM.finditer(body)}
            if params.get("command", "").lower().startswith("shortcut") and params.get("item1"):
                parts = params["item1"].split(",", 2)
                cmd = " ".join(p.strip() for p in parts[1:] if p.strip())
                rec.ev("chm.HHCtrl", [params["item1"]], "process", "", "the HTML Help control as a launcher "
                       "(ShortCut, run when the page clicks it)")
                if cmd:
                    _launch(cmd, "HHCtrl ShortCut", "chm")
        if "<script" in text.lower():
            errors += run_markup(text.encode("utf-8"), rec, "chm")
    if not pages:
        rec.ev("chm.parse", ["no HTML page"], "other")
    return errors


_XLM_PROCESS = re.compile(r"(?i)shellexecute|winexec|createprocess")
_XLM_DOWNLOAD = re.compile(r"(?i)urldownload|internetopenurl|winhttp")


def run_xlm(data: bytes, rec: Recorder) -> None:
    """Excel 4.0 macro sheets on the own XLM evaluator (Auto_Open…, FORMULA / EVALUATE rewrites, CALL / REGISTER,
    EXEC, FOPEN / FWRITE): what it would run, call, download and write."""
    from docutracex.parsers import xlm_eval
    res = xlm_eval.analyze(data) or {}
    for e in res.get("entry_points") or []:
        rec.ev("xlm.entry", [str(e)], "loading")
    seen_urls: set[str] = set()
    for c in res.get("calls") or []:
        fn, args = str(c.get("function") or ""), [str(a) for a in c.get("args") or []]
        api = f"xlm.{c.get('dll') or '?'}.{fn}"
        if _XLM_DOWNLOAD.search(fn):
            url = next((a for a in args if re.match(r"(?i)https?://", a)), "")
            dest = next((a for a in args[args.index(url) + 1:] if a not in ("0", "")), "") if url else ""
            seen_urls.add(url)
            rec.ev(api, args, "network", "http_request", "the network is not there: nothing was fetched", url=url,
                   **({"path": dest} if dest else {}))
        elif _XLM_PROCESS.search(fn):
            cmd = " ".join(a for a in args if a not in ("0", "", "open"))
            rec.ev(api, args, "process", "process_create", "would run (recorded, not run)", command_line=cmd)
        else:
            rec.ev(api, args, "loading", "", f"Windows API called from the sheet ({c.get('via') or 'CALL'})")
    for cmd in res.get("exec") or []:
        _launch(str(cmd), "EXEC", "xlm")
    for f in res.get("files") or []:
        data_ = str(f.get("data") or "").encode("utf-8", "replace")
        arc = rec.keep("written", f.get("path") or "file.txt", data_, f"file the macro writes: {f.get('path')}")
        rec.ev("xlm.FWRITE", [f.get("path"), f"{f.get('size')} bytes"], "file", "file_write", arc, path=f.get("path"))
    for p in res.get("deleted") or []:
        rec.ev("xlm.FILE.DELETE", [str(p)], "file", "file_delete", path=str(p))
    for u in res.get("urls") or []:
        if u not in seen_urls:
            rec.ev("xlm.url", [u], "network", "http_request", "a URL the macro builds", url=u)
    for a in res.get("alerts") or []:
        rec.ev("xlm.ALERT", [str(a)], "other")
    for p in (res.get("probes") or [])[:40]:
        rec.ev("xlm.probe", [str(p)], "anti-analysis", note="an environment check (answered like a normal desktop)")
    if res.get("stopped"):
        rec.ev("xlm.stopped", [str(res["stopped"])], "other")


def main(argv: list[str]) -> int:
    zpath, kind, src, out = argv[1:5]
    import zipfile
    lib = os.path.join(os.path.dirname(os.path.abspath(zpath)), "evaluators")
    with zipfile.ZipFile(zpath) as z:              # unpacked (not zipimport): the readers load data files by path
        z.extractall(lib)
    sys.path.insert(0, lib)
    os.makedirs(out, exist_ok=True)
    rec = Recorder(out)
    from docutracex.resolve import sinks
    hook(sinks, rec, LABELS[kind])
    with open(src, "rb") as f:
        data = f.read()
    try:
        if kind == "vbs":
            from docutracex.resolve import vbs_eval
            s = vbs_eval.resolve(_vbs_source(data))
        elif kind == "bat":
            from docutracex.resolve import bat_eval
            s = bat_eval.resolve(_bat_source(data))
        elif kind == "vba":                         # {"code": the modules joined, "ctx": what the document holds}
            from docutracex.resolve import vba_eval
            proj = json.loads(data.decode("utf-8"))
            ctx = proj.get("ctx") or {}
            if isinstance(ctx.get("cells"), list):
                ctx["cells"] = {(str(c[0]), str(c[1])): c[2] for c in ctx["cells"] if isinstance(c, list) and len(c) == 3}
            rec.ext = ".vbs"
            s = vba_eval.resolve(proj.get("code") or "", ctx, "VBA project") if (proj.get("code") or "").strip() else None
            if proj.get("xlm_b64"):
                import base64
                run_xlm(base64.b64decode(proj["xlm_b64"]), rec)
        elif kind == "msica":
            s = None
            for e in run_msica(data, rec)[:20]:
                rec.ev("evaluator.error", [e], "other", note="the evaluator stopped here; what came before is recorded")
        elif kind in ("hta", "wsf"):
            s = None
            for e in run_markup(data, rec, kind)[:20]:
                rec.ev("evaluator.error", [e], "other", note="the evaluator stopped here; what came before is recorded")
        elif kind in LANGS:
            s = run_lang(kind, data, rec)
        elif kind == "chm":
            s = None
            for e in run_chm(data, rec)[:20]:
                rec.ev("evaluator.error", [e], "other", note="the evaluator stopped here; what came before is recorded")
        elif kind == "msc":
            s = None
            for e in run_msc(data, rec)[:20]:
                rec.ev("evaluator.error", [e], "other", note="the evaluator stopped here; what came before is recorded")
        elif kind in ("reg", "url", "wsh", "inf"):
            s = None
            {"reg": run_reg, "url": run_url, "wsh": run_wsh, "inf": run_inf}[kind](data, rec)
        else:
            s = None
            run_lnk(data, rec)
        for e in (getattr(s, "errors", None) or [])[:20]:
            rec.ev("evaluator.error", [e], "other", note="the evaluator stopped here; what came before is recorded")
    finally:
        rec.save()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
