"""VBScript, batch files, shortcuts, HTA, WSF and Office macros in Dynamic: run by DocuTraceX's own evaluators inside the sandbox.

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


def hook(sinks_mod: object, rec: Recorder, lang: str) -> None:
    """Every report of the evaluator becomes an event, in the order the script made it."""
    S = sinks_mod.Sinks
    step0, dl0, add0, unres0 = S.step, S.download, S._add, S.unresolved_

    def step(self, line, what, value):  # noqa: ANN001, ANN202
        step0(self, line, what, value)
        w = str(what)
        if w.endswith((" =", "=")) or "= loop" in w:
            return                                  # assignments: the Resolution tab has them
        text = _full(value)
        word = w.split()[0].lower() if w.split() else ""
        if w.endswith("launches") or w.startswith("runs "):
            via = w.rsplit(" launches", 1)[0] if w.endswith("launches") else "run"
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

    def unresolved(self, expr, depends, why, line=None):  # noqa: ANN001, ANN202
        n = len(self.unresolved)
        unres0(self, expr, depends, why, line)
        if len(self.unresolved) > n:
            rec.ev(f"{lang}.unresolved", [expr, depends], "other", "", why, line=line)

    S.step, S.download, S._add, S.unresolved_ = step, download, add, unresolved


def _vbs_source(data: bytes) -> str:
    text = data.decode("utf-8", "replace") if not data.startswith(b"\xff\xfe") else data.decode("utf-16", "replace")
    if "#@~^" in text[:4096]:                       # encoded VBScript (.vbe): decoded by the own decoder
        import script_encoder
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
    import lnk_read
    from resolve import commands
    from resolve.sinks import Sinks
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
    from resolve import js_eval, vbs_eval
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
            import script_encoder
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


def main(argv: list[str]) -> int:
    zpath, kind, src, out = argv[1:5]
    sys.path.insert(0, zpath)
    os.makedirs(out, exist_ok=True)
    rec = Recorder(out)
    from resolve import sinks
    hook(sinks, rec, {"vbs": "vbscript", "bat": "batch", "lnk": "shortcut", "hta": "hta", "wsf": "wsf", "vba": "vba"}[kind])
    with open(src, "rb") as f:
        data = f.read()
    try:
        if kind == "vbs":
            from resolve import vbs_eval
            s = vbs_eval.resolve(_vbs_source(data))
        elif kind == "bat":
            from resolve import bat_eval
            s = bat_eval.resolve(_bat_source(data))
        elif kind == "vba":                         # {"code": the modules joined, "ctx": what the document holds}
            from resolve import vba_eval
            proj = json.loads(data.decode("utf-8"))
            ctx = proj.get("ctx") or {}
            if isinstance(ctx.get("cells"), list):
                ctx["cells"] = {(str(c[0]), str(c[1])): c[2] for c in ctx["cells"] if isinstance(c, list) and len(c) == 3}
            rec.ext = ".vbs"
            s = vba_eval.resolve(proj.get("code") or "", ctx, "VBA project")
        elif kind in ("hta", "wsf"):
            s = None
            for e in run_markup(data, rec, kind)[:20]:
                rec.ev("evaluator.error", [e], "other", note="the evaluator stopped here; what came before is recorded")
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
