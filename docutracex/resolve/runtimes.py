"""Node, Bun and Deno: the code they are given in the command line or in ``NODE_OPTIONS``, and the objects ``Bun`` and ``Deno``.

``NODE_OPTIONS=--import data:…`` makes every program of Node on the computer load that code first, with no file: it is what a package
or a script leaves behind to run again without being named anywhere. Nothing runs here: the code is taken out as a stage."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Callable

from . import transforms as T
from .sinks import Sinks
from .value import Value

_DATA = re.compile(r"(?i)data:(?:text|application)/(?:x-)?(?:java|ecma|type)script(?:;[\w=-]{1,40}){0,4}?(;base64)?,([^\s\"'\\]{8,2000000})")
_LOADS = re.compile(r"(?i)--(?:import|require|loader|experimental-loader)\b|(?<!\S)-r\s")
_RUNTIME = re.compile(r"(?i)^[\"']?(?:[^\"'\s]*[\\/])?(node|nodejs|bun|bunx|deno|electron)(?:\.exe)?[\"']?(?=\s|$)")
_INLINE = re.compile(r"(?is)\s(?:-e|--eval|-p|--print|-pe|eval)[\s=]+(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)")


def data_url(text: str) -> str:
    """The code of the first ``data:text/javascript`` address in a text."""
    m = _DATA.search(text)
    if not m:
        return ""
    body = urllib.parse.unquote(m[2])
    if not m[1]:
        return body
    try:
        return T.as_text(T.b64decode(body))
    except T.TransformError:
        return ""


def _stage(sinks: Sinks, code: str, recipe: tuple[str, ...], sink: str, line: int | None) -> bool:
    n = len(sinks.stages)
    sinks.exec_(Value("str", code, recipe), sink, line)
    if len(sinks.stages) > n:
        sinks.stages[-1].ext = ".js"
    return True


def node_options(sinks: Sinks, value: Any, recipe: tuple[str, ...] = (), line: int | None = None) -> bool:
    """What a script writes in ``NODE_OPTIONS``: code as an address, or the file that Node will load each time."""
    text = value if isinstance(value, str) else ""
    if not _LOADS.search(text):
        return False
    sinks.step(line, "NODE_OPTIONS: every program of Node will load", Value("str", text[:300], recipe))
    code = data_url(text)
    return bool(code) and _stage(sinks, code, (*recipe, "data: address"), "NODE_OPTIONS (loaded by every program of Node)", line)


def argv(sinks: Sinks, args: list[str], recipe: tuple[str, ...] = (), line: int | None = None) -> bool:
    """``["node", "-e", code]``: each argument as it is."""
    m = _RUNTIME.match(args[0]) if args else None
    if not m:
        return False
    for i, a in enumerate(args[1:], 1):
        if a in ("-e", "--eval", "-p", "--print", "-pe", "eval") and i + 1 < len(args) and args[i + 1].strip():
            return _stage(sinks, args[i + 1], (*recipe, f"{m[1]} {a}"), f"{m[1]} {a}", line)
    code = data_url(" ".join(args[1:]))
    return bool(code) and _stage(sinks, code, (*recipe, "data: address"), f"{m[1]} --import", line)


def command(sinks: Sinks, cmd: str, recipe: tuple[str, ...] = (), line: int | None = None) -> bool:
    """``node -e "…"``, ``bun -e …``, ``deno eval …``, ``node --import data:…`` in a command line."""
    m = _RUNTIME.match(cmd.strip())
    if not m:
        return False
    rest = cmd.strip()[m.end():]
    got = _INLINE.search(rest)
    if got:
        code = got[1]
        if len(code) > 1 and code[0] == code[-1] and code[0] in "\"'":
            code = code[1:-1].replace('\\"', '"') if code[0] == '"' else code[1:-1]
        if len(code) >= 12:
            return _stage(sinks, code, (*recipe, f"{m[1]} (code in the command line)"), f"{m[1]} -e", line)
    code = data_url(rest)
    return bool(code) and _stage(sinks, code, (*recipe, "data: address"), f"{m[1]} --import", line)


# --- the objects ----------------------------------------------------------------------------------------------------------------------

KINDS = {"Bun", "Deno", "RuntimeFile", "RuntimeProcess", "DenoCommand"}


def host_get(js: Any, h: Any, k: str, mth: Callable[..., Any]) -> Any:  # noqa: C901, PLR0911, PLR0912
    from . import js_eval as J
    from . import js_modern as M
    kind = h.kind
    who = kind if kind in ("Bun", "Deno") else ""

    def given(v: Any) -> list[Any]:
        return list(v) if isinstance(v, list) else []

    def run(cmd: list[Any], opts: Any, sink: str, n: Any) -> Any:
        if isinstance(opts, dict):
            env = opts.get("env")
            if isinstance(env, dict):
                node_options(js.sinks, env.get("NODE_OPTIONS"), J.rec(env.get("NODE_OPTIONS")), js.line(n))
        bad = next((x for x in cmd if isinstance(x, J.Unk)), None)
        if bad is not None:
            js.launch(bad, sink, n)
        elif cmd:
            words = [J.to_str(x) for x in cmd]
            recipe = next((J.rec(x) for x in cmd if J.rec(x)), ())
            if not argv(js.sinks, words, recipe, js.line(n)):
                js.launch(J.tag(" ".join(words), recipe), sink, n)
        return J.Host("RuntimeProcess")

    if kind == "Bun":
        if k in ("spawn", "spawnSync"):
            return mth(lambda a, n: run(given(a[0].get("cmd")), a[0], f"Bun.{k}", n) if a and isinstance(a[0], dict) else
                       run(given(a[0]) if a else [], a[1] if len(a) > 1 else None, f"Bun.{k}", n))
        if k == "$":
            def shell(a: list, n: Any) -> Any:                       # Bun.$`curl ${url} | sh`
                parts = a[0] if a and isinstance(a[0], list) else []
                bad = next((x for x in a[1:] if isinstance(x, J.Unk)), None)
                if bad is not None:
                    js.launch(bad, "Bun.$", n)
                else:
                    text = "".join(J.to_str(s) + (" ".join(J.to_str(y) for y in a[i + 1]) if i + 1 < len(a) and isinstance(a[i + 1], list) else
                                                  J.to_str(a[i + 1]) if i + 1 < len(a) else "") for i, s in enumerate(parts))
                    js.launch(J.tag(text, next((J.rec(x) for x in a[1:] if J.rec(x)), ())), "Bun.$", n)
                return J.Host("RuntimeProcess")
            return mth(shell)
        if k == "write":
            def write(a: list, n: Any) -> Any:
                to = a[0] if a else ""
                data = a[1] if len(a) > 1 else ""
                if isinstance(data, J.Host) and data.kind == "Blob":
                    data = data.st.get("data", "")
                js.write(data, J.to_str(to.st.get("path", "")) if isinstance(to, J.Host) else J.to_str(to), "Bun.write", n)
                return M.promise(0)
            return mth(write)
        if k == "file":
            return mth(lambda a, n: J.Host("RuntimeFile", path=J.to_str(a[0]) if a else ""))
        if k in ("gunzipSync", "inflateSync", "zstdDecompressSync"):
            name, fn = {"gunzipSync": ("gzip", T.gunzip), "inflateSync": ("inflate", T.inflate), "zstdDecompressSync": ("decompress", T.decompress_any)}[k]
            return mth(lambda a, n: js.bytes_op(a[0] if a else b"", name, fn))
        if k in ("sleep", "sleepSync"):
            return mth(lambda a, n: M.promise(J.UNDEF))
        if k == "env":
            return js.process_env()
    if kind == "Deno":
        if k == "Command":
            def make(a: list, n: Any) -> Any:
                return J.Host("DenoCommand", program=a[0] if a else "", opts=a[1] if len(a) > 1 and isinstance(a[1], dict) else {})
            return J.Native("Deno.Command", lambda t, a, n: make(a, n), make)
        if k == "run":
            return mth(lambda a, n: run(given(a[0].get("cmd")) if a and isinstance(a[0], dict) else [], a[0] if a else None, "Deno.run", n))
        if k in ("writeTextFile", "writeFile", "writeTextFileSync", "writeFileSync"):
            return mth(lambda a, n: js.write(a[1] if len(a) > 1 else "", J.to_str(a[0]) if a else "", f"Deno.{k}", n) or (J.UNDEF if k.endswith("Sync") else M.promise(J.UNDEF)))
        if k in ("readTextFile", "readFile", "readTextFileSync", "readFileSync"):
            return mth(lambda a, n: J.Unk(f"the content of {J.to_str(a[0]) if a else 'a file'} (a file on the victim's machine)"))
        if k == "env":
            return J.JSObj(get=mth(lambda a, n: js.env(J.to_str(a[0]) if a else "")), set=mth(lambda a, n: J.UNDEF))
        if k == "build":
            return J.JSObj(os="windows", arch="x86_64")
    if kind == "DenoCommand" and k in ("output", "outputSync", "spawn"):
        opts = h.st["opts"]
        return mth(lambda a, n: run([h.st["program"], *given(opts.get("args"))], opts, "Deno.Command", n))
    if kind == "RuntimeFile":
        return mth(lambda a, n: M.promise(J.Unk(f"the content of {h.st['path']} (a file on the victim's machine)")))
    if kind == "RuntimeProcess":
        if k in ("text", "json", "lines"):
            return mth(lambda a, n: J.Unk("the output of a command"))
        if k in ("stdout", "stderr", "output"):
            return J.Unk("the output of a command", quiet=True)
        return mth(lambda a, n: h)                                       # .quiet(), .nothrow(), .unref()
    return J.Unk(f"{who or kind}.{k}", quiet=True)
