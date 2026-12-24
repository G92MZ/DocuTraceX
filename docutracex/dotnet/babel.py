"""Babel .NET: the strings, assemblies and code it keeps in encrypted resources, read without running the program.

Each of those resources starts with the size of an encrypted header (48 bytes: the licence, the options and the key) and
goes on with the data. The routines that open them are CIL — sometimes behind .NET Reactor's virtual machine as well —
and run the first time the program needs a string, a hidden assembly or one of the methods that were taken out of it. So
each method is given a few steps in ``cilemu``, with a large budget only for the class initializers, until every such
resource has been asked for; what the program reads strings from is then read whole."""

from __future__ import annotations

import time
from typing import Any

from . import cilemu, reactor

HEADER = 48
STEPS = 60_000                       # for a method: what matters happens in the initializers it sets off
INIT_STEPS = 80_000_000
SECONDS = 150.0
MIN_STRING = 4
MAX_POOL = 1 << 20
_done: dict[str, dict[str, Any] | None] = {}


def resources(emu: cilemu.Emu) -> list[str]:
    return [n for n, raw in emu.resources().items() if len(raw) > HEADER + 16 and raw[:2] == bytes((HEADER, 0))
            and raw[2:6] != b"\0\0\0\0"]


def strings(raw: bytes) -> list[str]:
    """The strings of a decrypted pool, as ``BinaryReader.ReadString`` finds them (size in 7-bit groups, UTF-8). They
    follow one another, so of all the ways to cut the data the one that leaves the fewest bytes out is the right one."""
    n_raw = len(raw)
    best = [0] * (n_raw + 1)
    cut: dict[int, tuple[int, str]] = {}
    for i in range(n_raw - 1, -1, -1):
        best[i] = best[i + 1]
        n, at, shift = 0, i, 0
        while at < n_raw and shift < 28:
            b = raw[at]
            n |= (b & 0x7F) << shift
            at, shift = at + 1, shift + 7
            if not b & 0x80:
                break
        if not MIN_STRING <= n <= n_raw - at:
            continue
        score = 2 * (at + n - i) - 1 + best[at + n]
        if score <= best[i]:
            continue
        try:
            s = raw[at:at + n].decode("utf-8")
        except UnicodeDecodeError:
            continue
        if all(c.isprintable() or c in "\r\n\t" for c in s) and sum(c.isascii() for c in s) * 10 >= len(s) * 9:
            best[i], cut[i] = score, (at + n, s)
    out, i = [], 0
    while i < n_raw:
        if i in cut and best[i] > best[i + 1]:
            i, s = cut[i]
            out.append(s)
        else:
            i += 1
    return out


def open_assembly(data: bytes, seconds: float = SECONDS) -> dict[str, Any] | None:
    """``{strings, assemblies, resources, how, error}`` or None when no resource is Babel's."""
    import hashlib
    key = hashlib.sha256(data).hexdigest()
    if key not in _done:
        if len(_done) >= 32:
            _done.clear()
        _done[key] = _open(data, seconds)
    return _done[key]


def _open(data: bytes, seconds: float) -> dict[str, Any] | None:
    import dnfile
    try:
        pe = dnfile.dnPE(data=data)
    except Exception:  # noqa: BLE001
        return None
    try:
        if not getattr(pe, "net", None) or not getattr(pe.net, "mdtables", None):
            return None
        emu = cilemu.Emu(pe)
        names = resources(emu)
        if not names:
            return None
        with reactor.budget(seconds) as left:
            if left < 5:
                return {"strings": [], "assemblies": [], "resources": names, "how": "", "error": "time used up by other files of the case"}
            return _read(emu, set(names), left)
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass


def _read(emu: cilemu.Emu, names: set[str], seconds: float) -> dict[str, Any]:
    read: set[int] = set()                    # streams it reads strings from
    streams: dict[int, Any] = {}
    asked: set[str] = set()
    base = emu._extern

    def watch(name: str, a: list[Any], new: bool) -> Any:
        r = base(name, a, new)
        for x in (*a[:2], r):
            if isinstance(x, cilemu.Obj) and x.type != "Stream" and isinstance(x.st.get("base"), cilemu.Obj):
                x = x.st["base"]                                 # a class of its own that extends BinaryReader
            if isinstance(x, cilemu.Obj) and x.type == "Stream" and len(streams) < 256:
                streams[id(x)] = x
                if name == "System.IO.BinaryReader::ReadString":
                    read.add(id(x))
        if name.endswith("::GetManifestResourceStream") and r is not None and a and isinstance(a[-1], str):
            asked.add(a[-1])
        return r

    emu._extern = watch                                          # type: ignore[method-assign]
    t0, errors = time.monotonic(), []
    order = sorted(range(1, len(emu.t.MethodDef or []) + 1), key=lambda r: not emu.t.MethodDef[r - 1].Flags.mdStatic)
    module = next((r for r, n in emu.owners.items() if n == "<Module>::.cctor"), None)
    if module:
        emu.ensure_type_init(-1)
        emu._cctor_done.add(module)
        order.insert(0, module)
    for rid in order:
        left = seconds - (time.monotonic() - t0)
        if left < 1 or names <= asked:
            break
        try:
            b = emu.body(rid)
        except Exception:  # noqa: BLE001
            continue
        if not b or b[0] is None:
            continue
        emu.steps, emu.t0, emu.max_seconds, emu.frames = 0, time.monotonic(), left, [rid]
        emu.limit, emu.init_steps = INIT_STEPS if rid == module else STEPS, INIT_STEPS
        args: list[Any] = [0] * b[2]
        if args and not emu.t.MethodDef[rid - 1].Flags.mdStatic:
            args[0] = cilemu.Obj(emu.owners.get(rid, "?").split("::")[0])
        for limit in (emu.limit, INIT_STEPS):
            before, emu.steps, emu.limit = len(asked), 0, limit
            try:
                emu.call_def(rid, list(args), 0)
            except Exception as exc:  # noqa: BLE001  (most methods need what they are not given)
                if not errors and names & asked:
                    errors.append(str(exc)[:160])
                if "step budget" in str(exc) and names & asked and (len(asked) > before or limit == INIT_STEPS):
                    continue                                     # it was opening one of them: until it ends
            break
    stored = {raw for raw in emu.resources().values()}
    out: list[str] = []
    for k, p in streams.items():
        raw = bytes(p.st["data"])
        if not HEADER < len(raw) <= MAX_POOL or raw in stored or raw[:2] == b"MZ":        # (the header is one too)
            continue
        got = strings(raw)
        if k in read or 2 * sum(len(s) for s in got) > len(raw):           # or made of strings, read one by one later
            out += got
    found = list(dict.fromkeys(out))
    return {"strings": found, "assemblies": [b for b in emu.assemblies if b[:2] == b"MZ"], "resources": sorted(names),
            "how": "Babel .NET: its resources, opened by its own routines interpreted from their CIL",
            "error": "" if found or emu.assemblies else (errors[0] if errors else "nothing asked for those resources")}
