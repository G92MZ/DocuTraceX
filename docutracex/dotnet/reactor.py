""".NET Reactor: the strings and the resources it hides, read without running the program.

Reactor keeps every string in one encrypted resource, behind a ``string f(int)`` that decrypts it the first time, and
the program's own resources in another one, behind the ``ResourceResolve`` handler that loads them. In its later
versions both routines, and the proxies of every call, are byte code for a virtual machine it adds to the assembly: there
is no key to look for in the CIL. The machine itself is CIL, so ``cilemu`` interprets it, as it does with ConfuserEx's
constants: only those two routines, on a model of the runtime, with nothing of the machine it runs on in reach.

What was behind them is what matters: a loader's key and the resource it opens, or a stealer's configuration.
"""

from __future__ import annotations

import hashlib
import re
import struct
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from . import cilemu

SECONDS = 150.0              # the whole of it, for one assembly
STEPS = 400_000_000
MAX_TOTAL = 480.0            # for all the assemblies of a case
_NAME = re.compile(r"^[A-Za-z0-9]{12,24}\.[A-Za-z0-9]{12,24}$")          # what Reactor names its resources
_spent = 0.0
_case = ""
_done: dict[str, dict[str, Any] | None] = {}          # by SHA-256: the .NET step looks at an object more than once


def new_case(root: str) -> None:
    """The time budget is per case (its .NET step runs again when new objects come out)."""
    global _case, _spent
    if root != _case:
        _case, _spent = root, 0.0


@contextmanager
def budget(seconds: float) -> Iterator[float]:
    """The seconds this file may use: its own, or what is left for the case."""
    global _spent
    t0 = time.monotonic()
    try:
        yield min(seconds, MAX_TOTAL - _spent)
    finally:
        _spent += time.monotonic() - t0


def _reads(emu: cilemu.Emu, rid: int) -> tuple[str, set[str]]:
    """(the resource a method names, what it calls)."""
    body = emu.body(rid)
    name, calls = "", set()
    for ins in (body[0] if body else None) or []:
        op = ins.opcode.name
        if op == "ldstr":
            s = emu.ustring(ins.operand)
            if _NAME.match(s):
                name = s
        elif op in ("call", "callvirt", "newobj"):
            kind, t = emu.method_target(ins.operand)
            calls.add(t[0] if kind == "ref" else f"#{t}")
    return name, calls


def find(emu: cilemu.Emu) -> dict[str, Any] | None:
    """{"decoder": method, "resource": name, "resolver": method or 0} when the assembly has Reactor's string decoder."""
    names = {n for n in emu.resources() if _NAME.match(n)}
    if not names:
        return None
    decoder, resolver, resource = 0, 0, ""
    for rid, m in enumerate(emu.t.MethodDef or [], 1):
        if not m.Flags.mdStatic or not m.Rva:
            continue
        try:
            ret, ps = emu.method_types(bytes(m.Signature.value or b""))
            if not decoder and ret == "System.String" and ps == ["System.Int32"]:
                name, calls = _reads(emu, rid)
                if name in names and any(c.endswith("::GetManifestResourceStream") for c in calls):
                    decoder, resource = rid, name
            elif not resolver and ret == "System.Reflection.Assembly" and len(ps) == 2:
                if any(c.endswith("ResolveEventArgs::get_Name") for c in _reads(emu, rid)[1]):
                    resolver = rid
        except Exception:  # noqa: BLE001  (a body that cannot be read is not one of them)
            continue
    return {"decoder": decoder, "resource": resource, "resolver": resolver} if decoder else None


def _trial(emu: cilemu.Emu) -> set[int]:
    """The check of a program protected with a trial copy of Reactor: fourteen days after it was built, it stops."""
    got = set()
    for rid, m in enumerate(emu.t.MethodDef or [], 1):
        body = emu.body(rid) if m.Rva and m.Flags.mdStatic else None
        if body and body[0] and len(body[0]) < 200 and any(
                i.opcode.name == "ldstr" and "unregistered version of Eziriz" in str(emu.ustring(i.operand)) for i in body[0]):
            got.add(rid)
    return got


def _starters(emu: cilemu.Emu) -> set[int]:
    """The routine that puts the bodies of the methods back in memory when the program starts (NecroBit)."""
    got = set()
    for rid, m in enumerate(emu.t.MethodDef or [], 1):
        if m.Rva and m.Flags.mdStatic:
            try:
                calls = _reads(emu, rid)[1]
            except Exception:  # noqa: BLE001
                continue
            if any(c.endswith("Marshal::GetHINSTANCE") for c in calls) and any(c.endswith("::GetManifestResourceStream") for c in calls):
                got.add(rid)
        # with its calls behind proxies it says nothing of the sort: the one huge routine that the initializer it adds calls
        if m.Rva and str(m.Name) == ".cctor" and emu.owners.get(rid, "").startswith("<Module>{"):
            for i in (emu.body(rid) or [None])[0] or []:
                if i.opcode.name == "call" and getattr(i.operand, "table", None) == 0x06:
                    b = emu.body(i.operand.rid)
                    if b and b[0] and len(b[0]) > 2000 and not b[2] and b[3]:
                        got.add(i.operand.rid)
    return got


def _hooked(data: bytes, pe: Any, streams: list[bytes], seconds: float) -> tuple[bytes | None, int]:
    """The bodies the start-up routine never writes back, but hands to the compiler (``necrobit``)."""
    from . import necrobit
    got = necrobit.rebuild(data, pe, streams)
    if got[0] or seconds < 5:
        return got
    emu = cilemu.Emu(pe)
    for rid in sorted(_starters(emu)):
        emu.streams = []
        _call(emu, rid, [], seconds)               # (it stops when it asks for the memory of the process: the table is open by then)
        got = necrobit.rebuild(data, pe, emu.streams)
        if got[0]:
            break
    return got


def _behind(out: dict[str, Any], data: bytes) -> None:
    """What the methods, now that they can be read, say of what the program keeps: the keys in them, and its sealed resources."""
    import dnfile

    from . import cil, crypter
    from .resources import is_resources, parse
    try:
        pe = dnfile.dnPE(data=out["bodies"])
        methods = cil.disassemble(pe).get("_methods") or []
        out["arrays"] = [a for m in methods for a in m.get("_arrays") or [] if len(a) in (16, 24, 32)]
        pe.close()
    except Exception:  # noqa: BLE001
        return
    _done[hashlib.sha256(out["bodies"]).hexdigest()] = {**out, "bodies": None}        # the same program: not a second time
    rounds = crypter.rounds_of(methods)
    if not rounds or out["payloads"]:
        return
    for asm in [*out["assemblies"], data]:
        try:
            pe = dnfile.dnPE(data=asm)
            names = cilemu.Emu(pe).resources().items()
        except Exception:  # noqa: BLE001
            continue
        for _name, raw in names:
            for e in (parse(raw).get("entries") or []) if is_resources(raw) else []:
                blob = e.get("_data") or b""
                got = crypter.unseal(blob, out["strings"], rounds) if len(blob) >= 1024 else None
                if got:
                    out["payloads"].append((got[0], [f"resource {e.get('name')}", got[1]]))
        pe.close()


def _text(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return s if "\0" not in s else None


def table(raw: bytes, first: str = "") -> list[str]:
    """The strings of the decrypted resource: ``[length][UTF-16]…``, where the decoder replaces the length of each one it
    has handed out (the ``first``) with its number; the last versions number them all at once."""
    out: list[str] = []
    at = 0
    if first:
        out, at = [first], 4 + 2 * len(first)
    while at + 4 <= len(raw):
        n = struct.unpack_from("<i", raw, at)[0]
        s = _text(raw[at + 4:at + 4 + n]) if 0 <= n <= len(raw) - at - 4 and not n % 2 else None
        if s is None:
            break
        out.append(s)
        at += 4 + n
    if at == len(raw) and len(out) > 1:
        return out
    marks = [0]                                            # numbered: 0, text, 1, text, 2…
    while True:
        want = struct.pack("<I", len(marks))
        i = raw.find(want, marks[-1] + 4)
        while i >= 0 and i % 2:
            i = raw.find(want, i + 1)
        if i < 0:
            break
        marks.append(i)
    got = [_text(raw[a + 4:b]) for a, b in zip(marks, [*marks[1:], len(raw)])]
    return [s for s in got if s is not None] if len(got) > 1 and sum(s is None for s in got) <= len(got) // 10 else [first] if first else []


def plain(s: str) -> str:
    """A string kept a second time under a one-character XOR, as base64 of GZip: the text behind it, or ""."""
    if len(s) < 40:
        return ""
    k = ord(s[0]) ^ 0x48
    return "".join(chr(ord(c) ^ k) for c in s) if k and [ord(c) ^ k for c in s[:4]] == [0x48, 0x34, 0x73, 0x49] else ""


def _call(emu: cilemu.Emu, rid: int, args: list[Any], left: float) -> tuple[Any, str]:
    emu.steps, emu.limit, emu.t0, emu.max_seconds = 0, STEPS, time.monotonic(), left
    emu.init_steps, emu.frames = STEPS, [rid]
    try:
        return emu.call_def(rid, args, 0), ""
    except Exception as exc:  # noqa: BLE001  (whatever the sample does, the analysis goes on)
        return None, str(exc)[:200] or type(exc).__name__


def open_assembly(data: bytes, seconds: float = SECONDS) -> dict[str, Any] | None:
    """``{strings, assemblies, payloads, how, error, resource, bodies}`` or None when it is not Reactor's."""
    key = hashlib.sha256(data).hexdigest()
    if key not in _done:
        if len(_done) >= 32:
            _done.clear()
        _done[key] = _open(data, seconds)
    return _done[key]


def _open(data: bytes, seconds: float) -> dict[str, Any] | None:
    with budget(seconds) as left:
        return _evaluate(data, left)


def _evaluate(data: bytes, seconds: float) -> dict[str, Any] | None:
    import dnfile
    try:
        pe = dnfile.dnPE(data=data)
    except Exception:  # noqa: BLE001
        return None
    t0 = time.monotonic()
    try:
        if not getattr(pe, "net", None) or not getattr(pe.net, "mdtables", None):
            return None
        emu = cilemu.Emu(pe)
        where = find(emu)
        if not where:
            return None
        emu.streams, emu.skip = [], _trial(emu)
        out: dict[str, Any] = {"strings": [], "assemblies": [], "payloads": [], "error": "", "bodies": None,
                               "methods": 0, "resource": where["resource"],
                               "decoder": emu.owners.get(where["decoder"], ""),
                               "how": ".NET Reactor: its string decoder, interpreted from its CIL and its virtual machine"}
        if seconds < 5:
            out["error"] = "time for .NET Reactor used up by other files of the case"
            return out
        first, out["error"] = _call(emu, where["decoder"], [0], seconds)
        first = first if isinstance(first, str) else ""
        if not first and (starters := _starters(emu)):
            # its start-up routine writes the bodies of the methods in memory, through a hook of the compiler: nothing the decoders need
            tried, emu = emu, cilemu.Emu(pe)
            emu.streams, emu.skip = tried.streams, tried.skip | starters
            again, err = _call(emu, where["decoder"], [0], seconds - (time.monotonic() - t0))
            first = again if isinstance(again, str) else ""
            out["error"] = "" if first else err
        if first or out["error"]:                 # (the table may be complete even if handing out its first string failed)
            best: list[str] = [first] if first else []
            for v in emu.statics.values():
                if isinstance(v, cilemu.Arr) and v.kind == "u1" and 8 <= len(v.data) <= 1 << 24:
                    got = table(bytes(v.data), first)
                    best = got if len(got) > len(best) else best
            out["strings"] = [s for s in best if s]
            if out["strings"]:
                out["error"] = ""
        out["bodies"], out["methods"] = restore(data, pe, emu.streams)
        left = seconds - (time.monotonic() - t0)
        if where["resolver"] and left > 5:
            args = [None, cilemu.Obj("System.ResolveEventArgs")]
            emu.watch_pe = True                   # (the last versions reach Assembly.Load by its number: what is handed over is kept)
            _r, err = _call(emu, where["resolver"], args, left)
            if err and (starters := _starters(emu)) and not starters <= emu.skip:
                known, emu = emu.skip, cilemu.Emu(pe)              # from the beginning: that routine left things half done
                emu.skip, emu.watch_pe = known | starters, True
                _r, err = _call(emu, where["resolver"], args, seconds - (time.monotonic() - t0))
            emu.watch_pe = False
            out["assemblies"] = list(dict.fromkeys([*(b for b in emu.assemblies if b[:2] == b"MZ"), *(b for b, _how in emu.pe_blobs)]))
            if err and not out["assemblies"]:
                out["error"] = (out["error"] + " · " if out["error"] else "") + f"resources: {err}"
        out["payloads"] = keyed([data, *out["assemblies"]], out["strings"])
        if not out["bodies"] and out["strings"]:
            out["bodies"], out["methods"] = _hooked(data, pe, emu.streams or [], seconds - (time.monotonic() - t0))
        if out["bodies"]:
            _behind(out, data)
        return out
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass


def restore(data: bytes, pe: Any, streams: list[bytes]) -> tuple[bytes | None, int]:
    """(the assembly with its method bodies back, how many) from what its start-up routine opened: Reactor empties the
    methods and keeps the beginning of each one in a resource, as ``[RVA][dwords][bytes]…`` after a short header."""
    for raw in streams:
        for start in range(0, 36, 4):
            at, recs = start, []
            while at + 8 <= len(raw):
                rva, n = struct.unpack_from("<II", raw, at)
                if not rva or not 0 < n <= 1 << 18 or at + 8 + 4 * n > len(raw):
                    break
                recs.append((rva, raw[at + 8:at + 8 + 4 * n]))
                at += 8 + 4 * n
            if at != len(raw) or len(recs) < 4:
                continue
            fixed = bytearray(data)
            try:
                for rva, new in recs:
                    o = pe.get_offset_from_rva(rva)
                    if o is None or o + len(new) > len(fixed):
                        raise ValueError("outside the file")
                    fixed[o:o + len(new)] = new
            except Exception:  # noqa: BLE001  (not that table)
                continue
            return (bytes(fixed), len(recs)) if fixed != data else (None, 0)          # they may be back already
    return None, 0


def keyed(assemblies: list[bytes], strings: list[str]) -> list[tuple[bytes, list[str]]]:
    """The resources of the program, and those Reactor hid, opened with the keys among its strings."""
    import dnfile

    from .resources import is_resources, parse
    from .crypter import chained
    keys = cilemu.key_material(strings)
    blobs: list[tuple[str, bytes]] = []
    for data in assemblies:
        try:
            pe = dnfile.dnPE(data=data)
        except Exception:  # noqa: BLE001
            continue
        for name, raw in cilemu.Emu(pe).resources().items():
            if is_resources(raw):
                blobs += [(str(e.get("name")), e["_data"]) for e in parse(raw).get("entries") or [] if e.get("_data")]
            elif not _NAME.match(name):
                blobs.append((name, raw))
        pe.close()
    out = []
    for name, raw in sorted(blobs, key=lambda x: len(x[1]), reverse=True)[:8]:
        if got := chained(raw, strings):
            out.append((got[0], [f"resource {name}", got[1]]))
        elif len(raw) >= 1024 and keys["arrays"]:
            out += [(blob, [f"resource {name}", *steps]) for blob, steps in cilemu.open_blob(raw, keys)]
    return out
