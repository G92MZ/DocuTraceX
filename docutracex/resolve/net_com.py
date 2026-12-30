"""The .NET classes that JScript and VBScript create by COM (``new ActiveXObject("System.IO.MemoryStream")``).

Windows registers part of mscorlib for COM, and droppers use it to decrypt their next stage without any code of their own:
``System.IO.MemoryStream`` cuts the key out of the data, ``System.Text.*Encoding`` turns bytes into text,
``System.Security.Cryptography.RijndaelManaged`` (and AES, DES, 3DES, the hashes, ``FromBase64Transform``) decrypts, and
``BinaryFormatter.Deserialize_2`` loads a program in memory (DotNetToJScript). Here each one is computed, never created.

Overloaded methods carry a number when they are called by COM (``GetBytes_4``, ``ComputeHash_2``): it is ignored.
"""
from __future__ import annotations

import re
from typing import Any, Callable

from . import transforms as T
from .value import Value

_ENC = {"utf8": "utf-8", "ascii": "latin-1", "unicode": "utf-16-le", "utf32": "utf-32-le", "utf7": "utf-7"}
_CIPHER = (("rijndael", "aes", 16), ("aes", "aes", 16), ("tripledes", "3des", 8), ("des", "des", 8))
_MODE = {1: "cbc", 2: "ecb", 4: "cfb8", 5: "cts", "cbc": "cbc", "ecb": "ecb", "cfb": "cfb8"}
_PAD = {1: "none", 2: "pkcs7", 3: "zeros", "none": "none", "pkcs7": "pkcs7", "zeros": "zeros"}
_HASH = re.compile(r"(md5|sha1|sha256|sha384|sha512)(?:cryptoserviceprovider|managed|cng)?")
MAX_STREAM = 64 * 1024 * 1024


def create(progid: str, host: Callable[..., Any]) -> Any:
    """The object behind a .NET ProgID, or None."""
    p = progid.lower().strip()
    if p == "system.io.memorystream":
        return host("NetStream", data=bytearray(), pos=0, progid=progid)
    if (m := re.fullmatch(r"system\.text\.(utf8|ascii|unicode|utf32|utf7)encoding", p)):
        return host("NetEncoding", enc=_ENC[m.group(1)], progid=progid)
    if p == "system.runtime.serialization.formatters.binary.binaryformatter":
        return host("NetFormatter", progid=progid)
    if p == "system.collections.arraylist":
        return host("NetList", items=[], progid=progid)
    if p.startswith("system.security.cryptography."):
        name = p.rsplit(".", 1)[1]
        if name == "frombase64transform":
            return host("NetTransform", alg="base64", progid=progid)
        if (m := _HASH.fullmatch(name)):
            return host("NetHash", alg=m.group(1), progid=progid)
        for start, alg, block in _CIPHER:
            if name.startswith(start):
                return host("NetCipher", alg=alg, block=block, mode=1, padding=2, progid=progid)
    return None


def _program(b: bytes) -> bytes:
    """The program inside a serialized object, or the object itself."""
    i = b.find(b"MZ")
    while i >= 0:
        e = int.from_bytes(b[i + 0x3C:i + 0x40], "little")
        if 0 < e < 0x1000 and b[i + e:i + e + 4] == b"PE\0\0":
            return b[i:]
        i = b.find(b"MZ", i + 2)
    return b


def put(h: Any, k: str, v: Any) -> None:
    """``object.property = v``."""
    kl = k.lower()
    if h.kind == "NetStream" and kl == "position" and isinstance(v, (int, float)):
        h.st["pos"] = max(0, int(v))
    elif h.kind == "NetCipher":
        h.st[kl] = v.lower() if isinstance(v, str) and kl in ("mode", "padding") else v


def get(js: Any, h: Any, k: str, mth: Callable[..., Any], node: Any) -> Any:  # noqa: C901, PLR0911, PLR0912
    """``object.k``: its value, or the method as something the evaluator can call. ``js`` is the evaluator's module."""
    interp, unk, undef = js["interp"], js["Unk"], js["UNDEF"]
    kl = re.sub(r"_\d+$", "", k.lower())
    kind, st = h.kind, h.st

    def fail(msg: str) -> Exception:
        return js["Throw"](js["Host"]("Error", message=msg))

    def data(a: list, i: int = 0) -> bytes:
        b = js["bin_of"](a[i]) if len(a) > i else None
        if b is None:
            raise fail(f"{h.st.get('progid')}.{k}: not bytes")
        return b

    def num(a: list, i: int, default: int) -> int:
        return int(js["to_num"](a[i])) if len(a) > i and a[i] is not undef else default

    def part(a: list) -> bytes:
        b = data(a)
        off = num(a, 1, 0)
        return b[off:off + num(a, 2, len(b))]

    def method(fn: Callable[[list, Any], Any]) -> Any:
        def call(a: list, n: Any) -> Any:
            for x in a:
                if isinstance(x, unk):
                    if kind == "NetStream":
                        st["unk"] = x
                    return unk(x.why, x.recipe)
            return fn(a, n)
        return mth(call)

    def out(b: bytes, src: Any, what: str) -> Any:
        return js["step"](src, what, js["JSBytes"](b))

    if kind == "NetStream":
        if kl == "write":
            def write(a: list, n: Any) -> Any:
                b, pos = part(a), st["pos"]
                if pos + len(b) > MAX_STREAM:
                    raise fail("the stream is too large")
                st["data"][pos:pos + len(b)] = b
                st["pos"], st["rec"] = pos + len(b), js["rec"](a[0])
                return undef
            return method(write)
        if kl == "writebyte":
            def write_byte(a: list, n: Any) -> Any:
                pos = st["pos"]
                st["data"][pos:pos + 1] = bytes([num(a, 0, 0) & 0xFF])
                st["pos"] = pos + 1
                return undef
            return method(write_byte)
        if kl in ("toarray", "getbuffer"):
            return method(lambda a, n: unk(st["unk"].why) if "unk" in st else js["tag"](js["JSBytes"](st["data"]), st.get("rec", ())))
        if kl == "length":
            return len(st["data"])
        if kl == "position":
            return st["pos"]
        if kl == "readbyte":
            def read_byte(a: list, n: Any) -> Any:
                pos = st["pos"]
                st["pos"] = pos + 1
                return st["data"][pos] if pos < len(st["data"]) else -1
            return method(read_byte)
        return method(lambda a, n: undef)
    if kind == "NetEncoding":
        if kl == "getstring":
            return method(lambda a, n: js["step"](a[0], "", js["as_text"](data(a), st["enc"])))
        if kl == "getbytes":
            return method(lambda a, n: js["step"](a[0], "", js["JSBytes"](js["to_str"](a[0]).encode(st["enc"], "replace"))))
        if kl == "getbytecount":
            return method(lambda a, n: len(js["to_str"](a[0]).encode(st["enc"], "replace")))
    if kind == "NetHash" and kl == "computehash":
        return method(lambda a, n: out(T.digest(st["alg"], data(a)), a[0], st["alg"]))
    if kind == "NetCipher":
        if kl in ("createdecryptor", "createencryptor"):
            def transform(a: list, n: Any) -> Any:
                key, iv = (a[0], a[1]) if len(a) > 1 else (st.get("key"), st.get("iv"))
                return js["Host"]("NetTransform", alg=st["alg"], key=key, iv=iv, mode=st["mode"], padding=st["padding"],
                                  block=st["block"], blocksize=st.get("blocksize"), encrypt=kl == "createencryptor", progid=st["progid"])
            return method(transform)
        return st[kl] if kl in st else method(lambda a, n: undef)
    if kind == "NetTransform" and kl == "transformfinalblock":
        def final(a: list, n: Any) -> Any:
            b = part(a)
            try:
                if st["alg"] == "base64":
                    return out(T.b64decode(b.decode("latin-1")), a[0], "base64")
                key, iv = st.get("key"), st.get("iv")
                for x in (key, iv):
                    if isinstance(x, unk):
                        return unk(x.why, x.recipe)
                size = st.get("blocksize")
                if st["encrypt"] or (size not in (None, undef) and js["to_num"](size) != st["block"] * 8):
                    return unk(f"{st['progid']} with settings that are not followed")
                key, iv = js["bin_of"](key) or b"", js["bin_of"](iv)
                mode = _MODE.get(st["mode"], "cbc")
                plain = T.decrypt(st["alg"], b, key, None if mode == "ecb" else iv, mode, _PAD.get(st["padding"], "none"))
                return out(plain, a[0], f"{st['alg']}-{len(key) * 8}-{mode} (.NET, by COM)")
            except T.TransformError as exc:
                raise fail(f"{st['progid']}: {exc}") from exc
        return method(final)
    if kind == "NetFormatter" and kl == "deserialize":
        def deserialize(a: list, n: Any) -> Any:
            s = a[0] if a else None
            if getattr(s, "kind", "") != "NetStream" or "unk" in s.st:
                return unk("an object built from bytes that are not in the script")
            interp.sinks.load(Value("bytes", _program(bytes(s.st["data"])), tuple(s.st.get("rec", ()))),
                              "BinaryFormatter.Deserialize (DotNetToJScript)", line=interp.line(n))
            return unk("the object the program in memory gives back", quiet=True)
        return method(deserialize)
    if kind == "NetList":
        items = st["items"]
        ops: dict[str, Callable[[list], Any]] = {
            "add": lambda a: items.append(a[0] if a else undef) or len(items) - 1, "toarray": lambda a: js["JSArr"](items),
            "reverse": lambda a: items.reverse() or undef, "clear": lambda a: items.clear() or undef,
            "sort": lambda a: items.sort(key=js["to_str"]) or undef,
            "item": lambda a: items[num(a, 0, 0)] if 0 <= num(a, 0, 0) < len(items) else undef}
        if kl == "count":
            return len(items)
        if kl in ops:
            return mth(lambda a, n: ops[kl](a))
    return mth(lambda a, n: unk(f"{st.get('progid')}.{k}() on the victim's machine", quiet=True))
