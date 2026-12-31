"""Newer families whose configuration can be read statically from documented layouts:

- **Lumma Stealer**: each C2 domain is a base64 string whose first 32 bytes are the
  XOR key of the rest; the Steam profile / Telegram channel it falls back to; the
  build's request fields and user agent. Builds that moved the domains to ChaCha20
  or flattened their control flow give traces only.
- **Brute Ratel C4** (badger): the configuration is a base64 string encrypted with
  RC4; the key is a string of the badger (the builder default is tried first). The
  decrypted text is ``|``-separated: hosts, port, URIs, user agent, sleep…
- **Havoc** (Demon, the C agent): the configuration buffer of an unencrypted build —
  sleep / jitter, injection methods, the spawn-to processes, kill date, working
  hours, HTTP method, hosts and ports, TLS, user agent, headers, URIs, proxy.
- **Pure family** (PureCrypter / PureLogs / PureHVNC / PureRAT): .NET; the settings
  are a protobuf message compressed with GZip and stored as base64 in the
  assembly's strings — read here with a generic protobuf reader. The builds that
  report over HTTP keep the message as base64 only.
- **IceXLoader**: a downloader in Nim; the addresses of its panel are one string
  constant, separated by ``<|>``.

Everything is read from the bytes; nothing runs. Layouts come from public
analyses and are exercised by inert samples: real builds that differ give
"indicators" or nothing, never a guess.
"""

from __future__ import annotations

import base64
import binascii
import re
import struct
import zlib
from typing import Any

from .. import inflate
from .dotnet_rats import _is_host, user_strings
from .remcos import rc4
from .stealers import _ksa, _rc4_prefix, native_strings

_B64 = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
_DOMAIN = re.compile(r"^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}$", re.I)
_DEAD_DROP = re.compile(r"https?://(?:t\.me/[A-Za-z0-9_]{3,64}|steamcommunity\.com/(?:profiles/\d{10,20}|id/[A-Za-z0-9_-]{2,64}))")


def _b64(s: str) -> bytes | None:
    if not _B64.match(s):
        return None
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _printable(s: str) -> bool:
    return bool(s) and all(c.isprintable() for c in s)


# --- Lumma Stealer -------------------------------------------------------------------------
_LUMMA_TRACES = ((b"lid=", "lid= (build ID request field)"), (b"act=recive_message", "act=recive_message request"),
                 (b"TeslaBrowser/", "TeslaBrowser user agent"), (b"LummaC2", "LummaC2 string"),
                 (b"Lumma", "Lumma string"), (b"hwid=", "hwid= request field"), (b"pid=", "pid= request field"))


_LUMMA_WEAK = {"lid= (build ID request field)", "hwid= request field", "pid= request field"}


def _lumma_has(data: bytes, needle: bytes) -> bool:
    """A request field (``lid=``…) counts only as a field of its own (not ``valid=`` / ``rapid=``…)."""
    if not needle.endswith(b"="):
        return needle in data
    return re.search(rb"(?<![A-Za-z0-9_])" + re.escape(needle), data) is not None


def lumma(data: bytes) -> dict[str, Any] | None:
    if data[:2] != b"MZ":
        return None
    strings = native_strings(data)
    domains: list[str] = []
    for s in strings:
        raw = _b64(s)
        if not raw or not 36 <= len(raw) <= 32 + 128:
            continue
        key, body = raw[:32], raw[32:]
        pt = bytes(b ^ key[i % 32] for i, b in enumerate(body)).rstrip(b"\x00")
        try:
            d = pt.decode("ascii")
        except UnicodeDecodeError:
            continue
        if _DOMAIN.match(d) and _is_host(d):
            domains.append(d.lower())
    traces = list(dict.fromkeys(what for needle, what in _LUMMA_TRACES if _lumma_has(data, needle)))
    strong = [t for t in traces if t not in _LUMMA_WEAK]
    drops = list(dict.fromkeys(m.group(0) for m in _DEAD_DROP.finditer(data.decode("latin-1"))))
    if not domains:
        # request fields alone (lid= / pid= / hwid=) are in many ordinary programs: one trace of the family
        # itself (its request, user agent or name) is needed too
        if len(traces) >= 2 and strong:
            return {"family": "Lumma Stealer", "kind": "indicators", "method": "traces of the family",
                    "confidence": "low", "summary": {"Traces": traces, **({"Dead drop": drops} if drops else {}),
                                                    "Note": "the C2 domains are not readable statically in this build "
                                                            "(ChaCha20 or flattened code): a memory dump shows them"},
                    "c2": [], "fields": {}}
        return None
    domains = list(dict.fromkeys(domains))
    summary: dict[str, Any] = {"C2": domains}
    if drops:
        summary["Dead drop (fallback)"] = drops
    if traces:
        summary["Traces"] = traces
    summary["Note"] = ("each domain is base64 with its own 32-byte XOR key in front; the stealer tries them in order "
                       "and asks the first that answers for what to steal")
    return {"family": "Lumma Stealer" if traces else "Lumma-like stealer", "kind": "stealer",
            "method": "base64 + 32-byte XOR key per C2 domain", "confidence": "high" if traces else "medium",
            "summary": summary, "c2": domains, "dead_drop": drops,
            "fields": {f"C2 {i + 1}": d for i, d in enumerate(domains)}}


# --- Brute Ratel C4 ---------------------------------------------------------------------------
BRC4_DEFAULT_KEY = "bYXJm/3#M?:XyMBF"
_BRC4_TRACES = ((b"badger_", "badger_ string"), (b"b\x00a\x00d\x00g\x00e\x00r", "badger string (UTF-16)"),
                (b"BRc4", "BRc4 string"), (b"bYXJm/3#M?:XyMBF", "the builder's default configuration key"))
_PORT = re.compile(r"^\d{1,5}$")


def brute_ratel(data: bytes) -> dict[str, Any] | None:
    strings = native_strings(data)
    blobs = [(s, b) for s in strings for b in [_b64(s)] if b and len(b) >= 24][:200]
    if not blobs:
        return None
    keys = [BRC4_DEFAULT_KEY] + [s for s in strings if 8 <= len(s) <= 40 and s != BRC4_DEFAULT_KEY and not _b64(s)][:150]
    for key in keys:
        ksa = _ksa(key.encode("latin-1"))
        for _s, blob in blobs:
            head = _rc4_prefix(ksa, blob, 12)              # cheap probe before the whole blob
            if not all(32 <= c < 127 for c in head):
                continue
            pt = rc4(key.encode("latin-1"), blob)
            try:
                text = pt.decode("ascii")
            except UnicodeDecodeError:
                continue
            if "|" not in text or not _printable(text):
                continue
            parts = text.split("|")
            hosts = [p for p in parts if _is_host(p) and ("." in p)]
            ports = [p for p in parts if _PORT.match(p) and 0 < int(p) < 65536]
            if not hosts or not ports:
                continue
            uris = [p for p in parts if p.startswith("/")]
            ua = next((p for p in parts if p.startswith("Mozilla/")), "")
            # the port is the field right after its host (the first fields are flags)
            after = {parts[i]: parts[i + 1] for i in range(len(parts) - 1)
                     if parts[i] in hosts and _PORT.match(parts[i + 1]) and 0 < int(parts[i + 1]) < 65536}
            summary: dict[str, Any] = {"C2": [f"{h}:{after.get(h, ports[-1])}" for h in hosts]}
            if uris:
                summary["URIs"] = uris
            if ua:
                summary["User agent"] = ua
            summary["Key"] = key + (" (builder default)" if key == BRC4_DEFAULT_KEY else "")
            traces = [what for needle, what in _BRC4_TRACES if needle in data]
            if traces:
                summary["Traces"] = traces
            return {"family": "Brute Ratel C4 (badger)", "kind": "RAT", "method": "base64 + RC4",
                    "confidence": "high" if (key == BRC4_DEFAULT_KEY or traces) else "medium", "summary": summary,
                    "c2": list(dict.fromkeys(hosts)),
                    "fields": {f"field {i + 1}": p for i, p in enumerate(parts) if p}}
    traces = [what for needle, what in _BRC4_TRACES if needle in data]
    # "badger" is also an ordinary word (and Go's Badger key-value store): a trace of Brute Ratel itself is needed
    if len(traces) >= 2 and any(t in traces for t in ("BRc4 string", "the builder's default configuration key")):
        return {"family": "Brute Ratel C4 (badger)", "kind": "indicators", "method": "traces of the family",
                "confidence": "low", "summary": {"Traces": traces}, "c2": [], "fields": {}}
    return None


# --- Havoc (Demon) ------------------------------------------------------------------------------
# the spawn-to programs that open the string part of the buffer end in this
_EXE = re.compile(rb"\.\x00e\x00x\x00e\x00(?:\x00\x00)?|\.exe\x00?", re.I)


def _spawn_at(data: bytes, m: re.Match) -> int | None:
    """Where the length of the string ending at ``m`` is, when it has one right in front: UTF-16 (the current
    builder) or ASCII (the first ones), with or without its NUL."""
    wide = m.group(0)[1:2] == b"\x00"
    ends = {m.end(), m.end() - (2 if wide else 1)} if m.group(0).endswith(b"\x00\x00" if wide else b"\x00") else {m.end()}
    for end in ends:
        for n in range(12 if wide else 8, 522, 2 if wide else 1):
            at = end - n - 4
            if at < 16:
                break
            if data[at:at + 4] == n.to_bytes(4, "little"):
                return at
    return None


class _Buf:
    def __init__(self, data: bytes, pos: int) -> None:
        self.d, self.p = data, pos

    def u32(self) -> int:
        if self.p + 4 > len(self.d):
            raise ValueError("end")
        v = struct.unpack_from("<I", self.d, self.p)[0]
        self.p += 4
        return v

    def u64(self) -> int:
        if self.p + 8 > len(self.d):
            raise ValueError("end")
        v = struct.unpack_from("<Q", self.d, self.p)[0]
        self.p += 8
        return v

    def wstr(self, ascii_too: bool = False) -> str:
        n = self.u32()
        if n > 4096 or self.p + n > len(self.d):
            raise ValueError("string")
        raw = self.d[self.p:self.p + n]
        if ascii_too and n and raw.rstrip(b"\x00").isascii() and b"\x00" not in raw.rstrip(b"\x00"):
            s = raw.rstrip(b"\x00").decode("ascii")
        elif n % 2:
            raise ValueError("string")
        else:
            s = raw.decode("utf-16-le", "strict").rstrip("\x00")
        self.p += n
        if not _printable(s) and s:
            raise ValueError("text")
        return s


_ALLOC = {0: "default", 1: "VirtualAllocEx", 2: "NtAllocateVirtualMemory (syscall)"}
_EXEC = {0: "default", 1: "CreateRemoteThread", 2: "NtCreateThreadEx (syscall)", 3: "NtQueueApcThread"}
_SLEEPOBF = {0: "none (WaitForSingleObjectEx)", 1: "Ekko", 2: "Zilean", 3: "Foliage"}
_SLEEPJMP = {0: "", 1: " with a jmp rax gadget", 2: " with a jmp rbx gadget"}
_PROXYLOAD = {0: "none (LdrLoadDll)", 1: "RtlRegisterWait", 2: "RtlCreateTimer", 3: "RtlQueueWorkItem"}


def _demon_http(b: _Buf, dated: bool) -> dict[str, Any]:
    """The HTTP(S) listener's part of the buffer; ``dated``: kill date, working hours and method come first."""
    out: dict[str, Any] = {"kill": 0, "hours": 0, "method": ""}
    if dated:
        out["kill"], out["hours"], out["method"] = b.u64(), b.u32(), b.wstr()
        if out["method"].upper() not in ("POST", "GET"):
            raise ValueError("method")
        out["rotation"] = b.u32()
    count = b.u32()
    if not 1 <= count <= 32:
        raise ValueError("hosts")
    out["hosts"] = []
    for _ in range(count):
        h, port = b.wstr(), b.u32()
        if not _is_host(h) or not 0 < port < 65536:
            raise ValueError("host")
        out["hosts"].append((h, port))
    out["secure"], out["ua"] = b.u32(), b.wstr()
    if out["secure"] > 1:
        raise ValueError("flag")
    n = b.u32()
    if n > 64:
        raise ValueError("headers")
    out["headers"] = [b.wstr() for _ in range(n)]
    n = b.u32()
    if n > 256:
        raise ValueError("uris")
    out["uris"] = [b.wstr() for _ in range(n)]
    out["proxy"] = ""
    if b.p + 4 <= len(b.d) and b.u32() == 1:
        try:
            out["proxy"] = b.wstr()
        except ValueError:
            pass
    return out


def _demon_smb(b: _Buf) -> dict[str, Any]:
    pipe = b.wstr()
    if not re.match(r"\\\\\.\\pipe\\.+", pipe):
        raise ValueError("pipe")
    return {"pipe": pipe, "kill": b.u64(), "hours": b.u32()}


def _demon_tail(data: bytes, pos: int) -> tuple[list[int], dict[str, Any]] | None:
    """What follows the spawn-to programs: the options of this version of the Demon (the current builder writes
    six: sleep technique, its gadget, stack spoofing, proxy loading, indirect syscalls, AMSI / ETW patch; the first
    ones fewer or none), then the listener. The number of options is the one that makes the rest read in full."""
    for n in (6, 0, 1, 2, 3, 4, 5, 7, 8):
        b = _Buf(data, pos)
        try:
            extras = [b.u32() for _ in range(n)]
        except ValueError:
            return None
        if any(x > 16 for x in extras):
            continue
        for read in (lambda x: _demon_http(x, True), lambda x: _demon_http(x, False), _demon_smb):
            try:
                return extras, read(_Buf(data, b.p))
            except (ValueError, UnicodeDecodeError, struct.error):
                continue
    return None


def havoc(data: bytes) -> dict[str, Any] | None:
    for m in _EXE.finditer(data):
        at = _spawn_at(data, m)
        if at is None:
            continue
        old = m.group(0)[1:2] != b"\x00"                   # the first builds: ASCII, and no jitter yet
        try:
            b = _Buf(data, at - (12 if old else 16))
            sleep, jitter, alloc, execute = b.u32(), 0 if old else b.u32(), b.u32(), b.u32()
            if sleep > 86400 or jitter > 100 or alloc > 5 or execute > 5:
                continue
            spawn64, spawn32 = b.wstr(True), b.wstr(True)
            if not spawn32.lower().endswith(".exe"):
                continue
        except (ValueError, UnicodeDecodeError, struct.error):
            continue
        tail = _demon_tail(data, b.p)
        if not tail:
            continue
        extras, x = tail
        hosts = x.get("hosts") or []
        scheme = "https" if x.get("secure") else "http"
        summary: dict[str, Any] = {}
        if hosts:
            summary.update({"C2": [f"{scheme}://{h}:{p}" for h, p in hosts], **({"Method": x["method"]} if x["method"] else {}),
                            "URIs": [u for u in x["uris"] if u] or ["/"], "User agent": x["ua"]})
        else:
            summary.update({"Pipe": x["pipe"], "Note": "an SMB Demon: it has no internet C2 of its own, another Demon "
                                                       "reaches it through this pipe"})
        summary.update({"Sleep": f"{sleep} s" + ("" if old else f", jitter {jitter} %"), "Spawn to (x64)": spawn64, "Spawn to (x86)": spawn32,
                        "Memory allocation": _ALLOC.get(alloc, str(alloc)), "Execution": _EXEC.get(execute, str(execute))})
        if len(extras) == 6:
            tech, jmp, spoof, proxyload, syscall, amsi = extras
            summary["Sleep obfuscation"] = _SLEEPOBF.get(tech, str(tech)) + (_SLEEPJMP.get(jmp, "") if tech else "")
            summary["Stack spoofing"] = "yes" if spoof else "no"
            summary["Proxy loading"] = _PROXYLOAD.get(proxyload, str(proxyload))
            summary["Indirect syscalls"] = "yes" if syscall else "no"
            summary["AMSI / ETW patch"] = "hardware breakpoints" if amsi else "no"
        if "rotation" in x:
            summary["Host rotation"] = {0: "round robin", 1: "random"}.get(x["rotation"], str(x["rotation"]))
        if x.get("headers"):
            summary["Headers"] = x["headers"]
        if x["kill"]:
            summary["Kill date (epoch)"] = x["kill"]
        if x["hours"]:
            summary["Working hours (packed)"] = f"0x{x['hours']:08x}"
        if x.get("proxy"):
            summary["Proxy"] = x["proxy"]
        named = re.search(rb"(?i)demon|d\x00e\x00m\x00o\x00n", data) is not None
        fields: dict[str, Any] = {"sleep": sleep, "jitter": jitter, "spawn64": spawn64, "spawn32": spawn32}
        if hosts:
            fields.update({"method": x["method"], **{f"host {i + 1}": f"{h}:{p}" for i, (h, p) in enumerate(hosts)},
                           "secure": x["secure"], "user_agent": x["ua"],
                           **{f"uri {i + 1}": u for i, u in enumerate(x["uris"])}})
        else:
            fields["pipe"] = x["pipe"]
        return {"family": "Havoc (Demon)", "kind": "RAT", "method": "the Demon's configuration buffer (unencrypted build)",
                "confidence": "high" if (named or x.get("uris") or len(extras) == 6) else "medium",
                "summary": summary, "c2": list(dict.fromkeys(h for h, _ in hosts)), "fields": fields}
    return None


# --- Kharon (AdaptixC2 agent) ---------------------------------------------------------------------
# the agent's own messages: none of them is in the servers it talks to
_KHARON_TRACES = ((b"Upload completed ID: %s (%d bytes total)", "its upload message"),
                  (b"MAX_DOWNLOADS_REACHED", "its download limit message"),
                  (b"Unable To Initialize Winsock Library", "its tunnel message"),
                  (b"Maximum concurrent Tunnels (30) reached", "its tunnel limit message"))
_GUID = re.compile(rb"(?<![0-9a-f-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f-])", re.I)


def kharon(data: bytes) -> dict[str, Any] | None:
    """Kharon, the position-independent agent of AdaptixC2 / Mythic: its web profile is compiled in as
    length-prefixed UTF-16 — number of hosts, each host with its port, user agent, then the end points."""
    traces = [what for needle, what in _KHARON_TRACES if needle in data]
    named = re.search(rb"(?i)kharon|k\x00h\x00a\x00r\x00o\x00n", data) is not None
    if not named and len(traces) < 2:
        return None
    for m in re.finditer(rb"(?=([\x01-\x10])\x00\x00\x00([\x08-\xff])[\x00\x01]\x00\x00[\x21-\x7e]\x00)", data):
        b = _Buf(data, m.start())
        try:
            hosts = []
            for _ in range(b.u32()):
                h, port = b.wstr(), b.u32()
                if not _is_host(h) or not 0 < port < 65536:
                    raise ValueError("host")
                hosts.append((h, port))
            ua = b.wstr()
            if len(ua) < 8:
                raise ValueError("user agent")
        except (ValueError, UnicodeDecodeError, struct.error):
            continue
        uris = []
        for u in re.finditer(rb"(?=([\x04-\xff])[\x00\x01]\x00\x00/\x00)", data[b.p:b.p + 4096]):
            try:
                uris.append(_Buf(data, b.p + u.start()).wstr())
            except (ValueError, UnicodeDecodeError):
                continue
        uris = list(dict.fromkeys(u for u in uris if u.startswith("/")))
        summary: dict[str, Any] = {"C2": [f"{h}:{p}" for h, p in hosts], "URIs": uris or ["/"], "User agent": ua}
        head = data[max(0, m.start() - 512):m.start()]
        g = list(_GUID.finditer(head))
        if g:
            summary["Agent ID"] = g[-1].group(0).decode()
        pipe = re.search(rb"\\\\\.\\pipe\\[\x21-\x7e]{2,80}", data)
        if pipe:
            summary["Pipe"] = pipe.group(0).decode()
        spawn = re.search(rb"((?:[\x20-\x7e]\x00){6,200}?\.\x00e\x00x\x00e\x00)", head)
        if spawn:
            summary["Spawn to"] = spawn.group(1).decode("utf-16-le")
        if traces:
            summary["Traces"] = traces
        return {"family": "Kharon (AdaptixC2)", "kind": "RAT", "method": "the agent's compiled-in web profile",
                "confidence": "high" if named or len(traces) >= 2 else "medium", "summary": summary,
                "c2": list(dict.fromkeys(h for h, _ in hosts)),
                "fields": {**{f"host {i + 1}": f"{h}:{p}" for i, (h, p) in enumerate(hosts)}, "user_agent": ua,
                           **{f"uri {i + 1}": u for i, u in enumerate(uris)}}}
    return {"family": "Kharon (AdaptixC2)", "kind": "indicators", "method": "traces of the family", "confidence": "low",
            "summary": {"Traces": traces + (["its name"] if named else [])}, "c2": [], "fields": {}} \
        if len(traces) >= 2 else None


# --- Pure family (.NET, protobuf settings) ------------------------------------------------------
def _varint(b: bytes, i: int) -> tuple[int, int]:
    shift = v = 0
    while True:
        if i >= len(b) or shift > 63:
            raise ValueError("varint")
        c = b[i]
        i += 1
        v |= (c & 0x7F) << shift
        if not c & 0x80:
            return v, i
        shift += 7


def protobuf(b: bytes, depth: int = 0) -> list[tuple[str, Any]]:
    """Generic protobuf reader: [(field path, value)] — strings, numbers, nested messages."""
    out: list[tuple[str, Any]] = []
    i = 0
    while i < len(b):
        key, i = _varint(b, i)
        num, wt = key >> 3, key & 7
        if not 1 <= num <= 536870911:
            raise ValueError("field")
        if wt == 0:
            v, i = _varint(b, i)
            out.append((str(num), v))
        elif wt == 2:
            n, i = _varint(b, i)
            if i + n > len(b):
                raise ValueError("length")
            chunk = b[i:i + n]
            i += n
            try:
                s = chunk.decode("utf-8")
                if _printable(s) or not s:
                    out.append((str(num), s))
                    continue
            except UnicodeDecodeError:
                pass
            if depth < 3:
                try:
                    out += [(f"{num}.{k}", v) for k, v in protobuf(chunk, depth + 1)]
                    continue
                except ValueError:
                    pass
            out.append((str(num), f"<{n} bytes>"))
        elif wt == 5:
            i += 4
        elif wt == 1:
            i += 8
        else:
            raise ValueError("wire type")
    return out


_PURE_TRACES = ((b"ProtoBuf", "protobuf-net"), (b"ProtoContract", "ProtoContract attribute"),
                (b"GZipStream", "GZipStream"), (b"PureHVNC", "PureHVNC string"), (b"PureLogs", "PureLogs string"),
                (b"PureCrypter", "PureCrypter string"), (b"PureRAT", "PureRAT string"))


def pure(data: bytes, strings: list[str] | None = None) -> dict[str, Any] | None:
    if data[:2] != b"MZ" or b"BSJB" not in data:
        return None
    from ..dotnet.reactor import plain
    strings = strings if strings is not None else user_strings(data)
    for s in strings:
        raw = _b64(plain(s) or s)
        zipped = bool(raw) and raw[:2] == b"\x1f\x8b"
        if not raw or not zipped and (len(raw) < 32 or b"\x0a" not in raw[:4] or b"://" not in raw):
            continue
        try:
            fields = protobuf(inflate.ungzip(raw, 16 * 1024 * 1024) if zipped else raw)
        except (OSError, EOFError, ValueError, zlib.error):
            continue
        if not zipped:                          # the builds that report over HTTP: the message as it is, an address first
            first = next((v for _, v in fields if isinstance(v, str)), "")
            if not re.match(r"https?://[\w.\-]+/?$", first) or len(fields) < 4 or not {"/filesearch/req", "X-Api-Key", "/plugin"} & set(strings):
                continue
            fields = [(k, v.split("://", 1)[1].rstrip("/") if v == first else v) for k, v in fields]
        texts = [(k, v) for k, v in fields if isinstance(v, str) and v]
        hosts = [v for _, v in texts if _is_host(v.split(":")[0]) and "." in v]
        ports = [v for _, v in fields if isinstance(v, int) and 0 < v < 65536]
        if not hosts:
            continue
        traces = list(dict.fromkeys(what for needle, what in _PURE_TRACES if needle in data))
        named = next((t for t in ("PureHVNC", "PureLogs", "PureCrypter", "PureRAT") if t.encode() in data), "")
        c2 = [h if ":" in h or not ports else f"{h}:{ports[0]}" for h in hosts]
        shown: dict[str, Any] = {}
        for k, v in fields[:60]:                 # a repeated field: all its values (the ports it tries)
            old = shown.get(f"field {k}")
            shown[f"field {k}"] = v if old is None else f"{old}, {v}"
        same = [v for k, v in fields if isinstance(v, int) and k == next((n for n, w in fields if w == ports[0]), "")] if ports else []
        summary: dict[str, Any] = {"C2": c2, **({"Ports": same} if len(same) > 1 else {}), "Settings (protobuf)": shown}
        if traces:
            summary["Traces"] = traces
        return {"family": f"Pure family ({named})" if named else "Pure family (PureLogs / PureHVNC / PureRAT)",
                "kind": "RAT", "method": "base64 + GZip + protobuf settings" if zipped else "base64 + protobuf settings (HTTP builds)",
                "confidence": "high" if named else ("medium" if "protobuf-net" in traces else "low"),
                "summary": summary, "c2": list(dict.fromkeys(h.split(":")[0] for h in hosts)),
                "fields": shown}
    return None


# --- IceXLoader (Nim) ---------------------------------------------------------------------------
_ICEX = ("[Uninstalling]", "Run In Disk", "Run Exe Module:\n", "Added To Exclusions", "PostReq - Exception!", "SetOn=On")


def nim_strings(data: bytes) -> list[str]:
    """The string constants of a Nim program: ``[size][size | 0x40000000][UTF-8]``, 0."""
    out = []
    for m in re.finditer(rb"(?=(..\0\0)(..\0@))", data, re.S):
        if m[1][:2] == m[2][:2]:
            n, at = struct.unpack("<I", m[1])[0], m.start() + 8
            raw = data[at:at + n]
            if n and len(raw) == n and data[at + n:at + n + 1] == b"\0":
                try:
                    out.append(raw.decode("utf-8"))
                except UnicodeDecodeError:
                    continue
    return out


def icexloader(data: bytes) -> dict[str, Any] | None:
    if data[:2] != b"MZ" or b"<|>" not in data or b"Run In Disk" not in data:
        return None
    strings = nim_strings(data)
    traces = [t.strip() for t in _ICEX if t in strings]
    if len(traces) < 3:
        return None
    urls = [u for s in strings if s.endswith("<|>") for u in s.split("<|>") if re.match(r"https?://[^\s/]+\.?[^\s]*$", u)]
    urls = list(dict.fromkeys(urls))
    version = next((s for s in strings if re.fullmatch(r"v\d+\.\d+\.\d+", s)), "")
    mutex = next((s for s in strings if s.lower().startswith("mutex_")), "")
    summary: dict[str, Any] = {**({"C2": urls} if urls else {}), **({"Version": version} if version else {}),
                               **({"Mutex": mutex} if mutex else {}), "Traces": traces}
    return {"family": "IceXLoader", "kind": "loader" if urls else "indicators", "method": "the string constants of a Nim program",
            "confidence": "high", "summary": summary,
            "c2": list(dict.fromkeys(re.sub(r"^https?://|[:/].*$", "", u) for u in urls)),
            "fields": {**{f"url {i}": u for i, u in enumerate(urls, 1)}, "version": version, "mutex": mutex}}


# --- Formbook / XLoader ---------------------------------------------------------------------------
# its DOS header is code: it finds its own beginning and jumps to the entry point, so it also starts as a shellcode
_FORMBOOK = bytes.fromhex("4d5a4552e8000000005883e8098bc883c03c8b0003c183c0280308ffe190")


def formbook(data: bytes) -> dict[str, Any] | None:
    """The program itself, out of its loaders: recognised by its shape. Its servers are under several layers that only its own
    code takes off: that code is run on an emulated CPU if the owner allows it (Settings → Decryption by emulation)."""
    if not data.startswith(_FORMBOOK) or len(data) < 0x400:
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, pe + 6)[0] != 1:
        return None
    from ..emulation import formbook as emulated
    got = emulated.servers(data)
    shape = "a DOS header that is code and jumps to the entry point, one encrypted section, no imports"
    if got["server"]:
        host = re.split(r"[/:]", got["server"])[0]
        n = len(got["decoys"])
        return {"family": "Formbook / XLoader", "kind": "stealer", "confidence": "high",
                "method": "its own decryption routines, on an emulated CPU (no Windows, no files, no network)",
                "summary": {"C2": [got["server"]], **({"Decoys": f"{n} more names in a list of its own: it also contacts some of them, to hide the real one"} if n else {}),
                            "Recognised by": shape},
                "c2": [host], "fields": {"server": got["server"], "decoys": ", ".join(got["decoys"])}}
    left = got["why"] or {"program": "its functions are not where they are expected: another version",
                          "functions": f"{got['functions'][0]} of its {got['functions'][1]} encrypted functions opened, not the ones that hold them",
                          "texts": "the list was found, not its keys"}.get(got["stage"], "this version decrypts itself in another way")
    return {"family": "Formbook / XLoader", "kind": "indicators", "method": "the shape of the program: one section, no imports, code in its DOS header",
            "confidence": "high", "summary": {
                "Recognised by": shape,
                "Servers": "not in clear, the real one is among dozens of decoys. Not read: "
                           + (left if not got["why"] else f"decryption by emulation did not run ({got['why']})")},
            "c2": [], "fields": {}}


def extract_all(data: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    from .guloader import guloader
    from .native_loaders import bumblebee, latrodectus, plugx
    for fn in (havoc, kharon, brute_ratel, lumma, pure, icexloader, latrodectus, bumblebee, guloader, plugx, formbook):
        try:
            r = fn(data)
        except Exception:  # noqa: BLE001  (one family never breaks the others)
            r = None
        if r:
            out.append(r)
            if r.get("kind") != "indicators":
                break
    return out
