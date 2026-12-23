"""macOS stealers written in AppleScript (Atomic / AMOS, MacSync, and their relatives), read from the script itself.

They reach the Mac as a line to paste in the Terminal, or inside a small Mach-O that hands the script to ``osascript``.
All ask for the password in a false system window, check it with ``dscl . -authonly``, copy browsers, keychains, notes and
wallets to a folder in ``/tmp``, zip it with ``ditto`` and send it with ``curl``. Everything is in the text: where it is
sent, the build and the replacement wallets it downloads.

The first Atomic builds are C++ instead (``macho``): each string is XOR-ed with a key that grows by one per byte, copied
to a thread-local object and decoded on first use. The code is read, not run: it says which bytes make each string and
where its key starts.
"""

from __future__ import annotations

import re
import struct
from typing import Any

MAX_TEXT = 8 * 1024 * 1024
_TRAITS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("checks the password it asks for (dscl authonly)", re.compile(rb"dscl\s+\S+\s+-?authonly")),
    ("asks for the password in a dialog", re.compile(rb"display dialog[^\r\n]{0,600}hidden answer")),
    ("takes Chrome's key from the keychain", re.compile(rb"find-generic-password\s+-\w*\s*-?\w*\s*\\?[\"']Chrom")),
    ("copies the login keychain", re.compile(rb"login\.keychain(?:-db)?|/Library/Keychains")),
    ("zips what it took (ditto)", re.compile(rb"ditto\s+-c\s+-k")),
    ("copies Telegram's session", re.compile(rb"Telegram Desktop/tdata|Telegram Data")),
    ("copies desktop wallets", re.compile(rb"(?i)Exodus|Electrum/wallets|atomic/Local Storage|Ledger (?:Live|Wallet)")),
    ("copies browser logins", re.compile(rb"Login Data|key4\.db|logins\.json")),
)
_EXT_ID = re.compile(rb"\"([a-p]{32})\"")
_URL = re.compile(r"https?://[^\s\"'\\<>)&;]{4,300}")
_SENDS = re.compile(r"(?i)-X\s*POST|--data-binary|\s-F\s|--form\b|--upload-file|\s-T\s")
_VAR = re.compile(r"(?im)^\s*set\s+(\w+)\s+to\s+\"(https?://[^\"\s]{4,300})\"")
_FAMILIES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("MacSync Stealer", re.compile(rb"MacSync Stealer|/tmp/osalogging\.zip")),
    ("Atomic Stealer (AMOS)", re.compile(rb"(?i)\bbuildid\b[^\r\n]{0,200}(?:/tmp/out\.zip|\bcl:|\bcn:)|AMOS Stealer|"
                                        rb"/tmp/out\.zip[^\r\n]{0,200}\bbuildid\b")),
)


def _hosts(urls: list[str]) -> list[str]:
    return list(dict.fromkeys(u.split("://", 1)[1].split("/", 1)[0].rsplit("@", 1)[-1] for u in urls))


def _grab(text: str, pat: str) -> str:
    m = re.search(pat, text)
    return m.group(1).strip() if m else ""


def extract(data: bytes) -> dict[str, Any] | None:
    if data[:4] in (_MACHO64, b"\xca\xfe\xba\xbe"):
        return macho(data)
    if len(data) > MAX_TEXT or b"osascript" not in data and b"do shell script" not in data:
        return None
    seen = [name for name, pat in _TRAITS if pat.search(data)]
    ids = set(_EXT_ID.findall(data))
    if len(ids) >= 5:
        seen.append(f"looks for {len(ids)} browser extensions (wallets, password managers)")
    if len(seen) < 4:
        return None                                      # an installer asks for a password too
    text = data.decode("utf-8", "replace")
    family = next((name for name, pat in _FAMILIES if pat.search(data)), "macOS AppleScript stealer")
    named = {k.lower(): v for k, v in _VAR.findall(text)}
    sends: list[str] = []
    gets: list[str] = []
    for line in text.splitlines():
        if "curl" not in line:
            continue
        urls = _URL.findall(line)
        urls += [v for k, v in named.items() if re.search(rf"(?i)\b{re.escape(k)}\b", line)]
        (sends if _SENDS.search(line) else gets).extend(urls)
    sends, gets = list(dict.fromkeys(sends)), [u for u in dict.fromkeys(gets) if u not in sends]
    seen_ip = _grab(text, r"(?m)writeText\(\"IP: ([0-9a-fA-F.:]{7,39})")
    summary: dict[str, Any] = {
        "C2": sends or gets, "Sends what it takes to": sends, "Downloads": gets,
        "Build": _grab(text, r"(?i)\bbuild(?:id| tag)[\"']?\s*:\s*([\w.\-]{1,64})"),
        "Version": _grab(text, r"(?m)\bVersion: ([^\"\\\r\n]{1,60})"),
        "API key": _grab(text, r"(?i)api-key:\s*([\w\-]{6,80})"),
        "Address written in the script": f"{seen_ip} (written as the address of the Mac itself, not a server)" if seen_ip else "",
        "Behaviour": seen,
    }
    summary = {k: v for k, v in summary.items() if v}
    known = family != "macOS AppleScript stealer"
    if not sends and not gets:
        return {"family": family, "kind": "indicators", "method": "AppleScript text", "summary": summary, "c2": [],
                "fields": {}, "indicators": seen, "confidence": "medium" if known else "low",
                "status": "indicators only"}
    return {"family": family, "kind": "stealer", "method": "AppleScript text", "summary": summary, "c2": _hosts(sends or gets),
            "fields": {k: ", ".join(v) if isinstance(v, list) else v for k, v in summary.items()},
            "confidence": "high" if known and (sends or gets) else "medium", "status": "configuration"}


# --- Atomic, the C++ builds ----------------------------------------------------------------------
_MACHO64 = b"\xcf\xfa\xed\xfe"
_X86_64, _MAX_CODE = 0x1000007, 4 * 1024 * 1024
_IN_CONST = re.compile(rb"[a-p]{32}\x00|osascript -e |/Library/(?:Keychains|Cookies|Applica)|system_profiler SP|deskwallets/")
_ITEM = {"xmmword": 16, "qword": 8, "dword": 4, "word": 2, "byte": 1}
_DATA = 0xA                  # where the characters start in the thread-local object, after its counters and flags


def _slices(data: bytes) -> list[bytes]:
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) > 8:
        n = struct.unpack_from(">I", data, 4)[0]
        if not 0 < n <= 8 or len(data) < 8 + 20 * n:
            return []                                    # a Java class has the same first bytes
        parts = [struct.unpack_from(">5I", data, 8 + 20 * i) for i in range(n)]
        return [data[off:off + size] for _cpu, _sub, off, size, _al in parts if data[off:off + 4] == _MACHO64]
    return [data] if data[:4] == _MACHO64 else []


def _sections(m: bytes) -> tuple[int, dict[str, tuple[int, int, int]], list[tuple[int, int, int]]]:
    """(cpu, {"__TEXT,__text": (address, offset, size)}, segments as (address, offset, size))."""
    cpu, _sub, _type, ncmds = struct.unpack_from("<4I", m, 4)
    pos, secs, segs = 32, {}, []
    for _ in range(min(ncmds, 200)):
        if pos + 8 > len(m):
            break
        cmd, size = struct.unpack_from("<2I", m, pos)
        if cmd == 0x19 and pos + 72 <= len(m):           # LC_SEGMENT_64
            va, _vs, off, fs = struct.unpack_from("<4Q", m, pos + 24)
            segs.append((va, off, fs))
            for i in range(min(struct.unpack_from("<I", m, pos + 64)[0], 64)):
                at = pos + 72 + 80 * i
                if at + 80 > len(m):
                    break
                name = b",".join((m[at + 16:at + 32].rstrip(b"\0"), m[at:at + 16].rstrip(b"\0"))).decode("latin1")
                sva, ssz, soff = struct.unpack_from("<QQI", m, at + 32)
                secs[name] = (sva, soff, ssz)
        if size < 8:
            break
        pos += size
    return cpu, secs, segs


def _rolling(const: bytes) -> set[bytes]:
    """The telling strings of a section, whatever each one's key: seen from the section's start, a key that grows by
    one per byte is one of 256."""
    n = len(const)
    whole, ramp = int.from_bytes(const, "little"), bytes(range(256)) * (n // 256 + 2)
    out: set[bytes] = set()
    for c in range(256):
        out |= set(_IN_CONST.findall((whole ^ int.from_bytes(ramp[c:c + n], "little")).to_bytes(n, "little")))
    return out


def _built_strings(m: bytes, text: tuple[int, int, int], segs: list[tuple[int, int, int]]) -> list[str]:
    """The strings the x86-64 code builds in its thread-local objects: constants and immediates stored from
    ``[rax + 0xa]`` on, then ``lea r, [i + key]`` / ``xor byte ptr [rax + i + 0xa], r``."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.skipdata = True

    def read(va: int, n: int) -> bytes:
        for sva, off, size in segs:
            if sva <= va < sva + size:
                return m[off + va - sva:off + va - sva + n]
        return b""
    regs: dict[str, bytes] = {}
    chars: dict[int, int] = {}
    key: tuple[int, int] | None = None
    out: list[str] = []
    low = {"cx": "ecx", "cl": "ecx", "dx": "edx", "dl": "edx"}
    va, off, size = text
    for at, ln, mn, op in md.disasm_lite(m[off:off + min(size, _MAX_CODE)], va):
        if mn.startswith("mov"):
            dst, _, src = op.partition(", ")
            if dst[-1:] != "]":
                rip = re.search(r"^(\w+) ptr \[rip ([+-]) (0x[0-9a-f]+)\]", src)
                if rip:
                    d = int(rip.group(3), 16) * (1 if rip.group(2) == "+" else -1)
                    regs[dst] = read(at + ln + d, _ITEM.get(rip.group(1), 0))
                elif re.fullmatch(r"-?0x[0-9a-f]+", src):
                    regs[dst] = (int(src, 16) & (1 << 64) - 1).to_bytes(8, "little")
                continue
            to = re.fullmatch(r"(\w+) ptr \[rax \+ (0x[0-9a-f]+|\d)\]", dst)
            if not to:
                continue
            o, n = int(to.group(2), 16), _ITEM.get(to.group(1), 0)
            if o == 8:                                   # its counters are cleared first: a new string
                chars = {}
            if o < _DATA:
                continue
            if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d)", src):
                v = (int(src, 16) & (1 << 8 * n) - 1).to_bytes(n, "little")
            else:
                v = regs.get(src) or regs.get(low.get(src, "")) or regs.get("r" + src[1:]) or b""
            for i, b in enumerate(v[:n]):
                chars[o + i - _DATA] = b
        elif mn == "lea":
            k = re.fullmatch(r"e\w\w, \[r\w{1,2}(?: \+ (0x[0-9a-f]+|\d))?\]", op)
            if k:
                key = (at, int(k.group(1) or "0", 16))
        elif mn == "xor" and chars and key and at - key[0] < 12 and re.match(r"byte ptr \[rax \+ r\w+ \+ 0xa\], ", op):
            raw = bytes((chars.get(i, 0) ^ key[1] + i) & 0xFF for i in range(max(chars) + 1))
            if len(raw) > 2 and raw[-1] == 0 and all(32 <= b < 127 or b in (9, 10, 13) for b in raw[:-1]):
                out.append(raw[:-1].decode("ascii"))
            chars = {}
    return list(dict.fromkeys(out))


_IP = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


_WHAT = (("osascript", "runs AppleScript (false password window, file collection)"), ("/Library/Keychains", "copies the login keychain"),
         ("/Library/Cookies", "copies Safari's cookies"), ("deskwallets/", "copies desktop wallets"),
         ("system_profiler", "describes the Mac (system_profiler)"), ("FileGrabber/", "takes documents (FileGrabber)"))


def macho(data: bytes) -> dict[str, Any] | None:
    """The C++ Atomic builds: the address and the path of their POST, from strings only decoded when they run."""
    for m in sorted(_slices(data), key=lambda x: x[4:8] != struct.pack("<I", _X86_64)):       # the x86-64 code is the one read
        try:
            cpu, secs, segs = _sections(m)
        except struct.error:
            continue
        const = secs.get("__TEXT,__const")
        if not const or not 256 <= const[2] <= 1 << 20:
            continue
        seen = _rolling(m[const[1]:const[1] + const[2]])
        ids = {x for x in seen if x.endswith(b"\0")}
        rest = {x.decode() for x in seen if not x.endswith(b"\0")}
        if len(ids) < 5 and len(rest) < 3:
            continue
        strings: list[str] = []
        if cpu == _X86_64 and "__TEXT,__text" in secs:
            try:
                strings = _built_strings(m, secs["__TEXT,__text"], segs)
            except Exception:  # noqa: BLE001  (no capstone: the family is still named)
                strings = []
        ids |= {s.encode() + b"\0" for s in strings if re.fullmatch(r"[a-p]{32}", s)}
        post = next((x for s in strings for x in re.findall(r"POST (/\S*) HTTP/", s)), "")
        port = next((x for s in strings for x in re.findall(r"^:(\d{2,5})\r\n", s)), "80")
        hosts = [s for s in strings if _IP.fullmatch(s) and max(map(int, s.split("."))) < 256]
        urls = [f"http://{h}{'' if port == '80' else ':' + port}{post}" for h in hosts]
        seen_names = [f"looks for {len(ids)} browser extensions (wallets, password managers)"] if ids else []
        seen_names += [what for mark, what in _WHAT if any(mark in s for s in (*rest, *strings))]
        fields = [x for s in strings for x in re.findall(r"\r\n(\w[\w-]*): ?$", s)]
        summary = {k: v for k, v in {"C2": urls, "Sends what it takes to": urls, "Request fields": fields, "Behaviour": seen_names}.items() if v}
        base = {"family": "Atomic Stealer (AMOS)", "summary": summary, "c2": [f"{h}:{port}" for h in hosts],
                "fields": {k: ", ".join(v) for k, v in summary.items()}}
        if hosts and post:
            return {**base, "kind": "stealer", "method": "strings decoded with the rolling key in the code",
                    "confidence": "high", "status": "configuration"}
        return {**base, "kind": "indicators", "method": "strings with a rolling key", "indicators": seen_names, "c2": [],
                "confidence": "medium", "status": "indicators only"}
    return None
