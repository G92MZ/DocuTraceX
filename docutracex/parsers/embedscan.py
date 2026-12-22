"""Shellcode and embedded-file scan for Office / RTF content (own code, OfficeMalScanner-style).

DocuTraceX's replacement for OfficeMalScanner's ``scan brute`` (retired) and RTFScan. It looks in raw
bytes (a legacy Office file, a ``vbaProject.bin``, an embedded OLE object, the data of an RTF
object) for:

* **shellcode patterns** — ways to get the instruction pointer (``call $+5; pop``,
  ``fnstenv [esp-0Ch]``, ``call $+4``), reading the PEB (``fs:[30h]`` / ``gs:[60h]``), API
  hashing (``ror reg, 0Dh`` / ``7``) and long NOP slides;
* **API names** shellcode resolves by name (LoadLibraryA, URLDownloadToFileA, WinExec…);
* **embedded files** — a PE (``MZ`` with a valid ``e_lfanew`` → ``PE\\0\\0``) or an OLE
  compound file, in clear and **encoded** with a one-byte XOR, ADD or ROL key (the brute
  force OfficeMalScanner does), found by the encoded form of their signatures.

Encoded executables are decoded and carved (headers + the sections' raw data), so they can be
analysed like any other file. An index adds up the hits the way OfficeMalScanner's
"Malicious Index" does (executables 20, code patterns 10, API names 2, OLE 5 each); it is
DocuTraceX's own count, comparable only in spirit. Sizes are bounded; nothing is executed.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from ..logging_config import get_logger

log = get_logger(__name__)

MAX_SCAN = 32 * 1024 * 1024
MAX_HITS = 200
MAX_CARVE = 16 * 1024 * 1024

WEIGHT = {"executable": 20, "code": 10, "api": 2, "ole": 5}

# (label, regex) — byte patterns of position-independent code
CODE = [
    ("GetEIP (call $+5; pop reg)", re.compile(rb"\xe8\x00\x00\x00\x00[\x58-\x5f]", re.DOTALL)),
    ("GetEIP (call $+4; ret / inc)", re.compile(rb"\xe8\xff\xff\xff\xff[\xc0-\xcf\xc2\xc3]", re.DOTALL)),
    ("GetEIP (fnstenv [esp-0Ch])", re.compile(rb"\xd9\x74\x24\xf4", re.DOTALL)),
    ("PEB access (fs:[30h])", re.compile(rb"\x64(?:\xa1|\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])\x30\x00\x00\x00", re.DOTALL)),
    ("PEB access (fs:[reg+30h])", re.compile(rb"\x64\x8b[\x40-\x7f]\x30", re.DOTALL)),
    ("PEB access (gs:[60h], x64)", re.compile(rb"\x65\x48\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x25\x60\x00\x00\x00", re.DOTALL)),
    ("API hashing (ror reg, 0Dh)", re.compile(rb"\xc1[\xc8-\xcf]\x0d", re.DOTALL)),
    ("API hashing (ror reg, 7)", re.compile(rb"\xc1[\xc8-\xcf]\x07[\x01\x03\x31\x33]", re.DOTALL)),
    ("NOP slide", re.compile(rb"\x90{48,}", re.DOTALL)),
]
STRONG = {"GetEIP (call $+5; pop reg)", "GetEIP (call $+4; ret / inc)", "PEB access (fs:[30h])",
          "PEB access (gs:[60h], x64)", "NOP slide"}
NEAR = 1024
MAX_BRUTE = 8 * 1024 * 1024

API = [b"LoadLibraryA", b"LoadLibraryW", b"GetProcAddress", b"URLDownloadToFileA", b"URLDownloadToFileW",
       b"WinExec", b"CreateProcessA", b"ShellExecuteA", b"VirtualAlloc", b"VirtualProtect", b"GetTempPathA",
       b"GetSystemDirectoryA",
       b"CreateFileA", b"WriteFile", b"ExitProcess", b"GetModuleHandleA", b"InternetOpenA",
       b"InternetReadFile", b"WSAStartup"]
API_RE = re.compile(b"|".join(re.escape(a) for a in API))
PE_SIG = b"This program cannot be run in DOS mode"
OLE_SIG = bytes.fromhex("d0cf11e0a1b11ae1")


def _rol(b: int, n: int) -> int:
    return ((b << n) | (b >> (8 - n))) & 0xFF


def _codec(method: str, key: int) -> tuple[bytes, bytes]:
    """(encode table, decode table) for one-byte XOR / ADD / ROL."""
    if method == "xor":
        enc = bytes(i ^ key for i in range(256))
        return enc, enc
    if method == "add":
        return bytes((i + key) & 0xFF for i in range(256)), bytes((i - key) & 0xFF for i in range(256))
    return bytes(_rol(i, key) for i in range(256)), bytes(_rol(i, 8 - key) for i in range(256))


def _keys() -> list[tuple[str, int]]:
    return [("none", 0)] + [("xor", k) for k in range(1, 256)] + [("add", k) for k in range(1, 256)] + \
        [("rol", k) for k in range(1, 8)]


def _pe_at(dec: bytes) -> int | None:
    """Size of the PE that starts at ``dec[0]`` (headers + sections' raw data), or None."""
    if dec[:2] != b"MZ" or len(dec) < 0x40:
        return None
    (lfanew,) = struct.unpack_from("<I", dec, 0x3C)
    if not 0x40 <= lfanew <= 0x1000 or dec[lfanew:lfanew + 4] != b"PE\x00\x00":
        return None
    try:
        nsec, = struct.unpack_from("<H", dec, lfanew + 6)
        (opt,) = struct.unpack_from("<H", dec, lfanew + 20)
        sec = lfanew + 24 + opt
        end = sec + 40 * nsec
        for i in range(min(nsec, 96)):
            raw_size, raw_ptr = struct.unpack_from("<II", dec, sec + 40 * i + 16)
            end = max(end, raw_ptr + raw_size)
    except struct.error:
        return None
    return min(end, len(dec), MAX_CARVE)


def scan(data: bytes, brute: bool = True) -> dict[str, Any]:
    """``{"hits": [...], "index": int, "carved": [{"offset", "method", "key", "size", "sha256", "data"}]}``.
    Each hit: ``kind`` (code / api / executable / ole), ``what``, ``offset`` and, for encoded
    files, ``method`` / ``key``."""
    data = data[:MAX_SCAN]
    hits: list[dict[str, Any]] = []
    carved: list[dict[str, Any]] = []

    def add(kind: str, what: str, off: int, **kw: Any) -> None:
        if len(hits) < MAX_HITS:
            hits.append({"kind": kind, "what": what, "offset": off, **kw})

    # Short patterns turn up by chance in compressed or random data: those count only next to
    # another pattern or an API name (within NEAR bytes); the long ones count on their own.
    found: list[tuple[str, int, int]] = []                     # (label, offset, count)
    for label, rx in CODE:
        offs = [m.start() for _, m in zip(range(200), rx.finditer(data))]
        if offs:
            found.append((label, offs, len(offs)))
    api_offs = {m.group(0): m.start() for m in API_RE.finditer(data)}
    anchors = sorted([o for lab, offs, _n in found if lab in STRONG for o in offs] + list(api_offs.values()))
    for label, offs, n in found:
        if label in STRONG:
            add("code", label, offs[0], count=n)
            continue
        others = [x for lab2, offs2, _n in found if lab2 != label for x in offs2]
        near = [o for o in offs if any(abs(o - a) <= NEAR for a in anchors) or any(abs(o - x) <= NEAR for x in others)]
        if near:
            add("code", label, near[0], count=len(near))
    for name in sorted(api_offs):
        add("api", name.decode(), api_offs[name])

    seen: set[int] = set()
    for method, key in (_keys() if brute and len(data) <= MAX_BRUTE else [("none", 0)]):
        if method == "none":
            enc, dec_t = bytes(range(256)), bytes(range(256))
        else:
            enc, dec_t = _codec(method, key)
        for sig, kind in ((PE_SIG, "executable"), (OLE_SIG, "ole")):
            needle = sig.translate(enc)
            start = 0
            while True:
                i = data.find(needle, start)
                if i == -1:
                    break
                start = i + 1
                if kind == "ole":
                    if i in seen or (i == 0 and method == "none"):     # the file itself is OLE: not embedded
                        continue
                    seen.add(i)
                    add(kind, "OLE compound file" + ("" if method == "none" else " (encoded)"), i,
                        **({} if method == "none" else {"method": method, "key": key}))
                    continue
                mz = max(0, i - 0x4E)                          # the DOS stub text sits at 0x4E
                if mz in seen:
                    continue
                dec = data[mz:mz + MAX_CARVE].translate(dec_t)
                size = _pe_at(dec)
                if size is None:
                    continue
                seen.add(mz)
                if mz == 0 and method == "none":
                    continue                                   # the scanned file is the PE itself
                add(kind, "PE file" + ("" if method == "none" else " (encoded)"), mz,
                    **({} if method == "none" else {"method": method, "key": key}))
                blob = dec[:size]
                carved.append({"offset": mz, "method": method, "key": key, "size": len(blob),
                               "sha256": hashlib.sha256(blob).hexdigest(), "data": blob})
    index = sum(WEIGHT[h["kind"]] for h in hits)
    return {"hits": hits, "index": index, "carved": carved}


def summary(res: dict[str, Any]) -> dict[str, Any]:
    return {"index": res["index"], "hits": res["hits"],
            "carved": [{k: v for k, v in c.items() if k != "data"} for c in res["carved"]]}


def labels(res: dict[str, Any]) -> set[str]:
    """What was found, as comparable labels (``code: …``, ``executable: xor 0x5a``…)."""
    out = set()
    for h in res.get("hits") or []:
        if h["kind"] in ("executable", "ole"):
            out.add(f"{h['kind']}: {h.get('method', 'plain')}" + (f" 0x{h['key']:02x}" if "key" in h else ""))
        elif h["kind"] == "code":
            out.add("code: " + h["what"].split(" (")[0])
        else:
            out.add(api_label(h["what"]))
    return out


# OfficeMalScanner / RTFScan output (v0.62), read into the same labels:
#   FS:[30h] signature found at offset: 0x1b70
#   API-Name LoadLibrary string found at offset: 0x1d00
#   unencrypted MZ/PE signature found at offset: 0x1de0
#   ADD encrypted MZ/PE signature found at offset: 0x2e60 - encryption KEY: 0xed
#   XOR encrypted embedded OLE signature found at offset: 0x4920 - encryption KEY: 0x7b
# With "brute" the progress ("Bruting XOR Key: 0x01…") is on the same line, before the hit.
_OMS_CODE = [(re.compile(r"(?i)GetEIP|CALL next/POP|FSTENV"), "code: GetEIP"),
             (re.compile(r"(?i)FS:\[30h\]|\bPEB\b"), "code: PEB access"),
             (re.compile(r"(?i)API[- ]?Hashing"), "code: API hashing"), (re.compile(r"(?i)NOP slide"), "code: NOP slide"),
             (re.compile(r"(?i)PUSH DWORD\[\]/CALL\[\]"), "code: PUSH / CALL"),
             (re.compile(r"(?i)Function prolog"), "code: function prolog")]
_OMS_PROGRESS = re.compile(r"Bruting (?:XOR|ADD|ROL) Key: 0x[0-9a-fA-F]{2}")
_OMS_FILE = re.compile(r"(?i)(MZ/PE|PE-?File|OLE)[- ]signature")
_OMS_API = re.compile(r"(?i)API-?Name\s+(\w+)\s+string found")


def api_label(name: str) -> str:
    """``LoadLibraryA`` / ``LoadLibraryW`` / the tool's ``LoadLibrary`` → one label."""
    base = re.sub(r"(?<=[a-z])[AW]$", "", name)
    return "api: " + {"GetProcAddr": "GetProcAddress", "UrlDownloadToFile": "URLDownloadToFile"}.get(base, base)


def tool_labels(output: str) -> set[str]:
    out = set()
    for line in _OMS_PROGRESS.sub("", output or "").splitlines():
        if "found" not in line.lower():
            continue
        for rx, label in _OMS_CODE:
            if rx.search(line):
                out.add(label)
        sig = _OMS_FILE.search(line)
        if sig:
            kind = "ole" if sig.group(1).upper() == "OLE" else "executable"
            meth = re.search(r"(?i)\b(XOR|ADD|ROL)\s+encrypted", line)
            key = re.search(r"(?i)KEY\s*:?\s*(0x[0-9a-f]{1,2}|\d{1,3})\b", line)
            if meth and key:
                m, k = meth.group(1).lower(), int(key.group(1), 0)
                # the tool gives the key that decodes; ours is the one that encoded it
                k = (256 - k) & 0xFF if m == "add" else (8 - k) % 8 if m == "rol" else k
                out.add(f"{kind}: {m} 0x{k:02x}" if k else f"{kind}: plain")   # ROL 8: the file in clear, found again
            elif not meth:
                out.add(f"{kind}: plain")
        api = _OMS_API.search(line)
        if api:
            out.add(api_label(api.group(1)))
    return out


def compare(own: dict[str, Any], tool_output: str) -> dict[str, Any]:
    a, b = labels(own), tool_labels(tool_output)
    return {"both": sorted(a & b), "only_rtfscan": sorted(b - a), "only_docutracex": sorted(a - b)}


def findings(res: dict[str, Any], where: str, tool: str = "embedscan") -> list[dict[str, Any]]:
    out = []
    exe = [h for h in res["hits"] if h["kind"] == "executable"]
    code = [h for h in res["hits"] if h["kind"] == "code"]
    api = [h for h in res["hits"] if h["kind"] == "api"]
    for h in exe:
        enc = f" encoded with {h['method'].upper()} key 0x{h['key']:02x}" if "method" in h else ""
        out.append({"tool": tool, "rule": "embedded_pe_encoded" if enc else "embedded_pe", "severity": "high",
                    "detail": f"executable (PE){enc} embedded at offset 0x{h['offset']:X} — decoded and carved",
                    "location": where, "evidence": f"offset 0x{h['offset']:X}", "attack": "T1027.009"})
    for h in res["hits"]:
        if h["kind"] == "ole" and "method" in h:
            out.append({"tool": tool, "rule": "embedded_ole_encoded", "severity": "high",
                        "detail": f"OLE compound file encoded with {h['method'].upper()} key 0x{h['key']:02x} "
                                  f"at offset 0x{h['offset']:X}", "location": where, "attack": "T1027"})
    if code:
        sev = "high" if len(code) >= 2 or api else "medium"
        out.append({"tool": tool, "rule": "shellcode_patterns", "severity": sev,
                    "detail": f"{len(code)} shellcode pattern(s): " + ", ".join(h["what"] for h in code)
                              + (f"; API names {', '.join(h['what'] for h in api[:8])}" if api else ""),
                    "location": where, "evidence": f"first at 0x{code[0]['offset']:X}", "attack": "T1203"})
    return out


def _targets(original_path: Path, family: str) -> list[tuple[str, bytes]]:
    """What the scan reads: the OLE file itself, or an OOXML package's binary parts
    (vbaProject.bin, embedded OLE objects, ActiveX, printer settings…)."""
    if family == "ole":
        return [(original_path.name, original_path.read_bytes())]
    out: list[tuple[str, bytes]] = []
    if zipfile.is_zipfile(original_path):
        with zipfile.ZipFile(original_path) as zf:
            for info in zf.infolist()[:500]:
                low = info.filename.lower()
                if (low.endswith(".bin") or "/embeddings/" in low) and not low.endswith((".xml", ".rels")) \
                        and info.file_size <= MAX_SCAN:
                    out.append((info.filename, zf.read(info)))
    return out


def scan_all(targets: list[tuple[str, bytes]], carve_dir: Path | None, rel_root: Path | None) -> dict[str, Any]:
    """Scan each target; carved executables are written to ``carve_dir``."""
    res: dict[str, Any] = {"targets": {}, "findings": [], "carved": [], "index": 0}
    for name, data in targets:
        r = scan(data)
        res["targets"][name] = summary(r)
        res["index"] += r["index"]
        res["findings"] += findings(r, name)
        for i, c in enumerate(r["carved"]):
            rec = {k: v for k, v in c.items() if k != "data"} | {"source": name}
            if carve_dir is not None:
                carve_dir.mkdir(parents=True, exist_ok=True)
                tag = "plain" if c["method"] == "none" else f"{c['method']}{c['key']:02x}"
                stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name)[:60]
                dest = carve_dir / f"{stem}_{i:02d}_{tag}_{c['offset']:x}.exe"
                dest.write_bytes(c["data"])
                rec["filename"] = dest.name
                if rel_root is not None:
                    rec["stored_path"] = dest.relative_to(rel_root).as_posix()
            res["carved"].append(rec)
    return res


def analyze(original_path: Path, family: str, extracted_dir: Path | None = None) -> dict[str, Any]:
    """The scan of an Office file (``ole``: the file; ``ooxml``: the package's binary parts). Never raises."""
    result: dict[str, Any] = {"module": "embedscan", "available": True, "findings": [], "carved": [], "error": None}
    try:
        own = scan_all(_targets(original_path, family), (extracted_dir / "embedscan") if extracted_dir else None,
                       extracted_dir.parent if extracted_dir else None)
        result.update(index=own["index"], targets=own["targets"], carved=own["carved"], findings=own["findings"])
    except Exception as exc:  # noqa: BLE001
        log.warning("embedded-file scan failed on %s: %s", original_path.name, exc)
        result["error"] = str(exc)[:300]
    result["counts"] = {"findings": len(result["findings"])}
    if result["findings"]:
        result["status"] = "ok_with_findings"
    return result
