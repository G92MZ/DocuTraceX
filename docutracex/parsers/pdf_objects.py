"""Own PDF object parser (pure Python; replaces peepdf / pdfid / pdf-parser).

Reads the file the way a forensic tool must: object by object from the raw
bytes, never trusting the xref table, so broken or hostile files still give
their content. What it reconstructs:

* every ``N G obj … endobj`` — dictionaries, arrays, names (``#xx`` escapes
  decoded and *counted*, the pdfid "obfuscated name" trick), literal / hex
  strings, references, streams (``/Length`` direct or indirect, else up to
  ``endstream``);
* stream filters — Flate (with PNG / TIFF predictors), LZW, ASCIIHex, ASCII85,
  RunLength, chained; image codecs are left as they are;
* object streams (``/ObjStm``): the objects packed inside are parsed too, so
  active content hidden there is not missed;
* versions — the original body and each incremental update (split on
  ``%%EOF``), the latest definition of an object winning;
* pdfid-style keyword counts (with obfuscated-name counts and bytes after the
  last ``%%EOF``), peepdf-style triggers / actions / elements per version with
  the CVEs tied to them, pdf-parser-style dumps of the objects carrying each
  dangerous keyword, the JavaScript (resolved through references and decoded
  from streams), URIs, /Launch commands and embedded files.

Nothing is executed. Everything is bounded (input size, objects, stream
output) so a decompression bomb only costs its budget.
"""

from __future__ import annotations

import base64
import hashlib
import re
import zlib
from typing import Any, Self

_MAX_INPUT = 64 * 1024 * 1024
_MAX_OBJECTS = 200_000
_MAX_STREAM_OUT = 32 * 1024 * 1024
_TOTAL_OUT = 256 * 1024 * 1024
_MAX_DEPTH = 64
_DUMP = 3000
_MAX_DUMPS = 40
_MAX_JS = 50

_WS = b"\x00\t\n\x0c\r "
_DELIM = b"()<>[]{}/%"


class Name(str):
    """A PDF name; ``raw`` is how it was written (``/J#61vaScript``)."""

    raw: str = ""
    obfuscated: bool = False


class PStr(bytes):
    """A PDF string (literal or hex)."""

    hexa: bool = False


class Ref(tuple):
    def __new__(cls, num: int, gen: int) -> Self:
        return super().__new__(cls, (num, gen))

    @property
    def num(self) -> int:
        return self[0]


class Keyword(str):
    pass


class _Lexer:
    def __init__(self, data: bytes, names: list[Name] | None = None) -> None:
        self.d = data
        self.n = len(data)
        self.names = names if names is not None else []

    def ws(self, i: int) -> int:
        d, n = self.d, self.n
        while i < n:
            c = d[i]
            if c in _WS:
                i += 1
            elif c == 0x25:              # % comment
                while i < n and d[i] not in b"\r\n":
                    i += 1
            else:
                break
        return i

    def value(self, i: int, depth: int = 0) -> tuple[Any, int]:
        d = self.d
        i = self.ws(i)
        if i >= self.n:
            raise ValueError("eof")
        if depth > _MAX_DEPTH:
            raise ValueError("depth")
        c = d[i]
        if c == 0x3C and d[i + 1:i + 2] == b"<":           # <<
            out: dict[str, Any] = {}
            i += 2
            while True:
                i = self.ws(i)
                if i >= self.n:
                    return out, i
                if d[i:i + 2] == b">>":
                    return out, i + 2
                key, i = self.value(i, depth + 1)
                if not isinstance(key, Name):
                    # broken dictionary: skip the token and go on
                    continue
                i2 = self.ws(i)
                if d[i2:i2 + 2] == b">>":
                    out[key] = None
                    return out, i2 + 2
                val, i = self.value(i, depth + 1)
                out[key] = val
        if c == 0x5B:                                       # [
            arr: list[Any] = []
            i += 1
            while True:
                i = self.ws(i)
                if i >= self.n:
                    return arr, i
                if d[i] == 0x5D:
                    return arr, i + 1
                v, i = self.value(i, depth + 1)
                arr.append(v)
        if c == 0x28:                                       # (
            return self._literal(i)
        if c == 0x3C:                                       # <hex>
            j = d.find(b">", i, self.n)
            j = self.n if j < 0 else j
            hx = re.sub(rb"[^0-9A-Fa-f]", b"", d[i + 1:j])
            if len(hx) % 2:
                hx += b"0"
            s = PStr(bytes.fromhex(hx.decode()))
            s.hexa = True
            return s, j + 1
        if c == 0x2F:                                       # /name
            j = i + 1
            while j < self.n and d[j] not in _WS and d[j] not in _DELIM:
                j += 1
            raw = d[i + 1:j].decode("latin-1")
            dec = re.sub(r"#([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), raw)
            nm = Name(dec)
            nm.raw = "/" + raw
            nm.obfuscated = dec != raw
            self.names.append(nm)
            return nm, j
        if c in b"+-.0123456789":
            m = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)").match(d, i)
            if not m:
                return Keyword(chr(c)), i + 1
            tok = m.group(0)
            j = m.end()
            if b"." not in tok:
                r = re.compile(rb"\s+(\d+)\s+R(?![A-Za-z])").match(d, j)
                if r:
                    return Ref(int(tok), int(r.group(1))), r.end()
                try:
                    return int(tok), j
                except ValueError:
                    return 0, j
            try:
                return float(tok), j
            except ValueError:
                return 0.0, j
        j = i
        while j < self.n and d[j] not in _WS and d[j] not in _DELIM:
            j += 1
        if j == i:
            return Keyword(chr(c)), i + 1
        w = d[i:j].decode("latin-1")
        return {"true": True, "false": False, "null": None}.get(w, Keyword(w)), j

    def _literal(self, i: int) -> tuple[PStr, int]:
        d, n = self.d, self.n
        out = bytearray()
        depth = 1
        i += 1
        while i < n:
            c = d[i]
            if c == 0x5C:                                   # backslash
                i += 1
                if i >= n:
                    break
                e = d[i]
                if e in b"01234567":
                    m = re.compile(rb"[0-7]{1,3}").match(d, i)
                    out.append(int(m.group(0), 8) & 0xFF)
                    i = m.end()
                    continue
                if e == 0x0D:
                    i += 2 if d[i + 1:i + 2] == b"\n" else 1
                    continue
                if e == 0x0A:
                    i += 1
                    continue
                out.append({0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12}.get(e, e))
                i += 1
                continue
            if c == 0x28:
                depth += 1
            elif c == 0x29:
                depth -= 1
                if depth == 0:
                    return PStr(bytes(out)), i + 1
            out.append(c)
            i += 1
        return PStr(bytes(out)), n


# --- filters ------------------------------------------------------------------

def _flate(data: bytes, limit: int) -> bytes:
    for wbits in (15, -15):
        d = zlib.decompressobj(wbits)
        try:
            out = d.decompress(data, limit)
            return out
        except zlib.error:
            continue
    # truncated / corrupt: keep what inflates
    d = zlib.decompressobj()
    out = bytearray()
    for k in range(0, len(data), 1024):
        try:
            out += d.decompress(data[k:k + 1024], limit - len(out))
        except zlib.error:
            break
        if len(out) >= limit:
            break
    if not out:
        raise ValueError("flate")
    return bytes(out)


def _lzw(data: bytes, early: int = 1, limit: int = _MAX_STREAM_OUT) -> bytes:
    out = bytearray()
    table = [bytes([i]) for i in range(256)] + [b"", b""]
    width, bitpos, prev = 9, 0, b""
    total = len(data) * 8
    while bitpos + width <= total:
        byte, off = divmod(bitpos, 8)
        chunk = int.from_bytes(data[byte:byte + 3].ljust(3, b"\0"), "big")
        code = (chunk >> (24 - off - width)) & ((1 << width) - 1)
        bitpos += width
        if code == 256:
            table = table[:258]
            width, prev = 9, b""
            continue
        if code == 257:
            break
        if code < len(table):
            entry = table[code]
            if prev:
                table.append(prev + entry[:1])
        elif prev:
            entry = prev + prev[:1]
            table.append(entry)
        else:
            break
        out += entry
        if len(out) > limit:
            break
        prev = entry
        if len(table) + early >= (1 << width) and width < 12:
            width += 1
    return bytes(out)


def _a85(data: bytes) -> bytes:
    s = re.sub(rb"\s", b"", data)
    if s.startswith(b"<~"):
        s = s[2:]
    end = s.find(b"~>")
    if end >= 0:
        s = s[:end]
    return base64.a85decode(s, adobe=False, ignorechars=b" \t\n\r\x0b")


def _ahx(data: bytes) -> bytes:
    hx = re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">")[0])
    if len(hx) % 2:
        hx += b"0"
    return bytes.fromhex(hx.decode())


def _rl(data: bytes) -> bytes:
    out, i = bytearray(), 0
    while i < len(data):
        n = data[i]
        if n == 128:
            break
        if n < 128:
            out += data[i + 1:i + 2 + n]
            i += n + 2
        else:
            out += data[i + 1:i + 2] * (257 - n)
            i += 2
    return bytes(out)


def _predict(data: bytes, parms: dict[str, Any]) -> bytes:
    pred = parms.get("Predictor") or 1
    if not isinstance(pred, int) or pred < 2:
        return data
    cols = parms.get("Columns") or 1
    colors = parms.get("Colors") or 1
    bpc = parms.get("BitsPerComponent") or 8
    if not all(isinstance(x, int) and x > 0 for x in (cols, colors, bpc)):
        return data
    bpp = max(1, colors * bpc // 8)
    row = (cols * colors * bpc + 7) // 8
    if pred == 2:
        out = bytearray(data)
        for r in range(0, len(out), row):
            for k in range(r + bpp, min(r + row, len(out))):
                out[k] = (out[k] + out[k - bpp]) & 0xFF
        return bytes(out)
    out = bytearray()
    prev = bytearray(row)
    i = 0
    while i + 1 + row <= len(data) + 1 and i < len(data):
        ft = data[i]
        cur = bytearray(data[i + 1:i + 1 + row].ljust(row, b"\0"))
        for k in range(row):
            left = cur[k - bpp] if k >= bpp else 0
            up = prev[k]
            ul = prev[k - bpp] if k >= bpp else 0
            if ft == 1:
                cur[k] = (cur[k] + left) & 0xFF
            elif ft == 2:
                cur[k] = (cur[k] + up) & 0xFF
            elif ft == 3:
                cur[k] = (cur[k] + (left + up) // 2) & 0xFF
            elif ft == 4:
                p = left + up - ul
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - ul)
                cur[k] = (cur[k] + (left if pa <= pb and pa <= pc else up if pb <= pc else ul)) & 0xFF
        out += cur
        prev = cur
        i += 1 + row
    return bytes(out)


_FILTER_ALIAS = {"Fl": "FlateDecode", "LZW": "LZWDecode", "AHx": "ASCIIHexDecode",
                 "A85": "ASCII85Decode", "RL": "RunLengthDecode", "DCT": "DCTDecode",
                 "CCF": "CCITTFaxDecode"}
_IMAGE = {"DCTDecode", "JPXDecode", "JBIG2Decode", "CCITTFaxDecode", "Crypt"}


def decode_stream(raw: bytes, dct: dict[str, Any], limit: int = _MAX_STREAM_OUT) -> tuple[bytes, list[str], str]:
    """``(data, filters, error)`` — data as far as the filter chain decodes."""
    flt = dct.get("Filter")
    filters = [flt] if isinstance(flt, Name) else [f for f in (flt or []) if isinstance(f, Name)]
    filters = [_FILTER_ALIAS.get(f, f) for f in filters]
    parms = dct.get("DecodeParms") or dct.get("DP")
    plist = parms if isinstance(parms, list) else [parms] * len(filters)
    data = raw
    for k, f in enumerate(filters):
        p = plist[k] if k < len(plist) and isinstance(plist[k], dict) else {}
        try:
            if f == "FlateDecode":
                data = _predict(_flate(data, limit), p)
            elif f == "LZWDecode":
                data = _predict(_lzw(data, p.get("EarlyChange", 1) if isinstance(p.get("EarlyChange"), int) else 1,
                                     limit), p)
            elif f == "ASCIIHexDecode":
                data = _ahx(data)
            elif f == "ASCII85Decode":
                data = _a85(data)
            elif f == "RunLengthDecode":
                data = _rl(data)
            elif f in _IMAGE:
                return data, filters, ""
            else:
                return data, filters, f"unknown filter {f}"
        except Exception as exc:  # noqa: BLE001  (a broken stream must not stop the parse)
            return data, filters, f"{f}: {exc}"[:200]
        data = data[:limit]
    return data, filters, ""


# --- objects ------------------------------------------------------------------

class PdfObject:
    __slots__ = (
        "container",
        "filters",
        "gen",
        "num",
        "offset",
        "raw_stream",
        "stream",
        "stream_error",
        "value",
        "version",
    )

    def __init__(self, num: int, gen: int, offset: int, version: int, value: Any) -> None:
        self.num, self.gen, self.offset, self.version, self.value = num, gen, offset, version, value
        self.raw_stream: bytes | None = None
        self.stream: bytes | None = None
        self.filters: list[str] = []
        self.stream_error = ""
        self.container: int | None = None

    @property
    def dict(self) -> dict[str, Any]:
        return self.value if isinstance(self.value, dict) else {}


_OBJ_HEAD = re.compile(rb"(?<![0-9])(\d{1,10})\s+(\d{1,5})\s+obj(?![A-Za-z])")
_EOF = re.compile(rb"%%EOF")


class PdfFile:
    def __init__(self, data: bytes) -> None:
        self.data = data[:_MAX_INPUT]
        self.names: list[Name] = []
        self.objects: list[PdfObject] = []
        self.eofs = [m.end() for m in _EOF.finditer(self.data)]
        self.errors: list[str] = []
        self._budget = _TOTAL_OUT
        self._parse()
        self.latest: dict[int, PdfObject] = {}
        for o in self.objects:
            cur = self.latest.get(o.num)
            if cur is None or (o.version, o.container is None) >= (cur.version, cur.container is None):
                self.latest[o.num] = o
        self._streams()
        self._objstms()

    def version_of(self, offset: int) -> int:
        return sum(1 for e in self.eofs if e <= offset)

    def _parse(self) -> None:
        lx = _Lexer(self.data, self.names)
        pos = 0
        while len(self.objects) < _MAX_OBJECTS:
            m = _OBJ_HEAD.search(self.data, pos)
            if not m:
                break
            num, gen = int(m.group(1)), int(m.group(2))
            nxt = _OBJ_HEAD.search(self.data, m.end())
            lx.n = nxt.start() if nxt else len(self.data)     # a broken object stops at the next one
            try:
                val, i = lx.value(m.end())
            except (ValueError, IndexError, RecursionError):
                pos = m.end()
                continue
            finally:
                lx.n = len(self.data)
            obj = PdfObject(num, gen, m.start(), self.version_of(m.start()), val)
            j = lx.ws(i)
            if self.data.startswith(b"stream", j):
                k = j + 6
                if self.data[k:k + 2] == b"\r\n":
                    k += 2
                elif self.data[k:k + 1] in (b"\n", b"\r"):
                    k += 1
                obj.raw_stream = self._stream_bytes(obj, k)
                i = k + len(obj.raw_stream)
            self.objects.append(obj)
            end = self.data.find(b"endobj", i)
            nxt = _OBJ_HEAD.search(self.data, i)
            pos = max(i, m.end()) if end < 0 or (nxt and nxt.start() < end) else end + 6

    def _stream_bytes(self, obj: PdfObject, start: int) -> bytes:
        length = obj.dict.get("Length")
        end = self.data.find(b"endstream", start)
        if isinstance(length, int) and 0 <= length and start + length <= len(self.data):
            tail = self.data[start + length:start + length + 20].lstrip(_WS)
            if tail.startswith(b"endstream"):
                return self.data[start:start + length]
        if end < 0:
            return self.data[start:start + _MAX_STREAM_OUT]
        raw = self.data[start:end]
        # a Length kept as a reference resolves later; trim the EOL before endstream
        return raw[:-2] if raw.endswith(b"\r\n") else raw[:-1] if raw.endswith((b"\n", b"\r")) else raw

    def _streams(self) -> None:
        for o in self.objects:
            if o.raw_stream is None:
                continue
            ln = o.dict.get("Length")
            if isinstance(ln, Ref):
                lo = self.latest.get(ln.num)
                if lo is not None and isinstance(lo.value, int) and 0 <= lo.value < len(o.raw_stream):
                    o.raw_stream = o.raw_stream[:lo.value]
            self._decode(o)

    def _decode(self, o: PdfObject) -> None:
        if self._budget <= 0 or o.raw_stream is None:
            o.stream_error = "decode budget exhausted"
            return
        if o.dict.get("Type") in ("XRef",) and not o.dict.get("Filter"):
            o.stream = o.raw_stream
            return
        o.stream, o.filters, o.stream_error = decode_stream(o.raw_stream, o.dict,
                                                            min(_MAX_STREAM_OUT, self._budget))
        self._budget -= len(o.stream or b"")

    def _objstms(self) -> None:
        for o in list(self.objects):
            if o.dict.get("Type") != "ObjStm" or not o.stream:
                continue
            n, first = o.dict.get("N"), o.dict.get("First")
            if not isinstance(n, int) or not isinstance(first, int):
                continue
            head = re.findall(rb"\d+", o.stream[:first])
            pairs = [(int(head[k]), int(head[k + 1])) for k in range(0, min(len(head), 2 * n) - 1, 2)]
            lx = _Lexer(o.stream, self.names)
            for num, off in pairs:
                try:
                    val, _ = lx.value(first + off)
                except (ValueError, IndexError, RecursionError):
                    continue
                inner = PdfObject(num, 0, o.offset, o.version, val)
                inner.container = o.num
                self.objects.append(inner)
                cur = self.latest.get(num)
                if cur is None or cur.version <= o.version:
                    self.latest[num] = inner

    def resolve(self, v: Any, depth: int = 0) -> Any:
        while isinstance(v, Ref) and depth < 16:
            o = self.latest.get(v.num)
            if o is None:
                return None
            v = o.value
            depth += 1
        return v

    def obj_of(self, v: Any) -> PdfObject | None:
        return self.latest.get(v.num) if isinstance(v, Ref) else None


# --- rendering ----------------------------------------------------------------

def render(v: Any, limit: int = _DUMP) -> str:
    out: list[str] = []
    size = 0

    def w(s: str) -> None:
        nonlocal size
        if size < limit:
            out.append(s)
            size += len(s)

    def go(x: Any, depth: int) -> None:
        if depth > 12:
            w("…")
        elif isinstance(x, dict):
            w("<<")
            for k, val in x.items():
                w(f" {getattr(k, 'raw', '/' + k)} ")
                go(val, depth + 1)
            w(" >>")
        elif isinstance(x, list):
            w("[")
            for val in x:
                w(" ")
                go(val, depth + 1)
            w(" ]")
        elif isinstance(x, Name):
            w(x.raw or "/" + x)
        elif isinstance(x, PStr):
            w(f"({text(x)[:400]})" if not x.hexa else f"<{x[:200].hex()}>")
        elif isinstance(x, Ref):
            w(f"{x[0]} {x[1]} R")
        elif x is None:
            w("null")
        elif isinstance(x, bool):
            w("true" if x else "false")
        else:
            w(str(x))

    go(v, 0)
    s = "".join(out)
    return s[:limit] + ("…" if len(s) > limit else "")


def text(b: bytes | None) -> str:
    """PDF text string: UTF-16 with BOM, else PDFDoc ≈ latin-1."""
    if not b:
        return ""
    if b[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return b[2:].decode("utf-16-be" if b[:2] == b"\xfe\xff" else "utf-16-le", "replace")
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8", "replace")
    return b.decode("latin-1")


# --- analysis -----------------------------------------------------------------

PDFID_KEYS = ("/Page", "/Encrypt", "/ObjStm", "/JS", "/JavaScript", "/AA", "/OpenAction", "/AcroForm",
              "/JBIG2Decode", "/RichMedia", "/Launch", "/EmbeddedFile", "/XFA", "/URI", "/SubmitForm",
              "/GoToR", "/GoToE", "/ImportData", "/Colors > 2^24")
TRIGGERS = ("OpenAction", "AA", "Names", "AcroForm")
ACTIONS = ("JS", "JavaScript", "Launch", "SubmitForm", "ImportData", "URI", "GoToR", "GoToE", "Rendition")
ELEMENTS = ("EmbeddedFile", "EmbeddedFiles", "JBIG2Decode", "RichMedia", "XFA", "U3D", "PRC", "Flash",
            "ObjStm", "Encrypt")
# Elements and JavaScript APIs tied to known Acrobat CVEs (the classic peepdf set).
CVE_ELEMENTS = {"JBIG2Decode": ["CVE-2009-0658"], "Colors > 2^24": ["CVE-2009-3459"],
                "U3D": ["CVE-2009-3953", "CVE-2011-2462"], "PRC": ["CVE-2011-4369"]}
CVE_JS = {
    r"Collab\s*\.\s*collectEmailInfo": "CVE-2007-5659",
    r"util\s*\.\s*printf": "CVE-2008-2992",
    r"getAnnots": "CVE-2009-1492",
    r"Collab\s*\.\s*getIcon": "CVE-2009-0927",
    r"spell\s*\.\s*customDictionaryOpen": "CVE-2009-1493",
    r"media\s*\.\s*newPlayer": "CVE-2009-4324",
    r"printSeps": "CVE-2010-4091",
}


def _walk(v: Any, depth: int = 0):
    if depth > _MAX_DEPTH:
        return
    yield v
    if isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _walk(x, depth + 1)
    elif isinstance(v, list):
        for x in v:
            yield from _walk(x, depth + 1)


def _dicts(v: Any, depth: int = 0):
    if depth > _MAX_DEPTH:
        return
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from _dicts(x, depth + 1)
    elif isinstance(v, list):
        for x in v:
            yield from _dicts(x, depth + 1)


def _keys(o: PdfObject) -> set[str]:
    out = set()
    for x in _walk(o.value):
        if isinstance(x, Name):
            out.add(str(x))
    for d in _dicts(o.value):
        c = d.get("Colors")
        if isinstance(c, int) and c > 2 ** 24:
            out.add("Colors > 2^24")
    return out


def _string_or_stream(pdf: PdfFile, v: Any) -> str:
    o = pdf.obj_of(v)
    if o is not None and o.stream is not None:
        return text(o.stream)
    v = pdf.resolve(v)
    if isinstance(v, PStr):
        return text(v)
    if isinstance(v, dict):                          # file specification
        for k in ("UF", "F", "DOS", "Unix", "Mac"):
            if isinstance(v.get(k), PStr):
                return text(v[k])
    return ""


def _counts(pdf: PdfFile) -> dict[str, Any]:
    d = pdf.data
    counts: dict[str, Any] = {"header": (re.search(rb"%PDF-\d\.\d", d[:1024]) or [b""])[0].decode() or None}
    for kw in ("obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref"):
        counts[kw] = len(re.findall(rb"(?<![A-Za-z])" + kw.encode() + rb"(?![A-Za-z])", d))
    by: dict[str, list[int]] = {}
    for nm in pdf.names:
        k = "/" + nm
        c = by.setdefault(k, [0, 0])
        c[0] += 1
        c[1] += nm.obfuscated
    keys = {}
    for k in PDFID_KEYS:
        if k == "/Colors > 2^24":
            n = sum(1 for o in pdf.objects for dd in _dicts(o.value)
                    if isinstance(dd.get("Colors"), int) and dd["Colors"] > 2 ** 24)
            keys[k] = {"count": n, "obfuscated": 0}
        else:
            c = by.get(k, [0, 0])
            keys[k] = {"count": c[0], "obfuscated": c[1]}
    counts["keywords"] = keys
    # peepdf-style triggers: the objects whose dictionary carries them (with the object stream they sit in)
    trig: dict[str, list[int]] = {}
    for o in pdf.objects:
        for dd in _dicts(o.value):
            for k in ("OpenAction", "AA", "Names", "AcroForm"):
                if k in dd:
                    for n in (o.num, o.container):
                        if n is not None and n not in trig.setdefault("/" + k, []):
                            trig["/" + k].append(n)
    counts["triggers"] = {k: sorted(v)[:50] for k, v in trig.items()}
    counts["obfuscated_names"] = sorted({nm.raw for nm in pdf.names if nm.obfuscated})[:50]
    last = pdf.eofs[-1] if pdf.eofs else len(d)
    counts["after_last_eof"] = len(d[last:].strip(_WS)) if pdf.eofs else 0
    counts["eof_markers"] = len(pdf.eofs)
    counts["in_object_streams"] = sum(1 for o in pdf.objects if o.container is not None)
    return counts


def analyze(data: bytes) -> dict[str, Any]:
    pdf = PdfFile(data)
    nver = max([len(pdf.eofs)] + [o.version + 1 for o in pdf.objects] + [1])
    versions: list[dict[str, Any]] = [
        {"version": v, "type": "original" if v == 0 else "update", "objects": 0, "triggers": {},
         "actions": {}, "elements": {}, "js_objects": [], "urls": []} for v in range(nver)]
    javascript: list[dict[str, Any]] = []
    seen_js: set[str] = set()
    uris: list[str] = []
    launches: list[dict[str, str]] = []
    embedded: list[dict[str, Any]] = []
    dumps: dict[str, list[dict[str, Any]]] = {}
    cves: dict[str, set[str]] = {}

    def add_js(code: str, where: str, obj: PdfObject) -> None:
        if code.strip() and code not in seen_js and len(javascript) < _MAX_JS:
            seen_js.add(code)
            javascript.append({"object": obj.num, "version": obj.version, "where": where,
                               "in_object_stream": obj.container, "code": code[:200_000]})
            for rx, cve in CVE_JS.items():
                if re.search(rx, code):
                    cves.setdefault(cve, set()).add(rx.replace("\\s*", "").replace("\\", ""))

    for o in pdf.objects:
        ver = versions[min(o.version, len(versions) - 1)]
        ver["objects"] += 1
        keys = _keys(o)
        for group, names in (("triggers", TRIGGERS), ("actions", ACTIONS), ("elements", ELEMENTS)):
            for k in names:
                if k in keys and (k != "Names" or "JavaScript" in keys or "EmbeddedFiles" in keys):
                    ids = ver[group].setdefault("/" + k, [])
                    if o.num not in ids:
                        ids.append(o.num)
        for k in keys:
            for cve in CVE_ELEMENTS.get(k, []):
                cves.setdefault(cve, set()).add("/" + k)
        for k in sorted(keys & {"JS", "JavaScript", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI",
                                "SubmitForm", "GoToR", "GoToE", "RichMedia", "XFA", "ImportData"}):
            lst = dumps.setdefault("/" + k, [])
            if len(lst) < _MAX_DUMPS:
                lst.append({"object": o.num, "generation": o.gen, "version": o.version,
                            "in_object_stream": o.container, "dict": render(o.value),
                            "filters": o.filters, "stream": text(o.stream[:_DUMP]) if o.stream else "",
                            "stream_error": o.stream_error})
        for dd in _dicts(o.value):
            if "JS" in dd:
                add_js(_string_or_stream(pdf, dd["JS"]), "/JS", o)
            if dd.get("S") == "URI" and "URI" in dd:
                u = pdf.resolve(dd["URI"])
                if isinstance(u, PStr) and text(u) not in uris:
                    uris.append(text(u))
                    ver["urls"].append(text(u))
            if dd.get("S") == "Launch":
                win = pdf.resolve(dd.get("Win"))
                prog = _string_or_stream(pdf, (win or {}).get("F") if isinstance(win, dict) else dd.get("F"))
                if not prog and "F" in dd:
                    prog = _string_or_stream(pdf, dd["F"])
                params = _string_or_stream(pdf, win.get("P")) if isinstance(win, dict) and "P" in win else ""
                launches.append({"object": str(o.num), "program": prog, "parameters": params})
            if dd.get("S") in ("SubmitForm", "GoToR", "GoToE", "ImportData") and "F" in dd:
                tgt = _string_or_stream(pdf, dd["F"])
                if tgt and re.match(r"(?i)https?://", tgt) and tgt not in uris:
                    uris.append(tgt)
                    ver["urls"].append(tgt)
            ef = pdf.resolve(dd.get("EF"))
            if isinstance(ef, dict):
                fname = _string_or_stream(pdf, dd.get("UF") or dd.get("F")) if ("UF" in dd or "F" in dd) else ""
                for v in ef.values():
                    eo = pdf.obj_of(v)
                    if eo is not None and eo.stream is not None and len(embedded) < 100:
                        embedded.append({"object": eo.num, "filename": fname, "size": len(eo.stream),
                                         "sha256": hashlib.sha256(eo.stream).hexdigest(),
                                         "magic": eo.stream[:4].hex()})
    for j in javascript:
        ids = versions[min(j["version"], len(versions) - 1)]["js_objects"]
        if j["object"] not in ids:
            ids.append(j["object"])
    hidden = sorted({o.num for o in pdf.objects if o.container is not None
                     and _keys(o) & {"JS", "JavaScript", "Launch"}})          # (links and page data live there in any PDF since 1.5)
    return {
        "objects": len(pdf.objects), "streams": sum(1 for o in pdf.objects if o.raw_stream is not None),
        "stream_errors": sorted({o.stream_error for o in pdf.objects if o.stream_error})[:20],
        "versions": versions, "counts": _counts(pdf),
        "cves": sorted(f"{c} ({', '.join(sorted(w))})" for c, w in cves.items()),
        "cve_ids": sorted(cves), "javascript": javascript, "uris": uris[:500], "launch": launches[:50],
        "embedded": embedded, "dumps": dumps, "hidden_in_objstm": hidden,
    }
