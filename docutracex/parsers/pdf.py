"""PDF static analysis.

Forensically-minded and robust against malformed/hostile PDFs: the core is a
bounded RAW byte scan for dangerous tokens (the way pdfid works), so a broken
object tree never blinds us. On top of that, pypdf is used best-effort for
metadata, embedded-file extraction and the names tree, and pdfminer for a
bounded text sample (fed to the IOC phase). Nothing is executed and no
JavaScript is run.

Detections: automatic actions (/OpenAction, /AA), code (/JavaScript, /JS),
process launch (/Launch), external/remote targets (/URI, /SubmitForm, /GoToR),
embedded payloads (/EmbeddedFile), forms (/AcroForm, /XFA), multimedia
(/RichMedia), object streams hiding content (/ObjStm), encryption (/Encrypt),
risky codecs (/JBIG2Decode), and name-obfuscation via hex escapes (e.g.
``/J#61vaScript``). Incremental updates are counted from the EOF markers.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from ..logging_config import get_logger

log = get_logger(__name__)

_SCAN_BOUND = 30 * 1024 * 1024   # cap the raw scan at 30 MiB
_TEXT_BOUND = 20000
_MAX_URIS = 500
_MAX_EMBEDDED = 100

# token -> (rule, severity, note)
_KEYWORDS: dict[str, tuple[str, str, str]] = {
    "/OpenAction": ("open_action", "low", "Says where or how it opens (an action, when there is one, has its own finding)"),
    "/AA": ("additional_actions", "medium", "Additional (event) actions"),
    "/JavaScript": ("javascript", "medium", "Embedded JavaScript"),
    "/JS": ("js", "low", "Embedded JavaScript (/JS)"),
    "/Launch": ("launch", "high", "Launches an external program"),
    "/EmbeddedFile": ("embedded_file", "low", "Carries an embedded file"),
    "/XFA": ("xfa", "medium", "XFA form (scriptable)"),
    "/AcroForm": ("acroform", "low", "Interactive form"),
    "/URI": ("uri", "low", "External URI action"),
    "/SubmitForm": ("submit_form", "medium", "Submits form data to a URL"),
    "/GoToR": ("goto_remote", "medium", "Jumps to a remote document"),
    "/RichMedia": ("rich_media", "medium", "Embedded multimedia (Flash/video)"),
    "/ObjStm": ("object_stream", "low", "Object streams (can hide content)"),
    "/JBIG2Decode": ("jbig2", "info", "JBIG2 codec (what scanners use for black and white pages)"),
    "/Encrypt": ("encrypted", "low", "Encrypted document"),
}
# trace: gmzpt
# the content of the streams is not the document's structure: three letters turn up by chance in compressed data
_STREAMS = re.compile(rb"(?<!end)stream\r?\n.*?(?=endstream)", re.DOTALL)
_URI_IN_PDF = re.compile(rb"/URI\s*\(([^)]{1,2000})\)")
_HTTP_IN_PDF = re.compile(rb"https?://[^\s()<>\"'\]]{3,2000}")
_PDF_HEADER = re.compile(rb"%PDF-(\d\.\d)")
_OBJ_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj", re.DOTALL)
_JS_STR = re.compile(rb"/JS\s*\((.*?)(?<!\\)\)", re.DOTALL)
_JS_HEX = re.compile(rb"/JS\s*<([0-9A-Fa-f\s]+)>")
_OBJ_SNIPPET = 1500
_MAX_OBJECTS = 500
_MAX_JS = 50


def _finding(rule: str, severity: str, detail: str, location: str = "pdf") -> dict[str, Any]:
    return {"tool": "pdf", "rule": rule, "severity": severity, "detail": detail, "location": location}


def _count(data: bytes, token: bytes) -> int:
    """How many times the name appears whole: ``/AA`` is not the start of a font called ``/AAAAAB+Calibri``."""
    return len(re.findall(re.escape(token) + rb"(?![A-Za-z0-9+_#.\-])", data))


def _extract_metadata(path: Path, result: dict[str, Any]) -> None:
    try:
        from pypdf import PdfReader
        reader = PdfReader(str(path), strict=False)
        result["encrypted"] = bool(getattr(reader, "is_encrypted", False))
        try:
            result["page_count"] = len(reader.pages)
        except Exception:  # noqa: BLE001
            pass
        meta = reader.metadata or {}
        md = {}
        for k in ("/Title", "/Author", "/Subject", "/Creator", "/Producer",
                  "/CreationDate", "/ModDate", "/Keywords"):
            v = meta.get(k)
            if v:
                md[k.lstrip("/").lower()] = str(v)
        result["metadata"] = md
    except Exception as exc:  # noqa: BLE001
        result["metadata_error"] = str(exc)


def _extract_embedded(path: Path, extracted_dir: Path | None, result: dict[str, Any]) -> None:
    """Extract /EmbeddedFiles via pypdf (best-effort) for recursion + hashing."""
    if extracted_dir is None:
        return
    try:
        from pypdf import PdfReader
        reader = PdfReader(str(path), strict=False)
        names = reader.attachments or {}
    # rev: gmzpt
    except Exception as exc:  # noqa: BLE001
        result["embedded_error"] = str(exc)
        return
    out_dir = extracted_dir / "pdf_embedded"
    for fname, blobs in list(names.items())[:_MAX_EMBEDDED]:
        try:
            data = blobs[0] if isinstance(blobs, list) and blobs else (blobs or b"")
            if not isinstance(data, (bytes, bytearray)):
                continue
            out_dir.mkdir(parents=True, exist_ok=True)
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(fname))[:120] or "embedded"
            dest = out_dir / f"{len(result['embedded']):02d}_{safe}"
            dest.write_bytes(bytes(data))
            result["embedded"].append({
                "filename": str(fname), "size_bytes": len(data),
                "sha256": hashlib.sha256(bytes(data)).hexdigest(),
                "stored_path": dest.relative_to(extracted_dir.parent).as_posix(),
            })
        except Exception:  # noqa: BLE001
            continue


def _hidden_text(data: bytes, extracted_dir: Path | None, result: dict[str, Any]) -> None:
    """A program or a script that the PDF carries and no reader shows: after its end, or as Base64 text that a script looks for by a mark.
    The PDF opens as an ordinary one, and the shortcut that brought it takes the rest."""
    from .. import media, stego
    last = data.rfind(b"%%EOF")
    tail = data[last + 5:] if last >= 0 else b""
    got: tuple[str, bytes, str] | None = None
    if len(tail) >= 32:
        body = tail.lstrip(b"\0\r\n\t ")
        for how, out in stego._decodings(body, []):
            kind = stego.identify(out)
            if kind and kind[0] not in ("script", "pdf"):
                got = (f"after its end: {how}", out[:kind[1]], kind[0])
                break
        script = None if got else media.as_script(body)
        if script:
            got = ("after its end", script[1], script[0])
        got = got or next(((f"after its end: {how}", out, kind) for how, out, kind in media.marked(tail, [])), None)
    if not got:
        plain = _STREAMS.sub(b"stream\n", data[:32 * 1024 * 1024])                 # between its objects
        got = next(((how, out, kind) for how, out, kind in media.marked(plain, []) if kind not in ("pdf", "gz")), None)
    if not got:
        return
    how, payload, kind = got
    entry = {"filename": f"hidden.{kind}", "size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(), "origin": how}
    if extracted_dir is not None:
        folder = extracted_dir / "pdf_embedded"
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / f"{len(result['embedded']):02d}_hidden.{kind}"
        dest.write_bytes(payload)
        entry["stored_path"] = dest.relative_to(extracted_dir.parent).as_posix()
    result["embedded"].append(entry)
    result["findings"].append(_finding("pdf_hidden_payload", "high", f"It carries a {'script' if kind in ('ps1', 'js', 'py', 'sh', 'bat', 'php', 'hta', 'html', 'txt') else 'file'} ({kind}) that a PDF reader does not show, {how}"))


def _unescape_pdf_string(raw: bytes) -> str:
    s = raw.decode("latin-1", "replace")
    for a, b in (("\\n", "\n"), ("\\r", "\r"), ("\\t", "\t"),
                 ("\\(", "("), ("\\)", ")"), ("\\\\", "\\")):
        s = s.replace(a, b)
    return s


def _extract_javascript(data: bytes, result: dict[str, Any]) -> None:
    """Pull the actual JavaScript out of /JS literal and hex strings."""
    js: list[dict[str, str]] = []
    for m in _JS_STR.finditer(data):
        if len(js) >= _MAX_JS:
            break
        code = _unescape_pdf_string(m.group(1))
        if code.strip():
            js.append({"encoding": "literal", "code": code[:8000]})
    for m in _JS_HEX.finditer(data):
        if len(js) >= _MAX_JS:
            break
        try:
            raw = bytes.fromhex(re.sub(rb"\s", b"", m.group(1)).decode())
            # a text string: UTF-16BE behind its mark, one byte per character without it
            code = raw[2:].decode("utf-16-be", "replace") if raw[:2] == b"\xfe\xff" else raw.decode("latin-1")
        except ValueError:
            code = ""
        if code.strip():
            js.append({"encoding": "hex", "code": code[:8000]})
    result["javascript"] = js
    if js:
        result["findings"].append(_finding("javascript_extracted", "medium",
            f"{len(js)} JavaScript block(s) extracted", "javascript"))


def _extract_objects(data: bytes, result: dict[str, Any]) -> None:
    """Keep EVERY object with a bounded text snippet of its dictionary, for the
    collapsible view. Dangerous ones (carrying a flagged token) are marked and
    listed first so the suspicious ones stay prominent while all are browsable."""
    objs: list[dict[str, Any]] = []
    whole: list[str] = []                       # every object's dictionary whole (Complete content)
    for m in _OBJ_RE.finditer(data):
        body = m.group(3)
        dangerous = [k for k in _KEYWORDS if k.encode() in body]
        has_stream = b"stream" in body
        dict_part = body.split(b"stream", 1)[0]
        snippet = dict_part.decode("latin-1", "replace").strip()
        whole.append(f"{m.group(1).decode()} {m.group(2).decode()} obj" + (" (has a stream)" if has_stream else "")
                     + f"\n{snippet}\n")
        if len(objs) >= _MAX_OBJECTS:
            continue
        # A short "type" hint from the dictionary, for the summary line.
        tmatch = re.search(r"/Type\s*/([A-Za-z0-9]+)", snippet)
        objs.append({
            "id": f"{m.group(1).decode()} {m.group(2).decode()} obj",
            "type": tmatch.group(1) if tmatch else "",
            "dangerous": dangerous,
            "has_stream": has_stream,
            "snippet": snippet[:_OBJ_SNIPPET],
            "snippet_truncated": len(snippet) > _OBJ_SNIPPET,
        })
    # Dangerous objects first, then the rest in document order.
    objs.sort(key=lambda o: (0 if o["dangerous"] else 1))
    result["objects"] = objs
    result["object_count"] = len(objs)
    if len(whole) > len(objs) or any(o["snippet_truncated"] for o in objs):
        from .. import toolrun
        full = toolrun.keep_full("\n".join(whole), "pdf objects")
        if full:
            result["objects_full"] = full
            result["objects_total"] = len(whole)
    result["suspicious_object_count"] = sum(1 for o in objs if o["dangerous"])


def _extract_text(path: Path, result: dict[str, Any]) -> None:
    try:
        from pdfminer.high_level import extract_text
        text = extract_text(str(path)) or ""                # every page
        from .. import toolrun
        toolrun.keep_field(result, "text_sample", text, _TEXT_BOUND, f"pdf text {path.name}")
        result["text_length"] = len(text)
    except Exception as exc:  # noqa: BLE001
        result["text_error"] = str(exc)


def analyze(original_path: Path, extracted_dir: Path | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "module": "pdf", "format": "pdf", "status": "ok",
        "version": None, "keyword_counts": {}, "incremental_updates": 0,
        "uris": [], "embedded": [], "metadata": {}, "javascript": [], "objects": [],
        "text_sample": "", "findings": [],
    }
    try:
        with original_path.open("rb") as fh:
            data = fh.read(_SCAN_BOUND)
    except OSError as exc:
        result["status"] = "error"
        result["findings"].append(_finding("read_error", "medium", str(exc)))
        return result

    # trace: gmzpt
    m = _PDF_HEADER.search(data[:1024])
    result["version"] = m.group(1).decode() if m else None
    if not m and not data.lstrip().startswith(b"%PDF"):
        result["findings"].append(_finding("no_pdf_header", "medium",
                                            "No %PDF header near the start"))

    # Dangerous keyword counts + findings.
    counts: dict[str, int] = {}
    bare = _STREAMS.sub(b"stream\n", data)
    for token, (rule, sev, note) in _KEYWORDS.items():
        n = _count(bare, token.encode())
        if n:
            counts[token] = n
            result["findings"].append(_finding(rule, sev, f"{note} (×{n})"))
    result["keyword_counts"] = counts

    # High-confidence combo: auto-run code.
    if counts.get("/OpenAction") and (counts.get("/JavaScript") or counts.get("/JS")):
        result["findings"].append(_finding("auto_javascript", "high",
            "/OpenAction together with JavaScript — code runs on open"))

    # Names written with escapes: a comma or an accent in the name of a font is ordinary, a letter of /JavaScript is not.
    from . import pdf_rules
    active, odd = pdf_rules.hidden_names(bare)
    if active:
        result["findings"].append(_finding("hex_obfuscated_name", "high",
            f"{len(active)} active name(s) written with escapes so that scanners do not see them: {', '.join(active[:6])}"))
    elif odd >= 5:
        result["findings"].append(_finding("hex_obfuscated_name", "medium",
            f"{odd} name(s) with plain letters written as escapes (evasion)"))

    # Incremental updates (each save appends an EOF marker).
    eofs = data.count(b"%%EOF")
    result["incremental_updates"] = max(0, eofs - 1)
    if eofs - 1 >= 1:
        result["findings"].append(_finding("incremental_update", "low",
            f"{eofs - 1} incremental update(s) appended"))

    # URIs (from /URI actions and raw http(s) in the body).
    uris: list[str] = []
    for mm in _URI_IN_PDF.finditer(data):
        uris.append(mm.group(1).decode("latin-1", "replace").strip())
    for mm in _HTTP_IN_PDF.finditer(data):
        uris.append(mm.group(0).decode("latin-1", "replace").strip())
    seen = set()
    result["uris"] = [u for u in uris if not (u in seen or seen.add(u))][:_MAX_URIS]

    _extract_javascript(data, result)
    _extract_objects(data, result)
    _extract_metadata(original_path, result)
    try:
        from .. import fingerprints
        result["fingerprints"] = fingerprints.pdf(data)
    except Exception:  # noqa: BLE001
        pass
    _extract_embedded(original_path, extracted_dir, result)
    risky = [e["filename"] for e in result["embedded"] if e["filename"].rsplit(".", 1)[-1].lower() in
             (*pdf_rules.PROGRAM_EXT, *pdf_rules.MACRO_EXT)]
    packed = [e["filename"] for e in result["embedded"] if e["filename"].rsplit(".", 1)[-1].lower() in pdf_rules.ARCHIVE_EXT]
    if risky or packed:
        result["findings"].append(_finding("embedded_program", "high" if risky else "medium",
            f"carries a {'program, script or document with macros' if risky else 'compressed file'}: {', '.join((risky or packed)[:6])}"))
    _hidden_text(data, extracted_dir, result)
    _extract_text(original_path, result)

    result["counts"] = {"findings": len(result["findings"])}
    if result["findings"]:
        result["status"] = "ok_with_findings"
    return result
