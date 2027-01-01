"""JavaScript extraction and analysis across every family.

Collects the scripts a case carries, wherever they are:
- PDF: /JS literal/hex strings (pdf parser) and /JS streams (resolved here);
- email: <script> blocks, on*= handlers and javascript: links of the HTML body;
- extracted files: attachments, OLE Package objects, PDF embedded files, nested
  children and ViperMonkey artifacts — .js, .jse (Script Encoder, decoded with
  the own ``script_encoder``), .wsf, .hta, .html/.htm/.svg/.mht...;
- VBA: JScript handed to ScriptControl (``.Language = "JScript"`` + AddCode).

Each script gets a static analysis — dangerous APIs with the exact lines,
obfuscation metrics, simple decoding (base64, %xx/%u, \\x, fromCharCode),
pretty-printing — and a run in the STPyV8 sandbox (js_sandbox.py: separate
process, time limit, only recording host stubs) that unfolds eval/Function
layers and records what the script would do. Nothing touches the host.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import math
import re
import sys
from collections import Counter
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .. import toolrun
from ..logging_config import get_logger
from . import script_rules
from ..config import tmo

log = get_logger(__name__)

_MAX_SCRIPTS = 5000            # scripts analysed per file (every one, in practice)
_MAX_FILES = 300
_MAX_FILE_BYTES = 64 * 1024 * 1024    # a loader carrying a whole PE in a literal
# tag: AeWckx3pKh
_MAX_CODE = 300_000
_MAX_TECH = 8_000_000      # technique detectors are linear; bound only pathological inputs
_KEEP_CODE = 60_000
_SANDBOX_TIMEOUT = tmo(15)
_SANDBOX_OUTPUT = 64 * 1024 * 1024
_PARALLEL_SCRIPTS = 3        # scripts analysed at once (the sandbox is a separate process)
_SCRIPT_EXT = {".js", ".mjs", ".cjs", ".jse", ".wsf", ".hta", ".html", ".htm", ".shtml", ".xhtml", ".svg",
               ".mht", ".mhtml", ".xsl", ".sct", ".wsc"}

# Behaviour patterns live in the shared catalogue (script_rules); this module
# keeps only the JS-specific noise rule used to drop single-hit medium findings.
_MEDIUM_ONLY_IS_NOISE = {"js_redirect"}


def _finding(rule: str, severity: str, detail: str, location: str, evidence: str = "") -> dict:
    return {"tool": "javascript", "rule": rule, "severity": severity, "detail": detail,
            "location": location, "evidence": evidence[:2000]}


# --- extraction ---------------------------------------------------------------------

_SCRIPT_TAG = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_HANDLER = re.compile(r"\bon[a-z]{3,20}\s*=\s*(\"[^\"]{1,4000}\"|'[^']{1,4000}')", re.IGNORECASE)
_JS_LINK = re.compile(r"href\s*=\s*[\"']\s*javascript:([^\"']{1,4000})", re.IGNORECASE)


_CDATA = re.compile(r"^\s*(?://|/\*)?\s*<!\[CDATA\[(?:\s*\*/)?|(?://|/\*)?\s*\]\]>\s*(?:\*/)?\s*$")
_DATA_SCRIPT = re.compile(r"(?i)<script\b[^>]*?\b(?:src|(?:xlink:)?href)\s*=\s*[\"']\s*data:([^,\"']*),([^\"']*)")


def _data_scripts(page: str) -> list[str]:
    """The code of <script src="data:…"> (in an SVG, href): it is in the page, not anywhere else."""
    out = []
    for kind, body in _DATA_SCRIPT.findall(page):
        text = unquote(unescape(body))
        if ";base64" in kind.lower():
            try:
                text = base64.b64decode(re.sub(r"\s", "", text) + "==").decode("utf-8", "replace")
            except ValueError:
                continue
        if text.strip():
            out.append(text)
    return out


def scripts_from_html(html: str, xml: bool = False) -> list[str]:
    """Inline <script> code, the one in a data: address, event handlers and javascript: links. In an SVG (``xml``) the code can be
    in a CDATA section or written with entities: it is given as the browser runs it."""
    out: list[str] = _data_scripts(html)
    for attrs, code in _SCRIPT_TAG.findall(html):
        if "<![CDATA[" in code[:200]:
            code = _CDATA.sub("", code)
        elif xml:
            code = unescape(code)
        lang = re.search(r"language\s*=\s*[\"']?([\w.]+)", attrs, re.IGNORECASE)
        if lang and "vb" in lang.group(1).lower():
            continue  # VBScript blocks (HTA) are not JavaScript
        if code.strip():
            out.append(code)
    handlers = [unescape(h[1:-1]) for h in _HANDLER.findall(html)]
    links = [unescape(x) for x in _JS_LINK.findall(html)]
    extra = handlers + links
    if extra:
        out.append("\n".join(extra))
    return out


def decode_encoded(path: Path) -> dict[str, Any]:
    """A Script Encoder file / page (.vbe, .jse, VBScript.Encode / JScript.Encode blocks)
    → ``{"code", "blocks", "checksum_ok"}``, with the own decoder (script_encoder)."""
    from . import script_encoder
    try:
        text = path.read_bytes()[:_MAX_FILE_BYTES].decode("latin-1")
    except OSError:
        return {"code": "", "blocks": 0, "checksum_ok": None}
    blocks = script_encoder.decode_blocks(text)
    if not blocks:
        # named .vbe / .jse but not encoded (no #@~^ block): the script as it is, not nothing
        raw = path.read_bytes()[:_MAX_FILE_BYTES]
        enc = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
        return {"code": raw.decode(enc, "replace").lstrip("\ufeff"), "blocks": 0,
                "checksum_ok": None, "plain": True}
    return {"code": "\n".join(b["code"] for b in blocks), "blocks": len(blocks),
            "checksum_ok": all(b["checksum_ok"] for b in blocks)}


def _decode_jse(path: Path) -> str:
    return decode_encoded(path)["code"]


def decode_mht(raw: bytes) -> str:
    """Return the HTML of an MHT/MHTML (MIME) container, decoding quoted-printable
    and base64 parts so scripts hidden by MIME encoding become visible."""
    try:
        import email
        msg = email.message_from_bytes(raw)
        parts: list[str] = []
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            if ctype in ("text/html", "text/plain", "application/octet-stream") or "html" in ctype:
                payload = part.get_payload(decode=True)
                if payload:
                    parts.append(payload.decode("utf-8", "replace"))
        if parts:
            return "\n".join(parts)
    except Exception:  # noqa: BLE001
        pass
    try:
        import quopri
        return quopri.decodestring(raw).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return raw.decode("utf-8", "replace")


def _from_file(path: Path, rel: str, force_script: bool = False,
               text_override: str | None = None) -> list[dict[str, Any]]:
    ext = path.suffix.lower()
    try:
        raw = path.read_bytes()[:_MAX_FILE_BYTES]
    except OSError:
        return []
    if ext in (".mht", ".mhtml"):
        html = decode_mht(raw)
        items = [{"kind": "mht", "code": code, "origin": rel, "location": f"file:{rel}", "markup": html}
                 for code in scripts_from_html(html)]
        return items
    text = text_override if text_override is not None else raw.decode("utf-8", "replace")
    if ext not in _SCRIPT_EXT:
        head = text[:65536].lower()
        if "<script" not in head and "<html" not in head:
            if not force_script:
                return []
            return [{"kind": "jscript/js", "code": text, "origin": rel,
                     "location": f"file:{rel}"}] if text.strip() else []
        ext = ".html"
    items: list[dict[str, Any]] = []
    if ext == ".jse" or "#@~^" in text[:4096]:
        dec = decode_encoded(path)
        if dec["code"].strip():
            it = ({"kind": "jscript/js", "code": dec["code"],
                   "note": "named .jse but not Script Encoder output: read as plain JScript"} if dec.get("plain") else
                  {"kind": "jscript-encoded", "code": dec["code"], "note": "decoded from Script Encoder (.jse)"})
            items.append(it)
    elif ext in (".js", ".mjs", ".cjs"):
        items.append({"kind": "jscript/js", "code": text})
    elif ext in (".wsf", ".wsc", ".sct"):
        for attrs, code in _SCRIPT_TAG.findall(text):
            if not re.search(r"vbscript", attrs, re.IGNORECASE) and code.strip():
                items.append({"kind": "wsf-jscript", "code": re.sub(r"^\s*<!\[CDATA\[|\]\]>\s*$", "", code.strip())})
    else:
        for code in scripts_from_html(text, ext == ".svg"):
            items.append({"kind": "hta" if ext == ".hta" else ("svg" if ext == ".svg" else "html"), "code": code, "markup": text})
    for it in items:
        it["origin"] = rel
        it["location"] = f"file:{rel}"
    return items


def _pdf_streams(original: Path) -> list[str]:
    # bhd1Sl5iFX
    """JavaScript held in streams referenced by /JS n 0 R (pypdf, best effort)."""
    out: list[str] = []
    try:
        data = original.read_bytes()[:30 * 1024 * 1024]
        refs = {(int(a), int(b)) for a, b in re.findall(rb"/JS\s+(\d+)\s+(\d+)\s+R", data)}
        if not refs:
            return out
        from pypdf import PdfReader
        from pypdf.generic import IndirectObject
        reader = PdfReader(str(original), strict=False)
        for num, gen in sorted(refs)[:_MAX_SCRIPTS]:
            try:
                obj = IndirectObject(num, gen, reader).get_object()
                code = obj.get_data() if hasattr(obj, "get_data") else str(obj)
                if isinstance(code, bytes):
                    code = code.decode("utf-16") if code[:2] in (b"\xfe\xff", b"\xff\xfe") else code.decode("latin-1")
                if code.strip():
                    out.append(code)
            except Exception:  # noqa: BLE001
                continue
    except Exception:  # noqa: BLE001
        pass
    return out


def _vba_jscript(modules: list[dict[str, Any]]) -> list[str]:
    out = []
    for m in modules or []:
        code = m.get("code") or ""
        if re.search(r"\.Language\s*=\s*\"JScript\"", code, re.IGNORECASE):
            parts = re.findall(r"\.(?:AddCode|ExecuteStatement|Eval)\s*\(?\s*\"((?:[^\"]|\"\")*)\"", code, re.IGNORECASE)
            if parts:
                out.append("\n".join(p.replace('""', '"') for p in parts))
    return out


def collect(original: Path, extracted_dir: Path, modules: dict[str, Any],
            fallback: bool = False, fallback_text: str | None = None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    pdf = modules.get("pdf") or {}
    for i, j in enumerate(pdf.get("javascript") or []):
        items.append({"kind": "pdf", "code": j.get("code") or "", "origin": "PDF /JS string",
                      "location": f"pdf:js#{i + 1}"})
    if pdf:
        known = {j.get("code") for j in pdf.get("javascript") or []}
        for i, code in enumerate(_pdf_streams(original)):
            if code not in known:
                items.append({"kind": "pdf", "code": code, "origin": "PDF /JS stream",
                              "location": f"pdf:js-stream#{i + 1}"})
        # the own PDF object parser also sees /JS inside object streams and
        # behind broken xref tables
        known |= {it["code"] for it in items}
        st = (modules.get("pdftools") or {}).get("structure") or {}
        for i, j in enumerate(st.get("javascript") or []):
            if j.get("code") and j["code"] not in known:
                known.add(j["code"])
                where = " (inside an object stream)" if j.get("in_object_stream") is not None else ""
                items.append({"kind": "pdf", "code": j["code"], "origin": f"PDF object {j.get('object')}{where}",
                              "location": f"pdf:obj#{j.get('object')}"})
    email = modules.get("email") or {}
    for i, code in enumerate(scripts_from_html(email.get("html_source_sample") or "")):
        items.append({"kind": "html", "code": code, "origin": "email HTML body", "location": f"body:script#{i + 1}",
                      "markup": email.get("html_source_sample") or ""})
    olevba = ((modules.get("oletools") or {}).get("tools") or {}).get("olevba") or {}
    for code in _vba_jscript(olevba.get("modules") or []):
        items.append({"kind": "vba-jscript", "code": code, "origin": "JScript inside VBA (ScriptControl)",
                      "location": "vba"})
    if extracted_dir.is_dir():
        from ..codefiles import input_files
        files = input_files(extracted_dir, _MAX_FILES)
        for p in files:
            rel = p.relative_to(extracted_dir.parent).as_posix()
            items += _from_file(p, rel)
    # Standalone script/HTML files analysed directly (e.g. a .hta uploaded as a case).
    if original.suffix.lower() in _SCRIPT_EXT or fallback:
        items += _from_file(original, original.name, force_script=fallback,
                            text_override=fallback_text if fallback else None)
    seen: set[str] = set()
    uniq = []
    for it in items:
        key = it["code"].strip()
        if key and key not in seen:
            seen.add(key)
            uniq.append(it)
    return uniq[:_MAX_SCRIPTS]


# --- analysis ------------------------------------------------------------------------

def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def metrics(code: str) -> dict[str, Any]:
    lines = code.splitlines() or [""]
    longest = max(len(ln) for ln in lines)
    escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|%u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}", code))
    long_strings = len(re.findall(r"[\"'][A-Za-z0-9+/=]{120,}[\"']|[\"'][0-9a-fA-F]{120,}[\"']", code))
    idents = re.findall(r"\b(?:var|let|const|function)\s+(_0x[0-9a-f]+|[A-Za-z_$][\w$]{0,40})", code)
    weird = sum(1 for i in idents if i.startswith("_0x") or (len(i) > 8 and not re.search(r"[aeiou]", i, re.I)))
    score = 0
    score += 2 if longest > 2000 else (1 if longest > 500 else 0)
    score += 2 if escapes > 200 else (1 if escapes > 30 else 0)
    score += 2 if long_strings >= 2 else (1 if long_strings else 0)
    score += 1 if _entropy(code) > 5.3 else 0
    score += 2 if idents and weird / max(1, len(idents)) > 0.5 else 0
    return {"length": len(code), "lines": len(lines), "longest_line": longest, "escapes": escapes,
            "long_strings": long_strings, "entropy": round(_entropy(code), 2),
            "identifiers": len(idents), "random_identifiers": weird, "obfuscation_score": score}


def decode_strings(code: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def printable(s: str) -> bool:
        return bool(s) and sum(ch.isprintable() or ch in "\r\n\t" for ch in s) / len(s) > 0.9

    for m in re.finditer(r"[\"']([A-Za-z0-9+/]{40,}={0,2})[\"']", code):
        try:
            dec = base64.b64decode(m.group(1) + "===").decode("utf-8")
        except Exception:  # noqa: BLE001
            try:
                dec = base64.b64decode(m.group(1) + "===").decode("utf-16-le")
            except Exception:  # noqa: BLE001
                continue
        if printable(dec):
            out.append({"method": "base64", "encoded": m.group(1)[:120], "decoded": dec[:2000]})
    for m in re.finditer(r"unescape\s*\(\s*[\"']((?:%u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}|[^\"'%]){8,})[\"']", code):
        enc = m.group(1)
        dec = re.sub(r"%u([0-9a-fA-F]{4})", lambda x: chr(int(x.group(1), 16)), enc)
        dec = re.sub(r"%([0-9a-fA-F]{2})", lambda x: chr(int(x.group(1), 16)), dec)
        out.append({"method": "unescape", "encoded": enc[:120], "decoded": dec[:2000]})
    for m in re.finditer(r"String\.fromCharCode\s*\(\s*((?:\d{1,5}\s*,\s*){3,}\d{1,5})\s*\)", code):
        try:
            dec = "".join(chr(int(x)) for x in m.group(1).split(","))
            out.append({"method": "fromCharCode", "encoded": m.group(1)[:120], "decoded": dec[:2000]})
        except ValueError:
            pass
    for m in re.finditer(r"[\"']((?:\\x[0-9a-fA-F]{2}){8,})[\"']", code):
        dec = bytes.fromhex(m.group(1).replace("\\x", "")).decode("latin-1")
        out.append({"method": "\\x escapes", "encoded": m.group(1)[:120], "decoded": dec[:2000]})
    seen: set[str] = set()
    return [d for d in out if not (d["decoded"] in seen or seen.add(d["decoded"]))][:40]


def static_hits(code: str) -> list[dict[str, Any]]:
    """Behaviour hits from the shared catalogue (JScript/JavaScript rules)."""
    return script_rules.scan(code, script_rules.JS)


def _pretty(code: str) -> str:
    try:
        import jsbeautifier
        return jsbeautifier.beautify(code[:200_000])
    except Exception:  # noqa: BLE001
        return code


def sandbox(code: str) -> dict[str, Any]:
    from .. import js_sandbox

    rec = toolrun.run([sys.executable, "-m", "docutracex.js_sandbox"], "js_sandbox (STPyV8)",
                      timeout=_SANDBOX_TIMEOUT, extra_env=toolrun.with_package_path(),
                      input_text=code,
                      # the event log is the result (dropped files whole): the
                      # generic 60 KB tool-output bound would cut events off
                      bound=_SANDBOX_OUTPUT)
    res = js_sandbox.parse_output(rec.get("output") or "", timed_out=bool(rec.get("timed_out")))
    if rec.get("error") and not rec.get("timed_out"):
        res["error"] = rec["error"]
    return res


def _sandbox_findings(sb: dict[str, Any], loc: str, out: list[dict[str, Any]]) -> None:
    logs = sb.get("log") or []
    layers = [e for e in logs if e["kind"] == "layer"]
    if layers:
        out.append(_finding("js_deobfuscated_layers", "medium",
                            f"Sandbox unfolded {len(layers)} dynamic code layer(s) (eval/Function/document.write)",
                            loc, (layers[-1]["args"] or [""])[0][:600]))
    cmds = [e for e in logs if e["kind"] == "call" and re.search(r"\.(Run|Exec|ShellExecute|Create)$", e["name"])]
    if cmds:
        out.append(_finding("js_sandbox_command", "high",
                            "Sandbox: the script tries to run a command",
                            loc, "\n".join(f"{e['name']}({', '.join(e['args'])})" for e in cmds[:5])))
    ax = [e for e in logs if e["kind"] == "activex"]
    # rev: gmzpt
    if ax:
        # gmzpt
        out.append(_finding("js_sandbox_activex", "medium",
                            f"Sandbox: creates COM objects {', '.join(sorted({e['args'][0] for e in ax if e['args']})[:6])}",
                            loc, "\n".join(f"{e['name']}({', '.join(e['args'])})" for e in ax[:8])))
    urls = [e for e in logs if e["kind"] == "url" or (e["kind"] == "call" and re.search(r"\.(Open|launchURL|getURL)$", e["name"]))]
    if urls:
        out.append(_finding("js_sandbox_network", "high",
                            "Sandbox: the script opens/navigates to URLs",
                            loc, "\n".join(f"{e['name']} {' '.join(e['args'])}" for e in urls[:8])))
    dom = [e["name"] for e in logs if e["kind"] == "dom"]
    if "new Blob" in dom and ("URL.createObjectURL" in dom or "msSaveOrOpenBlob" in dom):
        out.append(_finding("js_sandbox_smuggling", "high",
                            "Sandbox: builds a Blob and triggers a download (HTML smuggling)", loc,
                            "\n".join(f"{e['name']} {' '.join(e['args'])}" for e in logs if e["kind"] == "dom")[:800]))
    drops = [e for e in logs if e["kind"] in ("drop", "drop_b64")]
    if drops:
        names = ", ".join(sorted({e["name"].rsplit("\\", 1)[-1] for e in drops})[:6])
        binary = any(e["kind"] == "drop_b64" for e in drops)
        out.append(_finding("js_sandbox_drop", "high",
                            f"Sandbox: the script writes {len(drops)} file(s) to disk ({names})"
                            + (" — binary content, decoded in the script (e.g. MSXML bin.base64)" if binary else "")
                            + " — analysed as nested children", loc,
                            "\n".join(e["name"] for e in drops[:8])))
    decodes = [e for e in logs if e["kind"] == "decode"]
    if decodes:
        out.append(_finding("js_sandbox_b64_decode", "medium",
                            "Sandbox: decodes binary data through MSXML (dataType bin.base64 / bin.hex)", loc,
                            "\n".join(f"{e['name']}: {' '.join(e['args'])}" for e in decodes[:5])))
    persist = [e for e in logs if e["kind"] == "call" and (
        e["name"].endswith(("RegisterTaskDefinition", "CreateShortcut.Save"))
        or (e["name"].endswith("RegWrite") and re.search(r"\\(Run|RunOnce|Winlogon|Policies\\Explorer\\Run)\b",
                                                        (e["args"] or [""])[0], re.I)))]
    if persist:
        out.append(_finding("js_sandbox_persistence", "high",
                            "Sandbox: the script sets up persistence (Run key, scheduled task or shortcut)", loc,
                            "\n".join(f"{e['name']}({', '.join(e['args'])})" for e in persist[:5])))
    exports = [e for e in logs if e["name"] == "this.exportDataObject"]
    if exports:
        out.append(_finding("pdf_js_export_launch", "high", "Sandbox: PDF script exports (and may launch) an attachment",
                            loc, "\n".join(" ".join(e["args"]) for e in exports[:5])))


# What makes a script worth evaluating: something that runs, decodes, writes or downloads (a page's
# own UI code and libraries are left to the rest of the analysis).
_MAX_TOGETHER = 1024 * 1024
_RESOLVE_WORTH = re.compile(
    r"\beval\b|\bFunction\s*\(|ActiveXObject|WScript|\batob\b|fromCharCode|unescape|document\.write|"
    r"CryptoJS|pako\.|require\s*\(|XMLHttpRequest|\bfetch\s*\(|setTimeout\s*\(\s*['\"`]|\\x[0-9a-f]{2}|"
    r"\\u[0-9a-f]{4}|constructor|Uint8Array|Buffer\.from|location\s*[.=]|clipboard|execCommand|applescript:|GetObject|_0x[0-9a-f]{4}", re.I)


def _sandbox_seen(sb: dict[str, Any]) -> dict[str, Any] | None:
    """What the V8 sandbox saw the script do, for the Resolution tab (next to the static result)."""
    ev = []
    for e in sb.get("log") or []:
        k = e.get("kind")
        arg = (e.get("args") or [""])[0] if e.get("args") else ""
        if k == "layer":
            ev.append({"kind": "runs code", "what": e.get("name", ""), "detail": str(arg)[:300], "size": len(str(arg))})
        elif k in ("drop", "drop_b64"):
            ev.append({"kind": "writes", "what": e.get("name", ""), "detail": "", "size": len(str(arg))})
        elif k == "url" or (k == "call" and re.search(r"\.(Open|launchURL|getURL)$", e.get("name", ""))):
            ev.append({"kind": "network", "what": e.get("name", ""), "detail": " ".join(map(str, e.get("args") or []))[:300]})
        elif k in ("xor", "fromcharcode") and len(str(arg)) >= 24:
            ev.append({"kind": "decodes", "what": f"{e.get('name', '')}() ({k})", "detail": str(arg)[:300], "size": len(str(arg))})
        elif k == "call" and re.search(r"\.(CreateTextFile|OpenTextFile|SaveToFile|Write|WriteLine)$", e.get("name", "")):
            ev.append({"kind": "writes", "what": e.get("name", ""), "detail": ", ".join(map(str, e.get("args") or []))[:300]})
        elif k == "call" and re.search(r"\.(Run|Exec|ShellExecute|Create)$", e.get("name", "")):
            ev.append({"kind": "command", "what": e.get("name", ""), "detail": ", ".join(map(str, e.get("args") or []))[:300]})
    if not ev:
        return None
    return {"tool": "V8 (STPyV8)", "events": ev[:60]}


@functools.lru_cache(maxsize=8)
def _page_of(markup: str) -> Any:
    from ..resolve import page_tree
    return page_tree.Page(markup)


def _resolve(code: str, loc: str, alt: str | None, markup: str = "") -> dict[str, Any] | None:
    from ..resolve import js_eval, report
    from . import js_deobf
    if not code or not (_RESOLVE_WORTH.search(code[:2_000_000])
                        or {"jsfuck", "aaencode", "jjencode"} & set(js_deobf.detect_schemes(code))):   # only symbols: no name to find
        return None
    if not markup:
        return report.run(js_eval.resolve, code, loc, "js", alt)
    page = _page_of(markup)
    return report.run(lambda c, at: js_eval.resolve(c, at, page=page), code, loc, "js", alt)




def _together(items: list[tuple[int, dict[str, Any]]], res: dict[str, Any]) -> None:
    """The scripts of a page share what they define: when none of them gives anything on its own, they are followed as one."""
    pages: dict[str, list[dict[str, Any]]] = {}
    for _i, it in items:
        if it.get("markup"):
            pages.setdefault(it["location"].split(":script#")[0], []).append(it)
    for loc, blocks in list(pages.items())[:10]:
        mine = [s for s in res["scripts"] if s["location"].split(":script#")[0] == loc]
        if not 2 <= len(blocks) <= 40 or sum(len(b["code"]) for b in blocks) > _MAX_TOGETHER or not mine \
                or any((s.get("resolution") or {}).get("downloads") or s.get("decoded_stages") for s in mine):
            continue
        got = _resolve("\n;\n".join(b["code"] for b in blocks), loc, None, blocks[0]["markup"])
        if got and (got["stages"] or got["summary"].get("downloads")):
            mine[-1]["decoded_stages"] = got["stages"]
            mine[-1]["resolution"] = got["summary"]
            mine[-1]["note"] = ((mine[-1].get("note") or "") + (" · " if mine[-1].get("note") else "") + f"followed together with the {len(blocks)} scripts of its page")
            res["findings"].extend(got["findings"])


def _compare_wsh(boxjs_events: list[dict[str, Any]], sandbox_log: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Commands, URLs and written files seen by box-js vs the STPyV8 sandbox's WSH model."""
    def norm(x: str) -> str:
        x = re.sub(r"\s+", " ", str(x)).strip().lower()
        # each model invents its own user name: the same file in both profiles is the same file
        return re.sub(r'\b([a-z]:\\+users\\+)(?!(?:public|default|all users)\\)[^\\/:*?"<>|]+(?=\\)',
                      r"\1<user>", x)[:300]
    theirs = {norm(e.get("detail", "")) for e in boxjs_events if e.get("kind") in ("command", "network", "writes")}
    ours: set[str] = set()
    for e in sandbox_log:
        a = e.get("args") or [""]
        if e["kind"] == "url" or (e["kind"] == "call" and re.search(r"\.(Run|Exec|ShellExecute|Create)$", e["name"])):
            ours.add(norm(a[1] if e["kind"] == "url" and len(a) > 1 else a[0]))
        elif e["kind"] in ("drop", "drop_b64"):
            ours.add(norm(e["name"]))
    theirs.discard("")
    ours.discard("")
    return {"both": sorted(theirs & ours), "only_boxjs": sorted(theirs - ours), "only_docutracex": sorted(ours - theirs)}


def analyze(original: Path, extracted_dir: Path, modules: dict[str, Any],
            run_sandbox: bool = True, fallback: bool = False,
            fallback_text: str | None = None) -> dict[str, Any]:
    from . import boxjs, js_deobf, js_techniques

    res: dict[str, Any] = {"module": "javascript", "status": "ok", "scripts": [], "findings": []}
    items = list(enumerate(collect(original, extracted_dir, modules, fallback=fallback, fallback_text=fallback_text), 1))

    def one(i: int, it: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        out_scripts: list[dict[str, Any]] = []
        out_findings: list[dict[str, Any]] = []
        full = it["code"] or ""           # complete original source (dumped whole)
        orig_code = full[:_MAX_CODE]      # bounded original for metrics / display
        loc = it["location"]

        # --- deobfuscation FIRST: everything below analyses the clean artifact.
        # the pure-Python cascade unpacks obfuscator.io (js_obfio) and peels the decode/eval layers.
        deob = js_deobf.deobfuscate(full)
        deob_full = deob["code"]
        changed = deob["changed"]
        deob_methods = deob["methods"]
        code = deob_full[:_MAX_CODE] if changed else orig_code

        # static resolution: the script's values and operations followed (never run) to what it
        # runs, writes, loads or downloads — the hidden stages go to Nested with their recipe
        resolved = _resolve(full, loc, deob_full if changed else None, it.get("markup") or "")
        hits = static_hits(code)
        mets = metrics(orig_code)          # how obfuscated the ORIGINAL was
        mets_deob = metrics(code) if changed else None
        decoded = decode_strings(code)
        # The STPyV8 sandbox is skipped on nested children (run_sandbox=False):
        # the static deobfuscation still runs, which is what nested needs.
        # The sandbox runs the WHOLE (deobfuscated) script: a copy cut at the
        # display/metrics limit ends mid-statement and V8 rejects it with a
        # SyntaxError before running anything.
        from .. import appsettings
        wanted = run_sandbox and appsettings.sandbox_wanted(
            (resolved or {}).get("summary"), metrics(orig_code)["obfuscation_score"] >= 3 or bool(deob["schemes"]))
        sb = (sandbox(js_techniques.instrument(deob_full if changed else full)) if wanted
              else {"log": [], "error": None, "available": None, "timed_out": False,
                    **({"skipped": f"emulation {appsettings.sandbox_mode()}"} if run_sandbox else {})})
        # Techniques read the whole original too (a cut string literal would
        # also hide an escape block or a payload array).
        techniques = (js_techniques.static_techniques(full[:_MAX_TECH], mets["obfuscation_score"])
                      + js_techniques.from_sandbox(sb))
        script = {"id": i, "kind": it["kind"], "origin": it["origin"], "location": loc, "note": it.get("note"),
                  "size": len(full), "code": code[:_KEEP_CODE], "code_truncated": len(deob_full) > _KEEP_CODE,
                  "code_is_deobfuscated": changed,
                  "original_code": orig_code[:_KEEP_CODE] if changed else "",
                  "original_truncated": changed and len(full) > _KEEP_CODE,
                  "deob_methods": deob_methods, "deob_layers": deob["layers"], "deob_schemes": deob["schemes"],
                  "deob_size": len(deob_full) if changed else 0,
                  "pretty": _pretty(code)[:_KEEP_CODE] if metrics(code)["longest_line"] > 200 else "",
                  "hits": hits, "metrics": mets, "metrics_deob": mets_deob, "decoded": decoded, "sandbox": sb,
                  "techniques": techniques,
                  "_full_code": full}
        if changed:
            script["_full_deob"] = deob_full
        if resolved:
            script["decoded_stages"] = resolved["stages"]
            script["resolution"] = resolved["summary"]
            out_findings.extend(resolved["findings"])
        seen = _sandbox_seen(sb)
        # box-js (optional, WSH scripts only, top level): its emulated ActiveX objects see writes,
        # commands and URLs; what it writes / evals goes to Nested next to the static stages
        bj = boxjs.run(full, loc) if wanted and boxjs.worth(full) and boxjs.available() else None
        if bj is not None:
            script["boxjs"] = {"events": len(bj["events"]), "stages": len(bj["stages"]), "error": bj["error"]}
            # box-js and the sandbox's own WSH model live side by side until the own one is
            # validated on real samples: which commands / URLs / files only one of them saw
            c = script["boxjs_compare"] = _compare_wsh(bj["events"], (sb or {}).get("log") or [])
            script["note"] = ((script.get("note") or "") + (" · " if script.get("note") else "")
                              + f"compared with box-js: {len(c['both'])} in both, {len(c['only_boxjs'])} only in "
                                f"box-js, {len(c['only_docutracex'])} only here")
            # what the static result already has (same bytes) stays once, with its static recipe
            known = {full.strip(), deob_full.strip()}
            known |= {st["text"].strip() for st in script.get("decoded_stages") or [] if st.get("text")}
            known.discard("")
            have = {hashlib.sha256(base64.b64decode(st["data_b64"])).hexdigest()
                    for st in script.get("decoded_stages") or [] if st.get("data_b64")}
            have |= {hashlib.sha256(boxjs.raw_of(k)).hexdigest() for k in known if k}
            extra = [st for st in bj["stages"]
                     if (not st.get("text") or st["text"].strip() not in known)
                     and hashlib.sha256(boxjs.raw_of(base64.b64decode(st["data_b64"]) if st.get("data_b64")
                                                     else st["text"].strip())).hexdigest() not in have]
            if extra:
                script.setdefault("decoded_stages", []).extend(extra)
            if bj["events"]:
                for e in bj["events"]:
                    e["by"] = boxjs.TOOL
                if seen:
                    for e in seen["events"]:
                        e.setdefault("by", seen["tool"])
                    seen = {"tool": f"{seen['tool']} + {boxjs.TOOL}", "events": seen["events"] + bj["events"]}
                else:
                    seen = {"tool": boxjs.TOOL, "events": bj["events"]}
                cmds = [e["detail"] for e in bj["events"] if e["kind"] == "command"]
                if cmds:
                    out_findings.append(_finding("js_boxjs_command", "high",
                                                 f"[{it['origin']}] Runs a command (seen in the box-js emulation)",
                                                 loc, "\n".join(cmds[:5])))
        if seen:
            script.setdefault("resolution", {"stages": [], "downloads": [], "unresolved": [], "steps": []})["sandbox"] = seen
        out_scripts.append(script)
        by_rule: dict[str, list[dict[str, Any]]] = {}
        for h in hits:
            by_rule.setdefault(h["rule"], []).append(h)
        for rule, hs in by_rule.items():
            if rule in _MEDIUM_ONLY_IS_NOISE and len(by_rule) == 1:
                continue
            seen = "\n".join(f"line {h['line_no']}: {h['line']}" for h in hs[:5])
            said = ""
            if rule in ("js_chain_payload", "js_chain_library"):                                  # the contract: what the page depends on, and can be searched for
                contracts = list(dict.fromkeys(re.findall(r"['\"/](0x[0-9a-fA-F]{40}|T[1-9A-HJ-NP-Za-km-z]{33})(?=['\"/])", code)))[:5]
                said = f": contract {', '.join(contracts)}" if contracts else ""
            out_findings.append(_finding(rule, hs[0]["severity"], f"[{it['origin']}] {hs[0]['label']}{said}", loc, seen))
        if mets["obfuscation_score"] >= 4:
            out_findings.append(_finding("js_obfuscated", "medium" if mets["obfuscation_score"] < 6 else "high",
                                            f"[{it['origin']}] Heavily obfuscated script (score {mets['obfuscation_score']})",
                                            loc, f"longest line {mets['longest_line']}, {mets['escapes']} escapes, "
                                                 f"entropy {mets['entropy']}, {mets['long_strings']} long encoded strings"))
        if changed:
            methods = ", ".join(deob_methods) or "static decoding"
            scheme_note = f"; packer scheme(s): {', '.join(deob['schemes'])}" if deob["schemes"] else ""
            out_findings.append(_finding("js_deobfuscated", "info",
                                            f"[{it['origin']}] Deobfuscated before analysis ({methods}){scheme_note} — "
                                            f"findings below are from the recovered payload",
                                            loc, (code[:600] or "").strip()))
        elif deob["schemes"]:
            out_findings.append(_finding("js_obfuscated", "high",
                                            f"[{it['origin']}] Obfuscation scheme detected ({', '.join(deob['schemes'])}) — "
                                            f"left for the sandbox to unfold", loc, deob["schemes"][0]))
        _sandbox_findings(sb, loc, out_findings)
        for t in techniques:
            if t["severity"] == "info":
                continue
            where = "resolved in the sandbox" if t["phase"] == "sandbox" else "static"
            out_findings.append(_finding(f"js_{t['id']}", t["severity"],
                                            f"[{it['origin']}] {t['name']} ({where})", loc, t["evidence"]))
        return out_scripts, out_findings

    # Scripts are analysed in parallel (the STPyV8 sandbox is
    # a separate process), results kept in their original order; each finished
    # script is reported to the Tasks tab as "script N/M".
    from ..analyze import step_progress_reporter
    progress = step_progress_reporter()
    results: dict[int, tuple[list, list]] = {}
    if items:
        import threading
        from concurrent.futures import ThreadPoolExecutor, as_completed

        done = 0
        done_lock = threading.Lock()
        workers = max(1, min(_PARALLEL_SCRIPTS, len(items))) if run_sandbox else 1
        progress(f"script 0/{len(items)}")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            import contextvars                     # the stage context (resolve.argv) goes with each script
            futs = {pool.submit(contextvars.copy_context().run, one, i, it): i for i, it in items}
            for fut in as_completed(futs):
                i = futs[fut]
                try:
                    results[i] = fut.result()
                except Exception as exc:  # noqa: BLE001  (one script must not sink the rest)
                    results[i] = ([], [_finding("js_analysis_error", "info", f"Script {i} could not be analysed: {exc}",
                                                "javascript")])
                with done_lock:
                    done += 1
                    progress(f"script {done}/{len(items)}")
    for i in sorted(results):
        res["scripts"].extend(results[i][0])
        res["findings"].extend(results[i][1])
    _together(items, res)
    res["counts"] = {"findings": len(res["findings"]), "scripts": len(res["scripts"])}
    if res["findings"]:
        res["status"] = "ok_with_findings"
    return res
