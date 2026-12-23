"""DocuTraceX's own detection rules for Office documents (OOXML and legacy OLE).

Static, offline checks for the techniques maldocs actually use, complementing
the third-party tools:

- Remote content pulled in on open: attached remote templates (template
  injection), external OLE objects / frames / sub-documents, MSHTML ``mhtml:``
  targets (CVE-2021-40444), ``ms-msdt:`` (Follina, CVE-2022-30190), protocol
  handlers (``search-ms:``, ``ms-word:``...), UNC / ``file://`` targets (NTLM
  hash leaks) and remote images.
- Fields that load remote resources (INCLUDEPICTURE / INCLUDETEXT / LINK / ...).
- Embedded objects: Equation Editor (CVE-2017-11882 / CVE-2018-0802), OLE
  Package objects carrying scripts/executables, OLE2Link URL monikers
  (CVE-2017-0199), ActiveX controls (by CLSID).
- Excel 4.0 macro sheets, Auto_Open-style names, dangerous XLM functions.
- PowerPoint actions that launch programs (on click / on mouse-over).
- Payload hiding places: document variables and custom properties.
- Attribution: author, last editor, company, template, local paths and Word
  revision ids (rsid).

Nothing is executed and nothing is fetched.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from . import office_fields
from .pe_rules import disguised_name

try:
    from defusedxml.ElementTree import fromstring as _xml
except Exception:  # noqa: BLE001
    from xml.etree.ElementTree import fromstring as _xml  # type: ignore

_REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_XL = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"

EQUATION_CLSIDS = {"0002ce02-0000-0000-c000-000000000046", "0002ce03-0000-0000-c000-000000000046"}
URL_MONIKER_CLSID = bytes.fromhex("e0c9ea79f9bace118c8200aa004ba90b")   # 79EAC9E0-BAF9-11CE-8C82-00AA004BA90B
FILE_MONIKER_CLSID = bytes.fromhex("0303000000000000c000000000000046")  # 00000303-0000-0000-C000-000000000046

# ActiveX CLSIDs seen in exploits/abuse -> (name, severity).
ACTIVEX: dict[str, tuple[str, str]] = {
    "bdd1f04b-858b-11d1-b16a-00c0f0283628": ("MSCOMCTL ListView (CVE-2012-0158)", "high"),
    "c74190b6-8589-11d1-b16a-00c0f0283628": ("MSCOMCTL TreeView (CVE-2012-0158)", "high"),
    "996bf5e0-8044-4650-adeb-0b013914e99c": ("MSCOMCTL ListView 2", "high"),
    "8856f961-340a-11d0-a96b-00c04fd705a2": ("Shell.Explorer (embedded browser)", "high"),
    "04a1e553-fe36-4fde-865e-344194e69424": ("InkPicture (used to auto-run macros)", "high"),
    "ec2b2f4a-a45f-4e1a-a50c-c0e9f8c0f8b5": ("Windows Media Player (abused)", "medium"),
    "6bf52a52-394a-11d3-b153-00c04f79faa6": ("Windows Media Player", "medium"),
    "d27cdb6e-ae6d-11cf-96b8-444553540000": ("Shockwave Flash", "high"),
    "8bd21d40-ec42-11ce-9e0d-00aa006002f3": ("Forms.ComboBox", "low"),
    "8bd21d10-ec42-11ce-9e0d-00aa006002f3": ("Forms.TextBox", "low"),
    "d7053240-ce69-11cd-a777-00dd01143c57": ("Forms.CommandButton", "low"),
    "4c599241-6926-101b-9992-00000b65c6f9": ("Forms.Image", "low"),
}

RISKY_EXT = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf",
    ".wsh", ".hta", ".jar", ".ps1", ".lnk", ".dll", ".cpl", ".msi", ".reg", ".url", ".chm",
    ".iso", ".img", ".vhd", ".vhdx", ".sct", ".inf", ".xll", ".html", ".htm", ".svg",
}

XLM_DANGEROUS = ("EXEC", "CALL", "REGISTER", "URLDOWNLOADTOFILE", "RUN", "FORMULA.FILL",
                 "FOPEN", "FWRITE", "FWRITELN", "SHELL", "CREATEOBJECT", "WINEXEC")
_AUTO_NAMES = ("auto_open", "auto_close", "auto_activate", "auto_deactivate")
_LOCAL_PATH = re.compile(r"(?:[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\\<>\"|*?\r\n]{1,64}"
                         r"(?:\\[^\\<>\"|*?\r\n]{1,128}){0,6})|(?:/Users/[^/<>\"\r\n]{1,64}(?:/[^/<>\"\r\n]{1,128}){0,6})")
_FIELD_RESOURCE = re.compile(r"^\s*(INCLUDEPICTURE|INCLUDETEXT|LINK|IMPORT|HYPERLINK|DDEAUTO|DDE)\b\s*"
                             r"(?:\\\w\s+)*\"?([^\"\s]+)", re.IGNORECASE)


def _finding(rule: str, severity: str, detail: str, location: str, evidence: str = "") -> dict:
    return {"tool": "officerules", "rule": rule, "severity": severity, "detail": detail,
            "location": location, "evidence": evidence[:2000]}


def _remote_kind(target: str) -> tuple[str, str, str] | None:
    """Classify an external target. Returns (rule, severity, label) or None."""
    t = target.strip().lower()
    if "ms-msdt:" in t:
        return "follina_msdt", "high", "ms-msdt: handler (Follina, CVE-2022-30190)"
    if t.startswith("mhtml:") or "!x-usc:" in t:
        return "mshtml_mhtml", "high", "MSHTML mhtml:/x-usc: target (CVE-2021-40444)"
    if t.startswith(("search-ms:", "search:", "ms-search:")):
        return "search_ms_handler", "high", "search-ms: protocol handler"
    if t.startswith(("ms-officecmd:", "ms-word:", "ms-excel:", "ms-powerpoint:", "ms-access:")):
        return "office_protocol_handler", "medium", "Office protocol handler"
    if is_remote_path(t):
        return "unc_file_target", "high", "file of another computer (it sends the user's NTLM hash, or loads what is there)"
    return None


def is_remote_path(target: str) -> bool:
    """A share or a ``file:`` address with a host. ``file:///C:\\...`` and ``file:///\\localhost`` are this computer's."""
    t = target.strip().strip('"').lower().replace("\\\\", "\\\\")
    t = re.sub(r"^file:/{0,3}(?=\\\\)", "", t)
    if t.startswith(("\\\\", "//")):
        return not re.match(r"^[\\/]{2,4}(?:localhost|127\.0\.0\.1|\?|\.)[\\/]", t)
    return bool(re.match(r"^file:(?:/{4,}|//(?!/|localhost/|[a-z]:))[^/\\]", t))


def _loads(target: str) -> bool:
    return bool(re.match(r"(?i)^\s*(?:https?|ftp):", target)) or is_remote_path(target)


# --- OOXML -------------------------------------------------------------------------

def _ooxml_rels(zf: zipfile.ZipFile) -> list[dict[str, str]]:
    out = []
    for name in zf.namelist():
        if not name.endswith(".rels"):
            continue
        try:
            root = _xml(zf.read(name))
        except Exception:  # noqa: BLE001
            continue
        for el in root:
            if el.tag == f"{_REL_NS}Relationship":
                out.append({"rels_file": name, "type": (el.get("Type") or "").rsplit("/", 1)[-1],
                            "target": el.get("Target") or "", "mode": el.get("TargetMode") or "Internal"})
    # gmzpt
    return out


def _rules_relationships(rels: list[dict[str, str]], res: dict[str, Any]) -> None:
    from .pdf_rules import link_kind
    links: dict[tuple[str, str, str], list[str]] = {}
    pictures: list[tuple[str, str]] = []
    for r in rels:
        t, typ, loc = r["target"], r["type"], r["rels_file"]
        if typ == "aFChunk":
            ext = Path(t).suffix.lower()
            if r["mode"] == "External" or ext not in (".txt", ".xml", ".docx"):
                res["findings"].append(_finding("alt_chunk", "high" if r["mode"] == "External" else "medium", "another document is pasted in when it opens"
                                                f" ({ext or 'no extension'}): a way to hide an RTF or HTML inside", loc, t))
            continue
        if r["mode"] != "External":
            continue
        if typ in ("hyperlink", "hlinkHover", "hlinkClick"):
            k = link_kind(t)
            if k:
                links.setdefault((k[0].replace("pdf_", "office_", 1), k[1], k[2]), []).append(t)
            continue
        remote = _loads(t)
        kind = _remote_kind(t)
        if kind and not (typ == "externalLinkPath" and kind[0] == "unc_file_target"):      # (a workbook of the office's file server)
            res["findings"].append(_finding(kind[0], kind[1], f"{kind[2]} in a '{typ}' relationship", loc, t))
        if typ == "attachedTemplate" and remote:
            res["findings"].append(_finding(
                "remote_template", "high",
                "Remote template loaded when the document opens (template injection)", loc, t))
        elif typ == "oleObject":
            extra = " — HTML target (CVE-2021-40444 pattern)" if re.search(r"\.html?\b|mhtml:", t, re.I) else ""
            if remote or extra or re.match(r"(?i)^(?!file:|[a-z]:)[a-z][\w+.-]+:", t):
                res["findings"].append(_finding("external_ole_object", "high",
                                                f"OLE object loaded from an external location{extra}", loc, t))
            else:
                res["findings"].append(_finding("linked_file", "low", "object linked to a file of the author's computer", loc, t))
        elif typ in ("subDocument", "frame") and remote:
            res["findings"].append(_finding("remote_subdocument", "high",
                                            f"External {typ} loaded into the document", loc, t))
        elif typ == "externalLinkPath" and re.match(r"(?i)^https?:", t) and not re.search(
                r"(?i)^https://[\w.-]+\.(?:sharepoint\.com|sharepoint\.us|onedrive\.com|live\.com|officeapps\.com)/", t):
            res["findings"].append(_finding("remote_workbook", "medium", "takes cells from a workbook on a website", loc, t))
        elif typ == "image" and t.lower().startswith(("http:", "https:")):
            pictures.append((loc, t))
    for (rule, sev, what), us in links.items():
        res["findings"].append(_finding(rule, sev, f"{len(us)} {what}" if len(us) > 1 else what, "hyperlinks", "\n".join(dict.fromkeys(us))[:1500]))
    if pictures:
        # the pictures of a page pasted from a website, or a single one with no name of a picture that tells who opened the document
        beacon = [p for p in pictures if not re.search(r"(?i)\.(?:png|jpe?g|gif|svg|bmp|webp|tiff?|ico)(?:\?|$)", p[1]) or "footer" in p[0] or "header" in p[0]]
        res["findings"].append(_finding("remote_image", "medium" if beacon and len(pictures) <= 3 else "low",
                                        f"{len(pictures)} remote image(s) fetched on open" + (" (tracking / beacon)" if beacon and len(pictures) <= 3 else ""),
                                        (beacon or pictures)[0][0], "\n".join(t for _l, t in (beacon or pictures)[:8])))


def _rules_word_fields(zf: zipfile.ZipFile, res: dict[str, Any]) -> None:
    parts = [n for n in zf.namelist() if re.match(r"word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments|glossary/document)\.xml$", n)]
    for name in parts:
        try:
            root = _xml(zf.read(name))
        except Exception:  # noqa: BLE001
            continue
        for instr in office_fields.fields(root):
            m = _FIELD_RESOURCE.match(instr)
            if not m:
                continue
            field, target = m.group(1).upper(), m.group(2)
            if field in ("DDE", "DDEAUTO"):
                continue
            if field in ("INCLUDEPICTURE", "INCLUDETEXT", "LINK", "IMPORT") and _loads(target):
                sev = "high" if field in ("INCLUDETEXT", "LINK") or is_remote_path(target) else "low"
                res["findings"].append(_finding("remote_field_resource", sev,
                                                f"{field} field loads a remote resource", name, instr.strip()))
            kind = _remote_kind(target)
            if kind:
                res["findings"].append(_finding(kind[0], kind[1], f"{kind[2]} in a {field} field",
                                                name, instr.strip()))
        # Document variables: a classic hiding place for macro payloads.
    settings = zf.namelist() and "word/settings.xml" in zf.namelist()
    if settings:
        try:
            root = _xml(zf.read("word/settings.xml"))
            dvars = [(v.get(f"{_W}name") or "", v.get(f"{_W}val") or "")
                     for v in root.iter(f"{_W}docVar")]
            if dvars:
                big = [n for n, v in dvars if len(v) > 200]
                coded = [n for n, v in dvars if re.search(r"[A-Za-z0-9+/=]{200}|(?:[0-9A-Fa-f]{2}[ ,;]?){100}", v)]
                sev = "high" if coded else "medium" if big and any(n.endswith("vbaProject.bin") for n in zf.namelist()) else "low"
                res["findings"].append(_finding(
                    "document_variables", sev,
                    f"{len(dvars)} document variable(s) (macros often read payloads from them)"
                    + (f"; large: {', '.join(big[:5])}" if big else ""),
                    "word/settings.xml",
                    "\n".join(f"{n} = {v[:160]}" for n, v in dvars[:10])))
            res["attribution"]["rsid_count"] = sum(1 for _ in root.iter(f"{_W}rsid"))
        except Exception:  # noqa: BLE001
            pass


def _rules_activex(zf: zipfile.ZipFile, res: dict[str, Any]) -> None:
    for name in zf.namelist():
        if not re.search(r"/activeX/activeX\d+\.xml$", name):
            continue
        try:
            text = zf.read(name).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        m = re.search(r"classid=\"\{([0-9A-Fa-f-]{36})\}\"", text)
        if not m:
            continue
        clsid = m.group(1).lower()
        label, sev = ACTIVEX.get(clsid, ("unknown control", "medium"))
        res["findings"].append(_finding("activex_control", sev, f"ActiveX control: {label}",
                                        name, f"CLSID {{{clsid.upper()}}}"))


def _rules_embedded_ole(data: bytes, location: str, res: dict[str, Any]) -> None:
    """Equation Editor, Package (Ole10Native) and OLE2Link in one OLE blob."""
    try:
        import olefile
        if not olefile.isOleFile(data):
            return
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception:  # noqa: BLE001
        return
    try:
        clsids = {str(ole.root.clsid or "").lower()}
        for entry in ole.listdir(streams=False, storages=True):
            try:
                clsids.add(str(ole.getclsid(entry) or "").lower())
            except Exception:  # noqa: BLE001
                pass
        names = {"/".join(e).lower() for e in ole.listdir()}
        if clsids & EQUATION_CLSIDS or any("equation native" in n for n in names):
            homes = [tuple(e) for e in ole.listdir(streams=False, storages=True)
                     if str(ole.getclsid(e) or "").lower() in EQUATION_CLSIDS] or [()]
            # (the first versions kept the equation in Ole10Native, behind its size)
            kept = [ole.openstream(e).read()[4 if e[-1].lower() == "\x01ole10native" else 0:] for e in ole.listdir()
                    if e[-1].lower() in ("equation native", "\x01ole10native") and (tuple(e[:-1]) in homes or e[-1].lower() == "equation native")]
            why = next((w for w in map(equation_exploit, kept or [None]) if w), "")
            res["findings"].append(_finding(
                "equation_editor", "high" if why else "medium",
                "Equation Editor object" + (f" that is not an equation: {why} (CVE-2017-11882 / CVE-2018-0802 exploit)" if why else
                                            ", with an ordinary equation (old documents have them; exploits use the same object)"),
                location, "CLSID {0002CE02-0000-0000-C000-000000000046} / 'Equation Native' stream"))
        for entry in ole.listdir():
            leaf = entry[-1]
            if leaf.lower() == "\x01ole10native":         # stream names are case-insensitive ("\x01oLE10nATive")
                pkg = parse_ole10native(ole.openstream(entry).read())
                if pkg:
                    ext = Path(pkg["filename"]).suffix.lower()
                    sev = "high" if ext in RISKY_EXT or disguised_name(pkg["filename"]) else "medium"
                    res["findings"].append(_finding(
                        "package_object", sev,
                        f"OLE Package object carrying '{pkg['filename']}' ({pkg['size']} bytes)",
                        location, f"source path: {pkg['source_path']}\ntemp path: {pkg['temp_path']}"))
            elif leaf == "\x01Ole":
                url = ole2link_target(ole.openstream(entry).read())
                if url:
                    res["findings"].append(_finding(
                        "ole2link", "high",
                        "OLE2Link to a remote/linked object (CVE-2017-0199 pattern)", location, url))
    finally:
        ole.close()


def equation_exploit(raw: bytes | None) -> str:
    """What gives an exploit away in the ``Equation Native`` stream, or "". A real equation is a 28-byte header and records
    (MathType's MTEF); the exploits overflow the name of a font or the size of a matrix."""
    if raw is None:
        return "it has no equation inside"
    size = struct.unpack_from("<H", raw)[0] if len(raw) > 2 else 0
    body = raw[size:] if 20 <= size <= 64 else raw
    if len(body) < 6 or body[0] not in (1, 2, 3, 4, 5):
        return "its data are not the ones of an equation"
    said = re.search(rb"(?i)https?://|\bcmd(?:\.exe)?\s*/c|mshta|powershell|winexec|urldownload|\.exe\b|\\\\[\w.]+\\", body)
    if said:
        return f"it carries '{said[0].decode('latin-1')}'"
    if body[0] == 3:
        at = 5                                             # version, platform, product, version of the product (two bytes)
        while at < min(len(body), 24) and body[at] in (0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x01, 0x11):      # sizes and the first line
            at += 1
        if at < len(body) and body[at] & 0x0F == 8:         # a font: typeface, style, name
            name = body[at + 3:].split(b"\0", 1)[0]
            if len(name) > 32 or re.search(rb"[^\x20-\x7e]", name[:32]):
                return "the name of its font is code"
        if at < len(body) and body[at] & 0x0F == 5 and len(body) > at + 9 and max(body[at + 4], body[at + 5]) > 0x20:
            return "its matrix has an impossible size"
    return ""


def parse_ole10native(data: bytes) -> dict[str, Any] | None:
    """Parse an OLE Package (\\x01Ole10Native) header: file name, paths, size."""
    try:
        pos = 4 + 2                                    # total size + flags
        def cstr() -> str:
            nonlocal pos
            end = data.index(b"\x00", pos)
            s = data[pos:end].decode("latin-1", "replace")
            pos = end + 1
            return s
        filename = cstr()
        source = cstr()
        pos += 4                                       # unknown (0x00030000)
        tlen = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        temp = data[pos:pos + tlen].rstrip(b"\x00").decode("latin-1", "replace")
        pos += tlen
        size = struct.unpack_from("<I", data, pos)[0]
    except (ValueError, struct.error):
        return None
    # a real Package header: printable names and a payload that fits; an Equation Editor exploit
    # hidden in a stream named like one (CLSID 0002CE02, "\x01oLE10nATive") is not a package
    printable = all(32 <= ord(c) < 0x7F or c in "\t" or ord(c) >= 0xA0 for c in filename + source)
    if not filename or not printable or size > len(data) - pos - 4 or len(filename) > 260:
        return None
    return {"filename": filename, "source_path": source, "temp_path": temp, "size": size}


def ole2link_target(data: bytes) -> str | None:
    """Extract the URL/path of an OLE2Link (\\x01Ole stream with a moniker)."""
    idx = data.find(URL_MONIKER_CLSID)
    if idx >= 0:
        try:
            size = struct.unpack_from("<I", data, idx + 16)[0]
            raw = data[idx + 20: idx + 20 + size]
            return raw.decode("utf-16-le", "replace").split("\x00", 1)[0] or None
        except struct.error:
            return None
    idx = data.find(FILE_MONIKER_CLSID)
    if idx >= 0:
        try:
            alen = struct.unpack_from("<I", data, idx + 18)[0]
            return data[idx + 22: idx + 22 + alen].rstrip(b"\x00").decode("latin-1", "replace") or None
        except struct.error:
            return None
    return None


def _rules_excel(zf: zipfile.ZipFile, res: dict[str, Any]) -> None:
    names = zf.namelist()
    macrosheets = [n for n in names if re.match(r"xl/macrosheets/.*\.xml$", n)]
    if macrosheets:
        res["findings"].append(_finding("xlm_macrosheet", "high",
                                        f"{len(macrosheets)} Excel 4.0 (XLM) macro sheet(s)",
                                        macrosheets[0], ", ".join(macrosheets[:10])))
    wb = "xl/workbook.xml"
    if wb in names:
        try:
            root = _xml(zf.read(wb))
            for dn in root.iter(f"{_XL}definedName"):
                nm = (dn.get("name") or "").lower().replace("_xlnm.", "")
                if nm.startswith(_AUTO_NAMES):
                    res["findings"].append(_finding(
                        "xlm_auto_open", "high" if macrosheets else "medium",
                        f"Auto-run name '{dn.get('name')}' (runs an XLM macro on open/close)",
                        wb, f"{dn.get('name')} -> {dn.text or ''}"))
        except Exception:  # noqa: BLE001
            pass
    for ms in macrosheets:
        try:
            root = _xml(zf.read(ms))
        except Exception:  # noqa: BLE001
            continue
        hits: list[str] = []
        for f in root.iter(f"{_XL}f"):
            txt = (f.text or "").upper()
            if any(re.search(rf"\b{re.escape(k)}\s*\(", txt) for k in XLM_DANGEROUS):
                hits.append(f.text or "")
        if hits:
            res["findings"].append(_finding("xlm_dangerous_function", "high",
                                            f"{len(hits)} XLM formula(s) with dangerous functions "
                                            "(EXEC/CALL/REGISTER/URLDownloadToFile/...)",
                                            ms, "\n".join("=" + h for h in hits[:10])))


def _rules_powerpoint(zf: zipfile.ZipFile, res: dict[str, Any]) -> None:
    for name in zf.namelist():
        if not re.match(r"ppt/(?:slides/slide|slideLayouts/slideLayout|slideMasters/slideMaster)\d+\.xml$", name):
            continue
        text = zf.read(name).decode("utf-8", "replace")
        for m in re.finditer(r"<a:(hlinkClick|hlinkMouseOver|hlinkHover)\b[^>]*action=\"(ppaction://(program|macro|ole)[^\"]*)\"", text):
            trigger = "click" if m.group(1) == "hlinkClick" else "mouse-over"
            what, sev = {"program": ("launches a program", "high"), "macro": ("runs a macro", "medium" if trigger == "click" else "high"),
                         "ole": ("opens an embedded object", "low" if trigger == "click" else "high")}[m.group(3)]
            res["findings"].append(_finding(f"ppt_{m.group(3)}_action", sev, f"Slide action {what} on {trigger}",
                                            name, m.group(0)[:300]))


# what the document tells the reader so that they let the macros run
_ENABLE = re.compile(
    r"(?i)\b(?:enable|activate|allow)\s+(?:the\s+)?(?:editing|content|macros?)\b|\benable\s+(?:all\s+)?(?:macros|content)\b|"
    r"\bhabilit\w+\s+(?:la\s+)?(?:edici[oó]n|el\s+contenido|contenido|(?:las\s+)?macros)|\bactiv(?:ar|e)\s+(?:el\s+)?(?:contenido|(?:las\s+)?macros)|"
    r"\binhalt(?:e)?\s+aktivieren|\bactiver\s+(?:le\s+contenu|la\s+modification|les\s+macros)|\babilita(?:re)?\s+(?:il\s+)?(?:contenuto|modifica|macro)|"
    r"\bhabilitar\s+(?:o\s+)?conte[uú]do|включит\w+\s+(?:содержимое|макрос\w*)")


def _rules_lure(text: str, macros: bool, where: str, res: dict[str, Any]) -> None:
    m = _ENABLE.search(" ".join(text.split()))
    if m and (macros or len(text) < 2000):
        res["findings"].append(_finding("enable_content_lure", "high" if macros else "medium",
                                        "asks the reader to let the macros run" + ("" if macros else " (no macros were found in it)"), where, m[0]))


def _rules_other_parts(zf: zipfile.ZipFile, res: dict[str, Any]) -> None:
    names = zf.namelist()

    def part(n: str) -> str:
        return zf.read(n).decode("utf-8", "replace")
    for n in names:
        if re.match(r"xl/externalLinks/externalLink\d+\.xml$", n):
            for m in re.finditer(r'<ddeLink\b[^>]*\bddeService="([^"]*)"[^>]*\bddeTopic="([^"]*)"', part(n)):
                run = re.search(r"(?i)\b(?:cmd|powershell|mshta|rundll32|regsvr32|wscript|cscript|msexcel|certutil)\b", f"{m[1]} {m[2]}")
                res["findings"].append(_finding("excel_dde_link", "high" if run else "medium", "DDE link: " + (
                    "it starts a program" if run else "takes live data from another program"), n, f"{m[1]}|{m[2]}"))
        elif n == "xl/connections.xml":
            text = part(n)
            for m in re.finditer(r'<webPr\b[^>]*\burl="([^"]+)"', text):
                res["findings"].append(_finding("excel_web_connection", "medium", "the workbook asks a web address for data", n, m[1]))
            cmd = re.search(r'(?i)\bconnection="([^"]*\b(?:cmd\.exe|powershell|xp_cmdshell|mshta)\b[^"]*)"', text)
            if cmd:
                res["findings"].append(_finding("excel_connection_command", "high", "a data connection that runs a command", n, cmd[1]))
        elif re.match(r"customUI/customUI\d*\.xml$", n):
            for m in re.finditer(r'\b(?:onLoad|getImage|onAction)="([^"]*(?:https?:|\\\\)[^"]*)"', part(n)):
                res["findings"].append(_finding("ribbon_remote_macro", "high", "the ribbon calls a macro of a remote document", n, m[1]))
    if "docProps/custom.xml" in names:
        m = re.search(r'name="_AssemblyLocation"[^>]*>\s*<vt:\w+>([^<]+)<', part("docProps/custom.xml"))
        if m:
            far = _loads(m[1])
            res["findings"].append(_finding("vsto_addin", "high" if far else "medium", "loads a .NET add-in (VSTO) when it opens" + (
                " from another computer" if far else ""), "docProps/custom.xml", m[1]))
    macros = any(n.lower().endswith("vbaproject.bin") or n.startswith("xl/macrosheets/") for n in names)
    text = " ".join(re.sub(r"<[^>]+>", "", part(n)) for n in names
                    if re.match(r"(?:word/document|xl/sharedStrings|ppt/slides/slide\d+|xl/drawings/drawing\d+)\.xml$", n))
    _rules_lure(text, macros, "text", res)


def _rules_addins_custom(zf: zipfile.ZipFile, res: dict[str, Any]) -> None:
    names = zf.namelist()
    addins = [n for n in names if re.search(r"/webextensions/webextension\d*\.xml$", n)]
    for n in addins:
        text = zf.read(n).decode("utf-8", "replace")
        refs = re.findall(r"<we:reference\b[^>]*>", text)
        urls = re.findall(r"https?://[^\s\"'<>]+", text)
        res["findings"].append(_finding("office_addin", "medium",
                                        "Office web add-in (loads JavaScript from a web location)",
                                        n, "\n".join(refs[:3] + urls[:5])))
    if "docProps/custom.xml" in names:
        try:
            root = _xml(zf.read("docProps/custom.xml"))
            props = []
            for p in root:
                val = "".join(p.itertext())
                props.append((p.get("name") or "", val))
            big = [(n, v) for n, v in props if len(v) > 200 or re.fullmatch(r"[A-Za-z0-9+/=]{80,}", v or "")]
            if big:
                res["findings"].append(_finding(
                    "custom_property_payload", "medium",
                    f"{len(big)} custom document propert(y/ies) with long/encoded values "
                    "(payload hiding place)", "docProps/custom.xml",
                    "\n".join(f"{n} = {v[:160]}" for n, v in big[:5])))
            res["attribution"]["custom_properties"] = {n: v[:200] for n, v in props[:30]}
        except Exception:  # noqa: BLE001
            pass


def _attribution_ooxml(zf: zipfile.ZipFile, res: dict[str, Any]) -> None:
    att = res["attribution"]
    for part, fields in (("docProps/core.xml", ("creator", "lastModifiedBy", "created", "modified",
                                                "revision", "title")),
                         ("docProps/app.xml", ("Company", "Template", "Application", "AppVersion",
                                               "TotalTime", "Manager"))):
        if part not in zf.namelist():
            continue
        text = zf.read(part).decode("utf-8", "replace")
        for f in fields:
            m = re.search(rf"<(?:\w+:)?{f}\b[^>]*>([^<]*)</", text)
            if m and m.group(1).strip():
                att[f[0].lower() + f[1:]] = m.group(1).strip()
    paths: set[str] = set()
    for name in zf.namelist():
        if name.endswith((".xml", ".rels")):
            try:
                text = zf.read(name).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                continue
            for m in _LOCAL_PATH.finditer(text):
                paths.add(m.group(0)[:200])
    if paths:
        att["local_paths"] = sorted(paths)[:20]
        res["findings"].append(_finding("author_local_path", "low",
                                        f"{len(paths)} local path(s) of the author's machine",
                                        "docProps/xml parts", "\n".join(sorted(paths)[:10])))
    # tag: c9omYR6Yrv
    tpl = att.get("template", "")
    if tpl and tpl.lower() not in ("normal", "normal.dotm", "normal.dot") and \
            _loads(tpl):
        res["findings"].append(_finding("remote_template_name", "high",
                                        "app.xml Template points to a remote location",
                                        "docProps/app.xml", tpl))


def analyze_ooxml(path: Path) -> dict[str, Any]:
    res: dict[str, Any] = {"module": "officerules", "status": "ok", "findings": [], "attribution": {}}
    if not zipfile.is_zipfile(path):
        return res
    with zipfile.ZipFile(path) as zf:
        rels = _ooxml_rels(zf)
        for rule in (lambda: _rules_relationships(rels, res), lambda: _rules_word_fields(zf, res), lambda: _rules_activex(zf, res),
                     lambda: _rules_excel(zf, res), lambda: _rules_powerpoint(zf, res), lambda: _rules_addins_custom(zf, res),
                     lambda: _rules_other_parts(zf, res), lambda: _attribution_ooxml(zf, res)):
            try:                                             # a damaged part must not hide what the other ones say
                rule()
            except Exception as exc:  # noqa: BLE001
                res.setdefault("errors", []).append(str(exc)[:200])
        try:
            from .. import fingerprints
            res["fingerprints"] = fingerprints.ooxml(zf)
        except Exception:  # noqa: BLE001
            pass
        for name in zf.namelist():
            # any part under embeddings/: droppers rename oleObject1.bin (".zRt"…) and Office still loads it
            if re.search(r"/embeddings/[^/]+$", name, re.I) and not name.lower().endswith((".xml", ".rels")):
                try:
                    _rules_embedded_ole(zf.read(name), name, res)
                except Exception as exc:  # noqa: BLE001  (a damaged part)
                    res.setdefault("errors", []).append(str(exc)[:200])
    return _finalize(res)


# --- Legacy OLE ---------------------------------------------------------------------

def analyze_ole(path: Path) -> dict[str, Any]:
    res: dict[str, Any] = {"module": "officerules", "status": "ok", "findings": [], "attribution": {}}
    try:
        # id: AeWckx3pKh
        import olefile
        if not olefile.isOleFile(str(path)):
            return res
        data = path.read_bytes()
    except Exception:  # noqa: BLE001
        return res
    # The whole file and every embedded storage (ObjectPool/_*) share the checks.
    _rules_embedded_ole(data, "document", res)
    try:
        ole = olefile.OleFileIO(str(path))
        try:
            try:
                from .. import fingerprints
                res["fingerprints"] = fingerprints.ole_doc(ole)
            except Exception:  # noqa: BLE001
                pass
            md = ole.get_metadata()
            for attr in ("author", "last_saved_by", "company", "template", "title",
                         "creating_application", "create_time", "last_saved_time"):
                v = getattr(md, attr, None)
                if v:
                    res["attribution"][attr] = v.decode("latin-1", "replace") if isinstance(v, bytes) else str(v)
            tpl = res["attribution"].get("template", "")
            if _loads(tpl):
                res["findings"].append(_finding("remote_template_name", "high",
                                                "Document template points to a remote location",
                                                "SummaryInformation", tpl))
            # Strings of the main streams: local paths and protocol handlers.
            blob = b""
            for s in ("WordDocument", "1Table", "0Table", "Workbook", "Book"):
                if ole.exists(s):
                    blob += ole.openstream(s).read(4 * 1024 * 1024)
            text = blob.decode("latin-1", "replace") + blob.decode("utf-16-le", "replace")
            paths = sorted({m.group(0)[:200] for m in _LOCAL_PATH.finditer(text)})[:20]
            if paths:
                # k: gmzpt
                res["attribution"]["local_paths"] = paths
                res["findings"].append(_finding("author_local_path", "low",
                                                f"{len(paths)} local path(s) of the author's machine",
                                                "document streams", "\n".join(paths[:10])))
            _rules_lure(re.sub(r"[^\x20-\x7e\u00a0-\u00ff\u0400-\u04ff]+", " ", text), any("vba" in "/".join(e).lower() for e in ole.listdir()),
                        "document streams", res)
            for m in re.finditer(r"ms-msdt:[^\s\"'\x00]{0,200}", text, re.I):
                res["findings"].append(_finding("follina_msdt", "high",
                                                "ms-msdt: handler (Follina, CVE-2022-30190)",
                                                "document streams", m.group(0)))
                break
        finally:
            ole.close()
    except Exception:  # noqa: BLE001
        pass
    return _finalize(res)


def _finalize(res: dict[str, Any]) -> dict[str, Any]:
    # Same rule + location + evidence only once.
    seen: set[tuple[str, str, str]] = set()
    uniq = []
    for f in res["findings"]:
        key = (f["rule"], f["location"], f["evidence"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    res["findings"] = uniq
    res["counts"] = {"findings": len(uniq)}
    if uniq:
        res["status"] = "ok_with_findings"
    return res
