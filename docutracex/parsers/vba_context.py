"""What a macro can read from its own document, for the VBA evaluator: the text, the document properties (custom
and built-in), the cells, the shapes' alternative text and the UserForm controls. Read statically from the file;
what is not there stays unknown to the evaluator (never invented)."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

MAX_TEXT = 4 * 1024 * 1024
MAX_CELLS = 50000
_NS = re.compile(r"\{[^}]*\}")


def _xml(data: bytes):
    from defusedxml.ElementTree import fromstring  # no DTDs / entities (billion laughs)
    try:
        return fromstring(data)
    except Exception:  # noqa: BLE001 - malformed or refused XML: no context from it
        return None


def _local(tag: str) -> str:
    return _NS.sub("", tag)


def _ooxml(z: zipfile.ZipFile, ctx: dict[str, Any]) -> None:
    names = set(z.namelist())
    props: dict[str, Any] = {}
    if "docProps/custom.xml" in names:
        root = _xml(z.read("docProps/custom.xml"))
        for p in root.iter() if root is not None else []:
            if _local(p.tag) == "property" and p.get("name"):
                val = next((c.text for c in p if c.text is not None), "")
                props[p.get("name")] = val
    if "docProps/core.xml" in names:
        root = _xml(z.read("docProps/core.xml"))
        for el in root if root is not None else []:
            k = {"title": "Title", "subject": "Subject", "creator": "Author", "keywords": "Keywords",
                 "description": "Comments", "category": "Category", "lastModifiedBy": "Last Author",
                 "contentStatus": "Content Status"}.get(_local(el.tag))
            if k and el.text is not None:
                props.setdefault(k, el.text)
    if "docProps/app.xml" in names:
        root = _xml(z.read("docProps/app.xml"))
        for el in root if root is not None else []:
            if _local(el.tag) in ("Company", "Manager") and el.text is not None:
                props.setdefault(_local(el.tag), el.text)
    ctx["properties"] = props
    if "word/document.xml" in names:
        root = _xml(z.read("word/document.xml"))
        if root is not None:
            paras, shapes = [], {}
            for p in root.iter():
                t = _local(p.tag)
                if t == "p":
                    paras.append("".join(x.text or "" for x in p.iter() if _local(x.tag) == "t"))
                elif t == "docPr" and (p.get("descr") or p.get("title")):
                    shapes[(p.get("name") or "").lower()] = p.get("descr") or p.get("title")
            ctx["text"] = "\r".join(paras)[:MAX_TEXT] + "\r"
            ctx["shapes"] = shapes
    if "word/settings.xml" in names:                 # ActiveDocument.Variables("…")
        root = _xml(z.read("word/settings.xml"))
        dv = {}
        for el in root.iter() if root is not None else []:
            if _local(el.tag) == "docVar":
                vals = {_local(k): v for k, v in el.attrib.items()}
                if vals.get("name") is not None:
                    dv[vals["name"]] = vals.get("val", "")
        if dv:
            ctx["variables"] = dv
    if "xl/workbook.xml" in names:
        root = _xml(z.read("xl/workbook.xml"))
        sheets = [s.get("name") for s in (root.iter() if root is not None else []) if _local(s.tag) == "sheet"]
        ctx["sheets"] = sheets or ["Sheet1"]
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            sroot = _xml(z.read("xl/sharedStrings.xml"))
            for si in sroot if sroot is not None else []:
                shared.append("".join(x.text or "" for x in si.iter() if _local(x.tag) == "t"))
        cells: dict[tuple[str, str], Any] = {}
        for i, name in enumerate(sheets, 1):
            part = f"xl/worksheets/sheet{i}.xml"
            if part not in names:
                continue
            root = _xml(z.read(part))
            for c in root.iter() if root is not None else []:
                if _local(c.tag) != "c" or len(cells) >= MAX_CELLS:
                    continue
                v = next((x.text for x in c if _local(x.tag) == "v"), None)
                if v is None:
                    v = "".join(x.text or "" for x in c.iter() if _local(x.tag) == "t") or None
                elif c.get("t") == "s":
                    v = shared[int(v)] if v.isdigit() and int(v) < len(shared) else v
                elif c.get("t") not in ("str", "inlineStr", "e", "b"):
                    try:
                        v = int(v) if re.fullmatch(r"-?\d+", v) else float(v)
                    except ValueError:
                        pass
                if v is not None:
                    cells[(name, c.get("r") or "")] = v
        ctx["cells"] = cells


def _ole(path: Path, ctx: dict[str, Any]) -> None:
    import olefile
    with olefile.OleFileIO(str(path)) as ole:
        m = ole.get_metadata()
        props = {}
        for attr, k in (("title", "Title"), ("subject", "Subject"), ("author", "Author"), ("keywords", "Keywords"),
                        ("comments", "Comments"), ("category", "Category"), ("company", "Company"),
                        ("manager", "Manager"), ("last_saved_by", "Last Author")):
            v = getattr(m, attr, None)
            if v:
                props[k] = v.decode("latin-1", "replace") if isinstance(v, bytes) else str(v)
        ctx["properties"] = props


def _forms(path: Path, ctx: dict[str, Any]) -> None:
    from oletools.olevba import VBA_Parser
    vp = VBA_Parser(str(path))
    try:
        forms: dict[str, dict[str, str]] = {}
        for _f, stream, fs in vp.extract_form_strings_extended():
            if not isinstance(fs, dict) or not fs.get("name"):
                continue
            form = str(stream).split("/")[0] if stream else "UserForm1"
            val = fs.get("value") or fs.get("caption") or ""
            forms.setdefault(form, {})[fs["name"]] = val
        if forms:
            ctx["controls"] = forms
    finally:
        vp.close()


def context(path: Path) -> dict[str, Any]:
    ctx: dict[str, Any] = {"path": f"C:\\Users\\user\\Documents\\{path.name}"}
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                _ooxml(z, ctx)
        else:
            _ole(path, ctx)
    except Exception:  # noqa: BLE001, S110 - a context the evaluator does without
        pass
    try:
        _forms(path, ctx)
    except Exception:  # noqa: BLE001, S110
        pass
    return ctx
