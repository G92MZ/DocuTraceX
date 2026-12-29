#!/usr/bin/env python3
"""Parity report: each third-party tool against the DocuTraceX code meant to replace it.

    python scripts/parity_report.py                       # the inert samples (samples/samples.zip)
    python scripts/parity_report.py --corpus D:/corpus    # your real samples (folder or password zips)
    python scripts/parity_report.py --cases cases/        # cases already analysed in the app
                                    [--out parity] [--only "excel/*"] [--tool peepdf --tool 1768] [--keep]

Every original tool still runs next to its own replacement, and each analysis keeps
what the two found. This script runs the normal static analysis over a set of
samples (the same pipeline as the app: nothing in a sample is ever executed),
then, for every pair *original ↔ own*, lists what each one saw — findings, IOCs
(URLs, hosts, paths), calls, CVEs, C2 configurations, streams / parts / objects —
as **both**, **original only** and **own only**.

The verdict per tool is **ready to retire** only when the original found
*nothing* the own code missed across the WHOLE corpus (and was actually
compared on at least one sample). Anything "original only" blocks it. A tool
that never ran (not provisioned, or no sample of its kind) is **no data**.

Writes ``<out>/parity.json`` (everything) and ``<out>/parity.md`` (the tables).
The real corpus stays on your machine: neither the samples nor the report go
into the repository. See docs/parity-report.md.

Where the comparisons come from
-------------------------------
* Stored by the modules themselves, as ``{"both": [...], "only_<tool>": [...],
  "only_docutracex": [...]}`` anywhere in a case's JSON (ViperMonkey, webcrack,
  box-js, peepdf CVEs, pycdc, XLMMacroDeobfuscator…). A new module that stores
  its comparison with that shape is picked up without touching this script.
* Shapes of their own: pdfid counts, innoextract / innounp, de4dot, GoReSym
  (``contrast``), Cobalt Strike and .NET RAT configurations (one sub-view per
  engine).
* Computed here from the stored raw output of the original next to the own
  parsers: pdf-parser and peepdf (objects), pyxlsb2, oledump, zipdump, emldump,
  rtfdump. The own Cobalt Strike decoder is re-run here on the object the
  configuration came from, with 1768.py and dissect.cobaltstrike switched off.
"""

from __future__ import annotations

import argparse
import contextlib
import email
import email.policy
import fnmatch
import json
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

KEEP_ITEMS = 200          # per cell in the JSON
SHOW_ITEMS = 5            # per cell in the Markdown


# --- pairs ---------------------------------------------------------------------------------

@dataclass
class Pair:
    id: str                       # key of the original tool (``only_<id>`` in stored comparisons)
    original: str                 # how the tool is called
    own: str                      # the DocuTraceX code that replaces it ("" = none yet)
    note: str = ""
    aliases: tuple[str, ...] = ()


PAIRS: list[Pair] = [
    Pair("vipermonkey", "ViperMonkey", "VBA evaluator (resolve/vba_eval.py)"),
    Pair("xlmdeobfuscator", "XLMMacroDeobfuscator", "XLM evaluator (parsers/xlm_eval.py)"),
    Pair("pyxlsb2", "pyxlsb2", "XLSB reader (parsers/xlm_read.py)"),
    Pair("webcrack", "webcrack", "obfuscator.io unpacker (parsers/js_obfio.py)"),
    Pair("boxjs", "box-js", "WSH / ActiveX model (js_sandbox.py)", aliases=("box-js",)),
    Pair("peepdf", "peepdf", "PDF object parser (parsers/pdf_objects.py)"),
    Pair("pdfid", "pdfid", "PDF object parser (parsers/pdf_objects.py)"),
    Pair("pdf-parser", "pdf-parser", "PDF object parser (parsers/pdf_objects.py)"),
    Pair("pycdc", "pycdc", ".pyc reader (parsers/pyc_disasm.py)"),
    Pair("cfr", "CFR", "class reader (parsers/class_disasm.py)"),
    Pair("kuna", "Kuna (Java)", "class reader (parsers/class_disasm.py)"),
    Pair("evbunpack", "evbunpack", "Enigma Virtual Box reader (parsers/evb_read.py)"),
    Pair("nuitka-extractor", "nuitka-extractor", "Nuitka onefile reader (parsers/nuitka_read.py)",
         aliases=("nuitka_extractor",)),
    Pair("lnkparse3", "LnkParse3", "MS-SHLLINK reader (parsers/lnk_read.py)", aliases=("pylnk3",)),
    Pair("officemalscanner", "OfficeMalScanner / RTFScan", "shellcode / embedded-file scan (parsers/embedscan.py)",
         aliases=("rtfscan",)),
    Pair("decode-vbe", "decode-vbe (Didier Stevens)", "Script Encoder decoder (parsers/script_encoder.py)"),
    Pair("innoextract", "innoextract", "Inno Setup reader (parsers/inno_read.py)"),
    Pair("innounp", "innounp", "Inno Setup reader (parsers/inno_read.py)"),
    Pair("de4dot", "de4dot", ".NET renamer + unflattener (dotnet/rename.py, dotnet/unflatten.py)"),
    Pair("1768", "1768.py", "Cobalt Strike decoder (c2/cobalt.py built-in readers)"),
    Pair("dissect", "dissect.cobaltstrike", "Cobalt Strike decoder (c2/cobalt.py built-in readers)"),
    Pair("goresym", "GoReSym", "Go parser (golang/detect.py)"),
    Pair("ratking", "rat-king-parser", ".NET RAT extractors (c2/dotnet_rats.py)", aliases=("rat-king-parser",)),
    Pair("oledump", "oledump (Didier Stevens)", "olefile / olevba (oletools)"),
    Pair("zipdump", "zipdump (Didier Stevens)", "zipfile (OOXML / archive reader)"),
    Pair("emldump", "emldump (Didier Stevens)", "email parser (parsers/mail.py)"),
    Pair("rtfdump", "rtfdump (Didier Stevens)", "rtfobj (oletools) + parsers/rtf.py"),
    Pair("pcodedmp", "pcodedmp / pcode2code", "VBA p-code reader (parsers/vba_pcode.py)", aliases=("pcode2code",)),
]
_BY_ID = {p.id: p for p in PAIRS} | {a: p for p in PAIRS for a in p.aliases}


@dataclass
class Cmp:
    """One comparison: what the original and the own code saw, on one sample."""
    pair: str
    category: str
    both: list[str] = field(default_factory=list)
    only_original: list[str] = field(default_factory=list)
    only_own: list[str] = field(default_factory=list)
    both_count: int | None = None          # when only a count of shared items was kept

    def n_both(self) -> int:
        return self.both_count if self.both_count is not None else len(self.both)

    def as_dict(self) -> dict[str, Any]:
        return {"category": self.category, "both": self.both[:KEEP_ITEMS], "both_count": self.n_both(),
                "only_original": self.only_original[:KEEP_ITEMS], "only_own": self.only_own[:KEEP_ITEMS]}


def sets(pair: str, category: str, original: Iterable[str], own: Iterable[str]) -> Cmp:
    a, b = {str(x) for x in original if x not in (None, "")}, {str(x) for x in own if x not in (None, "")}
    return Cmp(pair, category, sorted(a & b), sorted(a - b), sorted(b - a))


def multiset(items: Iterable[str]) -> list[str]:
    """Repeated items kept apart ("text/html", "text/html #2") so counts compare too."""
    seen: Counter[str] = Counter()
    out = []
    for x in items:
        seen[x] += 1
        out.append(x if seen[x] == 1 else f"{x} #{seen[x]}")
    return out


# --- a case on disk ------------------------------------------------------------------------

@dataclass
class Case:
    name: str                          # sample name (relative path in the corpus)
    root: Path                         # the case folder
    modules: dict[str, Any]            # results/<module>.json
    docs: list[tuple[str, Any]]        # every JSON under the case (relative path, data)
    original: Path | None


def load_case(root: Path, name: str | None = None) -> Case:
    modules: dict[str, Any] = {}
    docs: list[tuple[str, Any]] = []
    for p in sorted(root.rglob("*.json")):
        try:
            if p.stat().st_size > 64 * 1024 * 1024:
                continue
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rel = p.relative_to(root).as_posix()
        docs.append((rel, data))
        if p.parent == root / "results":
            modules[p.stem] = data
    orig = next((p for p in sorted((root / "original").glob("*")) if p.is_file()), None) \
        if (root / "original").is_dir() else None
    if name is None:
        try:
            man = json.loads((root / "case.json").read_text(encoding="utf-8"))
            name = (man.get("original") or {}).get("filename") or root.name
        except (OSError, ValueError):
            name = root.name
    return Case(name, root, modules, docs, orig)


def walk(obj: Any, path: tuple[str, ...] = ()) -> Iterable[tuple[tuple[str, ...], Any]]:
    yield path, obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, (*path, str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, (*path, str(i)))


# What the stored comparisons hold, by the key they are stored under.
CATEGORY = {"peepdf": "CVEs", "vipermonkey": "URLs", "webcrack_compare": "URLs / ProgIDs in the unpacked code",
            "boxjs_compare": "commands / URLs / written files", "pycdc_compare": "calls",
            "cfr_compare": "calls / strings", "kuna_compare": "calls / strings", "decode_vbe_compare": "decoded lines",
            "evb_compare": "virtual files (path + SHA-256)",
            "nuitka_compare": "payload files (path + SHA-256)",
            "rtfscan_compare": "shellcode patterns / API names / embedded files (key)",
            "lnkparse3_compare": "shortcut fields (target, arguments, tracker, volume, flags)",
            "urls": "URLs", "exec": "commands run"}


def _label(path: tuple[str, ...], rel: str = "") -> str:
    if path and path[-1] in CATEGORY:
        return CATEGORY[path[-1]]
    keep = [p for p in path if not p.isdigit() and p not in ("compare", "script", "result", "objects")]
    return ".".join(keep[-2:]) or Path(rel).stem or "items"


# --- extractors: each returns the comparisons it found in one case --------------------------

def stored_comparisons(case: Case) -> list[Cmp]:
    """``{"both", "only_<tool>", "only_docutracex"}`` wherever a module stored one."""
    out = []
    seen: set[str] = set()
    for rel, doc in case.docs:
        for path, d in walk(doc):
            if not isinstance(d, dict) or "only_docutracex" not in d:
                continue
            tools = [k[5:] for k in d if k.startswith("only_") and k != "only_docutracex"]
            if len(tools) != 1:
                continue
            pair = _BY_ID.get(tools[0])
            pid = pair.id if pair else tools[0]
            theirs, mine = d.get(f"only_{tools[0]}"), d.get("only_docutracex")
            if not isinstance(theirs, list) or not isinstance(mine, list):
                continue
            both = d.get("both")
            c = Cmp(pid, _label(path, rel), sorted(map(str, both)) if isinstance(both, list) else [],
                    sorted(map(str, theirs)), sorted(map(str, mine)))
            for k in ("calls_both", "both_count"):
                if isinstance(d.get(k), int):
                    c.both_count = d[k]
            key = json.dumps([c.pair, c.category, c.both, c.only_original, c.only_own])
            if key not in seen:                     # the same comparison copied into a nested view
                seen.add(key)
                out.append(c)
    return out


def pdf_comparisons(case: Case) -> list[Cmp]:
    """pdfid counts, peepdf triggers / actions / JS objects / URLs, pdf-parser objects."""
    out = []
    for _rel, doc in case.docs:
        for _path, res in walk(doc):
            if not (isinstance(res, dict) and res.get("module") == "pdftools" and res.get("structure")):
                continue
            st = res["structure"] or {}
            kw = ((st.get("counts") or {}).get("keywords")) or {}
            diff = ((res.get("compare") or {}).get("pdfid") or {}).get("differences")
            if isinstance(diff, dict):
                agree = [k for k in kw if k not in diff]
                c = Cmp("pdfid", "keyword counts", sorted(agree))
                for k, v in sorted(diff.items()):
                    a, b = v.get("pdfid", 0), v.get("docutracex", 0)
                    (c.only_original if a > b else c.only_own).append(f"{k}: pdfid {a}, own {b}")
                out.append(c)
            dumps = st.get("dumps") or {}
            own_objs = set()
            for k, lst in dumps.items():
                for o in lst or []:
                    own_objs.add(f"{k} obj {o.get('object')}")
                    if o.get("in_object_stream") is not None:          # peepdf names the stream object
                        own_objs.add(f"{k} obj {o['in_object_stream']}")
            for j in st.get("javascript") or []:
                for w in ("/JS", "/JavaScript"):
                    for n in (j.get("object"), j.get("in_object_stream")):
                        if n is not None:
                            own_objs.add(f"{w} obj {n}")
            for k, nums in ((st.get("counts") or {}).get("triggers") or {}).items():
                own_objs |= {f"{k} obj {n}" for n in nums}
            present = {k for k, v in kw.items() if (v or {}).get("count")}
            if st.get("embedded"):
                present.add("/EmbeddedFiles")
            pp = res.get("peepdf") or {}
            if pp.get("versions"):
                theirs, mine = set(), set()
                for v in pp["versions"]:
                    for group in ("triggers", "actions"):
                        for k, objs in (v.get(group) or {}).items():
                            for o in objs or []:
                                item = f"{k} obj {o}"
                                theirs.add(item)
                                if item in own_objs or (k not in dumps and k in present):
                                    mine.add(item)
                    # objects holding JavaScript code — peepdf's guess from the stream text (it flags
                    # fonts and content streams too): counted only when the file has a /JS or
                    # /JavaScript name at all, as pdfid counts them
                    if v.get("js_objects") and present & {"/JS", "/JavaScript"}:
                        theirs.add("JavaScript code")
                        if st.get("javascript"):
                            mine.add("JavaScript code")
                    for e in v.get("elements") or []:
                        theirs.add(str(e))
                        if str(e) in present:
                            mine.add(str(e))
                mine |= {x for x in own_objs if x.split(" obj ")[0] in {t.split(" obj ")[0] for t in theirs}}
                out.append(sets("peepdf", "triggers / actions / JS objects", theirs, mine))
                urls = {u for v in pp["versions"] for u in v.get("urls") or []}
                own_urls = {str(u.get("uri") if isinstance(u, dict) else u) for u in st.get("uris") or []}
                if urls or own_urls:
                    out.append(sets("peepdf", "URLs", urls, own_urls))
            tools = res.get("tools") or {}
            theirs = set()
            for name, rec in tools.items():
                if not name.startswith("pdf-parser /"):
                    continue
                key = name.split(" ", 1)[1]
                theirs |= {f"{key} obj {n}" for n in pdf_parser_objects((rec or {}).get("output") or "", key)}
            if any(n.startswith("pdf-parser /") for n in tools):
                keys = {t.split(" obj ")[0] for t in theirs}
                out.append(sets("pdf-parser", "objects per key", theirs,
                                {x for x in own_objs if x.split(" obj ")[0] in keys}))
    return out


def pdf_parser_objects(output: str, key: str) -> list[str]:
    """Objects pdf-parser printed for ``--search key`` whose body has ``key`` as a whole name
    (its search is a substring match: ``/EmbeddedFile`` also finds ``/EmbeddedFiles``)."""
    found = []
    parts = re.split(r"(?m)^obj (\d+) \d+\s*$", output)
    whole = re.compile(re.escape(key) + r"(?![A-Za-z0-9#])")
    for num, body in zip(parts[1::2], parts[2::2], strict=False):
        if whole.search(body):
            found.append(num)
    return found


def _r1c1_to_a1(ref: str) -> str:
    m = re.fullmatch(r"R(\d+)C(\d+)", ref)
    if not m:
        return ref
    col, letters = int(m.group(2)), ""
    while col:
        col, rem = divmod(col - 1, 26)
        letters = chr(65 + rem) + letters
    return f"{letters}{m.group(1)}"


def _formula_item(s: str) -> str:
    m = re.match(r"^(.*?)!(\w+):\s*=?(.*)$", s.strip())
    if not m:
        return s.strip()
    return f"{m.group(1).strip(chr(39))}!{_r1c1_to_a1(m.group(2))}: ={m.group(3).strip()}"


def xlsb_comparisons(case: Case) -> list[Cmp]:
    """pyxlsb2 (excel module) against the own XLSB reader (xlmdeobf.own)."""
    xl, own = case.modules.get("excel") or {}, (case.modules.get("xlmdeobf") or {}).get("own") or {}
    if xl.get("variant") != "xlsb" or own.get("format") != "xlsb":
        return []
    out = [sets("pyxlsb2", "macro formulas", map(_formula_item, xl.get("macro_formulas") or []),
                map(_formula_item, own.get("formulas") or []))]
    kind = {"macrosheet": "macro"}
    out.append(sets("pyxlsb2", "sheets", (f"{s.get('name')} ({kind.get(s.get('type'), s.get('type'))})"
                                         for s in xl.get("sheets") or []),
                    (f"{s.get('name')} ({s.get('type')})" for s in own.get("sheets") or [])))
    norm = lambda v: str(v).replace("'", "")
    out.append(sets("pyxlsb2", "defined names",
                    (f"{n.get('name')} = {norm(n.get('refers_to'))}" for n in xl.get("defined_names") or []),
                    (f"{k} = {norm(v)}" for k, v in (own.get("names") or {}).items())))
    return out


def inno_comparisons(case: Case) -> list[Cmp]:
    out = []
    for _rel, doc in case.docs:
        for path, d in walk(doc):
            if not (path and path[-1] in ("compare", "inno_compare") and isinstance(d, dict)
                    and d.get("tool") in ("innoextract", "innounp")):
                continue
            tool = d["tool"]
            c = Cmp(tool, "setup header / [Code]")
            for k, v in d.items():
                if isinstance(v, dict) and "same" in v:
                    item = f"{k} = {v.get(tool)!r}"
                    if v["same"]:
                        c.both.append(item)
                    else:
                        if v.get(tool):
                            c.only_original.append(item)
                        if v.get("docutracex"):
                            c.only_own.append(f"{k} = {v.get('docutracex')!r}")
            cc = d.get("compiled_code")
            if cc == "same":
                c.both.append("compiled [Code]")
            elif cc == "only_docutracex":
                c.only_own.append("compiled [Code]")
            elif cc in (f"only_{tool}", "different"):
                c.only_original.append(f"compiled [Code] ({cc})")
            out.append(c)
            f = d.get("files")
            if isinstance(f, dict):                    # compared by content (SHA-256)
                c = Cmp(tool, "extracted files", both_count=int(f.get("both") or 0))
                c.only_original += list(f.get(f"only_{tool}") or [])
                c.only_own += list(f.get("only_docutracex") or [])
                out.append(c)
    return out


def de4dot_comparisons(case: Case) -> list[Cmp]:
    out = []
    for rel, doc in case.docs:
        rc = doc.get("rename_compare") if isinstance(doc, dict) else None
        if not isinstance(rc, dict) or "obfuscated_left_de4dot" not in rc:
            continue
        a, b = rc.get("obfuscated_left_de4dot") or 0, rc.get("obfuscated_left_docutracex") or 0
        c = Cmp("de4dot", "obfuscated names left", [f"{Path(rel).stem[:12]}: both leave {min(a, b)}"])
        if b > a:
            c.only_original.append(f"{Path(rel).stem[:12]}: de4dot renames {b - a} more")
        elif a > b:
            c.only_own.append(f"{Path(rel).stem[:12]}: own renamer renames {a - b} more")
        out.append(c)
    return out


def goresym_comparisons(case: Case) -> list[Cmp]:
    out = []
    for o in (case.modules.get("golang") or {}).get("objects") or []:
        con = (o.get("result") or {}).get("contrast")
        if not isinstance(con, dict):
            continue
        c = Cmp("goresym", "Go metadata")
        for r in con.get("rows") or []:
            f, a, b = r.get("field"), r.get("docutracex"), r.get("goresym")
            if r.get("agree") is True:
                c.both.append(f"{f}: {b}")
            elif r.get("agree") is False:
                c.only_original.append(f"{f}: {b}")
                c.only_own.append(f"{f}: {a}")
            elif b not in (None, "", False):
                c.only_original.append(f"{f}: {b}")
            elif a not in (None, "", False):
                c.only_own.append(f"{f}: {a}")
        out.append(c)
    return out


COBALT_KEYS = ("Type", "C2", "GET URI", "POST URI", "User-Agent", "Sleep / jitter", "Pipe", "Spawn to", "Watermark")


def _cobalt_items(view: dict[str, Any]) -> set[str]:
    items = {f"host {h.strip().lower()}" for h in view.get("hosts") or [] if h}
    for k in COBALT_KEYS:
        v = (view.get("summary") or {}).get(k)
        for x in v if isinstance(v, list) else [v]:
            if x not in (None, ""):
                items.add(f"{k}: {str(x).split(' — ', 1)[0]}")      # the watermark's note is not data
    return items


@contextlib.contextmanager
def _own_cobalt_only():
    """1768.py and dissect.cobaltstrike switched off: what the built-in readers get alone."""
    from docutracex.c2 import cobalt, cobalt_dissect
    saved = (cobalt._run_1768, cobalt_dissect.enabled)
    cobalt._run_1768 = lambda *_a, **_k: None
    cobalt_dissect.enabled = lambda: False
    try:
        yield cobalt
    finally:
        cobalt._run_1768, cobalt_dissect.enabled = saved


def own_cobalt(path: Path) -> dict[str, Any]:
    with _own_cobalt_only() as cobalt:
        try:
            res = cobalt.extract(path, path.read_bytes())
        except Exception as exc:  # noqa: BLE001  (one object never stops the report)
            return {"status": "error", "note": str(exc)[:200]}
    if not res or res.get("kind") == "indicators":
        return {"status": "nothing"}
    return {"status": "found", "hosts": res.get("c2") or [], "summary": res.get("summary") or {}}


def config_object(case: Case, cfg: dict[str, Any]) -> Path:
    """The file a C2 configuration was read from (the original, or an extracted object)."""
    if cfg.get("stored_path"):
        p = case.root / str(cfg["stored_path"])
        if p.is_file():
            return p
    name = str(cfg.get("object") or "")
    if case.original is not None and (not name or case.original.name == name):
        return case.original
    hit = next((p for p in sorted(case.root.rglob(Path(name).name)) if p.is_file()), None) if name else None
    return hit or case.root / "-"


def c2_comparisons(case: Case) -> list[Cmp]:
    out = []
    for cfg in (case.modules.get("c2") or {}).get("configs") or []:
        tools = cfg.get("tools") or {}
        obj = config_object(case, cfg)
        if cfg.get("family") == "Cobalt Strike" and ("1768" in tools or "dissect" in tools):
            own = own_cobalt(obj) if obj.is_file() else {"status": "nothing"}
            mine = _cobalt_items(own) if own.get("status") == "found" else set()
            for pid, key in (("1768", "1768"), ("dissect", "dissect")):
                v = tools.get(key) or {}
                if v.get("status") != "found" or (key == "1768" and v.get("tool") != "1768.py"):
                    continue
                out.append(sets(pid, f"Cobalt Strike {cfg.get('kind') or 'config'}", _cobalt_items(v), mine))
        if "ratking" in tools and "own" in tools:
            rk, own = tools["ratking"] or {}, tools["own"] or {}
            if rk.get("status") != "found":
                continue
            norm = lambda hs: {f"host {h.lower().split(':', 1)[0].strip('[]')}" for h in hs or [] if h}
            theirs = norm(rk.get("hosts"))
            mine = norm(own.get("hosts")) if own.get("status") == "found" else set()
            if rk.get("family") not in (None, "", "No match"):
                theirs.add(f"family {rk['family']}")
                if own.get("status") == "found":
                    mine.add(f"family {rk['family']}" if str(cfg.get("family", "")).lower().replace(" ", "")
                             in rk["family"].lower().replace(" ", "") else f"family {cfg.get('family')}")
            mutex = (rk.get("summary") or {}).get("Mutex")
            if mutex:
                theirs.add(f"mutex {mutex}")
                if mutex in json.dumps(own.get("summary") or {}) + json.dumps(own.get("fields") or {}):
                    mine.add(f"mutex {mutex}")
            out.append(sets("ratking", f"{cfg.get('family')} config", theirs, mine))
    return out


# Didier Stevens' scripts: their stored output against the own / oletools view.

_OLEDUMP_LINE = re.compile(r"^\s*([A-Z]?)(\d+):\s+([Mm!EO]?)\s*(\d+)\s+'(.*)'\s*$")
_OLEDUMP_CONTAINER = re.compile(r"^([A-Z]):\s+(\S.*)$")


def parse_oledump(text: str) -> tuple[set[str], set[str]]:
    """oledump's listing → (streams, macro streams), as ``container|stream``."""
    containers: dict[str, str] = {}
    streams, macros = set(), set()
    for line in text.splitlines():
        m = _OLEDUMP_CONTAINER.match(line.strip())
        if m and not _OLEDUMP_LINE.match(line):
            containers[m.group(1)] = m.group(2).strip()
            continue
        m = _OLEDUMP_LINE.match(line)
        if m:
            name = f"{containers.get(m.group(1), '')}|{m.group(5)}"
            streams.add(name)
            if m.group(3) in ("M", "m"):
                macros.add(name)
    return streams, macros


def parse_emldump(text: str) -> list[str]:
    """emldump's listing → ``content/type (filename)`` per part, in order."""
    out = []
    for m in re.finditer(r"(?m)^\d+:\s+(?:M|\d+)\s+(\S+?)(?:\s+\((.*)\))?\s*$", text):
        out.append(m.group(1) + (f" ({m.group(2)})" if m.group(2) else ""))
    return out


def _escape(name: str) -> str:
    return "".join(f"\\x{ord(ch):02x}" if ord(ch) < 0x20 else ch for ch in name)


def own_ole(path: Path) -> tuple[set[str], set[str]]:
    """olefile streams + olevba's VBA modules, named like oledump's listing."""
    import olefile
    from oletools.olevba import VBA_Parser

    def one(data: bytes, container: str) -> tuple[set[str], set[str]]:
        st, mc = set(), set()
        with olefile.OleFileIO(data) as ole:
            for s in ole.listdir(streams=True, storages=False):
                st.add(f"{container}|{_escape('/'.join(s))}")
        try:
            vp = VBA_Parser("x", data=data)
            for _f, stream_path, _vba, code in vp.extract_macros():
                if code and code.strip() and stream_path:
                    mc.add(f"{container}|{_escape(stream_path)}")
            vp.close()
        except Exception:  # noqa: BLE001, S110  (no VBA here)
            pass
        return st, mc

    data = path.read_bytes()
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return one(data, "")
    streams, macros = set(), set()
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                blob = z.read(n)
                if blob[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                    s, m = one(blob, n)
                    streams |= s
                    macros |= m
    return streams, macros


def _didier_output(case: Case, tool: str) -> str:
    for mod in case.modules.values():
        rec = ((mod or {}).get("tools") or {}).get(tool) if isinstance(mod, dict) else None
        if isinstance(rec, dict) and rec.get("output"):     # oledump's exit code flags macros: not an error
            return rec["output"]
    return ""


def didier_comparisons(case: Case) -> list[Cmp]:
    out = []
    if case.original is None:
        return out
    text = _didier_output(case, "oledump")
    if text:
        theirs, theirs_m = parse_oledump(text)
        if theirs:
            mine, mine_m = set(), set()
            # the app runs oledump on the decrypted copy of an encrypted document
            for target in [*sorted((case.root / "extracted" / "decrypted").glob("*")), case.original]:
                try:
                    mine, mine_m = own_ole(target)
                except Exception:  # noqa: BLE001, S112  (not an OLE / OOXML file for oletools)
                    continue
                if mine:
                    break
            if not any(t.startswith("|") for t in theirs):          # containers named by zip member
                mine = {m for m in mine if not m.startswith("|")}
            out.append(sets("oledump", "OLE streams", theirs, mine))
            if theirs_m or mine_m:
                out.append(sets("oledump", "VBA macro streams", theirs_m, mine_m))
    text = _didier_output(case, "zipdump")
    if text and zipfile.is_zipfile(case.original):
        theirs = {m.group(1).strip() for m in re.finditer(r"(?m)^\s*\d+\s+(.+?)\s+\d+\s+\d{4}-\d\d-\d\d", text)}
        with zipfile.ZipFile(case.original) as z:
            mine = {n for n in z.namelist()}
        out.append(sets("zipdump", "ZIP members", theirs, mine))
    text = _didier_output(case, "emldump")
    if text:
        theirs = multiset(parse_emldump(text))
        msg = email.message_from_bytes(case.original.read_bytes(), policy=email.policy.compat32)
        mine = multiset(part.get_content_type() + (f" ({part.get_filename()})" if part.get_filename() else "")
                        for part in msg.walk())
        out.append(sets("emldump", "MIME parts", theirs, mine))
    rtf = case.modules.get("rtf") or {}
    rec = (((rtf.get("tools") or {}).get("rtfdump") or {}).get("objects") or {})
    if rec.get("output"):
        names = [n.split("\\x00")[0] for n in re.findall(r"(?m)^\d+: Name: b'(.*)'\s*$", rec["output"])]
        mine = [str(o.get("class_name") or "") for o in rtf.get("objects") or [] if o.get("is_ole")]
        out.append(sets("rtfdump", "embedded OLE objects", multiset(names), multiset(mine)))
    return out


EXTRACTORS: list[Callable[[Case], list[Cmp]]] = [
    stored_comparisons, pdf_comparisons, xlsb_comparisons, inno_comparisons, de4dot_comparisons,
    goresym_comparisons, c2_comparisons, didier_comparisons,
]


def compare_case(case: Case, only_tools: set[str] | None = None) -> list[Cmp]:
    out: list[Cmp] = []
    for ex in EXTRACTORS:
        try:
            got = ex(case)
        except Exception as exc:  # noqa: BLE001  (one extractor never stops the report)
            print(f"  ! {ex.__name__} on {case.name}: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        out.extend(c for c in got if not only_tools or c.pair in only_tools)
    return out


# --- report ---------------------------------------------------------------------------------

def verdict(pair: Pair, cmps: list[Cmp]) -> str:
    if not pair.own:
        return "no own code yet"
    if not cmps:
        return "no data"
    if any(c.only_original for c in cmps):
        return "keep (original finds more)"
    return "ready to retire"


def build_report(per_sample: dict[str, list[Cmp]], errors: dict[str, str], corpus: str) -> dict[str, Any]:
    pairs = list(PAIRS)
    known = {p.id for p in pairs}
    for cs in per_sample.values():                      # a stored comparison of a tool not listed above
        for c in cs:
            if c.pair not in known:
                pairs.append(Pair(c.pair, c.pair, "(stored comparison)"))
                known.add(c.pair)
    tools = []
    for p in pairs:
        rows = []
        for sample, cs in per_sample.items():
            mine = [c for c in cs if c.pair == p.id]
            if mine:
                rows.append({"sample": sample, "comparisons": [c.as_dict() for c in mine],
                             "both": sum(c.n_both() for c in mine),
                             "only_original": sum(len(c.only_original) for c in mine),
                             "only_own": sum(len(c.only_own) for c in mine)})
        allc = [c for cs in per_sample.values() for c in cs if c.pair == p.id]
        tools.append({"id": p.id, "original": p.original, "own": p.own, "note": p.note,
                      "verdict": verdict(p, allc), "samples_compared": len(rows),
                      "both": sum(r["both"] for r in rows), "only_original": sum(r["only_original"] for r in rows),
                      "only_own": sum(r["only_own"] for r in rows), "samples": rows})
    return {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "corpus": corpus, "samples": len(per_sample),
            "errors": errors, "tools": tools}


def _cell(items: list[str]) -> str:
    if not items:
        return ""
    shown = ", ".join(f"`{x[:80]}`".replace("|", "\\|") for x in items[:SHOW_ITEMS])
    return shown + (f" … (+{len(items) - SHOW_ITEMS})" if len(items) > SHOW_ITEMS else "")


def to_markdown(rep: dict[str, Any]) -> str:
    lines = ["# Parity report — original tools vs DocuTraceX code", "",
             f"Corpus: {rep['corpus']} · {rep['samples']} sample(s) · {rep['generated']}", "",
             ("A tool is **ready to retire** only when nothing was *original only* on any sample of the corpus "
              "and it was compared on at least one. *Own only* never blocks."), "",
             "| Tool | Own code | Samples compared | Both | Original only | Own only | Verdict |",
             "| --- | --- | ---: | ---: | ---: | ---: | --- |"]
    for t in rep["tools"]:
        own = t["own"] or f"— ({t['note']})"
        lines.append(f"| {t['original']} | {own} | {t['samples_compared']} | {t['both']} | {t['only_original']} "
                     f"| {t['only_own']} | **{t['verdict']}** |")
    for t in rep["tools"]:
        if not t["samples"]:
            continue
        lines += ["", f"## {t['original']} ↔ {t['own']}", "", f"Verdict: **{t['verdict']}**", "",
                  "| Sample | What | Both | Original only | Own only |", "| --- | --- | ---: | --- | --- |"]
        for r in t["samples"]:
            for c in r["comparisons"]:
                lines.append(f"| {r['sample']} | {c['category']} | {c['both_count']} | {_cell(c['only_original'])} "
                             f"| {_cell(c['only_own'])} |")
    if rep["errors"]:
        lines += ["", "## Samples that could not be analysed", ""]
        lines += [f"- {k}: {v}" for k, v in rep["errors"].items()]
    return "\n".join(lines) + "\n"


# --- corpus ---------------------------------------------------------------------------------

def default_samples(dest: Path) -> Path:
    import zipcrypto
    zipcrypto.extract(ROOT / "samples" / "samples.zip", dest)
    return dest


def iter_corpus(src: Path, password: bytes, open_zips: bool = True) -> list[tuple[str, bytes]]:
    """Every file under ``src``; with ``open_zips`` a zip is a password-protected bundle of
    samples (MalwareBazaar style) and its members are the samples."""
    if open_zips:
        from validate_samples import _iter_samples
        return _iter_samples(src, password)
    return [(p.relative_to(src).as_posix(), p.read_bytes()) for p in sorted(src.rglob("*")) if p.is_file()]


def analyse(name: str, data: bytes, cases_dir: Path) -> Path:
    import io

    from docutracex import analyze, cases
    m = cases.create_case(io.BytesIO(data), Path(name.split(":")[-1]).name or "sample", cases_dir=cases_dir)
    analyze.analyze_case(cases_dir / m["analysis_id"])
    return cases_dir / m["analysis_id"]


def _match(name: str, patterns: list[str]) -> bool:
    return not patterns or any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(Path(name).name, p) for p in patterns)


def run(corpus: Path | None, cases: Path | None, out: Path, only: list[str], tools: list[str],
        keep: bool = False, password: bytes = b"infected") -> dict[str, Any]:
    only_tools = {(_BY_ID[t].id if t in _BY_ID else t) for t in tools} or None
    per_sample: dict[str, list[Cmp]] = {}
    errors: dict[str, str] = {}
    if cases is not None:
        label = f"cases in {cases.name}/"
        for root in sorted(p for p in cases.iterdir() if (p / "results").is_dir()):
            case = load_case(root)
            if _match(case.name, only):
                per_sample[f"{case.name} ({root.name})"] = compare_case(case, only_tools)
    else:
        os.environ.setdefault("DOCUTRACEX_AUTO_MODULES", "c2")
        from docutracex.config import settings
        work = Path(tempfile.mkdtemp(prefix="dtx-parity-"))
        saved = settings.cases_dir
        settings.cases_dir = work / "cases"
        settings.cases_dir.mkdir(parents=True)
        try:
            if corpus is None:
                label = "inert samples (samples/samples.zip)"
                corpus = default_samples(work / "samples")
            else:
                label = corpus.name
            bundles = label != "inert samples (samples/samples.zip)"     # the inert set has zips of its own
            items = [(n, d) for n, d in iter_corpus(corpus, password, open_zips=bundles) if _match(n, only)]
            for i, (name, data) in enumerate(items, 1):
                print(f"[{i}/{len(items)}] {name}", file=sys.stderr)
                try:
                    root = analyse(name, data, settings.cases_dir)
                except Exception as exc:  # noqa: BLE001  (one sample never stops the report)
                    errors[name] = f"{type(exc).__name__}: {exc}"[:300]
                    continue
                per_sample[name] = compare_case(load_case(root, name), only_tools)
        finally:
            settings.cases_dir = saved
            if keep:
                print(f"cases kept in {work / 'cases'}", file=sys.stderr)
            else:
                shutil.rmtree(work, ignore_errors=True)
    rep = build_report(per_sample, errors, label)
    if only_tools:
        rep["tools"] = [t for t in rep["tools"] if t["id"] in only_tools]
    out.mkdir(parents=True, exist_ok=True)
    (out / "parity.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False), encoding="utf-8")
    (out / "parity.md").write_text(to_markdown(rep), encoding="utf-8")
    return rep


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--corpus", type=Path, help="folder (or zip) of samples; zips are opened with --password")
    src.add_argument("--cases", type=Path, help="a cases folder already analysed by the app (nothing re-run)")
    ap.add_argument("--out", type=Path, default=Path("parity"), help="output folder (parity.json, parity.md)")
    ap.add_argument("--only", action="append", default=[], help="glob on the sample name (repeatable)")
    ap.add_argument("--tool", action="append", default=[], help="only this original tool (repeatable): "
                    + ", ".join(p.id for p in PAIRS))
    ap.add_argument("--password", default="infected", help="password of the zips in --corpus")
    ap.add_argument("--keep", action="store_true", help="keep the temporary cases (to open them in the app)")
    a = ap.parse_args(argv)
    rep = run(a.corpus, a.cases, a.out, a.only, a.tool, a.keep, a.password.encode())
    for t in rep["tools"]:
        print(f"{t['original']:<28} {t['samples_compared']:>4} sample(s)  both {t['both']:>5}  "
              f"original only {t['only_original']:>4}  own only {t['only_own']:>4}  → {t['verdict']}")
    print(f"report: {a.out / 'parity.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
