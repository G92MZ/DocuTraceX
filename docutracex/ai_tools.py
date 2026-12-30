"""Read-only tools over DocuTraceX cases, shared by the AI chat and the MCP server.

Every tool only *reads* what the analysis already produced (manifest, summary,
consolidated findings with their marks, IOCs, module sub-results, network
checks). None can create, change or delete anything, and none touches the
network. Outputs are bounded so they fit in a model's context.

Tools:
  - list_cases()                                   cases, newest first
  - get_case_overview(case_id)                     a little of everything (``ai_overview``)
  - get_email_triage(case_id)                      an email in one small answer (``mailtriage``)
  - case_summary(case_id)                          file, type, hashes, counts, modules
  - get_findings(case_id, severity?, source?, mark?, contains?, limit?)
  - get_iocs(case_id, type?, contains?, limit?)
  - get_reputation(case_id, verdict?, limit?)
  - get_module(case_id, module, max_chars?)        a module's raw result (trimmed)
  - get_network_checks(case_id)                    URL/domain/IP checks (condensed)
  - search_case(case_id, q, limit?)                text search across everything
  Code and stages (what the deep analyses produced, beyond the module summaries):
  - list_code_objects(case_id)                     binaries analysed as code (native / Go / .NET)
  - list_functions(case_id, object, category?, name?, limit?)   functions / methods by priority
  - get_function(case_id, object, function, max_chars?)          pseudocode / IL calls, disassembly,
                                                                 callers / callees, strings
  - get_decrypted(case_id, limit?)                 everything decrypted statically, with how
  - get_nested_tree(case_id, max_depth?)           the chain of extracted / hidden / decrypted stages
  - get_ml(case_id)                                ML scores, similar objects in other cases, chain
  - query_registry(case_id, sql?, q?, key?, limit?) the case's registry database (hives / .reg):
                                                   read-only SQL, text search or one key's contents
  - list_modules(case_id)                          every result file of the case
  - get_c2(case_id, family?) / get_c2_raw(case_id, object?, run_id?)   C2 configurations / RAW records
  - get_yara(case_id, rule?, object?) / list_yara_rules(contains?)     YARA hits / the ruleset
  - get_dynamic(case_id, run_id?, category?, part?)                    dynamic runs, their trace in parts
  - get_program_source / get_dotnet_source                             whole C (Kuna) / the C# ILSpy wrote
  - get_code_overview / get_call_graph                                 APIs, strings, crypto, types… / call paths
  - read_case_text / read_case_bytes                                   any file of the case: text, or hex
  - get_own_reputation(verdict?)                                       indicators looked up with no case

A new kind of result needs a way out here: ``tests/test_mcp_coverage.py`` fails when something a
case keeps cannot be read by any tool.

The MCP server calls them inside ``paged()``: nothing clipped or capped, every answer in
pages of ~40,000 characters with ``offset`` / ``next_offset``.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar

import inspect
import json
import re
from pathlib import Path
from typing import Any

from .config import settings
from .storage import CasePaths, read_json

MAX_ITEMS = 100
MAX_CHARS = 20000
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

TOOLS_DOC = [
    ("list_cases()", "cases, newest first (id, file, type, state, counts)"),
    ("get_case_overview(case_id)", "start here: the essentials of every analysis in one short answer, what has not been run, and the tool for each part"),
    ("get_email_triage(case_id)", "an email case in one small answer: verdict, why, indicators with their role, and can_close with why_not"),
    ("case_summary(case_id)", "file, detected type, hashes, counts, modules run, steps"),
    ("get_findings(case_id, severity?, source?, mark?, contains?, limit?)", "consolidated findings with evidence and analyst marks"),
    ("get_iocs(case_id, type?, contains?, limit?)", "URLs, domains, IPs, hashes with provenance"),
    ("get_reputation(case_id, verdict?, limit?)", "VirusTotal / MalwareBazaar / AbuseIPDB verdicts of the case's indicators"),
    ("get_module(case_id, module, max_chars?, child?)", "raw result of one module (olevba, pdf, email, rtf…), of the case or of one Nested child"),
    ("get_network_checks(case_id)", "URL/domain/IP checks: redirects, forms, cloaking, WHOIS age, ASN…"),
    ("search_case(case_id, q, limit?)", "text search across findings, IOCs and every module result"),
    ("list_code_objects(case_id)", "binaries analysed as code: native (Rizin + Kuna / rz-ghidra), Go, .NET (CIL)"),
    ("list_functions(case_id, object, category?, name?, limit?)", "functions / .NET methods sorted by priority, with behaviour"),
    ("get_function(case_id, object, function, max_chars?)", "one function: pseudocode or IL calls, disassembly, callers, callees, strings"),
    ("get_program_source(case_id, object, offset?)", "the whole native program decompiled to one C file (Kuna), in pages"),
    ("get_code_overview(case_id, object, part?)", "a binary beyond its functions: full summary, imported APIs, strings, capabilities, crypto, Garble, resources, dependencies, Go types"),
    ("get_call_graph(case_id, object, function?, part?)", "how the program reaches its sensitive code: call paths from the entry points, edges, or one function's neighbours"),
    ("get_dotnet_source(case_id, object, method?)", "the C# written by ILSpy for the methods decompiled in the .NET tab"),
    ("get_decrypted(case_id, limit?)", "strings / configs / resources / stages decrypted statically, with the routine and method"),
    ("get_nested_tree(case_id, max_depth?)", "extracted, unpacked, hidden and decrypted stages with how each was obtained"),
    ("get_ml(case_id)", "ML scores, unusual-for-the-model flags, similar objects in other cases, highest score of the chain"),
    ("list_modules(case_id)", "every result file of the case and its size, C2 runs, code results"),
    ("get_c2(case_id, family?)", "C2 configurations with every field, YARA names, provenance, marks; extractor status"),
    ("get_c2_raw(case_id, object?, run_id?)", "RAW per-object records of a C2 run (each extractor's output)"),
    ("get_dynamic(case_id, run_id?, category?, part?)", "dynamic (WSL emulation) runs: summary, highlights, every API call with args / return, files, registry, network, dumps with YARA / C2, IOCs seen"),
    ("get_yara(case_id, rule?, object?)", "YARA hits with matched strings, bytes around them, rule source and mark"),
    ("list_yara_rules(contains?)", "compiled YARA rules, their sources and compile errors; the C2 family rule sets"),
    ("read_case_text(case_id, path?, find?)", "the files of the case; one of them as text, whole: recovered scripts, complete tool outputs, notes"),
    ("read_case_bytes(case_id, path, offset?, length?, find?, mode?, decode?, info?)", "hex of any file: bytes, search, decoding (base64, xor, zlib…), structure and entropy"),
    ("get_own_reputation(verdict?)", "verdicts of the analyst's own indicators, looked up with no case"),
    ("query_registry(case_id, sql?, q?, key?, src?, limit?)", "registry hives / .reg of the case: read-only SQL over sources, keys, vals; text search; one key's subkeys and values"),
]


def _cases_dir() -> Path:
    return settings.cases_dir


def _paths(case_id: str) -> CasePaths:
    if not _ID.match(case_id or ""):
        raise ValueError("invalid case_id")
    paths = CasePaths(case_id, cases_dir=_cases_dir())
    if not paths.manifest.is_file():
        raise ValueError(f"case not found: {case_id}")
    return paths


# The AI chat keeps its answers short (each tool call fills the model's context); the Markdown
# export (``mdreport``) reads the same helpers inside ``no_limits()`` and gets everything.
_FULL: ContextVar[bool] = ContextVar("dtx_ai_tools_full", default=False)


@contextmanager
def no_limits():  # noqa: ANN201
    t1, t2 = _FULL.set(True), _PAGED.set(False)          # also inside an MCP call: whole, not its first page
    try:
        yield
    finally:
        _PAGED.reset(t2)
        _FULL.reset(t1)


# The MCP server reads in pages: nothing clipped, nothing capped, each answer split into
# pages of about PAGE_CHARS (MCP clients refuse very large tool results); ``next_offset``
# says where the next page starts (None: that was the last).
_PAGED: ContextVar[bool] = ContextVar("dtx_ai_tools_paged", default=False)
PAGE_CHARS = 40000


@contextmanager
def paged():  # noqa: ANN201
    t1, t2 = _FULL.set(True), _PAGED.set(True)
    try:
        yield
    finally:
        _PAGED.reset(t2)
        _FULL.reset(t1)


def _page(items: list[Any], offset: int | None = 0, limit: int | None = None,
          budget: int | None = None) -> tuple[list[Any], dict[str, Any]]:
    """One page of ``items`` from ``offset``: up to ``limit`` (the chat) or, when paged (MCP),
    as many as fit in ``budget`` characters (PAGE_CHARS; at least one item). Returns (page, {total, offset, returned, next_offset})."""
    off = max(0, int(offset or 0))
    out: list[Any] = []
    size, i = 0, off
    if budget is None and _PAGED.get():
        budget = PAGE_CHARS
    cap = None if _FULL.get() else limit
    while i < len(items) and (cap is None or len(out) < cap):
        n = len(json.dumps(items[i], ensure_ascii=False, default=str)) if budget else 0
        if budget and out and size + n > budget:
            break
        out.append(items[i])
        size += n
        i += 1
    return out, {"total": len(items), "offset": off, "returned": len(out),
                 "next_offset": i if i < len(items) else None}


def _text_page(text: str, offset: int | None = 0, max_chars: int | None = None) -> dict[str, Any]:
    """A slice of a long text (a raw JSON, pseudocode) with where the next slice starts."""
    off = max(0, int(offset or 0))
    n = PAGE_CHARS if _PAGED.get() else max(1000, min(int(max_chars or MAX_CHARS), 60000))
    if _PAGED.get() and max_chars:
        n = max(1000, min(int(max_chars), PAGE_CHARS * 2))
    chunk = text[off:off + n]
    end = off + len(chunk)
    return {"size_chars": len(text), "offset": off, "returned_chars": len(chunk),
            "next_offset": end if end < len(text) else None, "text": chunk}


def _n(n: int) -> int | None:
    """A list cap for the chat; None (no cap) inside ``no_limits()``."""
    return None if _FULL.get() else n


def _clip(s: Any, n: int = 600) -> str:
    s = "" if s is None else str(s)
    if _FULL.get():
        return s
    return s if len(s) <= n else s[:n] + f"… (+{len(s) - n} chars)"


def list_cases() -> dict[str, Any]:
    from . import cases as case_service

    out = []
    for c in case_service.list_cases(cases_dir=_cases_dir())[:MAX_ITEMS]:
        paths = CasePaths(c["analysis_id"], cases_dir=_cases_dir())
        summary = read_json(paths.summary) or {}
        out.append({"case_id": c["analysis_id"], "file": c.get("filename"), "created_utc": c.get("created_utc"),
                    "detected": c.get("detected_mime") or c.get("mime"), "state": c.get("state"),
                    "counts": summary.get("counts", {})})
    return {"cases": out, "count": len(out)}


def case_summary(case_id: str) -> dict[str, Any]:
    paths = _paths(case_id)
    m = read_json(paths.manifest) or {}
    s = read_json(paths.summary) or {}
    orig = m.get("original", {})
    # c9omYR6Yrv
    fmt = m.get("format", {})
    return {"case_id": case_id, "file": orig.get("filename"), "size_bytes": orig.get("size_bytes"),
            "hashes": orig.get("hashes") or {k: orig.get(k) for k in ("md5", "sha1", "sha256") if orig.get(k)},
            "declared_extension": orig.get("declared_extension"),
            "detected": {"mime": (fmt.get("detected") or {}).get("mime"), "name": (fmt.get("detected") or {}).get("name"),
                         "match": (fmt.get("discrepancy") or {}).get("status")},
            "state": m.get("state"), "counts": s.get("counts", {}), "modules_run": s.get("modules_run", []),
            "steps": [{k: st.get(k) for k in ("step", "status", "findings", "note")} for st in s.get("steps", [])][:_n(60)]}


def get_case_overview(case_id: str) -> dict[str, Any]:
    """The essentials of every analysis of the case in one bounded answer (see ``ai_overview``)."""
    from . import ai_overview
    return ai_overview.build(case_id)


def get_email_triage(case_id: str) -> dict[str, Any]:
    """An email in one small answer: verdict, why, indicators, and whether it can be closed (see ``mailtriage``)."""
    from . import mailtriage
    return mailtriage.build(_paths(case_id))


def get_findings(case_id: str, severity: str | None = None, source: str | None = None, mark: str | None = None,
                 contains: str | None = None, limit: int = 60, offset: int = 0) -> dict[str, Any]:
    from . import marks as marks_service

    paths = _paths(case_id)
    marked = marks_service.apply(marks_service.case_findings(paths), marks_service.read_marks(paths))
    items = marked["findings"]
    if severity:
        items = [f for f in items if f.get("severity") == severity.lower()]
    if source:
        items = [f for f in items if source.lower() in (f.get("source") or "").lower()]
    if mark:
        items = [f for f in items if ((f.get("mark") or {}).get("state") or "unreviewed") == mark]
    if contains:
        q = contains.lower()
        items = [f for f in items if q in json.dumps(f, ensure_ascii=False).lower()]
    items = sorted(items, key=lambda f: (bool(f.get("silenced")), _SEV_ORDER.get(f.get("severity"), 9)))
    rows = [{"id": f.get("id"), "severity": f.get("severity"), "source": f.get("source"), "rule": f.get("rule"),
             "detail": _clip(f.get("detail"), 400), "location": _clip(f.get("location"), 200),
             "evidence": _clip(f.get("evidence"), 500), "attack": f.get("attack"),
             "mark": (f.get("mark") or {}).get("state", "unreviewed"), "comment": (f.get("mark") or {}).get("comment"),
             **({"silenced_by_exception": f["silenced"]["why"]} if f.get("silenced") else {})}
            for f in items]
    page, meta = _page(rows, offset, max(1, min(int(limit or 60), MAX_ITEMS)))
    return {**meta, "findings": page}


def get_iocs(case_id: str, type: str | None = None, contains: str | None = None, limit: int = 100,
             offset: int = 0) -> dict[str, Any]:
    paths = _paths(case_id)
    from .dynamic.queue import with_dynamic_iocs
    items = (with_dynamic_iocs(paths, read_json(paths.subresult("iocs"))) or {}).get("iocs", [])
    if type:
        items = [i for i in items if i.get("type") == type]
    if contains:
        items = [i for i in items if contains.lower() in str(i.get("value", "")).lower()]
    rows = [{"type": i.get("type"), "value": i.get("value"), "count": i.get("count"),
             "seen_in": sorted({f"{o.get('module')}/{o.get('location')}" for o in i.get("occurrences", [])})[:_n(6)]}
            for i in items]
    page, meta = _page(rows, offset, max(1, min(int(limit or 100), MAX_ITEMS * 2)))
    return {**meta, "iocs": page}


def get_reputation(case_id: str, verdict: str | None = None, limit: int = 100, offset: int = 0) -> dict[str, Any]:
    """What VirusTotal / MalwareBazaar / AbuseIPDB said about the case's hashes, domains, IPs and URLs (the
    analyst's last lookup in the Reputation tab), malicious first; indicators found since are flagged new."""
    from . import reputation
    return _reputation(reputation.state(_paths(case_id).root), verdict, limit, offset,
                       "never looked up: the analyst presses Look up in the Reputation tab")


def get_own_reputation(verdict: str | None = None, limit: int = 100, offset: int = 0) -> dict[str, Any]:
    """The same for the analyst's own indicators, looked up on their own with no case (the last lookup)."""
    from . import reputation
    return _reputation(reputation.state(None), verdict, limit, offset,
                       "no indicator was looked up outside a case")


def _reputation(st: dict[str, Any], verdict: str | None, limit: int, offset: int, never: str) -> dict[str, Any]:
    from . import reputation
    items = st.get("items") or []
    if verdict:
        items = [i for i in items if i.get("verdict") == verdict]
    rank = {"malicious": 0, "suspicious": 1, "unknown": 2, "clean": 3}
    items = sorted(items, key=lambda i: (bool(i.get("skip")), rank.get(i.get("verdict"), 4)))
    rows = [{"kind": i["kind"], "value": i["value"], "where": i.get("where"), "verdict": i.get("verdict"),
             **({"skipped": i["skip"]} if i.get("skip") else {}), **({"new": True} if i.get("new") else {}),
             "said": [t for t in (reputation.describe(p, (i.get("results") or {}).get(p))
                                  for p in reputation.PROVIDERS) if t]} for i in items]
    page, meta = _page(rows, offset, max(1, min(int(limit or 100), MAX_ITEMS * 2)))
    asked, no_key = reputation.coverage(st)
    return {**meta, "state": st.get("state"), "looked_up_utc": st.get("finished_utc"),
            "asked": asked, **({"no_key": no_key} if no_key else {}),        # never asked: not "nothing known"
            "counts": st.get("counts"), "items": page, **({"note": never} if st.get("state") == "never" else {})}


def _child_view(paths: CasePaths, child: str) -> dict[str, Any]:
    """The own analysis of one Nested child, by its ``view_id`` or the start of its SHA-256."""
    q = (child or "").lower().strip()
    d = paths.results_dir / "nested_views"
    files = sorted(d.glob("*.json")) if d.is_dir() else []
    hit = next((f for f in files if f.stem == q), None)
    if hit is None and len(q) >= 8:
        hit = next((f for f in files if f.stem.split("-")[0].startswith(q[:16])
                    and str((read_json(f) or {}).get("sha256") or f.stem).startswith(q)), None)
    if hit is None:
        raise ValueError(f"no Nested child {child!r} (view_id or sha256, see get_nested_tree)")
    return read_json(hit) or {}


def get_module(case_id: str, module: str, max_chars: int = MAX_CHARS, offset: int = 0,
               child: str | None = None) -> dict[str, Any]:
    paths = _paths(case_id)
    if not _ID.match(module or ""):
        raise ValueError("invalid module name")
    if child:
        view = _child_view(paths, child)
        own = {**(view.get("modules") or {}), "findings": view.get("findings"), "iocs": view.get("iocs")}
        data = own.get(module)
        if data is None:
            return {"error": f"module {module!r} has no result for that child", "available": sorted(own)}
    else:
        data = read_json(paths.subresult(module))
    if data is None:
        available = sorted(p.stem for p in paths.results_dir.glob("*.json"))
        return {"error": f"module {module!r} has no result in this case", "available": available}
    if module == "ml":
        from .ml import family_info
        data = family_info.enrich(data)          # what each family is, and how sure the model is
    text = json.dumps(data, ensure_ascii=False, default=str)
    pg = _text_page(text, offset, max_chars)
    return {"module": module, "size_chars": pg["size_chars"], "offset": pg["offset"],
            "next_offset": pg["next_offset"], "truncated": pg["next_offset"] is not None, "json": pg["text"],
            "hint": "a slice of the JSON text: call again with offset=next_offset until it is null, then join the slices"}


def list_modules(case_id: str) -> dict[str, Any]:
    """Every result file of the case (module → size), the per-object C2 records and the code results."""
    paths = _paths(case_id)
    mods = []
    for p in sorted(paths.results_dir.glob("*.json")):
        try:
            mods.append({"module": p.stem, "bytes": p.stat().st_size})
        except OSError:
            continue
    runs_dir = paths.results_dir / "c2_runs"
    runs = sorted(d.name for d in runs_dir.iterdir() if d.is_dir()) if runs_dir.is_dir() else []
    dyn = sorted(f.parent.name for f in (paths.root / "dynamic").glob("*/trace.json"))
    return {"modules": mods, "c2_runs": runs, "code_objects": len(_code_files(paths)), "dynamic_runs": dyn,
            "nested_children": len(list((paths.results_dir / "nested_views").glob("*.json"))),
            "dotnet_decompiled": len(list((paths.root / "dotnet_decompiled").glob("*.json"))),
            "registry_database": _has_registry(paths),
            "hint": "get_module(case_id, module) for any of them (paged; child= for a Nested child's own); get_c2_raw "
                    "for the C2 records, get_dynamic for the runs, get_dotnet_source for the C#, query_registry for "
                    "the database, read_case_text for the files"}


def get_network_checks(case_id: str, offset: int = 0) -> dict[str, Any]:
    paths = _paths(case_id)
    net = read_json(paths.subresult("netcheck")) or {}
    out = []
    for c in net.get("checks", []):
        rec: dict[str, Any] = {"kind": c.get("kind"), "target": c.get("target"), "checked_utc": c.get("checked_utc"),
                               "via": c.get("via"),
                               "findings": [f"{f.get('severity')} {f.get('rule')}: {_clip(f.get('detail'), 200)}"
                                            for f in c.get("findings", [])][:_n(30)]}
        if c.get("views"):  # URL checks, and the website of a checked domain
            views = {}
            for name, v in (c.get("views") or {}).items():
                # c9omYR6Yrv
                pg = v.get("page") or {}
                # gmzpt
                views[name] = {"status": v.get("status"), "final_url": v.get("final_url"),
                               "hops": [f"{h.get('status')} {h.get('url')}" for h in v.get("hops", [])],
                               "title": pg.get("title"), "brands": pg.get("brands"),
                               "forms": [{"method": f.get("method"), "action": f.get("action"),
                                          "password": f.get("has_password")} for f in pg.get("forms", [])],
                               "download": (v.get("download") or {}).get("filename")}
            rec["views"] = views
            rec["submissions"] = [{"action": s.get("action"), "status": (s.get("view") or {}).get("status"),
                                   "final_url": (s.get("view") or {}).get("final_url"),
                                   "title": ((s.get("view") or {}).get("page") or {}).get("title")}
                                  for s in c.get("submissions", [])]
        if c.get("kind") != "url":
            rec["data"] = c.get("data", {})
        out.append(rec)
    if _PAGED.get():
        page, meta = _page(out, offset)
        return {**meta, "checks": page, "count": len(out)}
    return {"checks": out, "count": len(out)}


def _needles(q: str) -> list[str]:
    """``q`` as it is written inside a JSON file (backslashes, quotes and accents escaped), in lower case."""
    return list(dict.fromkeys(json.dumps(q, ensure_ascii=a)[1:-1].lower() for a in (False, True)))


def _search_places(paths: CasePaths) -> list[tuple[str, Path, str]]:
    """(label, file, covered by) of everything the case keeps that can be searched. ``covered by``: a module that
    already carries most of it, so the file is only searched when that module had no hit."""
    root = paths.root
    out = [(p.stem, p, "") for p in sorted(paths.results_dir.glob("*.json"))]
    out += [(f"dynamic/{p.parent.name}", p, "") for p in sorted((root / "dynamic").glob("*/trace.json"))]
    out += [(f"code/{p.name[:16]}", p, "") for p in sorted((root / "code").glob("*.json"))]
    out += [(f"dotnet_source/{p.stem[:16]}", p, "") for p in sorted((root / "dotnet_decompiled").glob("*.json"))]
    out += [(f"nested/{p.stem}", p, "nested") for p in sorted((paths.results_dir / "nested_views").glob("*.json"))]
    out += [(f"c2_raw/{p.parent.name}/{p.stem}", p, "c2") for p in sorted((paths.results_dir / "c2_runs").glob("*/*.json"))]
    for d in (paths.results_dir / "tool_output", paths.extracted_dir / "code"):
        out += [(p.relative_to(root).as_posix(), p, "") for p in sorted(d.rglob("*")) if p.is_file()]
    return out


def search_case(case_id: str, q: str, limit: int = 40, offset: int = 0) -> dict[str, Any]:
    """Case-insensitive substring search over everything the case keeps: module results, dynamic traces, code
    (functions, pseudocode, strings), decompiled C#, complete tool outputs and recovered scripts."""
    paths = _paths(case_id)
    if not q or len(q) < 2:
        raise ValueError("q must have at least 2 characters")
    in_json, plain = _needles(q), q.lower()
    hits: list[dict[str, Any]] = []
    lim = max(1, min(int(limit or 40), MAX_ITEMS)) if not _FULL.get() else 10 ** 9
    found: dict[str, int] = {}
    for label, p, covered in _search_places(paths):
        if len(hits) >= lim:
            break
        if covered and found.get(covered):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        low = text.lower()
        for needle in (in_json if p.suffix == ".json" else [plain]):
            start = 0
            while len(hits) < lim:
                i = low.find(needle, start)
                if i < 0:
                    break
                hits.append({"module": label, "context": text[max(0, i - 160): i + len(needle) + 160].replace("\\n", " ")})
                found[label] = found.get(label, 0) + 1
                start = i + len(needle)
    extra = {"hint": "registry hives are in a database: query_registry(q=…)"} if _has_registry(paths) else {}
    if _PAGED.get():
        page, meta = _page(hits, offset)
        return {"q": q, **meta, "hits_by_place": found, "hits": page, **extra}
    return {"q": q, "hits": hits, "returned": len(hits), **extra}


def _has_registry(paths: CasePaths) -> bool:
    from .registry import store
    return store.db_path(paths.root).is_file()


# --- code, stages, decryption, ML ---------------------------------------------------
def _code_files(paths: CasePaths) -> list[tuple[str, str, Path]]:
    """(sha256, mode, file) of every code-analysis result of the case."""
    out = []
    d = paths.root / "code"
    for f in sorted(d.glob("*.json")) if d.is_dir() else []:
        parts = f.name.split(".")
        if len(parts) == 3 and parts[1] in ("go", "native") and len(parts[0]) == 64:
            out.append((parts[0], parts[1], f))
    return out


def _labels(paths: CasePaths) -> dict[str, str]:
    lab: dict[str, str] = {}
    for mod in ("golang", "code", "dotnet"):
        for o in (read_json(paths.subresult(mod)) or {}).get("objects") or []:
            if o.get("sha256") and o.get("label"):
                lab.setdefault(o["sha256"], o["label"])
    return lab


def list_code_objects(case_id: str) -> dict[str, Any]:
    """Every binary of the case analysed as code, with the id to use as ``object``."""
    paths = _paths(case_id)
    lab = _labels(paths)
    objs = []
    for sha, mode, f in _code_files(paths):
        full = read_json(f) or {}
        sm = full.get("summary") or {}
        fns = full.get("functions") or []
        dec = str(sm.get("decompiler") or "rz-ghidra")
        objs.append({"object": sha[:16], "engine": "Go" if mode == "go" else f"native (Rizin + {dec})",
                     "label": lab.get(sha, ""), "functions": len(fns),
                     "decompiled": sum(1 for x in fns if x.get("decompiled")),
                     "top": [x.get("name") for x in fns[:5]], "summary": {k: sm.get(k) for k in list(sm)[:8]}})
    for sha, _mode, _f in _types_only(paths):
        objs.append({"object": sha[:16], "engine": "Go (types only, no code analysis)", "label": lab.get(sha, ""),
                     "functions": 0})
    for o in (read_json(paths.subresult("dotnet")) or {}).get("objects") or []:
        r = o.get("result") or {}
        if not r or r.get("error") or o.get("duplicate"):
            continue
        cil = r.get("cil") or {}
        objs.append({"object": (o.get("sha256") or "")[:16], "engine": ".NET (CIL)", "label": o.get("label", ""),
                     "assembly": (r.get("assembly") or {}).get("name"), "methods": cil.get("methods"),
                     "methods_of_interest": len(cil.get("interesting") or []),
                     "decrypted_strings": len(cil.get("decrypted") or []),
                     "obfuscators": [x.get("name") for x in r.get("obfuscators") or []]})
    return {"objects": objs, "hint": "pass 'object' (the sha256 prefix shown) to list_functions / get_function; get_code_overview for "
                                     "its APIs, strings, crypto…, get_call_graph for the call paths"}


def _types_only(paths: CasePaths) -> list[tuple[str, str, Path]]:
    """Go binaries with type information but no code analysis (no Rizin, or it could not read them)."""
    have = {sha for sha, _mode, _f in _code_files(paths)}
    return [(f.name.split(".")[0], "go", f) for f in sorted((paths.root / "code").glob("*.types.json"))
            if f.name.split(".")[0] not in have]


def _code_file(paths: CasePaths, obj: str) -> tuple[str, str, Path] | None:
    """(sha256, mode, file) of the native / Go code object ``obj`` (an id prefix or label)."""
    q = (obj or "").lower().strip()
    lab = _labels(paths)
    return next((x for x in [*_code_files(paths), *_types_only(paths)]
                 if x[0].startswith(q) or (len(q) >= 3 and q in lab.get(x[0], "").lower())), None) if q else None


def _pick(paths: CasePaths, obj: str) -> tuple[str, Any]:
    """('code', full code result) or ('dotnet', dotnet object) for an object id / label."""
    q = (obj or "").lower().strip()
    if not q:
        raise ValueError("object is required (see list_code_objects)")
    hit = _code_file(paths, obj)
    if hit:                                      # types alone: no functions, get_code_overview has them
        return "code", {} if hit[2].name.endswith(".types.json") else read_json(hit[2]) or {}
    for o in (read_json(paths.subresult("dotnet")) or {}).get("objects") or []:
        if (o.get("sha256") or "").startswith(q) or (len(q) >= 3 and q in (o.get("label") or "").lower()):
            if o.get("result"):
                return "dotnet", o
    raise ValueError(f"no code object matches {obj!r} (see list_code_objects)")


def list_functions(case_id: str, object: str, category: str | None = None, name: str | None = None,
                   limit: int = 40, offset: int = 0) -> dict[str, Any]:
    """Functions (native / Go) or methods of interest (.NET), most interesting first."""
    paths = _paths(case_id)
    kind, data = _pick(paths, object)
    lim = max(1, min(int(limit or 40), MAX_ITEMS)) if not _FULL.get() else 10 ** 9
    cat = (category or "").lower()
    nm = (name or "").lower()
    out = []
    if kind == "code":
        for f in data.get("functions") or []:
            if cat and cat not in [c.lower() for c in f.get("categories") or []]:
                continue
            if nm and nm not in (f.get("name") or "").lower():
                continue
            out.append({"rank": f.get("rank"), "name": f.get("name"), "addr": hex(f["addr"]), "score": f.get("score"),
                        "categories": f.get("categories"), "traits": f.get("traits"), "size": f.get("size"),
                        "decompiled": bool(f.get("decompiled")), "why": (f.get("reasons") or [])[:4]})
            if len(out) >= lim:
                break
    else:
        for m in ((data.get("result") or {}).get("cil") or {}).get("interesting") or []:
            if cat and cat not in [c.lower() for c in m.get("categories") or []]:
                continue
            if nm and nm not in (m.get("method") or "").lower():
                continue
            out.append({"name": m.get("method"), "score": m.get("score"), "categories": m.get("categories"),
                        "il_bytes": m.get("size"), "calls": (m.get("calls") or [])[:10], "strings": (m.get("strings") or [])[:6]})
            if len(out) >= lim:
                break
    hint = "get_function(case_id, object, function=<name or 0xaddr>) for the code of one"
    if _PAGED.get():
        page, meta = _page(out, offset)
        return {"object": object, "kind": kind, **meta, "functions": page, "hint": hint}
    return {"object": object, "kind": kind, "functions": out, "returned": len(out), "hint": hint}


def get_function(case_id: str, object: str, function: str, max_chars: int = 12000,
                 offset: int = 0) -> dict[str, Any]:
    """One function: pseudocode (when decompiled), disassembly, callers / callees, strings;
    for .NET: the framework calls, the literals it loads, static arrays and what was decrypted."""
    paths = _paths(case_id)
    kind, data = _pick(paths, object)
    budget = max(1000, min(int(max_chars or 12000), MAX_CHARS))
    q = (function or "").strip()
    if kind == "code":
        from .codeanalysis import case as code_case
        fns = data.get("functions") or []
        f = None
        if q.lower().startswith("0x"):
            try:
                a = int(q, 16)
                f = next((x for x in fns if x["addr"] == a), None)
            except ValueError:
                f = None
        if f is None:
            f = next((x for x in fns if x.get("name") == q), None) or \
                next((x for x in fns if q.lower() in (x.get("name") or "").lower()), None)
        if f is None:
            raise ValueError(f"no function {function!r} in {object} (see list_functions)")
        v = code_case.function_view(data, f["addr"]) or {}
        dec = (v.get("decompiled") or {})
        code = dec.get("code") if dec.get("status") == "ok" else None
        if code is None:
            code = _kuna_one(paths, object, f["addr"])      # not in the automatic pass: Kuna writes it now
        ops = v.get("ops") or []
        asm = "\n".join(f"{o.get('offset', 0):#x}  {o.get('disasm') or o.get('opcode') or ''}"
                        for o in ops[:_n(400)])
        out = {"name": v.get("name"), "addr": hex(v.get("addr", 0)), "rank": v.get("rank"), "score": v.get("score"),
               "categories": v.get("categories"), "traits": v.get("traits"), "why": v.get("reasons"),
               "callers": [c["name"] for c in v.get("callers") or []][:30],
               "callees": [c["name"] for c in v.get("callees") or []][:30] + (v.get("callee_names") or [])[:30],
               "strings": [s.get("value") if isinstance(s, dict) else s for s in (v.get("strings") or [])][:40]}
        if _PAGED.get():                 # the code in pages: pseudocode first, then the disassembly
            text = (f"// pseudocode\n{code}\n\n" if code else "") + "; disassembly\n" + asm
            if not code:
                out["note"] = (dec.get("detail") or f.get("decompile_note")
                               or "not decompiled: use the Code view (Decompile / Decompile all) and ask again")
            pg = _text_page(text, offset, max_chars if max_chars != 12000 else None)
            return {**out, "code": pg["text"], "size_chars": pg["size_chars"], "offset": pg["offset"],
                    "next_offset": pg["next_offset"]}
        if code:
            out["pseudocode"] = _clip(code, int(budget * 0.7))
        else:
            out["pseudocode"] = None
            out["note"] = (dec.get("detail") or f.get("decompile_note")
                           or "not decompiled: use the Code view (Decompile / Decompile all) and ask again")
        out["disassembly"] = _clip(asm, budget - len(out.get("pseudocode") or ""))
        return out
    r = data.get("result") or {}
    cil = r.get("cil") or {}
    m = next((x for x in cil.get("interesting") or [] if x.get("method") == q), None) or \
        next((x for x in cil.get("interesting") or [] if q.lower() in (x.get("method") or "").lower()), None)
    if m is None:
        raise ValueError(f"no method {function!r} among the methods of interest of {object}")
    dec = [d for d in cil.get("decrypted") or [] if m["method"] in (d.get("decryptor"), d.get("caller"))]
    return {"name": m["method"], "categories": m.get("categories"), "il_bytes": m.get("size"), "score": m.get("score"),
            "calls": m.get("calls"), "strings": m.get("strings"), "static_arrays": m.get("arrays"),
            "decrypted": [{"plain": _clip(d["output"], 400), "encrypted": _clip(d["input"], 120), "how": d["how"],
                           "decryptor": d["decryptor"], "caller": d["caller"]} for d in dec[:30]],
            "note": "IL is summarised (calls and literals); get_dotnet_source has the C# of the methods decompiled in the .NET tab"}


def _code_binary(paths: CasePaths, obj: str) -> tuple[str, Path] | None:
    """(sha256, file on disk) of the native code object ``obj`` (an id prefix or label)."""
    q = (obj or "").lower().strip()
    lab = _labels(paths)
    for sha, mode, _f in _code_files(paths):
        if mode == "native" and (sha.startswith(q) or (len(q) >= 3 and q in lab.get(sha, "").lower())):
            for o in (read_json(paths.subresult("code")) or {}).get("objects") or []:
                if o.get("sha256") == sha and o.get("stored_path"):
                    p = (paths.root / o["stored_path"]).resolve()
                    if paths.root.resolve() in p.parents and p.is_file():
                        return sha, p
    return None


def _kuna_one(paths: CasePaths, obj: str, addr: int) -> str | None:
    """One function written by Kuna on demand (None without Kuna, or when it cannot)."""
    import time

    from .codeanalysis import kuna
    hit = _code_binary(paths, obj)
    if hit is None or kuna.executable() is None:
        return None
    from .codeanalysis import _work_copy
    binary = _work_copy(hit[1])[0]                       # the same deobfuscated copy the Code tab analysed
    r = kuna.decompile(binary, [addr], per_fn_s=60, deadline=time.monotonic() + 120).get(addr) or {}
    return r.get("code") if r.get("status") == "ok" else None


def get_program_source(case_id: str, object: str, offset: int = 0, max_chars: int = MAX_CHARS) -> dict[str, Any]:
    """The whole native program decompiled by Kuna into one C file (its types and globals first, then every
    function), in pages: the source to read in one go instead of function by function. Made once per binary
    and kept in the case."""
    from .codeanalysis import kuna
    paths = _paths(case_id)
    hit = _code_binary(paths, object)
    if hit is None:
        raise ValueError(f"no native code object matches {object!r} (see list_code_objects; Go / .NET have none)")
    sha, binary = hit
    cached = paths.root / "code" / f"{sha}.kuna.c"
    if not cached.is_file():
        if kuna.executable() is None:
            raise ValueError("Kuna is not installed (Diagnostics → Kuna → Retry): use get_function per function")
        from .codeanalysis import _work_copy
        made = kuna.project(_work_copy(binary)[0], paths.root / "code")   # deobfuscated as in the Code tab
        if made is None:
            raise ValueError("Kuna could not decompile this program as a whole: use get_function per function")
        made.replace(cached)
    text = cached.read_text(encoding="utf-8", errors="replace")
    pg = _text_page(text, offset, max_chars)
    return {"object": sha[:16], "engine": f"Kuna {kuna.version()}".strip(), "source": pg["text"],
            "size_chars": pg["size_chars"], "offset": pg["offset"], "next_offset": pg["next_offset"]}


def get_decrypted(case_id: str, limit: int = 80, offset: int = 0) -> dict[str, Any]:
    """Everything the analyses decrypted or decoded statically, with the routine used."""
    paths = _paths(case_id)
    lim = max(1, min(int(limit or 80), 200)) if not _FULL.get() else 10 ** 9
    out: list[dict[str, Any]] = []
    for o in (read_json(paths.subresult("dotnet")) or {}).get("objects") or []:
        r = o.get("result") or {}
        for d in (r.get("cil") or {}).get("decrypted") or []:
            out.append({"where": o.get("label"), "kind": ".NET string", "plain": _clip(d.get("output"), 400),
                        "how": d.get("how"), "routine": d.get("decryptor"), "used_by": d.get("caller")})
        for x in r.get("resources") or []:
            if x.get("decrypted"):
                out.append({"where": o.get("label"), "kind": ".NET resource", "plain": f"{x['name']} → {x['decrypted'].get('type')}"
                            f" ({x['decrypted'].get('size')} bytes)", "how": x["decrypted"].get("how")})
            for e in x.get("entries") or []:
                if e.get("stego"):
                    out.append({"where": o.get("label"), "kind": "hidden in Bitmap pixels",
                                "plain": f"{x['name']} › {e['name']} → {e['stego'].get('type')} ({e['stego'].get('size')} bytes)",
                                "how": e["stego"].get("how")})
    for sha, mode, f in _code_files(paths):
        full = read_json(f) or {}
        for pt in (full.get("crypto") or {}).get("plaintexts") or []:
            out.append({"where": sha[:16], "kind": f"{mode} crypto", "plain": _clip(pt.get("text") or pt.get("summary"), 400),
                        "how": pt.get("how") or pt.get("algorithm"), "routine": pt.get("function")})
        for g in (full.get("garble") or {}).get("strings") or []:
            out.append({"where": sha[:16], "kind": "Garble literal (emulated)", "plain": _clip(g.get("value"), 400),
                        "routine": g.get("function")})

    def walk(nodes: list[dict[str, Any]], chain: str) -> None:
        for n in nodes or []:
            here = f"{chain} › {n.get('filename', '')}" if chain else n.get("filename", "")
            if n.get("decrypted_from") or n.get("stego"):
                out.append({"where": here, "kind": "stage", "plain": f"{n.get('kind')} {n.get('format') or ''}".strip(),
                            "how": n.get("decrypted_from") or (n.get("stego") or {}).get("how"),
                            "recipe": " → ".join(n.get("recipe") or [])})
            walk(n.get("children") or [], here)
    walk((read_json(paths.subresult("nested")) or {}).get("tree") or [], "")
    for c in (read_json(paths.subresult("c2")) or {}).get("configs") or []:
        if c.get("decrypted_statically"):
            out.append({"where": c.get("object"), "kind": f"C2 config ({c.get('family')})",
                        "plain": ", ".join(c.get("c2") or []), "how": c.get("method")})
    if _PAGED.get():
        page, meta = _page(out, offset)
        return {**meta, "items": page}
    return {"items": out[:lim], "returned": min(len(out), lim), "total": len(out)}


def get_nested_tree(case_id: str, max_depth: int = 6, offset: int = 0) -> dict[str, Any]:
    """The chain of children: extracted, unpacked, hidden and decrypted stages."""
    paths = _paths(case_id)
    depth_cap = max(1, min(int(max_depth or 6), 12)) if not _FULL.get() else 10 ** 6
    count = [0]
    node_cap, kid_cap = (300, 60) if not _FULL.get() else (10 ** 9, None)

    def node(n: dict[str, Any], d: int) -> dict[str, Any]:
        count[0] += 1
        out = {"file": n.get("filename"), "kind": n.get("kind"), "format": n.get("format"),
               "sha256": (n.get("sha256") or "")[:16], "findings": len(n.get("findings") or []),
               "high": sum(1 for f in n.get("findings") or [] if f.get("severity") == "high")}
        if n.get("decrypted_from"):
            out["obtained"] = n["decrypted_from"]
        if n.get("recipe"):
            out["recipe"] = " → ".join(n["recipe"])
        if n.get("stego"):
            out["hidden_payload"] = n["stego"]
        kids = n.get("children") or []
        if kids and d < depth_cap and count[0] < node_cap:
            out["children"] = [node(k, d + 1) for k in kids[:kid_cap]]
        elif kids:
            out["children_not_shown"] = len(kids)
        return out
    tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    if _PAGED.get():                       # every node, flat (path + depth), in pages: nothing left out
        flat: list[dict[str, Any]] = []

        def walk(nodes: list[dict[str, Any]], chain: list[str]) -> None:
            for n in nodes or []:
                rec = node({k: v for k, v in n.items() if k != "children"}, 1)
                here = chain + [str(n.get("filename") or "?")]
                rec.update(path=" › ".join(here), depth=len(here), children=len(n.get("children") or []),
                           findings_detail=[{"severity": f.get("severity"), "rule": f.get("rule"),
                                             "detail": f.get("detail")} for f in n.get("findings") or []],
                           view_id=n.get("view_id"), view_modules=n.get("view_modules"), origin=n.get("origin"))
                rec["sha256"] = n.get("sha256")
                flat.append(rec)
                walk(n.get("children") or [], here)
        walk(tree, [])
        page, meta = _page(flat, offset)
        return {**meta, "nodes": page}
    return {"tree": [node(n, 1) for n in tree[:_n(80)]], "nodes_shown": count[0]}


def get_ml(case_id: str, offset: int = 0) -> dict[str, Any]:
    """ML results: score and verdict per object, unusual-for-the-model flag, similar
    objects in other cases, highest score of the chain."""
    paths = _paths(case_id)
    ml = read_json(paths.subresult("ml")) or {}
    items = []
    for x in ml.get("items") or []:
        a = x.get("atypicality") or {}
        items.append({"object": x.get("label"), "model": x.get("model"), "score": x.get("score"),
                      "verdict": x.get("verdict"), "status": x.get("status"),
                      "unusual_for_model": a.get("atypical"), "unusual_features": a.get("examples"),
                      "top_features": [f"{t.get('plain') or t.get('feature')} ({t.get('contribution', 0):+.2f})"
                                       for t in (x.get("top_features") or [])[:_n(6)]],
                      "family_guess": [(f.get("name"), f.get("confidence")) for f in ((x.get("labels") or {}).get("family") or [])[:_n(3)]],
                      "similar": [{"similarity": s.get("similarity"), "case": s.get("case"), "object": s.get("label"),
                                   "same_file": s.get("same_file")} for s in x.get("similar") or []]})
    note = "complementary indicator, not a verdict; results are not findings until marked"
    if _PAGED.get():
        page, meta = _page(items, offset)
        return {"chain": ml.get("chain"), **meta, "items": page, "note": note}
    return {"chain": ml.get("chain"), "items": items[:_n(60)], "note": note}


def query_registry(case_id: str, sql: str | None = None, q: str | None = None, key: str | None = None,
                   src: int = 0, limit: int = 200) -> dict[str, Any]:
    """The case's registry database: ``sql`` (one read-only SELECT over sources, keys, vals),
    ``q`` (text search in key paths, value names and data) or ``key`` (its subkeys and values);
    with none of them, the sources and the schema."""
    from .registry import remote, store
    paths = _paths(case_id)
    db = store.db_path(paths.root)
    if not db.is_file():
        return {"error": "this case has no registry data (no hive / .reg was analysed)"}
    if not remote.available():
        return {"error": "DuckDB is not installed"}
    limit = max(1, min(int(limit or 200), 1000))
    if sql:
        res = remote.call("user_query", path=db, sql=sql, limit=limit)
    elif q:
        res = remote.call("search", path=db, q=q, where="any", src=int(src or 0), regex=False, limit=limit, offset=0)
    elif key:
        res = remote.call("children", path=db, src=int(src or 1), key=key)
        res["subkeys"] = res["subkeys"][:limit]
        res["values"] = [{**v, "data": _clip(v.get("data"), 2000)} for v in res["values"][:limit]]
        return res
    else:
        res = remote.call("query", path=db, sql="SELECT * FROM sources ORDER BY id", limit=100)
        res["schema"] = {"sources": "id, label, file, kind (hive|reg), hive_type, mount, keys, vals, logs, error",
                         "keys": "src, path, parent, name, last_write, subkeys, nvalues, op (delete = .reg removal)",
                         "vals": 'src, "key", name, type, data (text), size, raw (bytes of binary values), op',
                         "catalog": 'src, category, description, comment, batch, "key", name, type, data, last_write '
                                    '(RECmd batch files: what each key means; rows without name are the keys)',
                         "artifacts": 'src, plugin, ts, "key", summary, entry (JSON) — regipy plugins: user_assist, '
                                      'shimcache, amcache, background_activity_moderator, ntuser_shellbag_plugin, usbstor_plugin…'}
        return res
    res["rows"] = [[_clip(c, 1000) if isinstance(c, str) else c for c in r] for r in res["rows"]]
    return res


# --- C2 and YARA ----------------------------------------------------------------------
def _marks(paths: CasePaths) -> dict[str, dict[str, Any]]:
    from . import marks as marks_service
    return marks_service.read_marks(paths)


def get_c2(case_id: str, family: str | None = None, offset: int = 0) -> dict[str, Any]:
    """C2 / implant configurations of the case, every field: family, kind, C2, normalized
    values, the summary shown in the C2 view, YARA rule names, provenance, the objects that
    carry the same configuration, the analyst's mark; plus how each extractor did, packed
    objects without a configuration and the family-YARA rule sets used."""
    paths = _paths(case_id)
    c2 = read_json(paths.subresult("c2")) or {}
    if not c2:
        return {"error": "no C2 run in this case (run it from the C2 view)"}
    marks = _marks(paths)
    cfgs = []
    for c in c2.get("configs") or []:
        if family and family.lower() not in str(c.get("family", "")).lower():
            continue
        rec = {k: v for k, v in c.items() if not k.startswith("_")}
        if not _FULL.get():                       # the chat: the essentials
            rec = {k: rec.get(k) for k in ("family", "kind", "c2", "confidence", "method", "object", "provenance",
                                           "summary", "yara", "also_in", "note")}
        m = marks.get(c.get("finding_id") or "") or {}
        rec["mark"] = m.get("state", "unreviewed")
        if m.get("comment"):
            rec["comment"] = m["comment"]
        cfgs.append(rec)
    page, meta = _page(cfgs, offset, 20)
    head = {k: c2.get(k) for k in ("run_id", "runs", "objects_scanned", "status", "counts", "warnings",
                                   "extractor_status", "protected", "dynamic", "family_yara", "timings")}
    if not _FULL.get():
        head.pop("timings", None)
    return {**head, "families_found": sorted({c.get("family", "") for c in c2.get("configs") or []}),
            **meta, "configs": page,
            "hint": "get_c2_raw(case_id) lists the objects of a run; get_c2_raw(case_id, object) gives each "
                    "extractor's raw output for one object"}


def get_c2_raw(case_id: str, object: str | None = None, run_id: str | None = None, offset: int = 0) -> dict[str, Any]:
    """The RAW records of a C2 run (written once, never overwritten): without ``object``, the
    objects of the run with each extractor's status; with ``object`` (index, name or part of
    its path), every extractor's raw output for it."""
    paths = _paths(case_id)
    base = paths.results_dir / "c2_runs"
    runs = sorted(d.name for d in base.iterdir() if d.is_dir()) if base.is_dir() else []
    if not runs:
        return {"error": "no C2 run in this case"}
    rid = run_id or runs[-1]
    if rid not in runs:
        return {"error": f"no run {rid!r}", "runs": runs}
    files = sorted((base / rid).glob("*.json"))
    if object is None:
        rows = []
        for f in files:
            r = read_json(f) or {}
            rows.append({"index": f.stem, "object": r.get("object"), "sha256": r.get("sha256"),
                         "extractors": {x.get("extractor"): x.get("status") for x in r.get("extractors") or []}})
        page, meta = _page(rows, offset, 100)
        return {"run_id": rid, "runs": runs, **meta, "objects": page}
    q = str(object).lower()
    pick = next((f for f in files if f.stem == q.zfill(4)), None)
    if pick is None:
        for f in files:
            r = read_json(f) or {}
            if q in str(r.get("object", "")).lower() or q == str(r.get("sha256", ""))[:len(q)]:
                pick = f
                break
    if pick is None:
        return {"error": f"no object {object!r} in run {rid} (call without object to list them)"}
    rec = read_json(pick) or {}
    pg = _text_page(json.dumps(rec, ensure_ascii=False, default=str), offset)
    return {"run_id": rid, "index": pick.stem, "object": rec.get("object"), "size_chars": pg["size_chars"],
            "offset": pg["offset"], "next_offset": pg["next_offset"], "json": pg["text"]}


def get_yara(case_id: str, rule: str | None = None, object: str | None = None, offset: int = 0) -> dict[str, Any]:
    """YARA hits of the case, one per rule × object: rule, namespace, tags, meta, every matched
    string (offset, hex, text), the bytes around it, the rule's source and the analyst's mark."""
    paths = _paths(case_id)
    y = read_json(paths.subresult("yara")) or {}
    if not y:
        return {"error": "no YARA scan in this case (scan it from the YARA tab)"}
    marks = _marks(paths)
    info = y.get("rules_info") or {}
    hits = []
    for sc in y.get("scanned") or []:
        if object and object.lower() not in str(sc.get("file", "")).lower():
            continue
        for m in sc.get("matches") or []:
            if rule and rule.lower() not in str(m.get("rule", "")).lower():
                continue
            mk = marks.get(m.get("finding_id") or "") or {}
            ri = info.get(f"{m.get('namespace', '')}:{m.get('rule')}") or {}
            h = {"rule": m.get("rule"), "namespace": m.get("namespace"), "object": sc.get("file"),
                 "tags": m.get("tags"), "meta": m.get("meta"), "mark": mk.get("state", "unreviewed"),
                 "comment": mk.get("comment"), "rule_file": ri.get("file"),
                 "strings": m.get("strings") if _FULL.get() else (m.get("strings") or [])[:8]}
            if _FULL.get():
                h["rule_source"] = ri.get("source")
                h["context"] = m.get("context")
            hits.append(h)
    page, meta = _page(hits, offset, 40)
    return {"rule_count": y.get("rule_count"), "files_scanned": y.get("files_scanned"),
            "match_count": y.get("match_count"), "compiled_utc": y.get("compiled_utc"),
            "errors": y.get("errors") if _FULL.get() else len(y.get("errors") or []), **meta, "hits": page}


def list_yara_rules(contains: str | None = None, offset: int = 0, duplicates_only: bool = False) -> dict[str, Any]:
    """The YARA rules DocuTraceX has: the analyst's compiled ruleset (each rule with its file; the compile errors, with the
    first page) and the C2 view's family rule sets (CAPE / ditekSHen). ``duplicates_only``: instead of the rules, the names
    that are in more than one file, with those files."""
    from . import yara_engine
    lr = yara_engine.list_rules()
    files, twice = yara_engine.rule_files(lr), yara_engine.same_name(lr)
    rules: list[dict[str, Any]] = twice if duplicates_only else [
        {**r, "rule_file": files.get(r.get("namespace") or "", "")} for r in lr.get("rules") or []]
    if contains:
        q = contains.lower()
        rules = [r for r in rules if q in json.dumps(r, ensure_ascii=False).lower()]
    errors = lr.get("errors") or []
    first = {} if int(offset or 0) > 0 or duplicates_only else {"compile_errors": errors}
    room = max(PAGE_CHARS // 4, PAGE_CHARS - len(json.dumps(first, ensure_ascii=False))) if _PAGED.get() else None
    page, meta = _page(rules, offset, 200, room)
    try:
        from .c2 import familyrules
        fam = familyrules.status()
    except Exception as exc:  # noqa: BLE001
        fam = {"error": str(exc)}
    return {"compiled": lr.get("compiled"), "stale": lr.get("stale"), "compiled_utc": lr.get("compiled_utc"),
            "rule_count": lr.get("rule_count"), "file_count": lr.get("file_count"),
            "sources": lr.get("sources_config"), "compile_error_count": len(errors), **first,
            "repeated_files_not_loaded": len(lr.get("repeated_files") or []), "names_in_several_files": len(twice),
            **meta, "duplicates" if duplicates_only else "rules": page, "c2_family_rules": fam}


# The parts of a trace in the order they matter: those that fit go with the first answer, the rest on request.
_TRACE_ORDER = ("summary", "highlights", "network", "processes", "registry", "files", "iocs", "dumps", "errors",
                "exceptions", "resolved", "categories", "memdump")
_TRACE_LAST = ("strings", "timeline", "memory", "modules")


def get_dynamic(case_id: str, run_id: str | None = None, category: str | None = None, offset: int = 0,
                part: str | None = None) -> dict[str, Any]:
    """Dynamic runs of the case (speakeasy / Qiling in a disposable WSL copy). Without run_id: each run's state
    and summary. With run_id: its trace — highlights, categories, files, registry, network, processes, modules,
    resolved APIs, dumps (YARA / C2), IOCs seen in emulation, errors — and the API calls (``category`` filters
    them), paged. A part too long for the first page is named in ``more``: ``part`` gives it whole, in pages
    (``strings``: the ones found in memory)."""
    from .dynamic import queue
    paths = _paths(case_id)
    if not run_id:
        page, meta = _page(queue.listing(case_id), offset)
        return {**meta, "runs": page}
    tr = dict(queue.traces(paths)).get(run_id)
    if tr is None:
        return {"error": f"no dynamic run {run_id} in this case"}
    if "timeline" not in tr:                              # a run traced before the timeline existed
        from .dynamic import timeline
        tr["timeline"] = timeline.build(tr)
    strs = tr.pop("strings", None) or {}
    tr["strings"] = list(dict.fromkeys((strs.get("ansi") or []) + (strs.get("unicode") or [])))
    calls = [c for c in tr.pop("calls", None) or [] if not category or c.get("cat") == category]
    if part and part != "calls":
        if part not in tr:
            return {"error": f"no part {part!r} in this run", "available": ["calls", *sorted(tr)]}
        return {"run_id": run_id, **_part(tr[part], part, offset)}
    budget = (PAGE_CHARS if _PAGED.get() else MAX_CHARS) if _PAGED.get() or not _FULL.get() else None
    head: dict[str, Any] = {}
    more: dict[str, Any] = {}
    used = 0
    if not offset and not part:
        def rank(k: str) -> int:
            return _TRACE_ORDER.index(k) if k in _TRACE_ORDER else 90 + (k in _TRACE_LAST)
        for k in sorted(tr, key=rank):
            n = len(json.dumps(tr[k], ensure_ascii=False, default=str))
            if budget and used + n > budget * 0.6 and n > 200:
                more[k] = {"total": len(tr[k]) if isinstance(tr[k], (list, dict)) else 1, "chars": n}
                continue
            head[k] = tr[k]
            used += n
        if more:
            head["more"] = more
            head["more_hint"] = "not included here, too long: get_dynamic(case_id, run_id, part=<name>)"
    page, meta = _page(calls, offset, None, max(1000, budget - used) if budget else None)
    return {**head, "calls": page, **meta}


def _part(value: Any, name: str, offset: int | None) -> dict[str, Any]:
    """One part of a result, whole: a list in pages of items, anything else as slices of its JSON text."""
    if isinstance(value, list):
        page, meta = _page(value, offset, MAX_ITEMS)
        return {"part": name, **meta, "items": page}
    pg = _text_page(json.dumps(value, ensure_ascii=False, default=str), offset)
    return {"part": name, "size_chars": pg["size_chars"], "offset": pg["offset"], "next_offset": pg["next_offset"],
            "json": pg["text"]}


# --- a binary beyond its functions ------------------------------------------------------
_NOT_PARTS = ("functions", "summary", "decompiled", "disasm", "floss")   # list_functions / get_function, or in strings


def get_code_overview(case_id: str, object: str, part: str | None = None, offset: int = 0) -> dict[str, Any]:
    """Everything the code analysis knows of a binary besides its functions. Without ``part``: the full summary
    and the parts there are; with it, that part whole (imported APIs, strings, capabilities, crypto, Garble,
    resources, dependencies, Go types…), in pages. For .NET, the parts of its analysis."""
    paths = _paths(case_id)
    kind, data = _pick(paths, object)
    if kind == "code":
        from .codeanalysis import case as code_case
        ov = code_case.overview(data)
        parts = {k: v for k, v in data.items() if k not in _NOT_PARTS}
        parts.update({k: v for k, v in ov.items() if k not in ("functions", "summary")})
        summary = data.get("summary") or {}
        sha = (_code_file(paths, object) or ("",))[0]
        types = read_json(paths.root / "code" / f"{sha}.types.json")
        if types:
            parts["go_types"] = types
    else:
        res = data.get("result") or {}
        parts = {k: v for k, v in res.items() if isinstance(v, (list, dict))}
        summary = {k: v for k, v in res.items() if k not in parts}
        sha = str(data.get("sha256") or "")
    parts = {k: v for k, v in parts.items() if v not in (None, "", [], {})}
    if part:
        if part not in parts:
            return {"error": f"no part {part!r} for this object", "available": sorted(parts)}
        return {"object": sha[:16] or object, **_part(parts[part], part, offset)}
    return {"object": sha[:16] or object, "kind": kind, "summary": summary,
            "parts": {k: len(v) if isinstance(v, (list, dict)) else 1 for k, v in sorted(parts.items())},
            "hint": "get_code_overview(case_id, object, part=<name>) for one of them; list_functions for the functions"}


def get_call_graph(case_id: str, object: str, function: str | None = None, part: str = "paths",
                   offset: int = 0) -> dict[str, Any]:
    """The call graph of a native / Go binary, by names. ``paths``: the shortest way from an entry point to each
    sensitive function (or why there is none); ``edges`` / ``nodes``: the whole graph. With ``function``: its
    callers, its callees and the paths that go through it."""
    from .codeanalysis import case as code_case
    paths = _paths(case_id)
    kind, data = _pick(paths, object)
    if kind != "code":
        raise ValueError("no call graph for .NET assemblies: list_functions gives the calls of each method")
    g = code_case.graph(data, max_paths=10_000 if _FULL.get() else 25)
    names = {n["id"]: n["name"] for n in g["nodes"]}
    cats = {n["id"]: n["categories"] for n in g["nodes"]}

    def way(p: dict[str, Any]) -> dict[str, Any]:
        return {"target": names.get(p["target"]), "categories": cats.get(p["target"]),
                "path": [names.get(x) for x in p["path"]] if p.get("path") else None,
                **({"note": p["note"]} if p.get("note") else {})}

    def edge(e: dict[str, Any]) -> dict[str, Any]:
        return {"from": names.get(e["from"]), "to": names.get(e["to"]), "kind": e["kind"]}
    head = {"object": object, "functions": len(g["nodes"]), "calls": len(g["edges"]),
            "roots": [names.get(r) for r in g["roots"]][:50], "unresolved_indirect_calls": g["unresolved"]}
    if function:
        q = function.strip().lower()
        ids = [i for i, n in names.items() if n.lower() == q or (not isinstance(i, str) and hex(i) == q)] or \
            [i for i, n in names.items() if q in n.lower()]
        if not ids:
            raise ValueError(f"no function {function!r} in {object} (see list_functions)")
        me = ids[0]
        near = [edge(e) for e in g["edges"] if me in (e["from"], e["to"])]
        page, meta = _page(near, offset, MAX_ITEMS)
        return {**head, "function": names[me], "categories": cats[me], **meta, "edges": page,
                "paths": [way(p) for p in g["paths"] if me in (p.get("path") or [])][:20],
                **({"other_matches": [names[i] for i in ids[1:20]]} if len(ids) > 1 else {})}
    if part not in ("paths", "edges", "nodes"):
        raise ValueError("part must be paths, edges or nodes")
    rows = ([way(p) for p in g["paths"]] if part == "paths" else [edge(e) for e in g["edges"]] if part == "edges" else
            [{"name": n["name"], "addr": None if isinstance(n["id"], str) else hex(n["id"]), "score": n["score"],
              "categories": n["categories"], "traits": n["traits"]} for n in g["nodes"]])
    page, meta = _page(rows, offset, MAX_ITEMS)
    return {**head, **meta, part: page}


def get_dotnet_source(case_id: str, object: str, method: str | None = None, offset: int = 0) -> dict[str, Any]:
    """The C# ILSpy wrote for a .NET assembly (.NET tab → Decompile), kept in the case. Without ``method``: what
    was decompiled, what is pending and how the assembly was cleaned; with it (name, part of it or ``all``), the
    code. It reads: decompiling is the analyst's button."""
    from .dotnet import decompile as dn
    paths = _paths(case_id)
    kind, obj = _pick(paths, object)
    if kind != "dotnet":
        raise ValueError("not a .NET assembly: get_function / get_program_source have its code")
    sha = str(obj.get("sha256") or "")
    data = dn.load(paths.root, sha)
    done = data.get("methods") or {}
    if method:
        q = method.strip().lower()
        picked = {k: v for k, v in done.items()
                  if q == "all" or q in k.lower() or q in str(v.get("renamed") or "").lower()}
        exact = {k: v for k, v in picked.items() if k.lower() == q}
        picked = exact or picked
        if not picked:
            return {"error": f"{method!r} has not been decompiled (.NET tab → Decompile)", "decompiled": sorted(done)}
        text = "\n\n".join(f"// {k}" + (f"  (renamed: {v['renamed']})" if v.get("renamed") else "")
                           + (f"  [{v.get('status')}: {v['detail']}]" if v.get("detail") else "")
                           + "\n" + str(v.get("code") or "") for k, v in picked.items())
        pg = _text_page(text, offset)
        return {"object": sha[:16], "methods": len(picked), "size_chars": pg["size_chars"], "offset": pg["offset"],
                "next_offset": pg["next_offset"], "source": pg["text"]}
    names = [{"method": k, "status": v.get("status"), "renamed": v.get("renamed") or None, "detail": v.get("detail"),
              "chars": len(v.get("code") or "")} for k, v in done.items()]
    names += [{"method": k, "status": "not decompiled"} for k in dn.priority_methods(obj) if k not in done]
    page, meta = _page(names, offset, MAX_ITEMS)
    how = {k: v for k, v in data.items() if k != "methods"} if not offset else {}
    return {"object": sha[:16], "assembly": ((obj.get("result") or {}).get("assembly") or {}).get("name"),
            "decompiled": len(done), **({"how": how} if how else {}), **meta, "methods": page,
            "hint": "method=<name or part, or all> for the C#; the analyst decompiles more from the .NET tab"}


# --- the files of the case ---------------------------------------------------------------
# What a client may read: evidence and what was taken out of it; never password.json, the marks' or the app's files.
_READABLE = ("original", "extracted", "companions", "dynamic", "results/tool_output", "dotnet_decompiled", "raw", "code")
MAX_TEXT_FILE = 64 << 20
MAX_HEX = 8192


def _case_file(paths: CasePaths, rel: str) -> Path:
    rel = (rel or "").replace("\\", "/").strip().lstrip("/")
    root = paths.root.resolve()
    p = (root / rel).resolve()
    ok = any((root / r).resolve() in p.parents for r in _READABLE) and root in p.parents
    if not ok or not p.is_file():
        raise ValueError(f"no such file in the case: {rel!r} (read_case_text without path lists them)")
    return p


def _decoded(data: bytes) -> str | None:
    """A text file's text (UTF-8, or UTF-16 with or without its mark); None for a binary."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    head = data[:4096]
    if b"\x00" in head:
        odd = head[1::2]
        if len(head) >= 8 and odd.count(0) > len(odd) * 0.9 and head[::2].count(0) < len(head) * 0.05:
            return data.decode("utf-16-le", "replace")
        return None
    return data.decode("utf-8-sig", "replace")


def read_case_text(case_id: str, path: str | None = None, find: str | None = None, offset: int = 0) -> dict[str, Any]:
    """Without ``path``: the files of the case (``find`` filters the names). With it: that file's whole text in
    slices — a recovered script, a tool's complete output, a note the sample carried — or, with ``find``,
    every place where it appears."""
    paths = _paths(case_id)
    root = paths.root.resolve()
    if not path:
        rows = []
        for r in _READABLE:
            for p in sorted((root / r).rglob("*")) if (root / r).is_dir() else []:
                rel = p.relative_to(root).as_posix()
                if p.is_file() and not p.is_symlink() and (not find or find.lower() in rel.lower()):
                    rows.append({"path": rel, "size": p.stat().st_size})
        page, meta = _page(rows, offset, MAX_ITEMS * 2)
        return {**meta, "files": page, "hint": "path=<one of them> for its text; read_case_bytes for a binary"}
    p = _case_file(paths, path)
    size = p.stat().st_size
    if size > MAX_TEXT_FILE:
        raise ValueError(f"{size} bytes: too large to read as text, use read_case_bytes")
    text = _decoded(p.read_bytes())
    if text is None:
        raise ValueError("a binary file: use read_case_bytes")
    if find:
        low, q = text.lower(), find.lower()
        hits, i = [], low.find(q)
        while i >= 0:
            hits.append({"offset": i, "context": text[max(0, i - 160): i + len(q) + 160]})
            i = low.find(q, i + len(q))
        page, meta = _page(hits, offset, 40)
        return {"path": path, **meta, "hits": page}
    pg = _text_page(text, offset)
    return {"path": path, "size_chars": pg["size_chars"], "offset": pg["offset"], "next_offset": pg["next_offset"],
            "text": pg["text"]}


def _hexdump(data: bytes, base: int = 0) -> str:
    return "\n".join(f"{base + i:08x}  {data[i:i + 16].hex(' '):<47}  "
                     + "".join(chr(c) if 32 <= c < 127 else "." for c in data[i:i + 16]) for i in range(0, len(data), 16))


def read_case_bytes(case_id: str, path: str, offset: int = 0, length: int = 512, find: str | None = None,
                    mode: str = "ascii", decode: str | None = None, info: bool = False) -> dict[str, Any]:
    """The Hex tab: a hex dump of ``length`` bytes from ``offset``; ``find`` (``mode`` ascii / utf16 / hex with ??
    / regex) searches from there; ``decode`` runs a recipe over the range and shows the result; ``info`` gives the
    type, the structure and the entropy of the file."""
    import base64

    from . import hexview
    target = _case_file(_paths(case_id), path)
    size = target.stat().st_size
    off = max(0, min(int(offset or 0), size))
    if info:
        with target.open("rb") as fh:
            head = fh.read(4096)
        ent = hexview.entropy(target, 64)
        return {"path": path, "size": size, "type": hexview._magic_name(head), "entropy_block": ent["block"],
                "entropy": ent["values"], "structure": hexview.structures(target)[:200], "hex": _hexdump(head[:64])}
    if find:
        r = hexview.search(target, mode, find, off, 100)
        rows = []
        for at, n in r.get("hits") or []:
            got = base64.b64decode(hexview.read(target, max(0, at - 16), 64)["data"])
            rows.append({"offset": at, "length": n, "hex": _hexdump(got, max(0, at - 16))})
        return {"path": path, "size": size, "hits": rows, **({"error": r["error"]} if r.get("error") else {}),
                "next_offset": rows[-1]["offset"] + 1 if r.get("truncated") and rows else None}
    if decode:
        r = hexview.decode_preview(target, off, int(length or 0), decode)
        got = base64.b64decode(r["data"])
        return {"path": path, "offset": off, "length": min(int(length or 0), size - off), "steps": r["recipe"],
                "decoded_size": r["size"], "type": r["type"], "entropy": r["entropy"],
                "hex": _hexdump(got[:1024]), "text": got.decode("utf-8", "replace") if r["type"] == "text" else None}
    n = max(1, min(int(length or 512), MAX_HEX if _FULL.get() else MAX_HEX // 4))
    got = base64.b64decode(hexview.read(target, off, n)["data"])
    end = off + len(got)
    return {"path": path, "size": size, "offset": off, "length": len(got), "hex": _hexdump(got, off),
            "next_offset": end if end < size else None}


TOOLS = {
    "list_cases": list_cases, "get_case_overview": get_case_overview, "get_email_triage": get_email_triage, "case_summary": case_summary, "get_findings": get_findings, "get_iocs": get_iocs,
    "get_reputation": get_reputation,
    "get_module": get_module, "get_network_checks": get_network_checks, "search_case": search_case,
    "list_code_objects": list_code_objects, "list_functions": list_functions, "get_function": get_function,
    "get_program_source": get_program_source,
    "get_decrypted": get_decrypted, "get_nested_tree": get_nested_tree, "get_ml": get_ml,
    "query_registry": query_registry, "list_modules": list_modules, "get_c2": get_c2, "get_c2_raw": get_c2_raw,
    "get_yara": get_yara, "list_yara_rules": list_yara_rules, "get_dynamic": get_dynamic,
    "get_code_overview": get_code_overview, "get_call_graph": get_call_graph, "get_dotnet_source": get_dotnet_source,
    "read_case_text": read_case_text, "read_case_bytes": read_case_bytes, "get_own_reputation": get_own_reputation,
}


def needs_case(name: str) -> bool:
    """Whether the tool takes a ``case_id`` (the chat fills in the one on screen)."""
    return "case_id" in inspect.signature(TOOLS[name]).parameters if name in TOOLS else False


def run_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    fn = TOOLS.get(name)
    if fn is None:
        return {"error": f"unknown tool: {name}"}
    try:
        return fn(**{k: v for k, v in (args or {}).items() if v is not None})
    except TypeError as exc:
        return {"error": f"bad arguments: {exc}"}
    except Exception as exc:  # noqa: BLE001  (returned to the model)
        return {"error": str(exc)}


# OpenAI function-calling schema for the same tools.
_CASE = {"case_id": {"type": "string", "description": "Case id (e.g. 20261016-001929-60fd220f)."}}
SCHEMAS = [
    {"type": "function", "function": {"name": "list_cases", "description": "List the cases (newest first).",
                                      "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "get_case_overview",
                                      "description": "Start here for a question about a whole case: the essentials of every analysis in one short answer (gravest findings, C2, IOCs, downloads, stages, code, dynamic runs, reputation, YARA, ML…), what has not been run, what failed, and which tool gives each part whole.",
                                      "parameters": {"type": "object", "properties": _CASE, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_email_triage",
                                      "description": "An email case in one small answer: verdict with what raised and lowered it, doubts, sender and authentication, indicators with their role, attachments, and can_close with why_not.",
                                      "parameters": {"type": "object", "properties": _CASE, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "case_summary", "description": "Summary of a case: file, detected type, hashes, counts, modules and steps.",
                                      "parameters": {"type": "object", "properties": _CASE, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_findings",
                                      "description": "Consolidated findings (severity, source tool, rule, detail, location, evidence, analyst mark). Sorted high→info.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE,
                                          "severity": {"type": "string", "enum": ["high", "medium", "low", "info"]},
                                          "source": {"type": "string", "description": "Tool/module, e.g. olevba, rtf, mailrules, netcheck."},
                                          "mark": {"type": "string", "enum": ["unreviewed", "true_positive", "false_positive", "suspicious", "informational"]},
                                          "contains": {"type": "string", "description": "Substring filter."},
                                          "limit": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_iocs", "description": "IOCs of a case with where they were seen.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "type": {"type": "string", "enum": ["url", "domain", "ipv4", "ipv6", "hash_like"]},
                                          "contains": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_reputation",
                                      "description": "What VirusTotal, MalwareBazaar and AbuseIPDB said about the case's hashes, domains, IPs and URLs (the analyst's last lookup): verdict, detections, family, abuse score; malicious first.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "verdict": {"type": "string", "enum": ["malicious", "suspicious", "clean", "unknown"]},
                                          "limit": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_module",
                                      "description": "Raw JSON result of one module (ooxml, word, excel, oletools, vbatools, vipermonkey, officerules, pdf, pdftools, email, mailrules, javascript, rtf, nested, netcheck, yara, ml, c2…), trimmed.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "module": {"type": "string"}, "max_chars": {"type": "integer"}, "offset": {"type": "integer"},
                                          "child": {"type": "string", "description": "A Nested child's own result: its sha256 (or prefix) from get_nested_tree."}},
                                          "required": ["case_id", "module"]}}},
    {"type": "function", "function": {"name": "get_network_checks", "description": "Results of the URL/domain/IP network checks of a case.",
                                      "parameters": {"type": "object", "properties": _CASE, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "search_case", "description": "Text search across everything a case keeps: findings, IOCs, module outputs, dynamic traces, code, decompiled C#, complete tool outputs and recovered scripts.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "q": {"type": "string"}, "limit": {"type": "integer"}},
                                          "required": ["case_id", "q"]}}},
    {"type": "function", "function": {"name": "list_code_objects",
                                      "description": "Binaries of the case analysed as code (native with Rizin + rz-ghidra, Go, .NET CIL) and the 'object' id to use with list_functions / get_function.",
                                      "parameters": {"type": "object", "properties": _CASE, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "list_functions",
                                      "description": "Functions (native / Go) or .NET methods of interest of one object, most interesting first, with behaviour categories (network, crypto, injection, persistence, loader…).",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "object": {"type": "string", "description": "sha256 prefix or label from list_code_objects."},
                                          "category": {"type": "string", "description": "e.g. network, crypto, exec, process, persistence, credentials, capture, privileges, antianalysis, loader, stego."},
                                          "name": {"type": "string", "description": "Substring of the function name."},
                                          "limit": {"type": "integer"}}, "required": ["case_id", "object"]}}},
    {"type": "function", "function": {"name": "get_function",
                                      "description": "One function: pseudocode (if decompiled), disassembly, callers, callees and strings; for .NET the framework calls, literals, static arrays and the strings it decrypts.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "object": {"type": "string"},
                                          "function": {"type": "string", "description": "Name (or part) or address like 0x401000."},
                                          "max_chars": {"type": "integer"}}, "required": ["case_id", "object", "function"]}}},
    {"type": "function", "function": {"name": "get_program_source",
                                      "description": "The whole native program (PE / ELF) decompiled by Kuna into one C file: its types and globals, then every function. Read it in pages (offset / next_offset) to see the program at once; get_function gives one function with its disassembly.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "object": {"type": "string"},
                                          "offset": {"type": "integer"}}, "required": ["case_id", "object"]}}},
    {"type": "function", "function": {"name": "get_decrypted",
                                      "description": "Everything decrypted or decoded statically in the case (.NET strings and resources, Bitmap payloads, Go/native crypto, Garble literals, decrypted stages, C2 configs), with the routine used.",
                                      "parameters": {"type": "object", "properties": {**_CASE, "limit": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_nested_tree",
                                      "description": "Tree of extracted, unpacked, hidden and decrypted stages, with how each was obtained (recipe) and its findings.",
                                      "parameters": {"type": "object", "properties": {**_CASE, "max_depth": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_ml",
                                      "description": "Machine Learning: score and verdict per object, unusual-for-the-model flag, top features, similar objects in other cases and the highest score of the chain.",
                                      "parameters": {"type": "object", "properties": _CASE, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "list_modules",
                                      "description": "Every result file of the case (module and size), the C2 runs and the number of code results.",
                                      "parameters": {"type": "object", "properties": _CASE, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_dynamic",
                                      "description": "Dynamic (WSL emulation) runs: without run_id the runs and their summary; with run_id the trace (highlights, files, registry, network, dumps with YARA / C2, IOCs seen in emulation) and the API calls, optionally of one category. What does not fit is listed in 'more': ask for it with part (timeline, strings, registry, memory…).",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "run_id": {"type": "string"}, "category": {"type": "string"},
                                          "part": {"type": "string", "description": "One part of the trace, whole and in pages: strings, timeline, files, registry, network, processes, memory, dumps…"},
                                          "offset": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_c2",
                                      "description": "C2 / implant configurations (family, C2, normalized fields, summary, YARA rule names, provenance, mark), how each extractor did, packed objects, family-YARA rule sets.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "family": {"type": "string"}, "offset": {"type": "integer"}},
                                          "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_c2_raw",
                                      "description": "RAW records of a C2 run: without object, the objects and each extractor's status; with object (index or name), every extractor's raw output.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "object": {"type": "string"}, "run_id": {"type": "string"},
                                          "offset": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_yara",
                                      "description": "YARA hits of the case (rule × object): meta, tags, matched strings, the analyst's mark.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "rule": {"type": "string"}, "object": {"type": "string"},
                                          "offset": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "list_yara_rules",
                                      "description": "The compiled YARA ruleset (each rule with its file, compile errors) and the C2 family rule sets. duplicates_only: the rule names that are in more than one file, with the files.",
                                      "parameters": {"type": "object", "properties": {
                                          "contains": {"type": "string"}, "offset": {"type": "integer"},
                                          "duplicates_only": {"type": "boolean"}}}}},
    {"type": "function", "function": {"name": "query_registry",
                                      "description": "Registry hives / .reg files of the case, loaded in a database. No other argument: sources and schema. "
                                                     "sql: one read-only SELECT over sources(id, label, kind, hive_type, mount…), keys(src, path, parent, name, last_write…), "
                                                     "vals(src, \"key\", name, type, data, size, raw), catalog(src, category, description, \"key\", name, data…: what each key means) "
                                                     "and artifacts(src, plugin, ts, \"key\", summary, entry JSON: UserAssist, ShimCache, BAM, ShellBags, USB…); "
                                                     "q: text search; key: subkeys and values of one key path (with src).",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "sql": {"type": "string"}, "q": {"type": "string"},
                                          "key": {"type": "string", "description": "Full key path, e.g. HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run."},
                                          "src": {"type": "integer", "description": "Source id (from the sources list)."},
                                          "limit": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "get_code_overview",
                                      "description": "One binary beyond its functions: the full summary and, with part, its imported APIs, strings (code, FLOSS, decrypted), capabilities, crypto, Garble, resources, dependencies or Go types; for .NET, the parts of its analysis.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "object": {"type": "string", "description": "sha256 prefix or label from list_code_objects."},
                                          "part": {"type": "string", "description": "One of the parts listed when called without it, e.g. apis, strings, crypto."},
                                          "offset": {"type": "integer"}}, "required": ["case_id", "object"]}}},
    {"type": "function", "function": {"name": "get_call_graph",
                                      "description": "Call graph of a native / Go binary: the shortest call path from an entry point to each sensitive function (network, crypto, injection…), or part=edges / nodes; with function, who calls it, what it calls and the paths through it.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "object": {"type": "string"},
                                          "function": {"type": "string", "description": "Name (or part) or address like 0x401000."},
                                          "part": {"type": "string", "enum": ["paths", "edges", "nodes"]},
                                          "offset": {"type": "integer"}}, "required": ["case_id", "object"]}}},
    {"type": "function", "function": {"name": "get_dotnet_source",
                                      "description": "C# written by ILSpy for a .NET assembly: without method, the methods decompiled so far and the ones still pending; with method (name or part, or 'all'), their code.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "object": {"type": "string"}, "method": {"type": "string"},
                                          "offset": {"type": "integer"}}, "required": ["case_id", "object"]}}},
    {"type": "function", "function": {"name": "read_case_text",
                                      "description": "Files of the case as text. Without path: the list (original, extracted files, recovered scripts under extracted/code, complete tool outputs, what dynamic runs left), filtered by find. With path: the whole text in pages, or with find the places where it appears.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "path": {"type": "string", "description": "As listed, e.g. extracted/code/vba/vba_macros.vba."},
                                          "find": {"type": "string"}, "offset": {"type": "integer"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {"name": "read_case_bytes",
                                      "description": "Bytes of any file of the case as a hex dump. find + mode searches from offset; decode applies a recipe to the range (e.g. 'base64 | xor 41 | zlib'; steps: base64, hex, xor KEY or auto, zlib, reverse); info gives type, structure (PE / ELF headers, sections, overlay) and entropy.",
                                      "parameters": {"type": "object", "properties": {
                                          **_CASE, "path": {"type": "string", "description": "As listed by read_case_text."},
                                          "offset": {"type": "integer"}, "length": {"type": "integer"},
                                          "find": {"type": "string"},
                                          "mode": {"type": "string", "enum": ["ascii", "utf16", "hex", "regex"]},
                                          "decode": {"type": "string"}, "info": {"type": "boolean"}},
                                          "required": ["case_id", "path"]}}},
    {"type": "function", "function": {"name": "get_own_reputation",
                                      "description": "What VirusTotal, MalwareBazaar and AbuseIPDB said about the analyst's own indicators, looked up with no case (the last lookup).",
                                      "parameters": {"type": "object", "properties": {
                                          "verdict": {"type": "string", "enum": ["malicious", "suspicious", "clean", "unknown"]},
                                          "limit": {"type": "integer"}, "offset": {"type": "integer"}}}}},
]
