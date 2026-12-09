"""Excel 4.0 (XLM) macros: DocuTraceX's own evaluator plus XLMMacroDeobfuscator.

XLM macros live in hidden/very-hidden macro sheets and are a common evasion
(distinct from VBA). DocuTraceX's own reader and evaluator (``xlm_read`` /
``xlm_eval``: XLSM, XLS BIFF8, XLSB) run first; XLMMacroDeobfuscator still runs
beside it and the two are compared (URLs and EXEC commands found by both / by
one) until the own engine is validated on real samples. The deobfuscated
formulas feed the IOC phase. Nothing opens Excel or executes anything.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..logging_config import get_logger
from ..config import tmo

log = get_logger(__name__)

_MAX_FORMULAS = 5000
_TIMEOUT = tmo(60)


def _distutils_shim() -> None:
    """XLMMacroDeobfuscator 0.2.7 does ``from distutils.util import strtobool``; distutils is
    gone from Python 3.12. When it is missing, provide just that function (same semantics)."""
    import importlib.util
    import sys
    import types
    try:
        if importlib.util.find_spec("distutils") is not None:
            return
    except (ImportError, ValueError):
        pass

    def strtobool(val: str) -> int:
        v = str(val).lower()
        if v in ("y", "yes", "t", "true", "on", "1"):
            return 1
        if v in ("n", "no", "f", "false", "off", "0"):
            return 0
        raise ValueError(f"invalid truth value {val!r}")

    pkg = types.ModuleType("distutils")
    util = types.ModuleType("distutils.util")
    util.strtobool = strtobool  # type: ignore[attr-defined]
    pkg.util = util  # type: ignore[attr-defined]
    sys.modules.setdefault("distutils", pkg)
    sys.modules.setdefault("distutils.util", util)


_EXEC_RE = re.compile(r'\bEXEC\("(?!")((?:[^"]|"")*)"', re.IGNORECASE)
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>()]+")


def _own(original_path: Path, result: dict[str, Any]) -> None:
    """DocuTraceX's own XLM reader + evaluator."""
    from . import xlm_eval
    try:
        own = xlm_eval.analyze(original_path)
    except Exception as exc:  # noqa: BLE001  (never let the evaluator break the analysis)
        result["own_error"] = f"own XLM evaluator failed: {exc}"[:300]
        return
    if not own or not own.get("macro_sheets"):
        return
    result["own"] = own
    result["xlm_macros"] = True
    result["findings"].extend(own.get("findings") or [])


def _compare(result: dict[str, Any], records: list[str]) -> None:
    own = result.get("own") or {}
    theirs_text = "\n".join(records)
    theirs_urls = {u.rstrip(".,;)") for u in _URL_RE.findall(theirs_text)}
    theirs_exec = {m.replace('""', '"') for m in _EXEC_RE.findall(theirs_text) if m.strip()}
    own_urls, own_exec = set(own.get("urls") or []), set(own.get("exec") or [])
    result["compare"] = {
        "urls": {"both": sorted(own_urls & theirs_urls), "only_docutracex": sorted(own_urls - theirs_urls),
                 "only_xlmdeobfuscator": sorted(theirs_urls - own_urls)},
        "exec": {"both": sorted(own_exec & theirs_exec), "only_docutracex": sorted(own_exec - theirs_exec),
                 "only_xlmdeobfuscator": sorted(theirs_exec - own_exec)},
    }


def _own_text(own: dict[str, Any]) -> str:
    parts = [f"; DocuTraceX XLM evaluator ({own.get('format')}) — entry: "
             + (", ".join(own.get("entry_points") or []) or "none") + f" — {own.get('steps', 0)} step(s), "
             + (own.get("stopped") or "")]
    parts += own.get("trace") or own.get("formulas") or []
    if own.get("written"):
        parts += ["", "; cells written by the macro"] + own["written"]
    return "\n".join(parts)


# id: gmzpt
def analyze(original_path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "module": "xlmdeobf",
        "available": False,
        "tool_version": None,
        "xlm_macros": False,
        "formulas": [],
        "code_text": "",
        "findings": [],
        "error": None,
        "status": "ok",
    }
    _own(original_path, result)
    try:
        from .. import quiet
        quiet.silence()  # hide the harmless "pywin32 is not installed" banner
        _distutils_shim()
        from XLMMacroDeobfuscator import deobfuscator
        import importlib.metadata as md
        result["tool_version"] = md.version("XLMMacroDeobfuscator")
    except Exception as exc:  # noqa: BLE001
        result["tool_error"] = f"XLMMacroDeobfuscator unavailable: {exc}"
        return _finish(result)

    result["available"] = True
    result["tool_available"] = True
    try:
        records = deobfuscator.process_file(
            file=str(original_path),
            noninteractive=True,
            return_deobfuscated=True,
            silent=True,
            noindent=True,
            timeout=_TIMEOUT,
            output_formula_format="[[CELL-ADDR]], [[INT-FORMULA]]",
        )
        records = [str(r) for r in (records or [])]
        if records:
            result["xlm_macros"] = True
            result["tool_formulas"] = records[:_MAX_FORMULAS]
            result["_tool_full"] = "\n".join(records)
        if result.get("own"):
            _compare(result, records)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"XLMMacroDeobfuscator failed: {exc}"

    result["command"] = f"xlmdeobfuscator --file {original_path.name} --no-indent (python API)"
    result["output"] = result["error"] or ("\n".join(result.get("tool_formulas") or [])
                                           or "No Excel 4.0 (XLM) macros found.")
    return _finish(result)


def _finish(result: dict[str, Any]) -> dict[str, Any]:
    """Formulas / code text from the own evaluator (XLMMacroDeobfuscator's after it),
    one ``xlm_macros`` finding, counts and status."""
    own = result.get("own") or {}
    theirs = result.get("tool_formulas") or []
    lines = (own.get("trace") or own.get("formulas") or []) if own else []
    result["formulas"] = (lines or theirs)[:_MAX_FORMULAS]
    full = _own_text(own) if own else ""
    if theirs:
        full += ("\n\n" if full else "") + "; XLMMacroDeobfuscator\n" + (result.pop("_tool_full", "")
                                                                      or "\n".join(theirs))
    result.pop("_tool_full", None)
    result["code_text"] = "\n".join(result["formulas"])
    if full:
        result["_full_code"] = full  # every formula, both engines, dumped whole
    if result["xlm_macros"]:
        n = len(own.get("formulas") or []) or len(theirs)
        result["findings"].insert(0, {
            "tool": "xlm_eval" if own else "xlmdeobf", "rule": "xlm_macros", "severity": "high",
            "detail": f"{n} Excel 4.0 (XLM) formula(s)" + (f", {own.get('steps', 0)} evaluated step(s)"
                                                           if own else " deobfuscated"),
            "location": "xlm",
        })
    if own:
        result["available"] = True
        result.setdefault("tool_version", None)
    if not result.get("available"):
        result["error"] = result.get("tool_error") or result.get("own_error")
    result["counts"] = {"findings": len(result["findings"])}
    if result["findings"]:
        result["status"] = "ok_with_findings"
    return result
