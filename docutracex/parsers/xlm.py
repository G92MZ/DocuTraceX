"""Excel 4.0 (XLM) macros, read and evaluated by DocuTraceX itself (``xlm_read`` / ``xlm_eval``: XLSM, XLS BIFF8, XLSB).

XLM macros live in hidden / very hidden macro sheets and are a common evasion (distinct from VBA). The evaluated cells feed the IOC
phase. Nothing opens Excel or executes anything.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import xlm_read

_MAX_FORMULAS = 5000


def _own(original_path: Path, result: dict[str, Any]) -> None:
    """DocuTraceX's own XLM reader + evaluator."""
    from . import xlm_eval
    try:
        own = xlm_eval.analyze(original_path)
    except Exception as exc:  # noqa: BLE001  (never let the evaluator break the analysis)
        result["error"] = f"XLM evaluator failed: {exc}"[:300]
        result["available"] = False
        return
    if not own or not own.get("macro_sheets"):
        return
    result["own"] = own
    result["xlm_macros"] = True
    result["findings"].extend(own.get("findings") or [])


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
        "available": True,
        "xlm_macros": False,
        "formulas": [],
        "code_text": "",
        "findings": [],
        "error": None,
        "status": "ok",
    }
    _own(original_path, result)
    own = result.get("own") or {}
    if own:
        result["formulas"] = (own.get("trace") or own.get("formulas") or [])[:_MAX_FORMULAS]
        result["code_text"] = "\n".join(result["formulas"])
        result["_full_code"] = _own_text(own)                   # every formula, dumped whole
        old = xlm_read.OLD_EXCEL in (own.get("notes") or [])
        result["findings"].insert(0, {
            "tool": "xlm_eval", "rule": "xlm_macros", "severity": "high",
            "detail": f"{len(own.get('formulas') or [])} Excel 4.0 (XLM) formula(s), {own.get('steps', 0)} evaluated step(s)"
                      if not old else "A macro sheet in an old workbook (Excel 5/95) whose formulas could not be read: open it in an "
                                      "isolated machine to see them", "location": "xlm",
        })
    result["counts"] = {"findings": len(result["findings"])}
    if result["findings"]:
        result["status"] = "ok_with_findings"
    return result
