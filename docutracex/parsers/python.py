"""Python: analyse ``.py`` source and ``.pyc`` byte-compiled modules.

Python is an increasingly common malware language — droppers, stealers and
loaders shipped as a loose ``.py``/``.pyc`` or bundled into an ``.exe`` with
PyInstaller (see :mod:`pyinstaller`, which unpacks the archive and hands the
``.pyc`` modules here). This module gathers the Python a case carries, runs the
shared behaviour rules (``script_rules`` lang ``PY``) and exposes the recovered
code in its own Components tab. Nothing is executed.

``.py`` is read as source (with a light decode of obvious ``base64``/hex/``exec``
wrappers). ``.pyc`` is recovered in the best available way, recorded in the
script's ``source`` field:

1. **decompiled** — with ``pycdc`` provisioned (``tools/pycdc``), real source.
2. **disassembled** — else DocuTraceX's own bytecode reader (``pyc_disasm``)
   rebuilds pseudo-source (imports, assignments, calls, defs, classes) for any
   CPython 3.8–3.14, whatever version runs the analysis.
3. **strings** — else printable string/const runs are carved from the bytes.

The rules run on whatever text is recovered; a suspicious-import scan runs in
every mode so even raw-string recovery yields signal.
"""

from __future__ import annotations


import base64
import binascii
import dis
import marshal
import re
from pathlib import Path
from typing import Any

from . import javascript, script_rules
from ..config import tmo

_MAX_ITEMS = 5000              # scripts analysed per file (every one, in practice)
_MAX_FILES = 400
_MAX_FILE_BYTES = 96 * 1024 * 1024   # a lure layer can carry a whole PE (10 MB+ seen)
_MAX_CODE = 400_000
_KEEP_CODE = 80_000
_PY_EXT = {".py", ".pyw", ".pyc", ".pyo"}

# .pyc magic: the canonical release value (low 2 bytes, little-endian, before
# the \r\n) -> CPython version, for the common ones.
_PYC_MAGIC = {
    3230: "3.2", 3310: "3.3", 3350: "3.4", 3351: "3.5", 3379: "3.6", 3394: "3.7",
    3413: "3.8", 3425: "3.9", 3439: "3.10", 3495: "3.11", 3531: "3.12", 3571: "3.13",
    3600: "3.14", 3627: "3.14",
}
_PY27_MAGIC = range(62171, 62212)        # 2.7a0 … 2.7 final

_SUSP_IMPORTS = re.compile(
    r"\b(?:subprocess|ctypes|socket|marshal|pickle|winreg|_winreg|base64|requests|urllib|"
    r"http\.client|pynput|win32crypt|keyring|cryptography|Crypto|pyaes|zlib|lzma|clr)\b")


def _finding(rule: str, severity: str, detail: str, location: str, evidence: str = "") -> dict:
    return {"tool": "python", "rule": rule, "severity": severity, "detail": detail,
            "location": location, "evidence": evidence[:2000]}


def static_hits(code: str) -> list[dict[str, Any]]:
    return script_rules.scan(code, script_rules.PY)


# --- .py light deobfuscation -------------------------------------------------
_B64_CALL = re.compile(r"""base64\.(?:urlsafe_)?b64decode\(\s*['"]([A-Za-z0-9+/=_\-]{8,})['"]""")
_HEX_CALL = re.compile(r"""(?:bytes\.fromhex|binascii\.unhexlify)\(\s*['"]([0-9a-fA-F]{8,})['"]""")


def _squash(steps: list[str]) -> list[str]:
    """['base64','zlib','base64','zlib',…] → ['(base64 → zlib) ×5']."""
    for size in (1, 2, 3, 4):
        unit = steps[:size]
        if unit and len(steps) % size == 0 and len(steps) > size and unit * (len(steps) // size) == steps:
            return [f"({' → '.join(unit)}) ×{len(steps) // size}"]
    return steps[:12] + (["…"] if len(steps) > 12 else [])


def deobfuscate(src: str) -> dict[str, Any]:
    """A light, static decode of the common ``.py`` wrappers: append the decoded
    payloads so the rules see what ``exec(base64.b64decode(...))`` would run."""
    from .py_layers import unwrap
    methods: list[str] = []
    extra: list[str] = []
    layers = unwrap(src)
    if layers["layers"]:
        methods.append("exec-chain" if layers["kind"] == "source" else "exec-chain → marshal")
        steps = " → ".join(_squash(layers["steps"]))
        header = (f"# --- DocuTraceX: {layers['layers']} exec layer(s) peeled ({steps})"
                  + (" — marshalled code object: names and strings" if layers["kind"] == "marshal" else "")
                  + " ---")
        return {"changed": True, "methods": methods, "layers": layers,
                "code": src + "\n\n" + header + "\n" + (layers["code"] or "")}
    for m in _B64_CALL.finditer(src):
        try:
            extra.append(base64.b64decode(m.group(1) + "===").decode("utf-8", "replace"))
            if "base64" not in methods:
                methods.append("base64")
        except (binascii.Error, ValueError):
            pass
    for m in _HEX_CALL.finditer(src):
        try:
            extra.append(bytes.fromhex(m.group(1)).decode("utf-8", "replace"))
            if "hex" not in methods:
                methods.append("hex")
        except ValueError:
            pass
    extra = [e for e in extra if e.strip()]
    if not extra:
        return {"changed": False, "code": src, "methods": [], "layers": layers}
    return {"changed": True, "methods": methods, "layers": layers,
            "code": src + "\n\n# --- DocuTraceX: decoded payload(s) ---\n" + "\n".join(extra)}


# --- .pyc recovery -----------------------------------------------------------
def newer_magic(blob: bytes) -> int:
    """The magic number of a .pyc newer than every Python in ``_PYC_MAGIC`` (a Python released after this
    DocuTraceX), or 0."""
    if len(blob) < 4 or blob[2:4] != b"\r\n":
        return 0
    val = int.from_bytes(blob[:2], "little")
    return val if val not in _PY27_MAGIC and val > max(_PYC_MAGIC) and val < 20000 else 0


def _pyc_version(blob: bytes) -> str:
    if len(blob) < 4 or blob[2:4] != b"\r\n":
        return "unknown"
    import struct
    val = struct.unpack_from("<H", blob, 0)[0]
    if val in _PYC_MAGIC:
        return _PYC_MAGIC[val]
    if val in _PY27_MAGIC:
        return "2.7"
    # Nearest known release magic at or below this value (dev builds sit between).
    below = [v for v in _PYC_MAGIC if v <= val]
    return _PYC_MAGIC[max(below)] + "+" if below else "unknown"


def _carve_strings(blob: bytes, minlen: int = 5) -> list[str]:
    out = [m.group().decode("latin-1") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, blob)]
    return out


def _reconstruct(code_obj: Any) -> list[str]:
    """Rebuild dotted name/attribute tokens and string consts from a code object
    (recursively), so the behaviour rules match ``os.system`` etc."""
    out: list[str] = []
    seen: set[int] = set()

    def walk(co: Any) -> None:
        if id(co) in seen:
            return
        seen.add(id(co))
        for c in getattr(co, "co_consts", ()) or ():
            if isinstance(c, str) and c.strip():
                out.append(c)
            elif isinstance(c, bytes):
                out.append(c.decode("latin-1", "replace"))
            elif hasattr(c, "co_code"):
                walk(c)
        chain: list[str] = []
        try:
            instrs = list(dis.get_instructions(co))
        except Exception:  # noqa: BLE001
            instrs = []
        for ins in instrs:
            op = ins.opname
            if op in ("LOAD_GLOBAL", "LOAD_NAME"):
                if chain:
                    out.append(".".join(chain))
                chain = [str(ins.argval)]
            elif op == "IMPORT_NAME":
                out.append("import " + str(ins.argval))
                if chain:
                    out.append(".".join(chain))
                chain = [str(ins.argval)]
            elif op in ("LOAD_ATTR", "LOAD_METHOD", "IMPORT_FROM"):
                chain.append(str(ins.argval)) if chain else chain.append(str(ins.argval))
            else:
                if chain:
                    out.append(".".join(chain))
                    chain = []
        if chain:
            out.append(".".join(chain))

    walk(code_obj)
    return out


_INCOMPLETE_MARKERS = ("decompyle incomplete", "could not", "unsupported opcode", "unsupported node")


def recover_pyc(path: Path, blob: bytes, info: dict[str, Any] | None = None) -> tuple[str, str, str]:
    """Recover a ``.pyc`` into one text that is BOTH shown and scanned (so the
    findings' line numbers always match the displayed code).

    Returns (code, source_kind, py_version). The own bytecode reader
    (``pyc_disasm``) works for CPython 2.7, 3.0 and 3.2–3.14 whatever the analysing
    interpreter, so the calls, strings, imports, defs and classes are always
    there as pseudo-source. pycdc, when provisioned, still runs: its output is
    preferred (nested blocks) when it names everything the own reader sees;
    when it stops early, says so or not, the own pseudo-source is appended
    below the partial source.
    ``info`` receives the comparison between both (names only one of them saw).
    """
    from . import pyc_disasm

    ver = _pyc_version(blob)
    own = pyc_disasm.decompile(blob)
    recon = own["source"]
    if not recon:
        # Fallback for versions the own reader does not cover: the dotted
        # calls rebuilt with this interpreter's marshal/dis, ONLY when the
        # bytecode was produced by this very interpreter (marshal/dis do not
        # validate foreign bytecode and can crash natively).
        import importlib.util
        if len(blob) >= 16 and blob[:4] == importlib.util.MAGIC_NUMBER:
            try:
                code_obj = marshal.loads(blob[16:])
                if hasattr(code_obj, "co_code"):
                    recon = "\n".join(_reconstruct(code_obj))
            except Exception:  # noqa: BLE001
                recon = ""
    src = _decompile(path)                     # pycdc, optional (may be partial)
    complete = bool(src) and not any(m in src.lower() for m in _INCOMPLETE_MARKERS)
    if complete and own["source"]:
        # pycdc also stops half-way (or crashes) without saying so: what only the own reader sees tells
        ids = re.compile(r"\.?([A-Za-z_]\w*)\(")
        seen = set(re.findall(r"\w+", src))
        complete = all(x in seen or re.match(r"_[A-Za-z]\w*?__\w", x) for x in ids.findall(own["source"]))
    if info is not None:
        info["own"] = {"version": own.get("version"), "error": own.get("error"), "lines": len(recon.splitlines())}
        if src and own["source"]:
            ids = re.compile(r"[A-Za-z_][\w.]*\(")
            mine, theirs = set(ids.findall(own["source"])), set(ids.findall(src))
            info["pycdc_compare"] = {"calls_both": len(mine & theirs),
                                     "only_pycdc": sorted(theirs - mine)[:50],
                                     "only_docutracex": sorted(mine - theirs)[:50]}

    if complete:
        return src, "decompiled", ver
    if src and recon:
        joined = (src.rstrip() + "\n\n# --- DocuTraceX: code recovered from the bytecode "
                  "(the decompiler stopped early) ---\n" + recon)
        return joined, "decompiled + bytecode", ver
    if recon:
        return recon, "disassembled", ver
    if src:
        return src, "decompiled", ver
    return "\n".join(_carve_strings(blob)), "strings", ver


def _decompile(path: Path) -> str:
    """Decompile a ``.pyc`` to source with pycdc, if provisioned. Best effort."""
    import subprocess

    from ..config import settings

    exe = getattr(settings, "pycdc_executable", lambda: None)()
    if not exe:
        return ""
    try:
        proc = subprocess.run([str(exe), str(path)], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=tmo(60))
    except Exception:  # noqa: BLE001
        return ""
    out = (proc.stdout or "").strip()
    # pycdc emits "# Could not decompile ..." on failure; keep only real output.
    if not out or out.lower().startswith("# could not") or "unsupported opcode" in out.lower():
        return ""
    return out


def _import_scan(text: str, loc: str, origin: str) -> list[dict[str, Any]]:
    """Flag suspicious modules even when only raw strings survived (no dotted
    calls to match the main rules)."""
    found = sorted({m.group(0) for m in _SUSP_IMPORTS.finditer(text)})
    if len(found) >= 2:
        return [_finding("py_suspicious_imports", "medium",
                         f"[{origin}] suspicious modules referenced: {', '.join(found[:12])}",
                         loc, ", ".join(found[:20]))]
    return []


# --- collection + analysis ---------------------------------------------------
def collect(original: Path, extracted_dir: Path, fallback: bool = False,
            fallback_text: str | None = None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    paths: list[Path] = []
    if extracted_dir.is_dir():
        from ..codefiles import input_files
        paths = input_files(extracted_dir, _MAX_FILES)
    if original.is_file():
        paths.append(original)
    for p in paths:
        ext = p.suffix.lower()
        is_original_fallback = fallback and p == original
        if ext not in _PY_EXT and not is_original_fallback:
            continue
        if is_original_fallback and fallback_text is not None:
            raw = fallback_text.encode("utf-8", "replace")[:_MAX_FILE_BYTES]
        else:
            try:
                raw = p.read_bytes()[:_MAX_FILE_BYTES]
            except OSError:
                continue
        try:
            rel = p.relative_to(extracted_dir.parent).as_posix()
        except ValueError:
            rel = p.name
        items.append({"origin": f"file:{rel}", "location": f"file:{rel}",
                      "ext": ext, "raw": raw, "path": p})
    seen: set[str] = set()
    uniq = []
    for it in items:
        key = f"{it['ext']}:{len(it['raw'])}:{it['raw'][:64]!r}"
        if key not in seen:
            seen.add(key)
            uniq.append(it)
    return uniq[:_MAX_ITEMS]


_MAX_BIN_STAGE = 32 * 1024 * 1024


_STAGE_TEXT = 400_000
_LONG_LINE = 20_000


def _stage_text(code: str) -> str:
    """A peeled layer as the text of its child stage. A layer of a few MB is a short
    program around a huge literal (the shellcode as ``b'\\x..'``): that literal is
    carved whole as its own child (``_binary_stages``), so here the long lines are
    shortened instead of the whole text being cut in the middle of one — a half
    literal would come out again as broken pieces."""
    if len(code) <= _STAGE_TEXT:
        return code
    lines = []
    for ln in code.splitlines():
        if len(ln) > _LONG_LINE:
            ln = ln[:100] + f"...  # [{len(ln)} characters cut here: the literal is carved whole from the previous stage]"
        lines.append(ln)
    text = "\n".join(lines)
    return text if len(text) <= _STAGE_TEXT else text[:text.rfind("\n", 0, _STAGE_TEXT) + 1]


def _source_binaries(src: str) -> list[dict[str, Any]]:
    """Payloads written as bytes literals in a script without exec layers (a loader's
    ``buf = b'\\xe9…'``): read whole from the source, which the displayed code cuts."""
    import base64

    from ..decrypted import python_bytes_literals
    if len(src) < 2048:
        return []
    return [{"recipe": ["bytes literal"], "data_b64": base64.b64encode(raw).decode()}
            for raw in python_bytes_literals(src)[:4] if len(raw) <= _MAX_BIN_STAGE]


def _binary_stages(lay: dict[str, Any]) -> list[dict[str, Any]]:
    """Payloads written as bytes in the last peeled layer (``b"\\xe9\\x23…"`` shellcode, a PE):
    the layer's text is cut for display, so they are carved from the whole of it."""
    import base64

    from ..decrypted import byte_arrays
    code = lay.get("code") or ""
    if not lay.get("layers") or lay.get("kind") != "source" or len(code) < 64:
        return []
    out = []
    # bytes literals read exactly as Python would (b'MZ\x90\x00…This program…' mixes
    # escapes and plain text, which a \x-run scan would cut into pieces)
    from ..decrypted import python_bytes_literals
    for raw in python_bytes_literals(code)[:4]:
        if len(raw) <= _MAX_BIN_STAGE:
            out.append({"recipe": _squash(lay["steps"]) + ["bytes literal"],
                        "data_b64": base64.b64encode(raw).decode()})
    if out:
        return out
    for kind, raw in byte_arrays(code, binary_only=False)[:4]:
        if 512 <= len(raw) <= _MAX_BIN_STAGE:
            out.append({"recipe": _squash(lay["steps"]) + [kind], "data_b64": base64.b64encode(raw).decode()})
    return out


def _resolve(code: str, loc: str) -> dict[str, Any] | None:
    from ..resolve import py_eval, report
    return report.run(py_eval.resolve, code, loc, "py")


def analyze(original: Path, extracted_dir: Path, modules: dict[str, Any] | None = None,
            fallback: bool = False, fallback_text: str | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"module": "python", "status": "ok", "scripts": [], "findings": []}
    for i, it in enumerate(collect(original, extracted_dir, fallback=fallback, fallback_text=fallback_text), 1):
        loc, origin = it["location"], it["origin"]
        is_pyc = it["ext"] in (".pyc", ".pyo")
        source_kind = "source"
        lay: dict[str, Any] = {}
        pyver = ""
        deob_methods: list[str] = []
        orig_code = ""

        if is_pyc:
            # One text is both shown and scanned, so the findings' line numbers
            # match the displayed code (the bytecode-recovered calls are appended
            # when pycdc stops early).
            pyc_info: dict[str, Any] = {}
            display, source_kind, pyver = recover_pyc(it["path"], it["raw"], pyc_info)
            code = display[:_MAX_CODE]
        else:
            src = it["raw"].decode("utf-8", "replace")
            orig_code = src[:_MAX_CODE]
            deob = deobfuscate(src)
            deob_methods = deob["methods"]
            code = (deob["code"] if deob["changed"] else src)[:_MAX_CODE]
            lay = deob.get("layers") or {}
            if lay.get("layers"):
                res["findings"].append(_finding(
                    "py_exec_layers", "high" if lay["layers"] > 1 or lay["kind"] == "marshal" else "medium",
                    f"[{origin}] Code hidden in {lay['layers']} exec layer(s) "
                    f"({' → '.join(_squash(lay['steps']))}) — peeled statically", loc,
                    (lay.get("code") or "")[:600]))


        from .py_layers import PYARMOR
        armor = PYARMOR.findall(code)
        if armor:
            res["findings"].append(_finding(
                "py_pyarmor", "medium",
                f"[{origin}] Protected with PyArmor: the bytecode is encrypted and only decrypted at run "
                "time, so it cannot be recovered statically (a runtime dump is needed)", loc,
                "\n".join(dict.fromkeys(armor))[:300]))
        hits = static_hits(code)
        mets = javascript.metrics(code)
        script = {
            "id": i, "kind": "python", "origin": origin, "location": loc,
            "size": len(it["raw"]), "code": code[:_KEEP_CODE],
            "code_truncated": len(code) > _KEEP_CODE,
            "code_is_deobfuscated": bool(deob_methods) or source_kind in ("decompiled", "disassembled"),
            "original_code": orig_code[:_KEEP_CODE] if deob_methods else "",
            "original_truncated": bool(deob_methods) and len(orig_code) > _KEEP_CODE,
            "deob_methods": deob_methods, "deob_schemes": [],
            "decoded_stages": ([{"recipe": _squash(lay["steps"]) + (["code object"] if lay["kind"] == "marshal" else []),
                                 "text": _stage_text(lay.get("code") or "")}]
                               if not is_pyc and lay.get("layers") and (lay.get("code") or "").strip() else [])
                              + (_binary_stages(lay) or ([] if is_pyc else _source_binaries(src))),
            "source": source_kind, "python_version": pyver,
            "hits": hits, "metrics": mets, "_full_code": code,
        }
        if is_pyc and pyc_info.get("pycdc_compare"):
            # pycdc and the own bytecode reader live side by side until the own
            # one is validated on real samples: which calls only one of them saw
            c = script["pycdc_compare"] = pyc_info["pycdc_compare"]
            script["note"] = (f"compared with pycdc: {c['calls_both']} call(s) in both, "
                              f"{len(c['only_pycdc'])} only in pycdc, {len(c['only_docutracex'])} only here")
        # static resolution: the script's values and operations followed (never run) to what it
        # execs, loads into memory (ctypes) or writes — each layer, with its recipe
        resolved = _resolve(src if not is_pyc else display, loc)
        if resolved:
            from ..resolve import report
            script["decoded_stages"] = report.merge(resolved["stages"], script["decoded_stages"])
            script["resolution"] = resolved["summary"]
            for f in resolved["findings"]:
                res["findings"].append(_finding(f["rule"], f["severity"], f"[{origin}] {f['detail']}", loc,
                                                f.get("evidence", "")))
        res["scripts"].append(script)

        by_rule: dict[str, list[dict[str, Any]]] = {}
        for h in hits:
            by_rule.setdefault(h["rule"], []).append(h)
        for rule, hs in by_rule.items():
            res["findings"].append(_finding(rule, hs[0]["severity"], f"[{origin}] {hs[0]['label']}", loc,
                                            "\n".join(f"line {h['line_no']}: {h['line']}" for h in hs[:5])))
        chain = script_rules.risk_escalation(hits)
        if chain:
            res["findings"].append(_finding(chain["rule"], chain["severity"],
                                            f"[{origin}] {chain['label']}", loc, chain["detail"]))
        res["findings"].extend(_import_scan(code, loc, origin))
        if is_pyc and newer_magic(it["raw"]):
            res["findings"].append(_finding("py_pyc_newer_python", "info",
                f"[{origin}] .pyc magic number {newer_magic(it['raw'])}: newer than every Python this DocuTraceX "
                f"knows (up to {_PYC_MAGIC[max(_PYC_MAGIC)]}), so probably a new Python release. The recovered code "
                "may be incomplete: update DocuTraceX; to run it in the Dynamic tab the sandbox also needs that "
                "Python (run prepare_dtx.sh again after updating).", loc))
        if is_pyc and source_kind != "strings":
            res["findings"].append(_finding("py_pyc_recovered", "info",
                f"[{origin}] .pyc recovered by {source_kind}"
                + (f" (Python {pyver})" if pyver and pyver != "unknown" else ""), loc))

    # collapse duplicate findings (same rule+location) kept once
    res["counts"] = {"findings": len(res["findings"]), "scripts": len(res["scripts"])}
    if any(f["severity"] in ("high", "medium") for f in res["findings"]):
        res["status"] = "ok_with_findings"
    return res
