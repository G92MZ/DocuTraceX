"""Dependency self-check.

Declares the Python packages (and, later, native libraries and bundled tools)
the application relies on, and checks at startup whether each is importable and
what version is present. Optional dependencies (e.g. the libmagic binding) are
reported but do not stop the app — identification simply degrades.

As new tools are added to the project, register them here so the startup check
and the ``/api/diagnostics`` endpoint report their status in one place.
"""

from __future__ import annotations

import importlib
import importlib.metadata as md
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import settings, tmo
from .logging_config import get_logger

log = get_logger(__name__)

# Probe executed INSIDE a target interpreter (e.g. the portable Python in
# tools/) so the check reflects that environment, not the app's launcher.
# Run isolated (-I); takes a JSON list of [import_name, pip_name] as argv[1].
_PROBE = r"""
import importlib, json, sys
try:
    import importlib.metadata as md
except Exception:
    md = None
deps = json.loads(sys.argv[1])
out = {"python_version": sys.version.split()[0], "executable": sys.executable, "deps": {}}
for imp, pip in deps:
    rec = {"installed": True, "version": None, "error": None}
    try:
        if getattr(importlib.import_module(imp), "__file__", None) is None:
            raise ImportError(imp + " resolved to a folder, not the package")
    except Exception as e:
        rec["installed"] = False
        rec["error"] = str(e)
    if rec["installed"] and md is not None:
        try:
            rec["version"] = md.version(pip)
        except Exception:
            rec["version"] = None
    out["deps"][imp] = rec
print(json.dumps(out))
"""


@dataclass(frozen=True)
class Dependency:
    import_name: str          # module name used in `import ...`
    pip_name: str             # name on PyPI (for the install hint)
    purpose: str
    required: bool = True
    install_hint: str = ""    # extra guidance (e.g. native library on Windows)


# App dependencies: the web app runs on the launching interpreter (your Python).
APP_DEPS: list[Dependency] = [
    Dependency("fastapi", "fastapi", "Web framework"),
    Dependency("uvicorn", "uvicorn", "ASGI server"),
    Dependency("jinja2", "jinja2", "HTML templates"),
    Dependency("multipart", "python-multipart", "File uploads"),
]

# Tool dependencies: the analysis tools run on the portable Python under tools/.
# Extend this list as parsers/identifiers are integrated.
TOOL_DEPS: list[Dependency] = [
    Dependency(
        "magic", "python-magic", "Type identification (libmagic)",
        required=False,
        install_hint=(
            "run scripts/setup_portable_python.py to provision the portable "
            "Python and the native libmagic under tools/"
        ),
    ),
    Dependency(
        "defusedxml", "defusedxml", "Safe XML parsing (OOXML)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "oletools", "oletools", "Office analysis suite (olevba, oleid, mraptor, msodde, oleobj)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "pycdlib", "pycdlib", "Optical/disk image (ISO/UDF) extraction",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "pefile", "pefile", "PE (.exe/.dll) static triage",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "lightgbm", "lightgbm", "Machine Learning tab: EMBER2024 LightGBM models",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "dnfile", "dnfile", ".NET analysis: CLR metadata (types, P/Invoke, resources, strings)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "esprima", "esprima", "JavaScript / JScript evaluated statically (Resolution: stages, downloads)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "duckdb", "duckdb", "Registry tab: the case's registry database (hives / .reg)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "regipy", "regipy", "Registry tab: hive (regf) parsing and transaction logs",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "dncil", "dncil", ".NET analysis: CIL disassembly",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "capstone", "capstone", "C2: strings built in the code of macOS stealers (disassembly)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "unicorn", "unicorn", "Go: Garble string recovery (emulates only the decoding routines, in a separate process)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "mmh3", "mmh3", "Machine Learning tab: EMBER feature hashing (MurmurHash3)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "signify", "signify", "Machine Learning tab: EMBER Authenticode features (pinned 0.7.1)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "debloat", "debloat", "Binary padding removal (T1027.001) before PE analysis",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "lief", "lief", "Deep binary parsing (PE/ELF/Mach-O): imphash, Rich header, PDB, signatures",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "msoffcrypto", "msoffcrypto-tool", "Encrypted Office detection/decryption",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "XLMMacroDeobfuscator", "XLMMacroDeobfuscator",
        "Excel 4.0 (XLM) macro deobfuscation",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "pypdf", "pypdf", "PDF structure / embedded-file extraction",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "pdfminer", "pdfminer.six", "PDF text extraction (IOC phase)",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    Dependency(
        "yara", "yara-python", "YARA rule matching engine",
        required=False,
        install_hint="run scripts/setup_portable_python.py (installed into the portable)",
    ),
    *[Dependency(imp, pip, purpose, required=False,
                 install_hint="restart the app (missing tool dependencies are installed "
                              "into the portable on start) or run scripts/setup_portable_python.py")
      for imp, pip, purpose in (
          ("pcodedmp", "pcodedmp", "VBA p-code disassembly (VBA stomping)"),
          ("pcode2code", "pcode2code", "VBA decompiled from p-code"),
          ("pyxlsb2", "pyxlsb2", "Excel binary workbooks (.xlsb)"),
          ("peepdf", "peepdf-3", "PDF analysis (objects, JS, versions, CVEs)"),
          ("pyhanko.pdf_utils.reader", "pyhanko", "PDF digital signatures"),
          ("pypdfium2", "pypdfium2", "PDF page rendering (QR codes)"),
          ("zxingcpp", "zxing-cpp", "QR / barcode reading"),
          ("PIL", "Pillow", "Image handling (QR codes)"),
          ("dkim", "dkimpy", "Offline DKIM checks"),
          ("confusable_homoglyphs", "confusable_homoglyphs", "Look-alike characters"),
          ("STPyV8", "stpyv8", "V8 sandbox for JavaScript deobfuscation"),
          ("jsbeautifier", "jsbeautifier", "JavaScript pretty-printing"),
          ("requests", "requests", "Network checks: HTTP"),
          ("socks", "PySocks", "Network checks: SOCKS5 proxy"),
          ("brotli", "brotli", "Network checks: brotli-compressed pages"),
          ("dns.resolver", "dnspython", "Network checks: DNS"),
          ("maxminddb", "maxminddb", "Network checks: offline IP database (DB-IP Lite)"),
          ("tldextract", "tldextract", "Network checks: registrable domain"),
          ("playwright", "playwright", "Network checks: page screenshots (Chromium, no JavaScript)"),
          ("pikepdf", "pikepdf", "Encrypted PDFs: decrypted copy (qpdf)"),
          ("pyzipper", "pyzipper", "Password-protected ZIP (ZipCrypto / WinZip AES)"),
          ("py7zr", "py7zr", "7z archives (incl. password-protected)"),
          ("mcp", "mcp", "MCP server (AI tab): cases as read-only tools for Claude Desktop/Code"),
      )],
]

# Combined (kept for backward compatibility / generic checks).
PYTHON_DEPS: list[Dependency] = APP_DEPS + TOOL_DEPS


@dataclass
class DepStatus:
    import_name: str
    pip_name: str
    purpose: str
    required: bool
    installed: bool
    version: str | None = None
    error: str | None = None
    install_hint: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.pip_name,
            "import_name": self.import_name,
            "purpose": self.purpose,
            "required": self.required,
            "installed": self.installed,
            "version": self.version,
            "error": self.error,
            "install_hint": self.install_hint,
        }


def _version(pip_name: str) -> str | None:
    try:
        return md.version(pip_name)
    except Exception:  # noqa: BLE001
        return None


def check_dependencies(deps: list[Dependency] | None = None) -> list[DepStatus]:
    """Check each dependency: importable? which version?"""
    results: list[DepStatus] = []
    for dep in deps or PYTHON_DEPS:
        installed = True
        error = None
        try:
            mod = importlib.import_module(dep.import_name)
            if getattr(mod, "__file__", None) is None:
                # A bare folder with the same name (e.g. the yara/ rules store)
                # imports as a namespace package: that is not the dependency.
                raise ImportError(f"'{dep.import_name}' resolved to a folder, not the package")
        except Exception as exc:  # noqa: BLE001  (ImportError and native-load errors)
            installed = False
            # MH22fELbKP
            error = str(exc)
        results.append(
            DepStatus(
                import_name=dep.import_name,
                pip_name=dep.pip_name,
                purpose=dep.purpose,
                required=dep.required,
                installed=installed,
                version=_version(dep.pip_name) if installed else None,
                error=error,
                install_hint=dep.install_hint,
            )
        )
    return results


def _under_tools(executable: str | Path) -> bool:
    # Use the path as given (do NOT resolve symlinks): a venv/portable launcher
    # under tools/ may symlink to a system binary, but it is still "the tools/
    # interpreter" for our purposes.
    try:
        exe = Path(executable).absolute()
        tools = settings.tools_dir.resolve()
        return tools == exe or tools in exe.parents
    except OSError:
        return False


def check_in_interpreter(
    executable: str | Path, deps: list[Dependency] | None = None
) -> tuple[dict[str, Any], list[DepStatus]] | None:
    """Run the dependency check INSIDE ``executable`` via a subprocess probe.

    Returns (interpreter_info, results), or None if the interpreter could not
    be probed (so the caller can fall back to the current one).
    """
    from . import native

    deps = deps or PYTHON_DEPS
    payload = json.dumps([[d.import_name, d.pip_name] for d in deps])
    try:
        proc = subprocess.run(
            [str(executable), "-I", "-c", _PROBE, payload],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",  # child output may not be valid UTF-8 (e.g. cp1252)
            # importing ~45 packages (lief, lightgbm, playwright, STPyV8…) cold, with the antivirus scanning
            # each one, takes over 30 s on the first start after an update
            timeout=tmo(120),
            env=native.subprocess_env(),
        )
    except Exception as exc:  # noqa: BLE001  (never let a probe failure break startup)
        log.warning("Could not run probe in %s: %s", executable, exc)
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        log.warning("Probe failed in %s: %s", executable, proc.stderr.strip()[:200])
        return None
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        log.warning("Probe returned invalid output from %s", executable)
        return None

    by_name = {d.import_name: d for d in deps}
    results: list[DepStatus] = []
    for imp, rec in data.get("deps", {}).items():
        dep = by_name.get(imp)
        if dep is None:
            continue
        results.append(
            DepStatus(
                import_name=imp,
                pip_name=dep.pip_name,
                purpose=dep.purpose,
                required=dep.required,
                installed=bool(rec.get("installed")),
                version=rec.get("version"),
                error=rec.get("error"),
                install_hint=dep.install_hint,
            )
        )
    info = {
        "executable": data.get("executable", str(executable)),
        "python_version": data.get("python_version"),
        "is_portable": _under_tools(executable),
        "source": "portable" if _under_tools(executable) else "configured",
    }
    return info, results


def current_interpreter_info() -> dict[str, Any]:
    return {
        "executable": sys.executable,
        "python_version": sys.version.split()[0],
        "is_portable": _under_tools(sys.executable),
        "source": "current",
    }


def check_runtime(deps: list[Dependency] | None = None) -> tuple[dict[str, Any], list[DepStatus]]:
    """Check dependencies in the interpreter that will actually run the tools.

    Prefers the portable Python under ``tools/`` (checked via subprocess); falls
    back to the current interpreter when none is bundled or the probe fails.
    """
    portable = settings.portable_python()
    if portable:
        try:
            on_portable = portable.resolve() == Path(sys.executable).resolve()
        except OSError:
            on_portable = False
        if not on_portable:
            # Probe the bundled interpreter in its own environment: even a venv
            # that shares the base binary has its own site-packages.
            probed = check_in_interpreter(portable, deps)
            if probed is not None:
                return probed
            log.warning("Falling back to the current interpreter for the dependency check")
    # We are already running on the portable (or none is bundled): check in-process.
    return current_interpreter_info(), check_dependencies(deps)


def summarize(results: list[DepStatus]) -> dict[str, Any]:
    present = sum(1 for r in results if r.installed)
    missing_required = [r for r in results if r.required and not r.installed]
    missing_optional = [r for r in results if not r.required and not r.installed]
    return {
        "total": len(results),
        "present": present,
        "ok": not missing_required,
        "missing_required": [r.pip_name for r in missing_required],
        "missing_optional": [r.pip_name for r in missing_optional],
        "dependencies": [r.as_dict() for r in results],
    }


@dataclass
class Check:
    """A single diagnostic check for the Diagnostics tab."""

    category: str
    name: str
    status: str          # "ok" | "warn" | "fail"
    detail: str = ""     # what was found / why it failed
    remedy: str = ""     # how to fix it
    purpose: str = ""
    retry: str = ""      # component the Diagnostics "Retry" button reinstalls

    def as_dict(self) -> dict[str, Any]:
        return {
            "retry": self.retry if self.status != "ok" else "",
            "category": self.category,
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "remedy": self.remedy,
            "purpose": self.purpose,
        }


def _dep_checks(results: list[DepStatus], category: str, retry: str = "") -> list[Check]:
    checks: list[Check] = []
    for r in results:
        if r.installed:
            status, detail, remedy = "ok", f"version {r.version or '?'}", ""
        else:
            status = "fail" if r.required else "warn"
            detail = r.error or "not importable"
            remedy = r.install_hint or "pip install -e ."
        checks.append(
            Check(category=category, name=r.pip_name, status=status,
                  detail=detail, remedy=remedy, purpose=r.purpose,
                  retry=retry or f"app-dep:{r.pip_name}")
        )
    return checks


# (key in unpack.tool_status(), name, what it does, what is lost without it, how to get it)
_UNPACKERS = (
    ("upx", "UPX", "Unpacks UPX-packed PEs (upx -d), also with renamed sections",
     "UPX-packed PEs are analysed as the stub: FLOSS, capa, YARA and C2 miss the real code",
     "put upx.exe in tools/upx/"),
    ("7zip", "7-Zip", "Extracts MSI payloads, RAR archives and 7-Zip / RAR / ZIP self-extracting PEs",
     "MSI payloads, RAR attachments and SFX archives are not extracted",
     "press Retry (downloads 7-Zip, pinned and SHA-256-verified, into tools/7zip/) or put 7z.exe + 7z.dll there"),
    ("die", "Detect It Easy", "Identifies packers, protectors and installers (diec)",
     "packers are detected only by section names and markers",
     "put diec.exe (with its db/ folder) in tools/die/"),
    ("innoextract", "innoextract", "Inno Setup installers DocuTraceX's own extractor cannot read (before 5.4.2, 2011)",
     "very old Inno Setup installers are not extracted",
     "put innoextract.exe in tools/innoextract/"),
    ("autoit-ripper", "AutoIt-Ripper", "Recovers the script of compiled AutoIt executables",
     "compiled AutoIt scripts are not recovered",
     "pip install autoit-ripper in the portable Python"),
    ("evbunpack", "evbunpack", "Unpacks Enigma Virtual Box executables",
     "Enigma Virtual Box payloads are not extracted",
     "Retry, or in the portable Python: pip install \"evbunpack @ https://github.com/mos9527/evbunpack/archive/"
     "ee7b647acf2a46617b0c448dfa83d63132ea917b.zip\" (no longer on PyPI)"),
)


def _importable_in_tools_python(names: list[str]) -> dict[str, bool]:
    """{module: importable} in the interpreter that runs the analyses (the portable
    Python under tools/, probed in its own process; the current one when there is none)."""
    import importlib.util
    import json as _json
    import subprocess

    def here() -> dict[str, bool]:
        out = {}
        for n in names:
            try:
                out[n] = importlib.util.find_spec(n) is not None
            except (ImportError, ValueError):
                out[n] = False
        return out

    portable = settings.portable_python()
    if not portable:
        return here()
    try:
        if portable.resolve() == Path(sys.executable).resolve():
            return here()
    except OSError:
        pass
    code = ("import importlib.util, json, sys\n"
            "def ok(n):\n"
            "    try:\n        return importlib.util.find_spec(n) is not None\n"
            "    except Exception:\n        return False\n"
            "print(json.dumps({n: ok(n) for n in sys.argv[1:]}))")
    try:
        r = subprocess.run([str(portable), "-I", "-c", code, *names], capture_output=True, text=True,
                           timeout=60, stdin=subprocess.DEVNULL)
        return {n: bool(v) for n, v in _json.loads(r.stdout.strip().splitlines()[-1]).items()}
    except Exception:  # noqa: BLE001
        log.warning("C2 dependency probe on the portable Python failed; checking the current one")
        return here()


def _unpacker_checks() -> list[Check]:
    """One check per PE unpacker (parsers/unpack.py), with where it was found."""
    try:
        from .parsers import unpack
        status = unpack.tool_status()
        tools_dir = settings.tools_dir.resolve()
    except Exception as exc:  # noqa: BLE001
        return [Check(category="Unpackers", name="PE unpackers", status="warn",
                      detail=f"could not check: {exc}")]
    checks: list[Check] = []
    for key, name, purpose, lost, remedy in _UNPACKERS:
        where = status.get(key, "")
        if where == "portable":
            detail = "installed in the portable Python"
        elif where:
            p = Path(where).resolve()
            origin = "tools/" if (tools_dir == p or tools_dir in p.parents) else "DOCUTRACEX_* variable"
            detail = f"{origin} · {where}"
        else:
            detail = f"not found — {lost}"
        checks.append(Check(category="Unpackers", name=name, status="ok" if where else "warn",
                            detail=detail, remedy="" if where else remedy, purpose=purpose, retry=key))
    return checks


def _tool_version_checks() -> list[Check]:
    """The tools under tools/ that are not DocuTraceX's own code: the version installed and the one in use now. The
    versions are chosen, and tested, with each version of DocuTraceX; a newer one arrives with an update of it."""
    import time
    scripts = str(settings.tools_dir.parent / "scripts")
    if scripts not in sys.path:
        sys.path.append(scripts)
    try:
        import setup_portable_python as sp
        checks = []
        for t in sp.pinned_tools():
            if not (t["ok"]() and t["dir"].is_dir()):
                continue                                     # missing: its own check says so
            have, want = (v.removeprefix("v").replace("_", "+") for v in (sp.installed_version(t), t["version"]))
            checks.append(Check(
                category="Tool versions", name=_TOOL_NAMES.get(t["name"], t["name"]), status="ok" if have == want else "warn",
                detail=f"installed {have} · in use now {want}",
                remedy="" if have == want else "restart DocuTraceX (it is replaced on start), or press Retry",
                purpose="Version of a downloaded tool", retry="tools-update"))
        for t in sp.unpinned_tools():
            if not (t["ok"]() and t["dir"].is_dir()):
                continue
            note = t["dir"] / sp.VERSION_NOTE
            days = int((time.time() - (note if note.is_file() else t["dir"]).stat().st_mtime) // 86400)
            old = days > sp.UNPINNED_DAYS
            checks.append(Check(
                category="Tool versions", name=_TOOL_NAMES.get(t["name"], t["name"]), status="warn" if old else "ok",
                detail=f"the newest release {days} day(s) ago" if days else "the newest release, installed today",
                remedy="press Retry: downloads the newest release" if old else "",
                purpose="Version of a downloaded tool", retry=f"{t['name']}-latest"))
        from . import capaapis
        c = capaapis.status()
        checks.append(Check(
            category="Tool versions", name="Windows API catalogue (capa's rules)", status="ok" if c["apis"] else "warn",
            detail=(f"{c['apis']} APIs, updated {c['updated']} (looked for every week)" if c["updated"] else
                    f"{c['apis']} APIs, of the rules installed with capa" if c["apis"] else
                    "not downloaded yet: the built-in list is used"),
            remedy="" if c["apis"] else "it is downloaded in the background on start, with Internet access",
            purpose="What each Windows API is used for, to score the functions of the Code tab"))
        return checks
    except Exception as exc:  # noqa: BLE001
        log.warning("tool versions: %s", exc)
        return []


_TOOL_NAMES = {"node": "Node.js", "pwsh": "PowerShell", "7zip": "7-Zip", "cfr": "CFR", "goresym": "GoReSym",
               "rizin": "Rizin + rz-ghidra (Cutter)", "ilspy": "ILSpy CLI", "jre": "Java runtime (Temurin 21)",
               "pypy": "PyPy 2.7 (ViperMonkey)", "boxjs": "box-js", "capa": "capa", "floss": "FLOSS", "upx": "UPX", "die": "Detect It Easy"}


# pzFQkCWMlr
def run_checks() -> dict[str, Any]:
    """Run all diagnostics for the UI/endpoint.

    The web app runs on the current interpreter; the analysis tools run on the
    portable Python under tools/. App dependencies are checked on the current
    interpreter, tool dependencies on the portable one.
    """
    checks: list[Check] = []

    # --- App interpreter (runs the web app) ---
    app_info = current_interpreter_info()
    app_results = check_dependencies(APP_DEPS)

    # --- Tool interpreter (runs the bundled tools) ---
    portable = settings.portable_python()
    if portable:
        probed = check_in_interpreter(portable, TOOL_DEPS)
        if probed is not None:
            tool_info, tool_results = probed
        else:
            tool_info, tool_results = current_interpreter_info(), check_dependencies(TOOL_DEPS)
    else:
        tool_info, tool_results = None, check_dependencies(TOOL_DEPS)

    # --- Runtime checks ---
    checks.append(
        Check(
            category="Runtime",
            name="Portable Python (tools/)",
            status="ok" if portable else "warn",
            detail=str(portable) if portable
            else "Not provisioned yet; tools will not run until it exists.",
            remedy="" if portable else "Run: python scripts/setup_portable_python.py",
            purpose="Interpreter that runs the bundled analysis tools",
            retry="portable",
        )
    )
    checks.append(
        Check(
            category="Runtime", name="App interpreter", status="ok",
            detail=f"Python {app_info.get('python_version') or '?'} · {app_info.get('executable')}",
            purpose="Runs the web app (your Python)",
        )
    )
    if tool_info:
        checks.append(
            Check(
                category="Runtime", name="Tools interpreter", status="ok",
                detail=f"portable · Python {tool_info.get('python_version') or '?'} · "
                       f"{tool_info.get('executable')}",
                purpose="Runs the bundled analysis tools",
            )
        )

    # rev: bhd1Sl5iFX
    checks.extend(_dep_checks(app_results, "App dependency"))
    checks.extend(_dep_checks(tool_results, "Tool dependency", retry="tool-deps"))

    # External scripts: Didier Stevens Suite (not importable; checked by presence).
    try:
        from .parsers.didier import SCRIPTS, didier_dir
        d = didier_dir()
        present = sum(1 for fn in SCRIPTS.values() if (d / fn).is_file())
        total = len(SCRIPTS)
        checks.append(Check(
            category="External scripts",
            name="Didier Stevens Suite",
            status="ok" if present == total else ("warn" if present else "warn"),
            detail=f"{present}/{total} scripts in tools/didier/"
                   + ("" if present == total else " (missing ones are skipped)"),
            remedy="" if present == total else "run scripts/setup_portable_python.py to download them",
            purpose="oledump/zipdump (Office/OLE), emldump (email), rtfdump, 1768.py (Cobalt Strike)",
            retry="didier",
        ))
    except Exception:  # noqa: BLE001
        pass

    # Network checks: offline IP database + Chromium for screenshots, and the proxy.
    try:
        from . import appsettings
        from .netcheck import ipinfo, shot
        st = ipinfo.db_status()
        ok_db = bool(st["dbip_asn"] and st["dbip_country"])
        checks.append(Check(
            category="Network checks",
            name="IP database (DB-IP Lite + iptoasn)",
            status="ok" if ok_db else "warn",
            detail=(f"DB-IP ASN {st['dbip_asn']}, country {st['dbip_country']}, iptoasn {st['ip2asn'] or 'missing'}"
                    if ok_db else "not downloaded yet (IP checks show online data only)"),
            remedy="" if ok_db else "run scripts/setup_portable_python.py (downloads tools/ipdb/)",
            purpose=f"ASN / AS organisation / country of IPs, offline. {ipinfo.ATTRIBUTION}",
            retry="ipdb",
        ))
        chromium = shot.browsers_path().is_dir()
        # id: gmzpt
        checks.append(Check(
            category="Network checks",
            name="Chromium (Playwright)",
            status="ok" if chromium else "warn",
            detail="tools/playwright/" if chromium else "not provisioned (screenshots use any Chromium Playwright finds)",
            remedy="" if chromium else "run scripts/setup_portable_python.py",
            purpose="Screenshots of checked URLs with JavaScript disabled",
            retry="chromium",
        ))
        net = appsettings.public_network()
        checks.append(Check(
            category="Network checks",
            name="Proxy",
            status="ok" if net["proxy_active"] else "warn",
            detail=(f"{net['proxy']['scheme']}://{net['proxy']['host']}:{net['proxy']['port']}"
                    + (" (free public proxy — strict TLS)" if net["proxy"].get("free") else "") if net["proxy_active"]
                    else "none — checks go out from this machine's IP"
                    + (" (risk accepted)" if net["risk_accepted"] else "")),
            remedy="" if net["proxy_active"] else "configure one in Settings → Network",
            purpose="Every network check (URLs, domains, IPs) goes through it",
        ))
    except Exception:  # noqa: BLE001
        pass

    # Second interpreter: PyPy 2.7 running ViperMonkey (VBA emulation).
    try:
        from .parsers.vipermonkey import vipermonkey_status
        vm = vipermonkey_status()
        checks.append(Check(
            category="External tools",
            name="ViperMonkey (PyPy 2.7)",
            status="ok" if vm["available"] else "warn",
            detail=vm["detail"],
            remedy="" if vm["available"] else
                   "restart the app (it is provisioned on start) or run scripts/setup_portable_python.py",
            purpose="VBA emulation: commands, downloads and files the macros would produce",
            retry="vipermonkey",
        ))
    except Exception:  # noqa: BLE001
        pass

    # box-js (JScript / WSH emulator) on the portable Node.
    try:
        from .parsers.boxjs import status as boxjs_status
        bj = boxjs_status()
        checks.append(Check(
            category="External tools",
            name="box-js (Node)",
            status="ok" if bj["available"] else "warn",
            detail=bj["detail"],
            remedy="" if bj["available"] else
                   "restart the app (it is provisioned on start) or Retry (npm on the portable Node)",
            purpose="WSH emulation: files written, commands, URLs and eval'd code of JScript droppers",
            retry="boxjs",
        ))
    except Exception:  # noqa: BLE001
        pass

    # box-ps (PowerShell sandbox) on portable PowerShell Core.
    try:
        from .parsers.boxps import boxps_status
        bp = boxps_status()
        checks.append(Check(
            category="External tools",
            name="box-ps (PowerShell sandbox)",
            status="ok" if bp["available"] else "warn",
            detail=bp["detail"],
            remedy="" if bp["available"] else
                   "run scripts/setup_portable_python.py (PowerShell Core + box-ps)",
            purpose="PowerShell emulation: commands, downloads and files the script would produce",
            retry="boxps",
        ))
    except Exception:  # noqa: BLE001
        pass

    # C2 extractors: their dependencies are optional with a warning (registry.REQUIRES).
    # They run in the analysis, i.e. on the portable Python: that is where the Python
    # packages are looked for (the web app's Python does not carry them on purpose).
    try:
        from .c2 import registry as _c2r
        off, less = [], []
        py_names = sorted({n for reqs in _c2r.REQUIRES.values() for kind, n, *_ in reqs if kind == "python"})
        on_portable = _importable_in_tools_python(py_names)
        for ex, desc in _c2r.EXTRACTORS.items():
            for kind, n, required, why in _c2r.REQUIRES.get(ex, []):
                ok = on_portable.get(n, False) if kind == "python" else _c2r._available(kind, n)
                if not ok:
                    (off if required else less).append(f"{desc['name']}: {n} ({why})")
        checks.append(Check(
            category="External tools",
            name="C2 extractors",
            status="ok" if not off and not less else "warn",
            detail=("all dependencies present (analysis Python)" if not off and not less else
                    "; ".join([f"switched off — {x}" for x in off] + [f"works with less — {x}" for x in less]))[:600],
            remedy="" if not off and not less else
                   "Retry tool-deps (installs them into the portable Python under tools/, never into yours); "
                   "1768.py comes with the toolchain (Retry didier)",
            purpose="Implant configurations (C2 tab); a missing dependency only switches off / limits that extractor",
            retry="" if not off and not less else ("didier" if all("1768.py" in x for x in off + less) else "tool-deps"),
        ))
    except Exception:  # noqa: BLE001
        pass

    # ILSpy CLI + portable .NET runtime (.NET decompilation on demand) and
    # de4dot (--strtyp none clean-up first, Windows / Mono) — both optional.
    try:
        from .dotnet import decompile as _dnd
        ok = _dnd.ilspy_available()
        checks.append(Check(
            category="External tools",
            name="ILSpy CLI (.NET decompiler)",
            status="ok" if ok else "warn",
            detail="ilspycmd + .NET runtime present" if ok else
                   ("ilspycmd missing" if _dnd.dotnet_executable() else "portable .NET runtime missing"),
            remedy="" if ok else
                   "press Retry (downloads the .NET 10 runtime into tools/dotnet/ and ilspycmd into tools/ilspy/); "
                   "without it the .NET view shows the IL listing only",
            purpose="Decompiles the prioritised .NET methods to C# when you press Decompile (separate process)",
            retry="ilspy",
        ))
        ok = _dnd.de4dot_available()
        checks.append(Check(
            category="External tools",
            name="de4dot (.NET clean-up, --strtyp none)",
            status="ok" if ok else "warn",
            detail="de4dot-cex present" if ok else "not provisioned (Windows, or Mono elsewhere)",
            remedy="" if ok else
                   "press Retry (downloads de4dot-cex, GPL-3, into tools/de4dot/); optional: ILSpy decompiles "
                   "without it, only obfuscated names / control flow stay as they are",
            purpose="Renames and un-flattens obfuscated .NET before ILSpy; never decrypts strings "
                    "(no delegate / emulate)",
            retry="de4dot",
        ))
    except Exception:  # noqa: BLE001
        pass

    # CFR (.class decompiler) — optional; the Java engine degrades to
    # constant-pool mining when it, or a JVM, is absent.
    try:
        from .config import settings as _sj
        cfr = _sj.cfr_jar()
        java = _sj.java_executable()
        ok = bool(cfr and java)
        detail = ("CFR + JVM present" if ok else
                  "CFR jar missing" if not cfr else "no Java runtime in tools/jre/ to run CFR")
        checks.append(Check(
            category="External tools",
            name="CFR (.class decompiler)",
            status="ok" if ok else "warn",
            detail=detail,
            remedy="" if ok else
                   "press Retry (downloads cfr.jar and the Java runtime that runs it into tools/); "
                   "without it .class is analysed from the constant pool, not decompiled",
            purpose="Decompiles .class back to Java source (jar/war and loose classes)",
            retry="cfr",
        ))
    except Exception:  # noqa: BLE001
        pass

    # Mandiant FLOSS / capa (Python libraries on the portable, vivtools.py) — optional; PE triage reports
    # them as not provisioned in the Binary tab when absent.
    for _name, _getter, _purpose, _retry in (
        ("FLOSS (PE obfuscated strings)", "floss_executable",
         "Decodes obfuscated / stack / tight strings of PE files (mined for IOCs)", "floss"),
        ("capa (PE capabilities)", "capa_executable",
         "Identifies PE capabilities with ATT&CK / MBC mapping (rules in tools/capa-rules)", "capa"),
    ):
        try:
            from .config import settings as _sm
            exe = getattr(_sm, _getter)()
            checks.append(Check(
                category="External tools",
                name=_name,
                status="ok" if exe else "warn",
                detail=(("Python library on the portable (one analysis per binary, shared)"
                         if exe.suffix == ".py" else f"at {exe}") if exe else "not provisioned (optional)"),
                remedy="" if exe else
                       "press Retry (installs flare-floss / flare-capa into the portable Python and "
                       "downloads capa's rules), or point DOCUTRACEX_FLOSS / DOCUTRACEX_CAPA at an "
                       "existing floss.exe / capa.exe (e.g. FLARE-VM's)",
                purpose=_purpose,
                retry=_retry,
            ))
        except Exception:  # noqa: BLE001
            pass

    # GoReSym (Go Malware Intelligence) — optional contrast for the own Go parser.
    try:
        from .config import settings as _sg
        gexe = _sg.goresym_executable()
        checks.append(Check(
            category="External tools",
            name="GoReSym (Go metadata)",
            status="ok" if gexe else "warn",
            detail=f"at {gexe}" if gexe else "not provisioned (optional; the own Go parser still runs)",
            remedy="" if gexe else "press Retry (downloads the pinned, SHA-256-verified release), "
                                   "or point DOCUTRACEX_GORESYM at an existing GoReSym",
            purpose="Recovers Go metadata (version, build ID, pclntab, moduledata, functions) to contrast "
                    "the Go identification",
            retry="goresym",
        ))
    except Exception:  # noqa: BLE001
        pass

    # Rizin + rz-ghidra (code analysis: functions, priority, decompilation of Go and native binaries).
    try:
        from .codeanalysis import available as _rz_ok
        from .codeanalysis import rz as _rz
        rexe = _rz.executable()
        present = bool(rexe) and _rz_ok()
        ver = _rz.version(rexe) if present else ""
        ok = present and bool(ver)                     # it must also start (Windows: VC++ runtime)
        checks.append(Check(
            category="External tools",
            name="Rizin + rz-ghidra (code analysis)",
            status="ok" if ok else "warn",
            detail=(f"{ver or 'rizin'} at {rexe}" if ok else
                    (f"rizin at {rexe} does not start (on Windows: Visual C++ runtime missing)" if present else
                     f"rizin at {rexe} but the rz-ghidra decompiler plugin is missing" if rexe else
                     "not provisioned (optional; no functions / decompilation tab)")),
            remedy="" if ok else ("press Retry (downloads the pinned, SHA-256-verified Cutter bundle that ships "
                                  "Rizin + rz-ghidra; on Windows it also places the Visual C++ runtime next to "
                                  "rizin.exe, nothing installed system-wide), or point DOCUTRACEX_RIZIN at an existing "
                                  "rizin; if it still does not start, install the Microsoft Visual C++ 2015-2022 x64 "
                                  "redistributable"),
            purpose="Functions, call graph, strings, priority and pseudocode of Go and native PE / ELF / Mach-O "
                    "binaries (static: nothing is executed)",
            retry="rizin",
        ))
    except Exception:  # noqa: BLE001
        pass

    # Kuna (decompiler preferred by the code analysis; rz-ghidra stays the fallback) and a newer release of it.
    try:
        from .codeanalysis import kuna as _kuna
        kexe = _kuna.executable()
        kver = _kuna.version() if kexe else ""
        latest = _kuna.latest_release() if kver else ""
        newer = _kuna.newer(kver, latest)
        checks.append(Check(
            category="External tools",
            name="Kuna (decompiler)",
            status="ok" if kver and not newer else "warn",
            detail=(f"Kuna {kver} at {kexe}" + (f" — Kuna {latest} is out: press Retry to update" if newer else "")
                    if kver else (f"kuna at {kexe} does not start" if kexe else
                                  "not provisioned (optional; the code analysis decompiles with rz-ghidra)")),
            remedy=("press Retry: downloads Kuna " + latest + ", checked against the SHA-256 GitHub publishes "
                    "for it (newer releases bring VMProtect / Themida devirtualisation)") if newer else
                   "" if kver else "press Retry (downloads the pinned, SHA-256-verified Kuna release into tools/kuna/)",
            purpose="Pseudocode of native PE / ELF functions, cleaner than rz-ghidra's (fewer gotos, more strings); "
                    "rz-ghidra writes the ones it cannot",
            retry="kuna-latest" if newer else "kuna",
        ))
    except Exception:  # noqa: BLE001
        pass

    # PE unpackers (parsers/unpack.py) — optional; a packed PE is otherwise analysed as its stub.
    checks.extend(_unpacker_checks())
    checks.extend(_tool_version_checks())

    # Didier Stevens oledump plugins (presence).
    try:
        from .parsers.didier import PLUGINS, didier_dir
        d = didier_dir()
        present = sum(1 for fn in PLUGINS if (d / fn).is_file())
        checks.append(Check(
            category="External scripts", name="oledump plugins",
            status="ok" if present == len(PLUGINS) else "warn",
            detail=f"{present}/{len(PLUGINS)} plugins in tools/didier/",
            remedy="" if present == len(PLUGINS) else "press Retry, or restart the app to download them",
            purpose="BIFF/XLM records, VBA summary/DCO/routines, HTTP heuristics",
            retry="didier",
        ))
    except Exception:  # noqa: BLE001
        pass

    # EMBER2024 models (Machine Learning tab) — optional.
    try:
        from .ml.ember_ml import MODEL_TYPES, models_dir
        md = models_dir()
        have = [t for t in MODEL_TYPES if (md / f"EMBER2024_{t}.model").is_file()]
        fam = (md / "EMBER2024_family.model").is_file()
        full = len(have) == len(MODEL_TYPES)
        checks.append(Check(
            category="Machine learning",
            name="EMBER2024 models",
            status="ok" if full else "warn",
            detail=f"{len(have)}/{len(MODEL_TYPES)} detection models in tools/ember/"
                   + (" · family model present" if fam else
                      " · optional family model (459 MB) not downloaded — use the button in the "
                      "Machine Learning tab to get it"),
            remedy="" if full else "run scripts/setup_portable_python.py",
            purpose="Malware score of PE / .NET / PDF / ELF / APK objects (Machine Learning tab)",
            retry="ember",
        ))
    except Exception:  # noqa: BLE001
        pass

    counts = {"ok": 0, "warn": 0, "fail": 0}
    for c in checks:
        counts[c.status] = counts.get(c.status, 0) + 1
    return {
        "app_interpreter": app_info,
        "tools_interpreter": tool_info,
        "ok": counts["fail"] == 0,
        "counts": counts,
        "checks": [c.as_dict() for c in checks],
    }


def log_startup_report() -> dict[str, Any]:
    """Run all checks and log a concise report. Returns the structured report."""
    report = run_checks()
    c = report["counts"]
    log.info("Checks: %d ok · %d warning · %d failed", c["ok"], c["warn"], c["fail"])
    for ch in report["checks"]:
        if ch["status"] == "ok":
            continue
        level = log.error if ch["status"] == "fail" else log.warning
        remedy = f" — {ch['remedy']}" if ch["remedy"] else ""
        level("[%s] %s: %s%s", ch["category"], ch["name"], ch["detail"], remedy)
    return report
