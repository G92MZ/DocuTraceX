"""Case analysis runner.

Dispatches a case to the applicable parser(s) and writes their sub-results.
Runs on the portable Python (the tool runtime) when available — invoked as
``python -m docutracex.analyze <case_root>`` — with an in-process fallback for
development.

For now it dispatches the OOXML family to the common OOXML engine; other
families are added in later phases. The IOC extractor runs as a separate phase
after all parsers (not here yet).
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .logging_config import get_logger
from .storage import CasePaths, read_json, write_json, write_subresult
from .config import tmo

log = get_logger(__name__)

# Scripting-file extensions: a standalone one of these gets the scripting engine
# (deobfuscation + behaviour rules) even though it has no family parser.
_SCRIPTING_EXT = {
    ".js", ".mjs", ".cjs", ".jse", ".vbs", ".vbe", ".wsf", ".wsc", ".sct", ".hta",
    ".html", ".htm", ".svg", ".mht", ".mhtml", ".ps1", ".psm1", ".psd1",
    ".bat", ".cmd", ".py", ".pyw", ".pyc", ".pyo",
    # generic engine (parsers/genscript.py)
    ".au3", ".ahk", ".lua", ".rb", ".rbw", ".pl", ".pm", ".tcl", ".tk", ".sh", ".bash", ".php", ".cjs", ".r", ".jl",
}


_SCRIPT_FALLBACK_MAX_BYTES = 64 * 1024 * 1024   # a .txt loader carrying a whole PE


def _read_reasonable_text(path: Path) -> str | None:
    """Read a bounded text original for the unknown-format scripting fallback.

    Reject binary-looking data (including most bytecode) before dispatching it
    to all scripting engines. UTF-8 and BOM-marked / recognisable UTF-16 are
    accepted; no extension or language is inferred.
    """
    try:
        raw = path.read_bytes()[:_SCRIPT_FALLBACK_MAX_BYTES]
    except OSError:
        return None
    if not raw:
        return None

    try:
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = raw.decode("utf-16", "replace")
        elif raw.startswith(b"\xef\xbb\xbf"):
            text = raw.decode("utf-8-sig", "replace")
        elif b"\x00" in raw:
            even_nuls = raw[0::2].count(0) / max(1, len(raw[0::2]))
            odd_nuls = raw[1::2].count(0) / max(1, len(raw[1::2]))
            if max(even_nuls, odd_nuls) >= 0.25 and min(even_nuls, odd_nuls) <= 0.05:
                text = raw.decode("utf-16-le" if odd_nuls > even_nuls else "utf-16-be", "replace")
            else:
                return None
        else:
            text = raw.decode("utf-8", "replace")
    except (UnicodeError, LookupError):
        return None

    if not text.strip() or "\x00" in text:
        return None
    useful = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    if useful / max(1, len(text)) < 0.85:
        return None
    return text


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _family(manifest: dict[str, Any], original: Path | None = None) -> str | None:
    """Family to analyse as: the declared one, except RTF, recognised by content
    (Word opens RTF whatever the extension, e.g. a ``.doc`` that is really RTF)."""
    if original is not None:
        from .parsers import rtf
        try:
            with original.open("rb") as fh:
                if rtf.is_rtf(fh.read(8)):
                    return "rtf"
        except OSError:
            pass
    disc = manifest.get("format", {}).get("discrepancy") or {}
    fam = disc.get("declared_family")
    if fam is None and original is not None:
        # no extension we know (an ELF "update", a Mach-O, a PE named .bin, an
        # MSI saved without its extension): native executables and Windows
        # Installers are still analysed as binaries. The MSI check validates the
        # MSI string pool / table streams, so a generic OLE (.doc, .msg) does not match.
        from .parsers import msi
        if msi.native_kind(original) or msi.is_msi_file(original):
            return "binary"
    return fam




def case_password(paths: CasePaths) -> str | None:
    """Password the analyst gave for this case (upload form / Unlock button)."""
    try:
        data = read_json(paths.password) or {}
    except Exception:  # noqa: BLE001
        return None
    pw = data.get("password")
    return pw if isinstance(pw, str) and pw != "" else None


def case_wordlist(paths: CasePaths) -> bool:
    """True when the analyst asked to try every word of the email as a password
    (the "Try every word of the email" button)."""
    try:
        return bool((read_json(paths.password) or {}).get("wordlist"))
    except Exception:  # noqa: BLE001
        return False


def _unlock_original(original: Path, paths: CasePaths, user_pw: str | None) -> dict[str, Any]:
    """Decrypt an encrypted Office/PDF original into extracted/decrypted/."""
    from . import unlock

    rec = unlock.unlock_file(original, paths.extracted_dir / "decrypted", unlock.candidates(user_pw))
    out = unlock.public(rec, paths.root)
    out.update(module="unlock", password_set=bool(user_pw),
               original_sha256=(read_json(paths.manifest) or {}).get("original", {}).get("hashes", {}).get("sha256"),
               counts={"findings": len(rec["findings"])},
               status="ok_with_findings" if rec["findings"] else "ok")
    return out


def _harvest_mail_passwords(mail_res: dict[str, Any], paths: CasePaths) -> list[dict[str, Any]]:
    """Password candidates in the email's subject/body; recorded in the email
    result (``password_candidates``) with a finding when it has attachments."""
    from . import passwords

    subject = (mail_res.get("addresses") or {}).get("subject", "")
    found = passwords.harvest(subject, mail_res.get("body_sample", ""), mail_res.get("html_text_sample", ""))
    if not found:
        return []
    mail_res["password_candidates"] = found
    if mail_res.get("attachment_count"):
        shown = ", ".join(f"'{c['password']}'" for c in found[:5])
        mail_res.setdefault("findings", []).append({
            "rule": "password_in_body", "severity": "low", "location": "body",
            "detail": f"The email gives a password ({shown}) — typical of encrypted attachments "
                      "sent to get past mail gateways; it is tried on them automatically."})
        mail_res.setdefault("counts", {})["findings"] = len(mail_res["findings"])
    write_subresult(paths, "email", mail_res)
    return found


def _subject(paths: CasePaths, original: Path) -> Path:
    """What the parsers analyse: the decrypted copy when the original was
    encrypted and could be unlocked, else the original itself."""
    u = read_json(paths.subresult("unlock")) or {}
    if u.get("decrypted") and u.get("decrypted_path"):
        p = paths.root / u["decrypted_path"]
        if p.is_file():
            return p
    return original


def _effective_family(manifest: dict[str, Any], subject: Path, unlock_rec: dict[str, Any]) -> str | None:
    from . import registry
    if registry.is_registry_file(subject):
        return "registry"            # a hive (regf) or a .reg export, whatever its extension
    family = _family(manifest, subject)
    # An encrypted .docx/.xlsx that couldn't be unlocked is an OLE container
    # (EncryptionInfo + EncryptedPackage), not a ZIP package.
    if (unlock_rec.get("encrypted") and not unlock_rec.get("decrypted")
            and unlock_rec.get("kind") == "office" and family == "ooxml"):
        return "ole"
    if family is None:
        from . import invite
        try:
            with subject.open("rb") as fh:
                head = fh.read(65536)
                if head[:4] == b"MDMP":
                    return "memdump"         # Windows process dump (procdump, Task Manager, comsvcs)
                if invite.is_calendar(head):
                    return "shortcut"        # a calendar invitation without its extension, or broken on purpose
        except OSError:
            pass
        from . import unlock
        kind = unlock.detect(subject).get("kind")
        if kind in ("zip", "7z", "rar"):
            return kind
        # Cabinet, tar / gzip / bzip2 / xz and ISO images are recognised by their
        # signature too (extract_archive has their extractors): same archive path.
        if kind in ("cab", "tar", "iso", "rpa"):
            return "container"
    return family


def _file_record(manifest: dict[str, Any], original: Path) -> dict[str, Any]:
    """What we know of a file no parser covers: name, detected type, size, hashes."""
    orig = manifest.get("original") or {}
    fmt = manifest.get("format") or {}
    det = fmt.get("detected") or {}
    return {
        "module": "file", "status": "ok", "findings": [], "counts": {"findings": 0},
        "filename": orig.get("filename"), "declared_extension": orig.get("declared_extension"),
        "size_bytes": orig.get("size_bytes"), "hashes": orig.get("hashes") or {},
        "detected_mime": det.get("mime"), "detected_name": det.get("name"),
        "discrepancy": (fmt.get("discrepancy") or {}).get("status"),
        "stored_path": orig.get("stored_path"),
        "note": "No specific parser for this type: run YARA rules on it (YARA tab), add marks and "
                "notes, and build the report.",
    }


def _try_7z_archive(run, original: Path, paths: CasePaths, user_pw: str | None,  # noqa: ANN001
                    ran: list[str]) -> bool:
    """Last resort for a file no family recognised: if 7-Zip lists it as an archive
    format (``unlock.probe_7z``), extract it with the usual bounds and passwords and
    scan its entries as nested children — the ``archive`` + ``nested`` results of
    any uploaded archive. Returns True when at least one entry was extracted;
    False (nothing written) when 7-Zip is missing, says it is not an archive, or
    extraction fails — the caller then keeps the generic record and the scripting
    fallback. The ``7zip probe`` step (with 7-Zip's verdict as its note) is recorded,
    so the Tasks tab shows why a file was or wasn't unpacked."""
    from . import nested
    from . import unlock as unlock_mod

    if unlock_mod.detect(original).get("detail") == "OOXML package":
        # an extensionless .docx/.xlsx is a ZIP 7-Zip would happily dump as raw
        # XML parts: not an archive to unpack (left as an unknown file, as before)
        return False
    probe = run("7zip probe: unrecognised file → is it an archive 7-Zip opens?",
                lambda: _probe_record(unlock_mod.probe_7z(original))) or {}
    if not probe.get("archive"):
        return False

    def _archive() -> dict[str, Any]:
        rec = unlock_mod.extract_with_7z(original, paths.extracted_dir / "archive",
                                         unlock_mod.candidates(user_pw, kind="archive"), probe)
        out = unlock_mod.public(rec, paths.root)
        out.update(module="archive", password_set=bool(user_pw), via="7zip-probe",
                   counts={"findings": len(rec["findings"]),
                           "entries": len([e for e in rec["entries"] if e.get("file")])},
                   status="ok_with_findings" if rec["findings"] else "ok")
        out["_files"] = [(e["file"], e["name"]) for e in rec["entries"] if e.get("file")]
        return out

    arc = run(f"archive: {probe.get('type') or 'unknown'} via 7-Zip · extract (bounded) · password (analyst / defaults)",
              _archive) or {}
    files = arc.pop("_files", [])
    if not arc:
        return False
    _interpreter_findings(arc, files, original.name)
    if not files and not arc.get("encrypted"):
        # 7-Zip listed it but nothing usable came out (corrupt, bomb guard...): the
        # failed attempt is in the Tasks tab; analyse it as an unknown file.
        return False
    write_subresult(paths, "archive", arc)
    ran.append("archive")
    light = _package(paths, original, files, ran, run)
    items = [{"path": f, "filename": Path(n).name, "member": n, "light": f in light} for f, n in files]
    if items:
        nested_res = run("nested: recursive scan of archive entries",
                         lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
        if nested_res.get("tree"):
            write_subresult(paths, "nested", nested_res)
            ran.append("nested")
    return True


def _package(paths: CasePaths, original: Path, files: list[tuple[str, str]], ran: list[str], run: Any) -> set[str]:
    """An extension (VS Code, browser) or a package (npm, PyPI): what its manifest says, in ``devpkg.json``. Returns the library
    files that only need a quick look."""
    from . import devpkg
    try:
        with original.open("rb") as fh:
            head = fh.read(1 << 20)
        res = devpkg.read([(n, f) for f, n in files], original.name, head)
        if not res:
            return set()
        res = run(f"package: {res['label']}: manifest, permissions and what runs by itself", lambda: res) or res
        light = {f for f, n in files if devpkg.light(n, f)}
        files += [(f, n) for f, n, _origin in devpkg.carry(res, paths.extracted_dir / "package")]
    except Exception as exc:  # noqa: BLE001  (its files are analysed all the same)
        log.warning("package manifest skipped: %s", exc)
        return set()
    res["light"] = len(light)
    write_subresult(paths, "devpkg", res)
    ran.append("devpkg")
    return light


def _interpreter_findings(arc: dict[str, Any], files: list[tuple[str, str]], where: str) -> None:
    """A portable interpreter among the archive's entries (pythonw.exe + python3XX._pth,
    node.exe, javaw.exe + jvm.dll, AutoIt3.exe…) or DLL side-loading (a signed EXE next
    to a DLL with a system library's name): findings on the archive's result."""
    if not arc or not files:
        return
    got: list[dict[str, Any]] = []
    try:
        from . import interpreters
        got += interpreters.findings([(n, f) for f, n in files], where)
    except Exception as exc:  # noqa: BLE001
        log.warning("interpreter check skipped: %s", exc)
    try:
        from . import sideload            # signed EXE + system-named DLL next to it
        got += sideload.findings([(n, f) for f, n in files], where)
    except Exception as exc:  # noqa: BLE001
        log.warning("side-loading check skipped: %s", exc)
    try:  # a macOS .pkg: its install-time scripts and Distribution JavaScript
        from . import macpkg
        got += macpkg.findings([(n, f) for f, n in files], where)
    except Exception as exc:  # noqa: BLE001
        log.warning("package check skipped: %s", exc)
    try:  # macOS plists: launchd persistence, hidden apps, an app whose executable is a script
        from . import macplist
        got += macplist.findings([(n, f) for f, n in files], where)
    except Exception as exc:  # noqa: BLE001
        log.warning("plist check skipped: %s", exc)
    if got:
        arc.setdefault("findings", []).extend(got)
        counts = arc.setdefault("counts", {})
        counts["findings"] = counts.get("findings", 0) + len(got)
        if arc.get("status") == "ok":
            arc["status"] = "ok_with_findings"


def _probe_record(p: dict[str, Any]) -> dict[str, Any]:
    """The probe as a Tasks-tab step: 'ok' with 7-Zip's verdict as the step note;
    'unavailable' when 7-Zip is not installed (greyed out, like other unprovisioned
    tools)."""
    rec = dict(p)
    if p.get("detail") == "7-Zip not found":
        rec["available"] = False
    rec["status"] = "ok"
    rec["step_note"] = p.get("detail") or ""
    return rec


def _office_extras(run, original: Path, paths: CasePaths, family: str, declared_ext: str,
                   ole_res: dict[str, Any]) -> list[dict[str, Any]]:
    """Own Office rules, VBA/OLE structure tools and ViperMonkey emulation."""
    from .parsers import office_rules, vba_tools, vipermonkey

    out: list[dict[str, Any]] = []
    rules = run("officerules: remote templates/objects, Follina, Equation, ActiveX, XLM, attribution",
                lambda: office_rules.analyze_ooxml(original) if family == "ooxml"
                else office_rules.analyze_ole(original))
    out.append(rules)
    olevba = (ole_res.get("tools") or {}).get("olevba") or {}
    has_vba = bool(olevba.get("macros"))
    ext = (declared_ext or "").lower()
    vt = run("vbatools: pcodedmp · pcode2code · oledump plugins · oletimes · olemeta · oledir",
             lambda: vba_tools.analyze(original, family, has_vba, olevba.get("modules"),
                                       is_excel_binary=(family == "ole" and ext in (".xls", ".xlt", ".xla"))))
    out.append(vt)
    if has_vba:
        vm = run("vipermonkey: VBA emulation (PyPy 2.7)",
                 lambda: vipermonkey.analyze(original, paths.extracted_dir), note="not provisioned")
        if vm.get("available"):
            out.append(vm)
    return out


_CODE_TABS = ("javascript", "powershell", "vbscript", "batch", "python", "script")


def _surface_nested_code(paths: CasePaths, ran: list[str]) -> None:
    """Show the scripts analysed inside nested children (a dropped .ps1, a
    decrypted stage, a .js in a ZIP…) in the case's own code tabs, with their
    full analysis (layers, hits, sandbox) and their nested path as origin.
    Their findings already count in the nested module: only scripts are added.
    Scripts surfaced by a previous run are replaced, never duplicated."""
    nested = read_json(paths.subresult("nested")) or {}
    found: dict[str, list[dict[str, Any]]] = {k: [] for k in _CODE_TABS}

    def walk(nodes: list[dict[str, Any]], chain: str) -> None:
        for n in nodes or []:
            here = f"{chain} › {n.get('filename')}" if chain else str(n.get("filename"))
            for key, info in (n.get("code") or {}).items():
                if key in found and isinstance(info, dict):
                    for sc in info.get("items") or []:
                        sc = dict(sc)
                        sc["origin"] = f"nested › {here}" + (f" · {sc['origin']}" if sc.get("origin") else "")
                        sc["location"] = f"nested:{here}"
                        sc["from_nested"] = True
                        found[key].append(sc)
            walk(n.get("children") or [], here)

    walk(nested.get("tree") or [], "")
    for key, extra in found.items():
        mod = read_json(paths.subresult(key))
        if not extra and not (mod and any(s.get("from_nested") for s in mod.get("scripts") or [])):
            continue
        mod = mod or {"module": key, "status": "ok", "scripts": [], "findings": []}
        own = [s for s in mod.get("scripts") or [] if not s.get("from_nested")]
        seen = {(s.get("code") or "").strip() for s in own}
        add = []
        for sc in extra:
            k = (sc.get("code") or "").strip()
            if k and k not in seen:
                seen.add(k)
                add.append(sc)
        mod["scripts"] = own + add
        for i, sc in enumerate(mod["scripts"], 1):
            sc["id"] = i
        mod.setdefault("counts", {})["scripts"] = len(mod["scripts"])
        mod["counts"]["from_nested"] = len(add)
        write_subresult(paths, key, mod)      # also clears scripts a previous run surfaced
        if mod["scripts"] and key not in ran:
            ran.append(key)


# Live step reporting: the task worker registers a listener for its thread so
# the Tasks tab shows each step as it starts and ends (not only at the end).
import threading as _threading

_step_local = _threading.local()


def set_step_listener(fn) -> None:  # noqa: ANN001
    """``fn(event, rec)`` with event "start" / "end" for steps of this thread; None clears."""
    _step_local.fn = fn


def set_cancel(ev: Any) -> None:
    """``threading.Event`` that ends the analysis this thread runs (Tasks → Cancel); None clears."""
    _step_local.cancel = ev


def _notify_step(event: str, rec: dict[str, Any]) -> None:
    if event == "start":
        _step_local.current = rec.get("step")
    fn = getattr(_step_local, "fn", None)
    if fn:
        try:
            fn(event, rec)
        except Exception:  # noqa: BLE001  (reporting must never break the analysis)
            pass


_progress_lock = _threading.Lock()


def step_progress_reporter():
    """A callable ``report(detail)`` that shows progress *inside* the step that
    is running now (e.g. "script 7/23"). Bound to this thread's listener and
    step, so worker threads of a step can call it too. No-op without a listener."""
    fn = getattr(_step_local, "fn", None)
    step = getattr(_step_local, "current", None)

    def report(detail: str) -> None:
        if fn and step:
            with _progress_lock:
                try:
                    fn("progress", {"step": step, "detail": str(detail)[:120]})
                except Exception:  # noqa: BLE001
                    pass
    return report


MAX_SUBSTEPS = 40


def _substeps(res: Any) -> list[dict[str, Any]]:
    """What a step did per child / per object, for the Tasks tab after it ends:
    ``timings`` of a nested scan, or of a module that walks every object (YARA,
    C2, ML). Bounded and shaped for the UI; [] when the step has none."""
    if not isinstance(res, dict):
        return []
    raw = res.get("timings")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for t in raw[:MAX_SUBSTEPS]:
        if not isinstance(t, dict):
            continue
        out.append({k: t[k] for k in ("name", "chain", "depth", "kind", "duration_s", "own_s",
                                      "slowest_tool", "slowest_tool_s", "findings", "children",
                                      "status", "detail") if k in t})
    return out


STAGE_ROUNDS = 4


def _next_stage(paths: CasePaths, original: Path, run, ran: list[str]) -> list[dict[str, Any]]:  # noqa: ANN001
    """After a nested scan: .NET objects not analysed yet (stage 2 of a loader…)
    are analysed, and their managed resources plus the payloads hidden in the new
    images / resources become the next batch of children."""
    from . import dotnet, hidden
    tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    known, _done = hidden._nested_shas(tree)
    out: list[dict[str, Any]] = []
    try:
        prev = read_json(paths.subresult("dotnet")) or {}
        analysed = {o.get("sha256") for o in prev.get("objects") or []}
        dres = dotnet.analyze_case(paths.root, original, tree)
        if {o.get("sha256") for o in dres.get("objects") or []} - analysed:
            for ch in dres.pop("_children", None) or []:
                try:
                    if hashlib.sha256(Path(ch["path"]).read_bytes()).hexdigest() not in known:
                        out.append(ch)
                except OSError:
                    continue
            write_subresult(paths, "dotnet", dres)
            if "dotnet" not in ran:
                ran.append("dotnet")
    except Exception as exc:  # noqa: BLE001
        log.warning(".NET analysis of new stages skipped for %s: %s", paths.root.name, exc)
    try:
        out += hidden.sweep(paths, original, tree, out)
    except Exception as exc:  # noqa: BLE001
        log.warning("hidden-payload sweep of new stages skipped for %s: %s", paths.root.name, exc)
    return out


# Results a full analysis writes. On a re-analysis, one of these left over from an
# earlier run that this run did not produce (an older version read the file another
# way: a binary ".au3" painted as AutoIt code) is removed, so the export, the AI tools
# and the report do not show it. On-demand results (YARA, network checks, ML, C2,
# registry, memory dumps) are left alone: they come from their own tasks.
_FULL_RUN_RESULTS = {
    "archive", "autoit", "batch", "code", "content", "didier", "dotnet", "email", "file", "golang", "html",
    "java", "javascript", "mailrules", "msi", "nested", "embedscan", "officemalscanner", "ole", "oletools", "onenote", "ooxml",
    "pdf", "pdftools", "polyglot", "powershell", "pyinstaller", "python", "qr", "rtf", "script", "shortcut",
    "unlock", "vbscript", "xlmdeobf",
}


def _drop_stale_results(paths: CasePaths, ran: list[str], started: float) -> None:
    for p in paths.results_dir.glob("*.json"):
        try:
            if p.stem in _FULL_RUN_RESULTS and p.stem not in ran and p.stat().st_mtime < started:
                p.unlink()
                log.info("dropped a stale %s result from an earlier analysis of %s", p.stem, paths.root.name)
        except OSError:
            pass


def analyze_case(case_root: Path) -> dict[str, Any]:
    """Run the applicable parsers on a case (in-process). Returns a summary."""
    from . import toolrun
    with toolrun.case_scope(Path(case_root)):      # tool outputs over their bound kept whole in the case
        return _analyze_case(Path(case_root))


def _analyze_case(case_root: Path) -> dict[str, Any]:
    case_root = Path(case_root)
    paths = CasePaths(case_root.name, cases_dir=case_root.parent)
    manifest = read_json(paths.manifest)
    if manifest is None:
        raise FileNotFoundError(f"No case.json in {case_root}")

    original = paths.root / manifest["original"]["stored_path"]
    user_pw = case_password(paths)
    started = time.time()
    ran: list[str] = []
    overall_counts: dict[str, int] = {"components": 0, "findings": 0, "iocs": 0}
    state = "completed"
    pe_binary = False  # a PE image (.exe/.dll/...): categorised, not run through the scripting engine

    findings_total = 0
    steps: list[dict[str, Any]] = []

    def run(name: str, fn, note: str = ""):
        """Run one analysis step, timing it and recording it for the Tasks view."""
        import time as _time
        t0 = _time.perf_counter()
        _notify_step("start", {"step": name})
        err = None
        try:
            res = fn()
        except Exception as exc:  # noqa: BLE001  (one step must not kill the run)
            res, err = {}, str(exc)
        rec: dict[str, Any] = {"step": name, "duration_s": round(_time.perf_counter() - t0, 3)}
        if err:
            rec["status"] = "error"
            rec["note"] = err
        elif isinstance(res, dict):
            rec["status"] = "unavailable" if res.get("available") is False else res.get("status", "ok")
            rec["findings"] = res.get("counts", {}).get("findings", 0)
            if res.get("available") is False:
                # ``note`` is only the fallback for a tool that is not there: the tool's own reason first
                rec["note"] = _short_reason(res) or note or "not provisioned"
            elif rec["status"] == "error":
                rec["note"] = _short_reason(res) or "failed (see the module's tab)"
        else:
            rec["status"] = "ok" if res is not None else "skipped"
        if isinstance(res, dict) and res.get("step_note") and "note" not in rec:
            rec["note"] = res["step_note"]          # a verdict only known after the step ran
        subs = _substeps(res)
        if subs:
            rec["substeps"] = subs                  # per child / per object, kept after the step ends
        if isinstance(res, dict):
            res.pop("timings", None)                # lives in the step record, not in the module result
        steps.append(rec)
        _notify_step("end", rec)
        return res

    # Encrypted Office/PDF original: decrypt it (analyst's password, then the
    # well-known defaults) and analyse the decrypted copy; the original keeps
    # only the encryption findings. (msoffcrypto's own result is superseded.)
    from . import unlock as unlock_mod

    for stale in ("unlock", "msoffcrypto", "archive"):
        paths.subresult(stale).unlink(missing_ok=True)
    # nested child views of a previous run (rebuilt by this run's nested scans)
    import shutil as _shutil
    _shutil.rmtree(paths.results_dir / "nested_views", ignore_errors=True)
    _shutil.rmtree(paths.results_dir / "tool_output", ignore_errors=True)     # complete tool outputs of that run
    unlock_rec: dict[str, Any] = {}
    det = unlock_mod.detect(original)
    if det["encrypted"] and det["kind"] in ("office", "pdf"):
        unlock_rec = run("unlock: encrypted document · decrypt (analyst / default passwords)",
                         lambda: _unlock_original(original, paths, user_pw)) or {}
        if unlock_rec:
            write_subresult(paths, "unlock", unlock_rec)
            ran.append("unlock")
            findings_total += unlock_rec.get("counts", {}).get("findings", 0)
            if unlock_rec.get("decrypted"):
                original = paths.root / unlock_rec["decrypted_path"]
    family = _effective_family(manifest, original, unlock_rec)

    if family == "ooxml":
        from .parsers import ooxml, office

        res = run("ooxml: OPC engine (parts, rels, extraction)",
                  lambda: ooxml.analyze(original, paths.extracted_dir))
        write_subresult(paths, "ooxml", res)
        ran.append("ooxml")
        overall_counts["components"] = res.get("counts", {}).get("components", 0)
        if res.get("status") == "error":
            state = "error"
        elif res.get("anomalies"):
            state = "completed"

        # Semantic parser for the specific Office app (Word/Excel/PowerPoint).
        declared_ext = manifest["original"].get("declared_extension", "")
        if declared_ext.lower() == ".xlsb":
            from .parsers import xlsb
            sem = run("xlsb: pyxlsb2 (sheets, formulas, XLM macro sheets, Auto_Open)",
                      lambda: xlsb.analyze(original))
        else:
            sem = run("office: semantic parser (metadata, DDE, formulas, hidden sheets)",
                      lambda: office.analyze(original, declared_ext, paths.extracted_dir))
        if sem and sem.get("module"):        # without it, the parser failed: the step says why
            module = sem["module"]
            write_subresult(paths, module, sem)
            ran.append(module)
            findings_total += sem.get("counts", {}).get("findings", 0)
            if sem.get("status") == "error" and state != "error":
                state = "completed"
            elif sem.get("findings") and state == "completed":
                state = "completed"

        # External tool: Excel 4.0 (XLM) macro deobfuscation — Excel only.
        if sem is not None and sem.get("module") == "excel":
            from .parsers import xlm

            xlm_res = run("xlmdeobf: XLM evaluator · XLMMacroDeobfuscator (Excel 4.0 macros)",
                          lambda: xlm.analyze(original))
            write_subresult(paths, "xlmdeobf", xlm_res)
            ran.append("xlmdeobf")
            findings_total += xlm_res.get("counts", {}).get("findings", 0)
            if xlm_res.get("findings") and state == "completed":
                state = "completed"

        # External tools: the oletools suite (olevba, oleid, mraptor, msodde,
        # oleobj) — runs on the portable.
        from .parsers import didier, oletools_suite

        ole_res = run("oletools: olevba · oleid · mraptor · msodde · oleobj",
                      lambda: oletools_suite.analyze(original, paths.extracted_dir))
        write_subresult(paths, "oletools", ole_res)
        ran.append("oletools")
        findings_total += ole_res.get("counts", {}).get("findings", 0)
        if ole_res.get("findings") and state == "completed":
            state = "completed"

        # External scripts: Didier Stevens Suite (zipdump, oledump) — raw output.
        didier_res = run("didier: zipdump · oledump",
                         lambda: didier.analyze(original, "ooxml"), note="not provisioned")
        if didier_res.get("available"):
            write_subresult(paths, "didier", didier_res)
            ran.append("didier")

        # Shellcode patterns and embedded (encoded) executables in the binary parts.
        from .parsers import embedscan

        emb_res = run("embedscan: shellcode · embedded files",
                      lambda: embedscan.analyze(original, "ooxml", paths.extracted_dir))
        write_subresult(paths, "embedscan", emb_res)
        ran.append("embedscan")
        findings_total += emb_res.get("counts", {}).get("findings", 0)

        for extra in _office_extras(run, original, paths, "ooxml", declared_ext, ole_res):
            if not extra.get("module"):
                continue                         # that parser failed: its step says why
            write_subresult(paths, extra["module"], extra)
            ran.append(extra["module"])
            findings_total += extra.get("counts", {}).get("findings", 0)

        # Recursion: analyze embedded OLE objects (oleobj) with their own tools.
        from . import nested

        items = [{"path": str(paths.root / o["stored_path"]),
                  "filename": Path(o["stored_path"]).name}
                 for o in ole_res.get("tools", {}).get("oleobj", {}).get("objects", []) or []
                 if o.get("stored_path")]
        items += [{"path": str(paths.extracted_dir.parent / c["stored_path"]), "filename": c["filename"]}
                  for c in emb_res.get("carved") or [] if c.get("stored_path")]   # decoded executables
        if items:
            nested_res = run("nested: recursive scan of embedded OLE objects",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
    elif family == "rtf":
        # RTF (also a .doc/.dot... that is really RTF): own structure/object rules,
        # rtfobj and rtfdump; oleid/msodde from oletools; recursion
        # into the extracted objects.
        from . import nested
        from .parsers import oletools_suite, rtf

        declared_ext = manifest["original"].get("declared_extension", "")
        # c9omYR6Yrv
        rtf_res = run("rtf: structure · objects (rtfobj) · fields · template · rtfdump · own rules",
                      lambda: rtf.analyze(original, declared_ext, paths.extracted_dir))
        write_subresult(paths, "rtf", rtf_res)
        ran.append("rtf")
        overall_counts["components"] = len(rtf_res.get("objects") or [])
        findings_total += rtf_res.get("counts", {}).get("findings", 0)
        if rtf_res.get("status") == "error":
            state = "error"

        ole_res = run("oletools: oleid · msodde · olevba",
                      lambda: oletools_suite.analyze(original, paths.extracted_dir))
        write_subresult(paths, "oletools", ole_res)
        ran.append("oletools")
        findings_total += ole_res.get("counts", {}).get("findings", 0)

        items = [{"path": str(paths.extracted_dir.parent / o["stored_path"]),
                  "filename": o.get("filename") or Path(o["stored_path"]).name}
                 for o in rtf_res.get("objects") or [] if o.get("stored_path")]
        items += [{"path": str(paths.extracted_dir.parent / c["stored_path"]), "filename": c["filename"]}
                  for c in rtf_res.get("carved") or [] if c.get("stored_path")]   # decoded executables
        if items:
            nested_res = run("nested: recursive scan of embedded RTF objects",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
    elif family == "pdf":
        # PDF family: our raw-scan parser + the own object parser (pdftools) + recursion.
        from . import nested
        from .parsers import pdf as pdf_parser

        pdf_res = run("pdf: raw token scan · JS/objects · pypdf · pdfminer",
                      lambda: pdf_parser.analyze(original, paths.extracted_dir))
        write_subresult(paths, "pdf", pdf_res)
        ran.append("pdf")
        overall_counts["components"] = len(pdf_res.get("embedded", []))
        findings_total += pdf_res.get("counts", {}).get("findings", 0)
        if pdf_res.get("status") == "error":
            state = "error"

        from .parsers import pdf_tools
        pt_res = run("pdftools: objects · peepdf · signatures · QR · own rules",
                     lambda: pdf_tools.analyze(original, pdf_res))
        write_subresult(paths, "pdftools", pt_res)
        ran.append("pdftools")
        findings_total += pt_res.get("counts", {}).get("findings", 0)

        items = [{"path": str(paths.root / e["stored_path"]), "filename": e.get("filename")}
                 for e in pdf_res.get("embedded", []) or [] if e.get("stored_path")]
        if items:
            nested_res = run("nested: recursive scan of embedded files",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
    elif family == "email" or manifest["original"].get("declared_extension", "").lower() == ".msg":
        # Email family: .eml/.emlx (RFC 822) and .msg (Outlook MAPI/OLE).
        from .parsers import didier, mail

        declared_ext = manifest["original"].get("declared_extension", "")
        mail_res = run("email: parser (headers, Received chain, auth, attachments)",
                       lambda: mail.analyze(original, declared_ext, paths.extracted_dir))
        if mail_res is not None:
            write_subresult(paths, "email", mail_res)
            ran.append("email")
            overall_counts["components"] = mail_res.get("attachment_count", 0)
            findings_total += mail_res.get("counts", {}).get("findings", 0)
            if mail_res.get("status") == "error":
                state = "error"
            elif mail_res.get("findings"):
                state = "completed"

        if mail_res is not None:
            from .parsers import mail_rules
            mr = run("mailrules: gateway links · HTML phishing · DKIM bh · look-alikes · Received · QR",
                     lambda: mail_rules.analyze(original, declared_ext, mail_res, paths.root))
            write_subresult(paths, "mailrules", mr)
            ran.append("mailrules")
            findings_total += mr.get("counts", {}).get("findings", 0)

        # Third-party tools (olevba/oleid/msodde/…) are NOT run on the email
        # envelope itself: an .eml is RFC 822 text, so oleid just reports noise
        # and olevba rarely reaches the attachments. The real coverage comes from
        # the recursive scan below, which runs the full suite on each extracted
        # attachment (where macros/DDE actually live), tagged with its path.
        from . import nested

        items = [{"path": str(paths.root / a["stored_path"]), "filename": a.get("filename")}
                 for a in (mail_res.get("attachments", []) if mail_res else [])
                 if a.get("stored_path")]
        # Passwords given in the mail ("the password is 1234") unlock its
        # encrypted attachments (Office, PDF, ZIP/7z).
        harvested = _harvest_mail_passwords(mail_res, paths) if mail_res else []
        ctx: dict[str, Any] = {"user": user_pw, "harvested": harvested}
        if mail_res and case_wordlist(paths):
            # On request: every word of the email is tried on its encrypted
            # attachments too (no limit — it takes what it takes).
            from . import passwords
            ctx["words"] = passwords.email_words(mail_res)
            ctx["wordlist"] = True
            mail_res["wordlist"] = {"enabled": True, "candidates": len(ctx["words"])}
            write_subresult(paths, "email", mail_res)
        nested_res = run("nested: recursive scan of attachments (unlocking encrypted ones)"
                         + (" · trying every word of the email" if ctx.get("wordlist") else ""),
                         lambda: nested.scan_children(items, paths, unlock_ctx=ctx))
        if nested_res.get("tree"):
            write_subresult(paths, "nested", nested_res)
            ran.append("nested")
            findings_total += nested_res.get("counts", {}).get("findings", 0)

        # External scripts: emldump (MIME) for .eml, oledump (OLE streams) for .msg.
        didier_family = "ole" if declared_ext.lower() == ".msg" else "email"
        didier_res = run("didier: emldump / oledump",
                         lambda: didier.analyze(original, didier_family), note="not provisioned")
        if didier_res.get("available"):
            write_subresult(paths, "didier", didier_res)
            ran.append("didier")
    elif family == "ole":
        # Legacy OLE / BIFF: .doc / .xls / .ppt (Compound File). (.msg already
        # handled by the email branch above.)
        from . import nested
        from .parsers import didier, embedscan, ole_legacy, oletools_suite, xlm

        declared_ext = manifest["original"].get("declared_extension", "")
        res = run("ole: CFB structure (streams, metadata, VBA)",
                  lambda: ole_legacy.analyze(original, paths.extracted_dir))
        write_subresult(paths, "ole", res)
        ran.append("ole")
        findings_total += res.get("counts", {}).get("findings", 0)
        if res.get("status") == "error":
            # MH22fELbKP
            state = "error"

        ole_res = run("oletools: olevba · oleid · mraptor · msodde · oleobj",
                      lambda: oletools_suite.analyze(original, paths.extracted_dir))
        write_subresult(paths, "oletools", ole_res)
        ran.append("oletools")
        findings_total += ole_res.get("counts", {}).get("findings", 0)

        # Excel 4.0 (XLM) macros in legacy BIFF .xls (hidden/very-hidden sheets).
        if declared_ext.lower() in (".xls", ".xlt", ".xla", ".xlm"):
            xlm_res = run("xlmdeobf: XLM evaluator · XLMMacroDeobfuscator (BIFF XLM macros)",
                          lambda: xlm.analyze(original))
            write_subresult(paths, "xlmdeobf", xlm_res)
            ran.append("xlmdeobf")
            findings_total += xlm_res.get("counts", {}).get("findings", 0)

        emb_res = run("embedscan: shellcode · embedded files",
                      lambda: embedscan.analyze(original, "ole", paths.extracted_dir))
        write_subresult(paths, "embedscan", emb_res)
        ran.append("embedscan")
        findings_total += emb_res.get("counts", {}).get("findings", 0)

        didier_res = run("didier: oledump",
                         lambda: didier.analyze(original, "ole"), note="not provisioned")
        if didier_res.get("available"):
            write_subresult(paths, "didier", didier_res)
            ran.append("didier")

        for extra in _office_extras(run, original, paths, "ole", declared_ext, ole_res):
            if not extra.get("module"):
                continue                         # that parser failed: its step says why
            write_subresult(paths, extra["module"], extra)
            ran.append(extra["module"])
            findings_total += extra.get("counts", {}).get("findings", 0)

        items = [{"path": str(paths.root / o["stored_path"]),
                  "filename": Path(o["stored_path"]).name}
                 for o in ole_res.get("tools", {}).get("oleobj", {}).get("objects", []) or []
                 if o.get("stored_path")]
        items += [{"path": str(paths.extracted_dir.parent / c["stored_path"]), "filename": c["filename"]}
                  for c in emb_res.get("carved") or [] if c.get("stored_path")]   # decoded executables
        if items:
            nested_res = run("nested: recursive scan of embedded OLE objects",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
    elif family == "memdump":
        # Process memory dump taken by the analyst in his lab: read statically, its
        # PE images (mapped → rebuilt, flat Assembly.Load buffers, unbacked /
        # injected) and private executable regions carved and scanned as nested
        # objects — the C2 tab reads them like any other object.
        from . import nested
        from .parsers import minidump

        def _memdump() -> dict[str, Any]:
            rec = minidump.analyze(original, paths.extracted_dir / "memdump")
            out = minidump.public(rec, paths.root)
            out["_files"] = [(c["_path"], c["name"]) for c in rec.get("carved") or [] if c.get("_path")]
            return out

        mres = run("memdump: modules · memory regions · carve PEs and executable memory", _memdump) or {}
        mfiles = mres.pop("_files", [])
        if mres:
            write_subresult(paths, "memdump", mres)
            ran.append("memdump")
            overall_counts["components"] = len(mfiles)
            findings_total += mres.get("counts", {}).get("findings", 0)
        items = [{"path": f, "filename": n} for f, n in mfiles]
        if items:
            nested_res = run("nested: recursive scan of the objects carved from memory",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
    elif family == "registry":
        # Registry hive / .reg: every key and value into the case database (explored later
        # from the Registry tab without re-parsing), persistence / evasion rules, and the
        # payloads kept in values analysed as nested objects.
        from . import nested

        rres = run("registry: ingest hive / .reg into the case database · persistence and evasion rules",
                   lambda: _registry(paths, [(original, original.name)])) or {}
        rfiles = rres.pop("_carved_paths", [])
        if rres:
            write_subresult(paths, "registry", rres)
            ran.append("registry")
            findings_total += rres.get("counts", {}).get("findings", 0)
        where = {c["file"]: c for c in rres.get("carved") or []}
        items = [{"path": f, "filename": n, "source": "registry", "recipe": [where.get(n, {}).get("how", "")],
                  "origin": f"registry value {where.get(n, {}).get('key', '')} :: {where.get(n, {}).get('name', '')}"}
                 for f, n in rfiles]
        if items:
            nested_res = run("nested: payloads stored in registry values",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
    elif family in ("zip", "7z", "rar", "container"):
        # Archive or container (.zip/.7z/.rar/.tar(.gz)/.cab/.iso/.img/.udf): extract
        # with bounds (and the analyst's / usual passwords for encrypted ZIP/7z)
        # and scan every entry recursively. Disk images are a common
        # Mark-of-the-Web bypass carrying a LNK + payload.
        from . import nested

        def _archive() -> dict[str, Any]:
            rec = unlock_mod.extract_archive(original, paths.extracted_dir / "archive",
                                             unlock_mod.candidates(user_pw, kind="archive"))
            out = unlock_mod.public(rec, paths.root)
            out.update(module="archive", password_set=bool(user_pw),
                       counts={"findings": len(rec["findings"]),
                               "entries": len([e for e in rec["entries"] if e.get("file")])},
                       status="ok_with_findings" if rec["findings"] else "ok")
            out["_files"] = [(e["file"], e["name"]) for e in rec["entries"] if e.get("file")]
            return out

        arc = run("archive: list · extract (bounded) · password (analyst / defaults)", _archive) or {}
        files = arc.pop("_files", [])
        _interpreter_findings(arc, files, original.name)
        if arc:
            write_subresult(paths, "archive", arc)
            ran.append("archive")
            overall_counts["components"] = arc["counts"]["entries"]
            findings_total += arc["counts"]["findings"]
        light = _package(paths, original, files, ran, run)
        items = [{"path": f, "filename": Path(n).name, "member": n, "light": f in light} for f, n in files]
        if items:
            nested_res = run("nested: recursive scan of archive entries",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
    elif family == "java":
        # Java archive (.jar/.war/.ear: ZIP → extracted + recursed) or a loose
        # .class/.jsp. Java-aware analysis: manifest, constant pool, JSP, signing.
        from . import nested
        from .parsers import java

        jext = original.suffix.lower()
        if jext in (".jar", ".war", ".ear"):
            def _jar() -> dict[str, Any]:
                rec = unlock_mod.extract_archive(original, paths.extracted_dir / "java",
                                                 unlock_mod.candidates(user_pw, kind="archive"))
                out = unlock_mod.public(rec, paths.root)
                out.update(module="archive", password_set=bool(user_pw),
                           counts={"findings": len(rec["findings"]),
                                   "entries": len([e for e in rec["entries"] if e.get("file")])},
                           status="ok_with_findings" if rec["findings"] else "ok")
                out["_files"] = [(e["file"], e["name"]) for e in rec["entries"] if e.get("file")]
                return out

            arc = run("archive: unpack the Java archive (bounded)", _jar) or {}
            jfiles = arc.pop("_files", [])
            if arc:
                write_subresult(paths, "archive", arc)
                ran.append("archive")
                overall_counts["components"] = arc["counts"]["entries"]
                findings_total += arc["counts"]["findings"]
            items = [{"path": f, "filename": Path(n).name} for f, n in jfiles]
            from .parsers import java_crypt
            hidden = run("java: what the JAR hides (strings, payload)",
                         lambda: java_crypt.unpack(original, paths.extracted_dir / "java_payloads", original.name)) or {}
            items = [{"path": f, "filename": n, "origin": o} for f, n, o in hidden.get("files") or []] + items
            if items:
                nested_res = run("nested: recursive scan of the archive entries",
                                 lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
                if nested_res.get("tree"):
                    write_subresult(paths, "nested", nested_res)
                    ran.append("nested")
                    findings_total += nested_res.get("counts", {}).get("findings", 0)

        jres = run("java: manifest · web.xml · signing · .class constant-pool / Kuna · JSP rules",
                   lambda: java.analyze(original, paths.extracted_dir))
        if jext in (".jar", ".war", ".ear") and hidden.get("findings"):
            jres["findings"] = [java.stamp(x) for x in hidden["findings"]] + (jres.get("findings") or [])
            jres.setdefault("counts", {})["findings"] = len(jres["findings"])
            jres["status"] = "ok_with_findings"
        write_subresult(paths, "java", jres)
        ran.append("java")
        findings_total += jres.get("counts", {}).get("findings", 0)
        state = "completed"

    elif family == "onenote":
        # OneNote (.one/.onepkg): carve the embedded-file lures and scan them
        # recursively (a fake "click to view" button hides an .hta/.vbs/.exe).
        from . import nested
        from .parsers import onenote

        on = run("onenote: carve embedded FileDataStoreObject payloads",
                 lambda: onenote.extract(original, paths.extracted_dir / "onenote"))
        onfiles = on.pop("_files", [])
        write_subresult(paths, "onenote", on)
        ran.append("onenote")
        findings_total += on.get("counts", {}).get("findings", 0)
        items = [{"path": f, "filename": Path(n).name} for f, n in onfiles]
        if items:
            nres = run("nested: recursive scan of the embedded OneNote payloads",
                       lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
            if nres.get("tree"):
                write_subresult(paths, "nested", nres)
                ran.append("nested")
                findings_total += nres.get("counts", {}).get("findings", 0)
        state = "completed"

    elif family == "shortcut":
        # Windows shortcut (.lnk/.url/.website): parse the target + metadata and
        # feed the launched command to the scripting engine.
        from .parsers import shortcut

        sc_res = run("shortcut: parse target/metadata · command → scripting engine",
                     lambda: shortcut.analyze(original, paths.extracted_dir))
        from . import invite, nested
        items = [{"path": f, "filename": n} for it in sc_res.get("items") or [] for f, n in invite.carry(it, paths.extracted_dir / "invitation")]
        if items:                                # what an invitation carries: its HTML, its pictures, its files
            nested_res = run("nested: what the invitation carries",
                             lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw, "_lure": True}))
            if nested_res.get("tree"):
                write_subresult(paths, "nested", nested_res)
                ran.append("nested")
                findings_total += nested_res.get("counts", {}).get("findings", 0)
        if sc_res.get("items"):
            write_subresult(paths, "shortcut", sc_res)
            ran.append("shortcut")
            findings_total += sc_res.get("counts", {}).get("findings", 0)
        state = "completed"

    elif family == "binary":
        # Windows Installer (.msi: real OLE analysis, strings → scripting engine)
        # or PE image (.exe/.dll/...: categorised/triaged, not statically unpacked).
        from .parsers import msi

        msi_res = run("binary: MSI tables/strings → scripting engine · PE triage",
                      lambda: msi.analyze(original, paths.extracted_dir))
        unpacked = []
        for it in msi_res.get("items") or []:
            unpacked.extend(it.pop("_children", []) or [])
        for ch in unpacked:                 # its own batch kind: later batches never replace it
            ch.setdefault("source", "unpacked")
        if msi_res.get("items"):
            write_subresult(paths, "msi", msi_res)
            ran.append("msi")
            findings_total += msi_res.get("counts", {}).get("findings", 0)
        if unpacked:
            # Padded PE debloated, or packed / installer PE unpacked statically
            # (UPX, AutoIt, Inno, NSIS, SFX, Nuitka, Enigma VB): the real files
            # are analysed as children.
            from . import nested
            ures = run(f"nested: {len(unpacked)} debloated/unpacked file(s) → recursive analysis",
                       lambda: nested.scan_children(unpacked, paths, unlock_ctx={"user": user_pw}))
            if ures.get("tree"):
                prev = read_json(paths.subresult("nested"))
                had = bool(prev and prev.get("tree"))
                merged = nested.merge(prev, ures)
                write_subresult(paths, "nested", merged)
                if "nested" not in ran:
                    ran.append("nested")
                findings_total += merged.get("counts", {}).get("findings", 0) - (
                    prev.get("counts", {}).get("findings", 0) if had else 0)
        # MSI vs PE by what the parser recognised, not by the suffix: an MSI
        # saved without its extension must keep feeding the scripting engine.
        is_msi = (any(it.get("kind") == "msi" for it in msi_res.get("items") or [])
                  or original.suffix.lower() in (".msi", ".msp", ".msm"))
        if not is_msi:
            # A PE is still a first-class case: keep the generic file record
            # (hashes, YARA on demand, marks, report) exactly as any other binary.
            pe_binary = True
            file_res = run("file: generic record (type, size, hashes) — YARA, marks and report",
                           lambda: _file_record(manifest, original))
            write_subresult(paths, "file", file_res)
            ran.append("file")

            # PyInstaller-frozen PE: unpack the bundled Python (CArchive + PYZ)
            # and analyse it with the Python engine (flat tab) and nested tree.
            from .parsers import pyinstaller
            try:
                with open(original, "rb") as fh:
                    fh.seek(max(0, original.stat().st_size - 4 * 1024 * 1024))
                    tail = fh.read()
            except OSError:
                tail = b""
            if pyinstaller.MAGIC in tail:
                from . import nested
                pi = run("pyinstaller: unpack CArchive/PYZ → Python engine",
                         lambda: pyinstaller.extract(original, paths.extracted_dir / "pyinstaller"))
                files = pi.pop("_files", [])
                if pi.get("is_pyinstaller"):
                    write_subresult(paths, "pyinstaller", pi)
                    ran.append("pyinstaller")
                    findings_total += pi.get("counts", {}).get("findings", 0)
                items = [{"path": f, "filename": Path(n).name} for f, n in files]
                if items:
                    nres = run("nested: recursive scan of the unpacked Python modules",
                               lambda: nested.scan_children(items, paths, unlock_ctx={"user": user_pw}))
                    if nres.get("tree"):
                        write_subresult(paths, "nested", nres)
                        if "nested" not in ran:
                            ran.append("nested")
                        findings_total += nres.get("counts", {}).get("findings", 0)
        state = "completed"

    else:
        # Any other file (image, data...): no family parser, but it is still a
        # case — a basic file record, YARA on demand, marks and report.
        file_res = run("file: generic record (type, size, hashes) — YARA, marks and report",
                       lambda: _file_record(manifest, original))
        write_subresult(paths, "file", file_res)
        ran.append("file")
        state = "completed"

        # An image: QR codes / barcodes in it (the URL of "scan to see the invoice").
        try:
            from . import qr, stego
            head = original.read_bytes()[:qr.MAX_BYTES + 1]
            if stego.is_image(head) and qr.worth_reading(head):
                codes = run("qr: QR codes / barcodes in the image (zxing-cpp, own process)",
                            lambda: qr.read([original]).get(str(original)) or [])
                if codes:
                    qres = qr.result(codes, f"the image {original.name}")
                    write_subresult(paths, "qr", qres)
                    ran.append("qr")
                    findings_total += qres["counts"]["findings"]
        except Exception as exc:  # noqa: BLE001  (never fails the case)
            log.warning("QR reading skipped for %s: %s", paths.root.name, exc)

        # Nothing recognised it — but 7-Zip may: an archive with no extension and
        # a signature the app doesn't read (ARJ, LZH, WIM, an embedded/offset
        # archive...). Ask 7-Zip (listing only); if it is an archive format, extract
        # it bounded and scan the entries as any archive. Otherwise carry on with
        # the generic record and the scripting fallback below, exactly as before.
        if _try_7z_archive(run, original, paths, user_pw, ran):
            arc = read_json(paths.subresult("archive")) or {}
            overall_counts["components"] = arc.get("counts", {}).get("entries", 0)
            findings_total += arc.get("counts", {}).get("findings", 0)
            nst = read_json(paths.subresult("nested")) or {}
            findings_total += nst.get("counts", {}).get("findings", 0)
            family = "archive"   # not "unknown" any more: no text fallback over the raw archive

    # An HTML page that is also a program in another language (polyglot): finding,
    # and the code around the page goes to the nested analysis with the stages.
    poly_children: list[dict[str, Any]] = []
    try:
        from . import polyglot
        if family not in ("email", "ooxml", "ole", "pdf", "rtf") and original.is_file() \
                and original.stat().st_size <= polyglot.MAX_SIZE:
            prec = polyglot.detect(original.read_bytes(), original.name)
            if prec:
                pres = {"module": "polyglot", "status": "ok",
                        "findings": [polyglot.finding(prec, original.name)],
                        **{k: prec[k] for k in ("language", "how", "lines", "suspicious")}}
                got = polyglot.write_child(prec, original.name, paths.extracted_dir / "polyglot")
                if got:
                    pres["code_file"] = got["filename"]
                    poly_children.append(got)
                write_subresult(paths, "polyglot", pres)
                ran.append("polyglot")
                findings_total += 1
    except Exception as exc:  # noqa: BLE001  (never fails the case)
        log.warning("polyglot check skipped for %s: %s", paths.root.name, exc)

    # A "script" whose content is binary (a compiled AutoIt blob named .au3, a PE named .py):
    # not code — a finding, and every piece in it (the whole file included) goes to Nested.
    disguised_top = None
    try:
        from . import contentcheck
        if original.is_file() and original.stat().st_size <= contentcheck.MAX_SCAN:
            blob = original.read_bytes()
            disguised_top = contentcheck.check(original.name, blob)
            if disguised_top:
                pieces = disguised_top["pieces"] or ([{"kind": disguised_top["kind"], "offset": 0, "size": len(blob)}]
                                                     if disguised_top["kind"] else [])
                got = contentcheck.carve(blob, pieces, original.name, paths.extracted_dir / "pieces")
                poly_children += got
                cres = {"module": "content", "status": "ok", **{k: disguised_top[k] for k in ("ext", "language", "kind")},
                        "pieces": disguised_top["pieces"],
                        "findings": [contentcheck.finding(disguised_top, original.name, original.name)]}
                write_subresult(paths, "content", cres)
                ran.append("content")
                findings_total += 1
    except Exception as exc:  # noqa: BLE001  (never fails the case)
        log.warning("content check skipped for %s: %s", paths.root.name, exc)

    # A compiled AutoIt script on its own (.a3x, or renamed): recovered with
    # AutoIt-Ripper, the script goes to the nested analysis with the stages.
    try:
        from .parsers import autoit
        if autoit.is_a3x(autoit.head(original)):
            ares = run("autoit: compiled script (.a3x) · AutoIt-Ripper",
                       lambda: autoit.analyze(original, paths.extracted_dir / "autoit", original.name))
            poly_children += [{"path": fp, "filename": fn, "origin": f"AutoIt script recovered from {original.name}"}
                              for fp, fn in ares.pop("_files", None) or []]
            write_subresult(paths, "autoit", ares)
            ran.append("autoit")
            findings_total += len(ares.get("findings") or [])
    except Exception as exc:  # noqa: BLE001  (never fails the case)
        log.warning("AutoIt check skipped for %s: %s", paths.root.name, exc)

    # HTML / SVG / MHT page, or the HTML body of an email: offline preview (no JavaScript,
    # no network), structure, phishing rules (the email engine already judged a body),
    # QR codes drawn with HTML / CSS, and the victim's prefilled address.
    try:
        from . import htmlpage
        hres = None
        if family not in ("email", "ooxml", "ole", "pdf", "rtf") and htmlpage.is_markup(original):
            hres = run("html: offline preview (no JavaScript, no network) · forms · resources · phishing rules",
                       lambda: htmlpage.analyze(original, paths.extracted_dir, paths.root, original.name))
        elif family == "email":
            em = read_json(paths.subresult("email")) or {}
            body = em.get("_html_source") or em.get("html_source_sample") or ""
            if body.strip():
                hres = run("html: preview of the email's HTML body (no JavaScript, no network) · QR drawn in HTML",
                           lambda: htmlpage.analyze(original, paths.extracted_dir, paths.root, "the email's HTML body",
                                                    run_rules=False, markup=body, kind="email body"))
        if hres:
            write_subresult(paths, "html", hres)
            ran.append("html")
            findings_total += hres.get("counts", {}).get("findings", 0)
    except Exception as exc:  # noqa: BLE001  (never fails the case)
        log.warning("HTML section skipped for %s: %s", paths.root.name, exc)

    # Scripting engine (deobfuscation + behaviour rules). It runs whenever a
    # family parser ran (scripts hide inside those) or the case file itself is a
    # scripting file — so a standalone .js/.ps1/.vbs/.bat/.hta is analysed too.
    from .parsers import javascript
    scripting_file = original.suffix.lower() in _SCRIPTING_EXT and not disguised_top
    # A PE's "msi" categorisation does not feed the scripting engine (it carries
    # no script); an MSI's string-mined command does.
    other_ran = [m for m in ran if m != "file" and not (pe_binary and m == "msi")]

    # Unknown file types: retain generic/YARA analysis and try all scripting parsers.
    fallback_text = (_read_reasonable_text(original)
                     if family is None and not pe_binary and not scripting_file and not disguised_top else None)
    scripting_fallback = fallback_text is not None
    run_scripting = bool(other_ran or scripting_file or scripting_fallback) and not disguised_top
    # the language of an unknown text by its content: only the engines that fit it read it (a
    # PowerShell loader in a .txt is not also read as VBScript / batch, whose rules would see
    # PowerShell as theirs); no clear language: every engine, as before
    from .resolve import langdetect
    fb_langs = langdetect.languages(fallback_text) if scripting_fallback else []
    if fb_langs:
        log.info("unknown text read as %s (by its content)", ", ".join(fb_langs))

    def _fb(lang: str) -> bool:
        return scripting_fallback and (not fb_langs or lang in fb_langs)

    # JavaScript / JScript (PDF /JS, HTML body, attachments, OLE, nested, VBA).
    # the scripts of an archive were analysed one by one in Nested (and are shown in the code tabs from there): not twice
    loose = paths.extracted_dir / "_none" if family in ("zip", "7z", "rar", "container") and "nested" in ran else paths.extracted_dir
    if run_scripting:
        js_mods = {m: read_json(paths.subresult(m)) for m in ("pdf", "pdftools", "email", "oletools")}
        js_res = run("javascript: extraction · static analysis · STPyV8 sandbox",
                     lambda: javascript.analyze(original, loose,
                                                {k: v for k, v in js_mods.items() if v},
                                                fallback=_fb("javascript"), fallback_text=fallback_text))
        if js_res.get("scripts"):
            write_subresult(paths, "javascript", js_res)
            ran.append("javascript")
            findings_total += js_res.get("counts", {}).get("findings", 0)

    # PowerShell / VBScript / batch: dropped files and commands mined from the
    # other modules (VBA, DDE, the JS sandbox log...), deobfuscated and given
    # their own code tabs. Run last so they can consume the results above.
    if run_scripting:
        from .parsers import batch, powershell, vbscript
        code_mods = {m: read_json(paths.subresult(m))
                     for m in ("oletools", "vipermonkey", "javascript", "word", "excel",
                               "powerpoint", "rtf", "email", "shortcut", "msi", "xlmdeobf")}
        code_mods = {k: v for k, v in code_mods.items() if v}
        vbs_res = run("vbscript: extraction · .vbe decode · deobfuscation (XOR loops, Execute) · ViperMonkey emulation",
                      lambda: vbscript.analyze(original, loose, code_mods,
                                                   fallback=_fb("vbscript"), fallback_text=fallback_text))
        if vbs_res.get("scripts"):
            write_subresult(paths, "vbscript", vbs_res)
            ran.append("vbscript")
            findings_total += vbs_res.get("counts", {}).get("findings", 0)
        bat_res = run("batch: extraction · caret/set deobfuscation",
                      lambda: batch.analyze(original, loose, code_mods,
                                                 fallback=_fb("batch"), fallback_text=fallback_text))
        if bat_res.get("scripts"):
            write_subresult(paths, "batch", bat_res)
            ran.append("batch")
            findings_total += bat_res.get("counts", {}).get("findings", 0)
        # PowerShell last: it also mines the commands VBScript / batch launch.
        code_mods.update({k: v for k, v in (("vbscript", vbs_res), ("batch", bat_res)) if v.get("scripts")})
        ps_res = run("powershell: extraction · layered deobfuscation",
                     lambda: powershell.analyze(original, loose, code_mods,
                                                      fallback=_fb("powershell"), fallback_text=fallback_text))
        if ps_res.get("scripts"):
            write_subresult(paths, "powershell", ps_res)
            ran.append("powershell")
            findings_total += ps_res.get("counts", {}).get("findings", 0)
        from .parsers import python as python_parser
        py_res = run("python: .py/.pyc · bytecode reader · behaviour rules",
                     lambda: python_parser.analyze(original, loose, code_mods,
                                                          fallback=_fb("python"), fallback_text=fallback_text))
        if py_res.get("scripts"):
            write_subresult(paths, "python", py_res)
            ran.append("python")
            findings_total += py_res.get("counts", {}).get("findings", 0)
        # AutoIt, AutoHotkey, Lua, Ruby, Perl, Tcl, shell, PHP… uploaded on their own
        from .parsers import genscript
        gs_lang = next((langdetect.GENSCRIPT[x] for x in fb_langs if x in langdetect.GENSCRIPT), None)
        if (original.suffix.lower() in genscript.LANGS and not disguised_top) or (scripting_fallback and (
                gs_lang or (not fb_langs and genscript.sniff(fallback_text or "")))):
            gs_res = run("script: AutoIt / Lua / Ruby / Perl / Tcl / shell / PHP · behaviour rules · literals",
                         lambda: genscript.analyze(original, lang=gs_lang))
            if gs_res.get("scripts"):
                gs_res["counts"] = {"findings": len(gs_res.get("findings") or []), "scripts": len(gs_res["scripts"])}
                write_subresult(paths, "script", gs_res)
                ran.append("script")
                findings_total += gs_res["counts"]["findings"]

    # Decrypted stages: what the analyzers above resolved (JS XOR results,
    # dropped payloads, base64 blobs that are files) becomes nested children,
    # re-analysed by whatever fits them — and recursively by the nested scanner.
    if run_scripting:
        from . import decrypted, nested
        dmods = {m: read_json(paths.subresult(m)) for m in ("javascript", "powershell", "vbscript", "batch", "python", "script", "html")}
        # files already in the nested tree (e.g. an attachment whose script is
        # also collected here) are not added again
        known = {((manifest.get("original") or {}).get("hashes") or {}).get("sha256", "")}

        def _shas(nodes):  # noqa: ANN001, ANN202
            for nd in nodes or []:
                known.add(nd.get("sha256") or "")
                _shas(nd.get("children"))
        prev_tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
        _shas([nd for nd in prev_tree if not nd.get("decrypted_from")])
        ditems = decrypted.write(decrypted.payloads_from({k: v for k, v in dmods.items() if v}, paths.root),
                                 paths.extracted_dir / decrypted.DIRNAME, known)
        try:                                  # a loader dropped with its encrypted data file (MSAP container)
            from . import msap
            ditems += msap.open_pairs(ditems, paths.extracted_dir / decrypted.DIRNAME / "msap")
        except Exception:  # noqa: BLE001
            pass
        for it in ditems:
            it.setdefault("source", "decrypted")
        if ditems:
            dres = run(f"decrypted: {len(ditems)} recovered stage(s) → nested analysis",
                       lambda: nested.scan_children(ditems, paths, unlock_ctx={"user": user_pw}))
            if dres.get("tree"):
                prev = read_json(paths.subresult("nested"))
                had = bool(prev and prev.get("tree"))
                merged = nested.merge(prev, dres)
                write_subresult(paths, "nested", merged)
                if "nested" not in ran:
                    ran.append("nested")
                findings_total += merged.get("counts", {}).get("findings", 0) - (
                    prev.get("counts", {}).get("findings", 0) if had else 0)

    # Byte ranges the analyst extracted in the Hex tab (raw or through a decode
    # recipe): re-created from their spec on every run, analysed as children.
    from . import hexview
    if hexview.load_extracts(paths.root) or (paths.extracted_dir / hexview.EXTRACT_DIR).exists():
        from . import nested
        hitems = hexview.materialize(paths.root, paths.extracted_dir)
        prev = read_json(paths.subresult("nested"))
        had = bool(prev and prev.get("tree"))
        if hitems:
            hres = run(f"hex: {len(hitems)} extracted selection(s) → nested analysis",
                       lambda: nested.scan_children(hitems, paths, unlock_ctx={"user": user_pw}))
            merged = nested.merge(prev, hres) if hres.get("tree") else prev
        else:
            merged = nested.drop_source(prev, "hex") if had else None
        if merged is not None:
            write_subresult(paths, "nested", merged)
            if merged.get("tree") and "nested" not in ran:
                ran.append("nested")
            findings_total += merged.get("counts", {}).get("findings", 0) - (
                prev.get("counts", {}).get("findings", 0) if had else 0)

    # Dynamic runs (Dynamic tab, WSL sandbox): their dumps and process-memory regions are analysed as children.
    try:
        from .dynamic import queue as dynq
        dyn_items = dynq.nested_items(paths)
    except Exception as exc:  # noqa: BLE001
        log.warning("Dynamic dumps of %s not listed: %s", paths.root.name, exc)
        dyn_items = []
    if dyn_items or (read_json(paths.subresult("nested")) or {}).get("tree"):
        from . import nested
        prev = read_json(paths.subresult("nested"))
        had = bool(prev and prev.get("tree"))
        if dyn_items:
            yres = run(f"dynamic: {len(dyn_items)} dump(s) / memory region(s) → nested analysis",
                       lambda: nested.scan_children(dyn_items, paths, unlock_ctx={"user": user_pw}))
            merged = nested.merge(prev, yres) if yres.get("tree") else prev
        else:
            merged = nested.drop_source(prev, "dynamic") if had and any(
                n.get("source") == "dynamic" for n in prev.get("tree") or []) else None
        if merged is not None:
            write_subresult(paths, "nested", merged)
            if merged.get("tree") and "nested" not in ran:
                ran.append("nested")
            findings_total += merged.get("counts", {}).get("findings", 0) - (
                prev.get("counts", {}).get("findings", 0) if had else 0)

    # Scripts analysed inside nested children -> the case's code tabs.
    try:
        _surface_nested_code(paths, ran)
    except Exception as exc:  # noqa: BLE001  (presentation only; never fail the case)
        log.warning("Could not surface nested code for %s: %s", paths.root.name, exc)

    code_children: list[dict[str, Any]] = []      # files the code analysis recovers (go:embed, streams)
    code_children += poly_children
    # Go Malware Intelligence — identification of every PE / ELF / Mach-O object
    # of the case (original + nested, after unpacking), before YARA / ML / C2 so
    # they can use it. Own parser + GoReSym contrast; never fails the case.
    try:
        from . import golang
        nested_go = (read_json(paths.subresult("nested")) or {}).get("tree") or []
        if golang.targets(paths.root, original, nested_go):
            gres = run("go: identification of every PE / ELF / Mach-O object (BuildInfo, pclntab, GoReSym)",
                       lambda: golang.analyze_case(paths.root, original, nested_go))
            code_children += gres.pop("_children", None) or []
            if gres.get("objects"):
                write_subresult(paths, "golang", gres)
                if "golang" not in ran:
                    ran.append("golang")
                findings_total += len(gres.get("findings") or [])
    except Exception as exc:  # noqa: BLE001
        log.warning("Go identification skipped for %s: %s", paths.root.name, exc)

    # .NET assemblies (original + nested): metadata, P/Invoke, APIs, resources,
    # user strings and obfuscators (dnfile). Never fails the case.
    try:
        from . import dotnet
        nested_dn = (read_json(paths.subresult("nested")) or {}).get("tree") or []
        dres = run(".net: metadata of every .NET assembly (types, P/Invoke, APIs, resources, strings, obfuscators)",
                   lambda: dotnet.analyze_case(paths.root, original, nested_dn))
        code_children += dres.pop("_children", None) or []          # managed resources → nested analysis
        if dres.get("objects"):
            write_subresult(paths, "dotnet", dres)
            if "dotnet" not in ran:
                ran.append("dotnet")
            findings_total += len(dres.get("findings") or [])
    except Exception as exc:  # noqa: BLE001
        log.warning(".NET analysis skipped for %s: %s", paths.root.name, exc)

    # Code analysis (Rizin + rz-ghidra) of native PE / ELF / Mach-O objects that
    # are not Go (those are done by the Go module) and not .NET. Never fails the case.
    try:
        from .codeanalysis import case as code_case
        nested_code = (read_json(paths.subresult("nested")) or {}).get("tree") or []
        if code_case.enabled() and _code_targets(paths, original, nested_code):
            cres = run("code: functions, priority and decompilation of native binaries (Rizin + rz-ghidra)",
                       lambda: code_case.analyze_native_case(paths.root, original, nested_code, _go_shas(paths)))
            code_children += cres.pop("_children", None) or []
            if cres.get("objects"):
                write_subresult(paths, "code", cres)
                if "code" not in ran:
                    ran.append("code")
                findings_total += len(cres.get("findings") or [])
    except Exception as exc:  # noqa: BLE001
        log.warning("Code analysis skipped for %s: %s", paths.root.name, exc)

    # Files hidden in the case's images (pixels / appended data) and in the
    # native resources of its PEs, with the case's strings as keys → nested.
    try:
        from . import hidden
        tree_now = (read_json(paths.subresult("nested")) or {}).get("tree") or []
        code_children += hidden.sweep(paths, original, tree_now, code_children)
        code_children += hidden.images(paths, original, tree_now, code_children)
    except Exception as exc:  # noqa: BLE001  (never fails the case)
        log.warning("hidden-payload sweep skipped for %s: %s", paths.root.name, exc)

    # Files recovered from the code (go:embed, compressed streams), managed
    # resources and hidden payloads → nested analysis. A stage can carry the next
    # one (a .NET loader whose Bitmap hides stage 2, which decrypts stage 3…): the
    # new .NET objects are analysed and their files / hidden payloads queued again,
    # a few rounds at most.
    for stage_round in range(STAGE_ROUNDS):
        if not code_children:
            break
        try:
            from . import nested
            label = "code resources" if stage_round == 0 else f"stage {stage_round + 1}"
            kres = run(f"{label}: {len(code_children)} embedded / hidden / extracted file(s) → nested analysis",
                       lambda: nested.scan_children(code_children, paths, unlock_ctx={"user": user_pw}))
            if kres.get("tree"):
                prev = read_json(paths.subresult("nested"))
                had = bool(prev and prev.get("tree"))
                merged = nested.merge(prev, kres, next_stage=stage_round > 0)
                write_subresult(paths, "nested", merged)
                if "nested" not in ran:
                    ran.append("nested")
                findings_total += merged.get("counts", {}).get("findings", 0) - (
                    prev.get("counts", {}).get("findings", 0) if had else 0)
        except Exception as exc:  # noqa: BLE001
            log.warning("Nested analysis of code resources failed for %s: %s", paths.root.name, exc)
            break
        code_children = _next_stage(paths, original, run, ran)

    # YARA, Machine Learning and C2 are on demand: their tabs have a Run button
    # that re-runs that module alone over every object of the case. A full
    # analysis keeps their previous results; DOCUTRACEX_AUTO_MODULES=yara,ml,c2
    # turns any of them back on automatically.
    auto = auto_modules() | case_engines(paths)
    for mod in ON_DEMAND:
        prev = read_json(paths.subresult(mod)) if mod not in auto else None
        if prev is not None and mod not in ran:
            ran.append(mod)
            if mod == "c2":
                findings_total += len(prev.get("findings") or [])
    if "yara" in auto:
        from .parsers import yara_scan
        yres = run("yara: loaded rules over every analysed object (original, extracted, nested, stages)",
                   lambda: yara_scan.analyze(original, paths.extracted_dir))
        if yres.get("rule_count"):
            yres["triage_only"] = True
            write_subresult(paths, "yara", yres)
            if "yara" not in ran:
                ran.append("yara")
        else:
            prev_yara = read_json(paths.subresult("yara"))
            if prev_yara and prev_yara.get("rule_count") and "yara" not in ran:
                ran.append("yara")
    if "ml" in auto:
        # Machine Learning (EMBER2024 LightGBM) on every PE / PDF / ELF object of the
        # case (original + nested, unpacked / debloated included). Like YARA: shown in
        # its own tab, a finding only once the analyst marks it.
        try:
            from .ml import ember_ml
            nested_tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
            if ember_ml.targets(paths.root, original, nested_tree):
                mres = run("ml: EMBER2024 LightGBM classifier on every PE / PDF / ELF object",
                           lambda: ember_ml.analyze_case(paths.root, original, nested_tree))
                write_subresult(paths, "ml", mres)
                if "ml" not in ran:
                    ran.append("ml")
        except Exception as exc:  # noqa: BLE001  (an optional layer never fails the case)
            log.warning("ML classification skipped for %s: %s", paths.root.name, exc)
    if family != "registry":
        # Hives / .reg files inside the sample (a triage collection zip, a dropper's .reg):
        # the same database and rules; their payloads are listed in the Registry tab.
        try:
            from . import hexview, registry
            tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
            regs = _registry_sources(paths, [(paths.root / f["path"], f["label"], f["path"])
                                             for f in hexview.list_files(paths.root, tree, "")
                                             if registry.is_registry_file(paths.root / f["path"])])
            if regs:
                rres = run("registry: hives / .reg found in the sample → case database · rules",
                           lambda: _registry(paths, regs)) or {}
                rfiles = rres.pop("_carved_paths", None) or []
                if rres:
                    write_subresult(paths, "registry", rres)
                    if "registry" not in ran:
                        ran.append("registry")
                    findings_total += rres.get("counts", {}).get("findings", 0)
                # the payloads kept in their values: scanned like any nested object, next to the
                # hives (a re-run replaces them, it does not list them twice)
                where = {c["file"]: c for c in rres.get("carved") or []}
                items = [{"path": f, "filename": n, "source": "registry", "recipe": [where.get(n, {}).get("how", "")],
                          "origin": f"registry value {where.get(n, {}).get('key', '')} :: {where.get(n, {}).get('name', '')}"}
                         for f, n in rfiles]
                if items:
                    from . import nested as nested_mod
                    rnest = run("nested: payloads stored in registry values",
                                lambda: nested_mod.scan_children(items, paths, unlock_ctx={"user": user_pw})) or {}
                    if rnest.get("tree"):
                        prev = read_json(paths.subresult("nested")) or {}
                        write_subresult(paths, "nested", nested_mod.merge(prev, rnest))
                        if "nested" not in ran:
                            ran.append("nested")
                        findings_total += rnest.get("counts", {}).get("findings", 0)
        except Exception as exc:  # noqa: BLE001
            log.warning("registry step skipped for %s: %s", paths.root.name, exc)
    if "c2" in auto:
        # C2 / implant configurations (Cobalt Strike, Metasploit, Remcos, AsyncRAT /
        # DcRAT / Quasar) over every object of the case, statically. Findings + IOCs.
        try:
            from . import c2 as c2_mod
            cres = run("c2: implant configurations (Cobalt Strike, Metasploit, Remcos, AsyncRAT/Quasar)",
                       lambda: c2_mod.analyze(original, paths.extracted_dir))
            write_subresult(paths, "c2", cres)
            if "c2" not in ran:
                ran.append("c2")
            findings_total += len(cres.get("findings") or [])
        except Exception as exc:  # noqa: BLE001
            log.warning("C2 configuration extraction skipped for %s: %s", paths.root.name, exc)
    # Network checks (on demand, Checks tab) are evidence too: kept as well.
    prev_net = read_json(paths.subresult("netcheck"))
    if prev_net and prev_net.get("checks"):
        if "netcheck" not in ran:
            ran.append("netcheck")
        findings_total += prev_net.get("counts", {}).get("findings", 0)

    overall_counts["findings"] = findings_total

    # Email verdict: the declarative rules that need the whole case (what the
    # attachments / links turned into), then the score → verdict.
    if "mailrules" in ran:
        try:
            from .parsers import mail_rules as _mr
            run("mailrules: verdict over the whole case", lambda: _mr.case_stage(paths.root))
        except Exception as exc:  # noqa: BLE001
            log.warning("email verdict skipped for %s: %s", paths.root.name, exc)

    # Common IOC extraction: a single phase AFTER all parsers, over their outputs.
    if ran:
        from . import ioc

        modules: dict[str, Any] = {}
        for m in ran:
            data = read_json(paths.subresult(m))
            if data is not None:
                modules[m] = data
        ioc_sources = ioc.sources_from_modules(modules)
        if scripting_fallback and fallback_text:
            ioc_sources.append({
                "module": "original",
                "location": f"original/{original.name}",
                "text": fallback_text,
            })
        ioc_result = run("ioc: common extractor (URLs, domains, IPs, hashes)",
                         lambda: ioc.extract(ioc_sources))
        rm = run("rmm: remote-access tools in the IOCs and the text (LOLRMM)",
                 lambda: _rmm(paths, modules, ioc_result, ioc_sources))
        _tenant_iocs(modules, ioc_result)
        _victim_iocs(modules, ioc_result)
        _drop_own_hashes(paths, ioc_result)
        if rm:
            modules["rmm"] = rm
        write_subresult(paths, "iocs", ioc_result)
        overall_counts["iocs"] = ioc_result.get("counts", {}).get("total", 0)
        steps[-1]["iocs"] = overall_counts["iocs"]
        ds = run("domains: similarity (look-alikes of your domains, brands and each other)",
                 lambda: _domainsim(paths, modules, ioc_result))
        if ds:
            modules["domainsim"] = ds

        # Consolidated findings with stable ids (source of truth for marks).
        # Written separately; never touches marks.json.
        from . import findings as findings_mod

        consolidated = run("findings: consolidation (stable ids for marks)",
                           lambda: findings_mod.consolidate(modules))
        write_subresult(paths, "findings", {"findings": consolidated,
                                            "counts": {"total": len(consolidated)}})
        # YARA hits count only once the analyst marks them
        from . import marks as marks_mod
        visible = len(marks_mod.counted(marks_mod.case_findings(paths)))
        overall_counts["findings"] = visible
        steps[-1]["findings"] = visible

        # Dump extracted code (VBA/JS/XLM) to files and persist the code_file
        # tags, so the UI can offer Folder/Download on the code panes.
        from . import codefiles
        for m in codefiles.annotate(modules, paths):
            write_subresult(paths, m, modules[m])

    _drop_stale_results(paths, ran, started)

    # Update summary.json (fast-read view) and the manifest.
    summary = read_json(paths.summary) or {}
    summary["counts"] = overall_counts
    summary["steps"] = steps
    summary["state"] = state
    summary["modules_run"] = ran
    summary["updated_utc"] = _now()
    write_json(paths.summary, summary)
    _remember_verdict(paths)

    manifest["state"] = state
    manifest["updated_utc"] = _now()
    manifest["analysis"] = {"modules_run": ran, "updated_utc": _now()}
    write_json(paths.manifest, manifest)

    log.info("Analyzed case %s (family=%s, modules=%s, state=%s)",
             case_root.name, family, ran, state)
    return {"modules_run": ran, "state": state, "counts": overall_counts}


def _go_shas(paths: CasePaths) -> set[str]:
    g = read_json(paths.subresult("golang")) or {}
    return {o.get("sha256") or "" for o in g.get("objects") or []
            if (o.get("result") or {}).get("state") in ("Confirmed", "Likely")}


def _code_targets(paths: CasePaths, original: Path, tree: list[dict[str, Any]]) -> bool:
    from . import golang
    return bool(golang.targets(paths.root, original, tree))


ON_DEMAND = ("yara", "ml", "c2")


def _short_reason(res: dict[str, Any]) -> str:
    """Why a step did not run / failed, in one line: the module's ``error`` / ``detail``,
    else the last line of its tool's stderr."""
    for k in ("error", "detail"):
        v = res.get(k)
        if v and isinstance(v, str):
            return " ".join(v.split())[:300]
    tool = res.get("tool")
    if isinstance(tool, dict):
        lines = [x.strip() for x in str(tool.get("stderr") or tool.get("error") or "").splitlines() if x.strip()]
        if lines:
            rc = tool.get("returncode")
            return ((f"exit {rc}: " if rc not in (None, 0) else "") + lines[-1])[:300]
        if tool.get("returncode") not in (None, 0):
            return f"exit {tool['returncode']}"
    return ""


def _engines_file(paths: Any) -> Path:
    return paths.root / "engines.json"


def set_case_engines(analysis_id: str, engines: Any) -> None:
    """The on-demand engines New analysis asked to run in this case's full analysis."""
    from .storage import CasePaths, write_json
    write_json(_engines_file(CasePaths(analysis_id)), sorted(e for e in engines if e in ON_DEMAND))


def case_engines(paths: Any) -> set[str]:
    try:
        return {e for e in (read_json(_engines_file(paths)) or []) if e in ON_DEMAND}
    except Exception:  # noqa: BLE001
        return set()


def auto_modules() -> set[str]:
    """On-demand modules that should still run in every full analysis."""
    raw = os.environ.get("DOCUTRACEX_AUTO_MODULES", "")
    return {m.strip().lower() for m in raw.split(",") if m.strip().lower() in ON_DEMAND}


# Modules that can be re-run in isolation over an existing case.
_RERUNNABLE = ("ooxml", "word", "excel", "powerpoint", "oletools", "msoffcrypto",
               "xlmdeobf", "embedscan", "didier", "email", "pdf", "yara", "ole",
               "officerules", "vbatools", "vipermonkey", "pdftools", "mailrules", "javascript", "rtf",
               "powershell", "vbscript", "batch", "shortcut", "msi", "python", "java", "onenote", "ml", "c2", "golang", "code", "dotnet")
# Modules whose findings feed the consolidated view (includes derived ones).
_COLLECTABLE = _RERUNNABLE + ("nested", "netcheck", "unlock", "archive", "devpkg", "file", "pyinstaller", "domainsim", "rmm",
                               "memdump", "registry", "qr", "html",
                               "officemalscanner")          # retired: analyses made before 1.414.0


def _registry_sources(paths: CasePaths, found: list[tuple[Path, str, str]]) -> list[tuple]:
    """Hives taken out of an archive keep their path in it: the label says where each came
    from (Users\\ana\\NTUSER.DAT) and its .LOG1 / .LOG2 are the ones of the same folder —
    extraction flattens folders, so same-named hives of several users are renamed."""
    entries = [e for e in (read_json(paths.subresult("archive")) or {}).get("entries") or []
               if e.get("stored_path") and e.get("name")]
    by_stored = {e["stored_path"]: e["name"].replace("\\", "/") for e in entries}
    by_name = {e["name"].replace("\\", "/").lower(): e["stored_path"] for e in entries}
    out: list[tuple] = []
    for path, label, rel in found:
        member = by_stored.get(rel)
        if not member:
            out.append((path, label))
            continue
        logs = [paths.root / by_name[k] for k in (f"{member.lower()}.log1", f"{member.lower()}.log2",
                                                  f"{member.lower()}.log") if k in by_name]
        out.append((path, f"archive › {member}", logs))
    return out


def _registry(paths: CasePaths, files: list[tuple]) -> dict[str, Any]:
    from . import registry
    return registry.analyze(files, paths.root, paths.extracted_dir / "registry")


def _rmm(paths: CasePaths, modules: dict[str, Any], ioc_result: dict[str, Any],
         sources: list[dict[str, Any]]) -> dict[str, Any] | None:
    """RMM tools: tags the IOCs of a product (in place) and finds the product names in the text."""
    try:
        from . import rmmintel
        cat = rmmintel.catalogue()
        cfgs: list[dict[str, Any]] = []
        obj_findings: list[dict[str, Any]] = []
        manifest = read_json(paths.manifest) or {}
        stored = (manifest.get("original") or {}).get("stored_path")
        if stored:                                 # every object through the C2 rmm extractor
            cfgs, obj_findings = rmmintel.objects_step(paths.root / stored, paths.extracted_dir, ioc_result,
                                                       modules.get("c2"))
        tagged = rmmintel.tag_iocs(ioc_result, cat)
        known = {"configs": list((modules.get("c2") or {}).get("configs") or []) + cfgs}
        res = rmmintel.mentions(sources, known, cat)
        res["tagged_iocs"] = tagged
        res["configs"] = cfgs
        # a product named in the text with its context says more than "product only" in the same file
        mentioned = {m["product"] for m in res.get("mentions") or []}
        drop = {c["finding_id"] for c in cfgs if c.get("kind") == "indicators" and c["family"][5:] in mentioned}
        res["configs"] = [c for c in cfgs if c["finding_id"] not in drop]
        obj_findings = [f for f, c in zip(obj_findings, cfgs) if c["finding_id"] not in drop]
        res["findings"] = obj_findings + res["findings"]
    except Exception as exc:  # noqa: BLE001  (never breaks the analysis)
        log.warning("RMM step skipped for %s: %s", paths.root.name, exc)
        res = {"module": "rmm", "status": "error", "error": str(exc)[:300], "findings": []}
    write_subresult(paths, "rmm", res)
    return res


def _drop_own_hashes(paths: CasePaths, ioc_result: dict[str, Any]) -> None:
    """The sample's own MD5 / SHA-1 / SHA-256 is no indicator found in it (an installer that
    names its output after its hash, a script that prints it): drop it from hash_like."""
    try:
        h = ((read_json(paths.manifest) or {}).get("original") or {}).get("hashes") or {}
        own = {str(v).lower() for v in h.values() if v}
        # and the hashes of every file found inside it (a PDF in a ZIP in the email…): a
        # tool reporting the file it analysed is no indicator either
        def walk(node: Any) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in ("sha256", "sha1", "md5") and isinstance(v, str) and len(v) in (32, 40, 64):
                        own.add(v.lower())
                    elif isinstance(v, (dict, list)):
                        walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
        walk(read_json(paths.subresult("nested")) or {})
        if not own:
            return
        before = len(ioc_result.get("iocs") or [])
        ioc_result["iocs"] = [i for i in ioc_result.get("iocs") or []
                              if not (i.get("type") == "hash_like" and str(i.get("value", "")).lower() in own)]
        if len(ioc_result["iocs"]) != before:
            counts: dict[str, int] = {}
            for i in ioc_result["iocs"]:
                counts[i["type"]] = counts.get(i["type"], 0) + 1
            counts["total"] = len(ioc_result["iocs"])
            ioc_result["counts"] = counts
    except Exception as exc:  # noqa: BLE001
        log.warning("own-hash filter skipped: %s", exc)


def _victim_iocs(modules: dict[str, Any], ioc_result: dict[str, Any]) -> None:
    """Addresses an HTML page carries prefilled are the victim's: their email IOC is tagged
    ``victim`` (the user's own mailbox — context, never one to block), added when the
    extractor did not see it (Base64), and compared with the recipients of the case's email."""
    try:
        found: list[tuple[str, str]] = []
        for v in (modules.get("html") or {}).get("victims") or []:
            found.append((v["address"], f"html/{v.get('where', '')}"))

        def walk(nodes: list[dict[str, Any]]) -> None:
            for n in nodes or []:
                for v in n.get("victims") or []:
                    found.append((v["address"], f"nested/{n.get('filename', '')}: {v.get('where', '')}"))
                walk(n.get("children") or [])
        walk((modules.get("nested") or {}).get("tree") or [])
        if not found:
            return
        addr = (modules.get("email") or {}).get("addresses") or {}
        rcpt = {str(a).lower() for k in ("to", "cc", "bcc") for a in (addr.get(k) or [])}
        by_value = {i["value"].lower(): i for i in ioc_result.get("iocs") or [] if i.get("type") == "email"}
        for a, where in found:
            a = a.lower()
            i = by_value.get(a)
            if i is None:
                i = {"type": "email", "value": a, "count": 1,
                     "occurrences": [{"module": "html", "location": where, "context": "prefilled in the page"}]}
                ioc_result.setdefault("iocs", []).append(i)
                by_value[a] = i
                counts = ioc_result.setdefault("counts", {})
                counts["email"] = counts.get("email", 0) + 1
                counts["total"] = counts.get("total", 0) + 1
            i["victim"] = {"where": where,
                           "recipient": (a in rcpt) if rcpt else None}
    except Exception as exc:  # noqa: BLE001  (never breaks the analysis)
        log.warning("victim IOCs skipped: %s", exc)


def _tenant_iocs(modules: dict[str, Any], ioc_result: dict[str, Any]) -> None:
    """The sender's Microsoft 365 tenant (ID, name, former domains) into the IOCs."""
    try:
        from . import tenantintel
        tenantintel.add_iocs(ioc_result, modules.get("mailrules"))
    except Exception as exc:  # noqa: BLE001  (never breaks the analysis)
        log.warning("tenant IOCs skipped: %s", exc)


def _domainsim(paths: CasePaths, modules: dict[str, Any], ioc_result: dict[str, Any]) -> dict[str, Any] | None:
    """Global domain similarity over every Domain IOC of the case (any file type)."""
    try:
        from . import appsettings, domainsim
        cfg = appsettings.email_settings()
        mail_f = list((modules.get("mailrules") or {}).get("findings") or [])
        mail_f += list((modules.get("email") or {}).get("findings") or [])
        res = domainsim.run(ioc_result, cfg["own_domains"], cfg["brands"], mail_f)
    except Exception as exc:  # noqa: BLE001  (never breaks the analysis)
        log.warning("domain similarity skipped for %s: %s", paths.root.name, exc)
        res = {"module": "domainsim", "status": "error", "error": str(exc)[:300], "matches": [], "findings": []}
    write_subresult(paths, "domainsim", res)
    return res


def _collect_modules(paths: CasePaths) -> dict[str, Any]:
    """Read every module sub-result present on disk for a case."""
    modules: dict[str, Any] = {}
    for name in _COLLECTABLE:
        data = read_json(paths.subresult(name))
        if data is not None:
            modules[name] = data
    return modules


def _recompute_derived(paths: CasePaths) -> tuple[int, int]:
    """Recompute IOC + consolidated findings from whatever modules exist.

    Never touches marks.json (findings keep stable ids, so marks still match).
    Returns (ioc_total, findings_total).
    """
    from . import findings as findings_mod
    from . import ioc

    modules = _collect_modules(paths)
    modules.pop("domainsim", None)
    modules.pop("rmm", None)
    sources = ioc.sources_from_modules(modules)
    ioc_result = ioc.extract(sources)
    rm = _rmm(paths, modules, ioc_result, sources)
    if rm:
        modules["rmm"] = rm
    _tenant_iocs(modules, ioc_result)
    _victim_iocs(modules, ioc_result)
    _drop_own_hashes(paths, ioc_result)
    write_subresult(paths, "iocs", ioc_result)
    ds = _domainsim(paths, modules, ioc_result)
    if ds:
        modules["domainsim"] = ds
    consolidated = findings_mod.consolidate(modules)
    write_subresult(paths, "findings", {"findings": consolidated,
                                        "counts": {"total": len(consolidated)}})
    from . import codefiles
    for m in codefiles.annotate(modules, paths):
        write_subresult(paths, m, modules[m])
    from . import marks as marks_mod      # YARA hits count once marked
    return ioc_result.get("counts", {}).get("total", 0), len(marks_mod.counted(marks_mod.case_findings(paths)))


def _remember_verdict(paths: CasePaths) -> None:
    """The level of the verdict, kept in the summary for the list of cases."""
    from . import verdict
    try:
        verdict.remember(paths)
    except Exception as exc:  # noqa: BLE001  (the case is analysed all the same)
        log.warning("verdict skipped for %s: %s", paths.root.name, exc)


def refresh_derived(paths: CasePaths, module: str) -> dict[str, Any]:
    """After an on-demand module wrote its result (e.g. a network check):
    recompute IOCs + consolidated findings and update the case summary."""
    ioc_total, findings_total = _recompute_derived(paths)
    summary = read_json(paths.summary) or {}
    ran = summary.get("modules_run", [])
    if module not in ran:
        ran.append(module)
    summary["modules_run"] = ran
    summary.setdefault("counts", {})
    summary["counts"]["iocs"] = ioc_total
    summary["counts"]["findings"] = findings_total
    summary["updated_utc"] = _now()
    write_json(paths.summary, summary)
    _remember_verdict(paths)
    manifest = read_json(paths.manifest)
    if manifest is not None:
        manifest.setdefault("analysis", {})["modules_run"] = ran
        manifest["analysis"]["updated_utc"] = _now()
        write_json(paths.manifest, manifest)
    return {"iocs": ioc_total, "findings": findings_total}


def _yara_oid(f: dict[str, Any], original: Path) -> str:
    loc = str(f.get("location", "")).removeprefix("yara:")
    return "original" if loc == "original" else loc


def _c2_oid(f: dict[str, Any], original: Path) -> str:
    loc = str(f.get("location", ""))
    return "original" if loc == original.name else loc


def _recount(res: dict[str, Any], key: str) -> None:
    res.setdefault("counts", {})["findings"] = len(res.get("findings") or [])
    if key == "configs":
        res["counts"]["configs"] = len(res.get("configs") or [])
    if res.get("findings") and res.get("status") == "ok":
        res["status"] = "ok_with_findings"


def run_module(case_root: Path, module: str) -> dict[str, Any]:
    """Re-run ONE parser/tool module over an existing case, then recompute the
    derived IOC + findings. Isolated: other modules' results are left as-is."""
    from . import toolrun
    with toolrun.case_scope(Path(case_root)):
        return _run_module(Path(case_root), module)


def _run_module(case_root: Path, module: str) -> dict[str, Any]:
    import time as _time
    _t0 = _time.perf_counter()
    _notify_step("start", {"step": f"rerun: {module}"})
    case_root = Path(case_root)
    paths = CasePaths(case_root.name, cases_dir=case_root.parent)
    manifest = read_json(paths.manifest)
    if manifest is None:
        raise FileNotFoundError(f"No case.json in {case_root}")
    if module not in _RERUNNABLE:
        raise ValueError(f"Module not re-runnable: {module!r}")

    true_original = paths.root / manifest["original"]["stored_path"]
    original = _subject(paths, true_original)
    declared_ext = manifest["original"].get("declared_extension", "")
    family = _effective_family(manifest, original, read_json(paths.subresult("unlock")) or {})
    ed = paths.extracted_dir

    if module == "ooxml":
        from .parsers import ooxml
        res = ooxml.analyze(original, ed)
    elif module in ("word", "excel", "powerpoint"):
        if declared_ext.lower() == ".xlsb":
            from .parsers import xlsb
            res = xlsb.analyze(original)
        else:
            from .parsers import office
            res = office.analyze(original, declared_ext, ed)
    elif module in ("officerules", "vbatools", "vipermonkey"):
        from .parsers import office_rules, vba_tools, vipermonkey
        fam = "ooxml" if family == "ooxml" else "ole"
        if module == "officerules":
            res = office_rules.analyze_ooxml(original) if fam == "ooxml" else office_rules.analyze_ole(original)
        else:
            olevba = ((read_json(paths.subresult("oletools")) or {}).get("tools") or {}).get("olevba") or {}
            if module == "vbatools":
                res = vba_tools.analyze(original, fam, bool(olevba.get("macros")), olevba.get("modules"),
                                        is_excel_binary=(fam == "ole" and declared_ext.lower() in (".xls", ".xlt", ".xla")))
            else:
                res = vipermonkey.analyze(original, ed)
    elif module == "rtf":
        from .parsers import rtf
        res = rtf.analyze(original, declared_ext, ed)
    elif module == "oletools":
        from .parsers import oletools_suite
        res = oletools_suite.analyze(original, ed)
    elif module == "msoffcrypto":
        from .parsers import crypto
        res = crypto.analyze(true_original, ed)
    elif module == "xlmdeobf":
        from .parsers import xlm
        res = xlm.analyze(original)
    elif module == "embedscan":
        from .parsers import embedscan
        res = embedscan.analyze(original, "ole" if family == "ole" else "ooxml", ed)
    elif module == "didier":
        from .parsers import didier
        fam = "ole" if declared_ext.lower() == ".msg" else (family or "ooxml")
        res = didier.analyze(original, fam)
    elif module == "email":
        from .parsers import mail
        res = mail.analyze(original, declared_ext, ed)
    elif module == "javascript":
        from .parsers import javascript
        mods = {m: read_json(paths.subresult(m)) for m in ("pdf", "pdftools", "email", "oletools")}
        res = javascript.analyze(original, ed, {k: v for k, v in mods.items() if v})
    elif module in ("powershell", "vbscript", "batch"):
        from .parsers import batch, powershell, vbscript
        mods = {m: read_json(paths.subresult(m))
                for m in ("oletools", "vipermonkey", "javascript", "word", "excel",
                          "powerpoint", "rtf", "email", "shortcut", "msi")}
        mods = {k: v for k, v in mods.items() if v}
        mod = {"powershell": powershell, "vbscript": vbscript, "batch": batch}[module]
        res = mod.analyze(original, ed, mods)
    elif module == "mailrules":
        # gmzpt
        from .parsers import mail_rules
        res = mail_rules.analyze(original, declared_ext, read_json(paths.subresult("email")) or {}, paths.root)
        write_subresult(paths, "mailrules", res)
        mail_rules.case_stage(paths.root)
        res = read_json(paths.subresult("mailrules")) or res
    elif module == "pdf":
        from .parsers import pdf as pdf_parser
        res = pdf_parser.analyze(original, ed)
    elif module == "pdftools":
        from .parsers import pdf_tools
        res = pdf_tools.analyze(original, read_json(paths.subresult("pdf")) or {})
    elif module == "yara":
        from .objects import merge_partial, take_selection
        from .parsers import yara_scan
        only = take_selection(paths, "yara")
        prev = read_json(paths.subresult("yara"))
        res = merge_partial(prev, yara_scan.analyze(original, ed, only), only,
                            {"scanned": lambda e: e.get("file") or "original",
                             "clean": lambda e: e.get("file") or "original",
                             "findings": lambda f: _yara_oid(f, original)})
        if only and prev:                                 # the files not scanned now are still in the result
            res["rules_info"] = {**(prev.get("rules_info") or {}), **(res.get("rules_info") or {})}
            res["match_count"] = sum(len(s.get("matches") or []) for s in res["scanned"])
            if "clean" in prev:
                res["files_scanned"] = len(res["scanned"]) + len(res["clean"])
        _recount(res, "findings")
    elif module == "ml":
        from .ml import ember_ml
        from .objects import merge_partial, take_selection
        only = take_selection(paths, "ml")
        res = merge_partial(read_json(paths.subresult("ml")),
                            ember_ml.analyze_case(paths.root, original,
                                                  (read_json(paths.subresult("nested")) or {}).get("tree") or [], only),
                            only, {"items": lambda e: e.get("stored_path") or "original"})
        if only:
            res["findings"] = [f for f in (ember_ml.finding_for(x) for x in res["items"]) if f]
            res["chain"] = ember_ml.chain_summary(res["items"])
            res["items"].sort(key=lambda x: -(x.get("score") if x.get("score") is not None else -1))
            res["status"] = "ok" if res["items"] else res.get("status")
            res.setdefault("counts", {}).update(objects=len(res["items"]),
                                                scored=sum(1 for x in res["items"] if x.get("status") == "ok"))
    elif module == "golang":
        from . import golang
        res = golang.analyze_case(paths.root, original,
                                  (read_json(paths.subresult("nested")) or {}).get("tree") or [])
    elif module == "dotnet":
        from . import dotnet
        res = dotnet.analyze_case(paths.root, original, (read_json(paths.subresult("nested")) or {}).get("tree") or [])
    elif module == "code":
        from .codeanalysis import case as code_case
        res = code_case.analyze_native_case(paths.root, original,
                                            (read_json(paths.subresult("nested")) or {}).get("tree") or [],
                                            _go_shas(paths))
    elif module == "c2":
        from . import c2 as c2_mod
        from .objects import merge_partial, take_selection
        only = take_selection(paths, "c2")
        res = merge_partial(read_json(paths.subresult("c2")), c2_mod.analyze(original, ed, only), only,
                            {"configs": lambda c: c.get("stored_path") or "original",
                             "findings": lambda f: _c2_oid(f, original)})
        _recount(res, "configs")
    elif module == "ole":
        from .parsers import ole_legacy
        res = ole_legacy.analyze(original, ed)
    elif module == "shortcut":
        from .parsers import shortcut
        res = shortcut.analyze(original, ed)
    elif module == "msi":
        from .parsers import msi
        res = msi.analyze(original, ed)
    elif module == "python":
        from .parsers import python
        res = python.analyze(original, ed, {})
    elif module == "java":
        from .parsers import java
        res = java.analyze(original, ed)
    elif module == "onenote":
        from .parsers import onenote
        res = onenote.extract(original, ed / "onenote")
        res.pop("_files", None)
    else:  # pragma: no cover
        raise ValueError(module)

    if res is None:
        raise ValueError(f"Module {module!r} not applicable to this case")
    written = res.get("module", module)
    if isinstance(res, dict):
        res.pop("_children", None)          # embedded files are re-scanned on a full re-run
    write_subresult(paths, written, res)

    ioc_total, findings_total = _recompute_derived(paths)
    summary = read_json(paths.summary) or {}
    ran = summary.get("modules_run", [])
    if written not in ran:
        ran.append(written)
    summary["modules_run"] = ran
    summary.setdefault("counts", {})
    summary["counts"]["iocs"] = ioc_total
    summary["counts"]["findings"] = findings_total
    rerun_rec = {"step": f"rerun: {written}", "status": res.get("status", "ok"),
                 "findings": res.get("counts", {}).get("findings", 0),
                 "duration_s": round(_time.perf_counter() - _t0, 3)}
    _notify_step("end", {**rerun_rec, "step": f"rerun: {module}"})
    summary["steps"] = [
        rerun_rec,
        {"step": "ioc: recompute", "status": "ok", "iocs": ioc_total},
        {"step": "findings: recompute", "status": "ok", "findings": findings_total},
    ]
    state = "completed"
    summary["state"] = state
    summary["updated_utc"] = _now()
    write_json(paths.summary, summary)
    _remember_verdict(paths)

    manifest["state"] = state
    manifest["updated_utc"] = _now()
    manifest.setdefault("analysis", {})["modules_run"] = ran
    manifest["analysis"]["updated_utc"] = _now()
    write_json(paths.manifest, manifest)
    log.info("Re-ran module %r on case %s (findings=%d)", written, case_root.name, findings_total)
    return {"module": written, "state": state,
            "counts": {"iocs": ioc_total, "findings": findings_total}}


_STEP_PREFIX = "@@DTX_STEP "


def _isolated(cmd: list[str], case_root: Path, timeout: float | None, listener) -> "subprocess.CompletedProcess[str]":  # noqa: ANN001
    """:func:`_run_portable` in the case's container (``isolation.py``) where there is one; the case says how it ran."""
    from . import isolation, native
    env = dict(native.subprocess_env() or os.environ)
    run = isolation.start(cmd, case_root, env)
    if run is not None:
        try:
            proc = _run_portable(run.cmd, timeout, listener, run.env)
        finally:
            run.close()
            isolation.sweep(case_root)
            isolation.share(case_root)                 # what is compared with other cases, done here
        why = isolation.failed(proc.returncode, proc.stderr)
        if why is None:
            isolation.note(case_root, True)
            return proc
        isolation.broken(why)                          # nothing ran: as before, unless isolation is required
    isolation.note(case_root, False)
    return _run_portable(cmd, timeout, listener, env)


def _run_portable(cmd: list[str], timeout: float | None, listener, env: dict[str, str]) -> "subprocess.CompletedProcess[str]":  # noqa: ANN001
    """Run the analysis on the portable interpreter, relaying its live step
    events (``@@DTX_STEP {json}`` lines on stderr) to ``listener`` as they
    happen, so the Tasks tab shows the steps of an analysis running in that
    separate process. Returns a CompletedProcess like ``subprocess.run``."""
    import json as _json
    import subprocess
    import threading

    from . import proctree

    env["DOCUTRACEX_STEP_EVENTS"] = "stderr"
    env["DOCUTRACEX_DEFER_BACKGROUND"] = "1"   # background jobs: started here when the child ends
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            encoding="utf-8", errors="replace", env=env, stdin=subprocess.DEVNULL, **proctree.popen_flags())
    tree = proctree.Tree(proc, proctree.memory_limit_mb(), proctree.cpu_limit_s(timeout))
    out_buf: list[str] = []
    err_buf: list[str] = []

    def pump_err() -> None:
        for line in proc.stderr:  # type: ignore[union-attr]
            if line.startswith(_STEP_PREFIX):
                if listener:
                    try:
                        ev = _json.loads(line[len(_STEP_PREFIX):])
                        listener(ev.get("event"), ev.get("rec") or {})
                    except Exception:  # noqa: BLE001
                        pass
            else:
                err_buf.append(line)

    def pump_out() -> None:
        for line in proc.stdout:  # type: ignore[union-attr]
            out_buf.append(line)

    readers = [threading.Thread(target=pump_err, daemon=True), threading.Thread(target=pump_out, daemon=True)]
    for t in readers:
        t.start()
    try:
        tree.wait(timeout, getattr(_step_local, "cancel", None))     # the tools it started end with it
    finally:
        tree.close()
        for t in readers:
            t.join(timeout=5)
    return subprocess.CompletedProcess(cmd, proc.returncode, "".join(out_buf), "".join(err_buf))


def run_analysis(case_root: Path, module: str | None = None) -> None:
    """Trigger analysis for a case, preferring the portable tool interpreter.

    With ``module`` set, re-runs only that module (isolated); otherwise the
    whole case.
    """
    import subprocess

    from . import proctree
    from .config import settings

    case_root = Path(case_root)
    portable = settings.portable_python()
    already = False
    if portable:
        try:
            already = portable.resolve() == Path(sys.executable).resolve()
        except OSError:
            already = False
    if portable and not already:
        # gmzpt
        cmd = [str(portable), "-m", "docutracex.analyze", str(case_root)]
        if module:
            cmd += ["--module", module]
        from . import flossbg
        flossbg.clear_requests(case_root)
        try:
            proc = _isolated(
                cmd, case_root,
                # Generous: every tool (incl. ViperMonkey emulation) runs per case;
                # no limit when trying every word of an email as a password.
                timeout=None if case_wordlist(CasePaths(case_root.name, cases_dir=case_root.parent)) else tmo(3600),
                listener=getattr(_step_local, "fn", None),
            )
        except subprocess.TimeoutExpired as exc:
            # The file held the separate process past its limit: never again inside the web
            # server, which the same file would hold too. Only this task fails.
            flossbg.clear_requests(case_root)
            msg = f"The analysis was stopped after {int(exc.timeout)} s without finishing (time limit)."
            log.warning("%s: %s", case_root.name, msg)
            raise RuntimeError(msg) from exc
        except proctree.Stopped as exc:
            flossbg.clear_requests(case_root)
            log.warning("%s: %s", case_root.name, exc)
            raise
        except OSError as exc:
            # The portable could not be launched at all (nothing was analysed yet): in-process.
            log.warning("Could not run analysis on portable: %s", exc)
        else:
            if proc.returncode == 0:
                # FLOSS / capa of a large binary: the child only requested them (it has ended,
                # and would have taken them along); they run here, in the web service
                try:
                    flossbg.launch_deferred(case_root)
                except Exception as exc:  # noqa: BLE001
                    log.warning("background jobs not started for %s: %s", case_root.name, exc)
                return
            flossbg.clear_requests(case_root)
            # The portable ran and died (e.g. 0xC0000005 native crash). Do NOT
            # repeat the same analysis inside the web server: the same input
            # would crash it too and close the whole app. Fail only this task.
            msg = (f"Analysis on portable failed (exit {proc.returncode} / "
                   f"0x{proc.returncode & 0xFFFFFFFF:08X}): {proc.stderr.strip()[-300:]}")
            if "MemoryError" in proc.stderr[-2000:] and (cap := proctree.memory_limit_mb()):
                msg = (f"The analysis ran out of memory (its limit is {cap} MB, all its tools together: "
                       "DOCUTRACEX_ANALYSIS_MEM_MB): the file may be crafted to exhaust it, or very large.")
            log.warning(msg)
            raise RuntimeError(msg)
        # fall through to in-process

    from . import isolation
    if isolation.mode() == "required" and not isolation.inside():
        raise isolation.Unavailable("The analysis was not started: it has to be isolated (Settings), and that needs the portable "
                                    "Python (python install.py)")
    try:
        if module:
            run_module(case_root, module)
        else:
            analyze_case(case_root)
    except Exception as exc:  # noqa: BLE001  (analysis failure must not break upload)
        log.warning("In-process analysis failed for %s: %s", case_root, exc)


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("usage: python -m docutracex.analyze <case_root> [--module NAME]")
        return 2
    from . import isolation
    isolation.enter()
    case_root = Path(argv[0])
    if os.environ.get("DOCUTRACEX_STEP_EVENTS") == "stderr":
        # running as the portable child of the web service: stream each step's
        # start/end to the parent (Tasks tab, live)
        import json as _json

        def _emit(event: str, rec: dict[str, Any]) -> None:
            print(_STEP_PREFIX + _json.dumps({"event": event, "rec": rec}, default=str),
                  file=sys.stderr, flush=True)
        set_step_listener(_emit)
    if "--module" in argv:
        idx = argv.index("--module")
        run_module(case_root, argv[idx + 1])
    else:
        analyze_case(case_root)
    return 0


if __name__ == "__main__":
    # Run through the canonical module, not this ``__main__`` copy: parsers
    # import ``docutracex.analyze`` (step progress, listeners), and two copies
    # of the module would each have their own per-thread state.
    from docutracex.analyze import main as _main
    raise SystemExit(_main())
