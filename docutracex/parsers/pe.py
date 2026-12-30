"""PE binaries (``.exe``/``.dll``/``.sys``/…): static triage with pefile.

Not a disassembler — a *static triage* that surfaces what the PE header and
tables already tell you, so a compiled binary is more than an opaque "use
another tool" note. First step: packer / installer detection and STATIC
unpacking (UPX, AutoIt, Inno, NSIS/SFX, Nuitka, Enigma VB — see
:mod:`unpack`); the unpacked files are analysed as children (Nested tab).
Then:

- header: machine, subsystem, DLL flag, compile timestamp (and anomalies);
- sections: size, Shannon entropy (packing), write+exec flags, packer names;
- imports: suspicious Win32 APIs grouped by behaviour (injection, download,
  dynamic resolution, process/exec, crypto, anti-debug);
- resources / overlay: an embedded PE (a dropper carrying a second stage),
  appended overlay data;
- TLS callbacks (early / anti-debug execution), Authenticode presence, and a
  version-info masquerade check (OriginalFilename vs the real name);
- **LIEF** (:mod:`lief_info`, own process): imphash, Rich header, PDB path,
  Authenticode verified, manifest, mitigations, checksum, forwarded exports,
  overlay entropy.

With **FLOSS** and **capa** provisioned (optional; Mandiant's standalone
binaries under ``tools/floss/`` and ``tools/capa/``) the static, obfuscated,
stack and tight strings FLOSS extracts are mined for IOCs, and capa's matched
capabilities become findings with their ATT&CK technique. Both are skipped for
PyInstaller bundles and packed/protected PEs (they would only see the stub;
when unpacked, they run on the unpacked file instead). Each run leaves a status
record (ok / skipped / not provisioned / timeout / error) so a missing result
is never silent. The sample never runs natively: capa is static; FLOSS
emulates decoding routines (vivisect) to recover strings.
"""

from __future__ import annotations

from contextvars import ContextVar

import hashlib
import math
import re
from pathlib import Path
from typing import Any

from ..logging_config import get_logger
from .. import attack_ids
from . import pe_rules

log = get_logger(__name__)

_MAX_BYTES = 64 * 1024 * 1024

# External static tools (FLOSS / capa): per-run time limits and output caps.
import os as _os
from ..config import tmo

FLOSS_TIMEOUT = int(_os.environ.get("DOCUTRACEX_FLOSS_TIMEOUT", str(tmo(1200))))   # 20 min x factor
# FLOSS arguments (besides --json / --quiet, which the parser needs):
# --large-file lifts FLOSS's 16 MB limit; -n 7 = minimum string length.
FLOSS_EXTRA_ARGS = ["--large-file", "-n", "7"]
# FLOSS's language-specific (Go / Rust) string extraction crashes on some PEs
# (FLOSS 3.2.0: "ValueError: bytes length not a multiple of item size" in
# get_struct_string_candidates_with_pointer_size, e.g. a .rdata whose size is
# not a multiple of the pointer size) and takes the whole run down with it.
# Then FLOSS is run once more without that phase (``--language none``, FLOSS
# 3.x) so the static / decoded / stack / tight strings are not lost.
FLOSS_NO_LANGUAGE_ARGS = ["--language", "none"]
_FLOSS_LANGUAGE_CRASH = ("get_struct_string_candidates", "bytes length not a multiple of item size",
                         "language_strings", "floss/language/")
CAPA_TIMEOUT = int(_os.environ.get("DOCUTRACEX_CAPA_TIMEOUT", str(tmo(1800))))   # 30 min x factor
_FLOSS_MAX_STRINGS = 7000      # strings kept in the module result (the Binary tab); all of them go to
                               # FLOSS's complete output (results/tool_output/floss.*.txt), see keep_floss_full
_CAPA_MAX_RULES = 100000       # every capability
# PyInstaller CArchive cookie (same as parsers.pyinstaller.MAGIC), searched in
# the file tail like analyze.py does.
_PYI_MAGIC = b"MEI\014\013\012\013\016"
_PYI_TAIL = 4 * 1024 * 1024

def _finding(rule: str, severity: str, detail: str, location: str,
             evidence: str = "", attack: str = "") -> dict[str, Any]:
    return {"tool": "pe", "rule": rule, "severity": severity,
            "detail": detail + (f" · {attack}" if attack else ""),
            "location": location, "evidence": evidence[:2000]}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 2)


HEARTBEAT_S = 5.0


class _Clock:
    """What the PE triage is doing, live in the Tasks tab ("PE triage · a.exe · FLOSS + capa
    running · 3m 05s") and afterwards as sub-steps: one row per tool with its time and status.
    Reporting never breaks the triage."""

    def __init__(self, rel: str, path: Path | None = None) -> None:
        import time as _t
        self._t = _t
        self.path = path
        self.name = Path(rel).name
        self.rows: list[dict[str, Any]] = []
        try:
            from ..analyze import step_progress_reporter
            self._report = step_progress_reporter()
        except Exception:  # noqa: BLE001
            self._report = lambda _d: None

    def say(self, what: str) -> None:
        try:
            self._report(f"PE triage · {self.name} · {what}")
        except Exception:  # noqa: BLE001
            pass

    def run(self, label: str, fn, status_of=None):  # noqa: ANN001, ANN201
        self.say(f"{label}…")
        t0 = self._t.perf_counter()
        res = fn()
        row = {"name": f"{self.name} · {label}", "chain": label, "depth": 1, "kind": "tool",
               "duration_s": round(self._t.perf_counter() - t0, 2), "status": "ok"}
        try:
            if status_of:
                row.update(status_of(res) or {})
        except Exception:  # noqa: BLE001
            pass
        self.rows.append(row)
        return res

    def tools(self, fn):  # noqa: ANN001, ANN201
        """FLOSS + capa (in parallel): a heartbeat every few seconds while they run, then a
        row each with their own time and status."""
        stop = _threading.Event()
        t0 = self._t.perf_counter()

        def beat() -> None:
            fmt = lambda x: f"{int(x) // 60}m {int(x) % 60:02d}s"  # noqa: E731
            while not stop.wait(HEARTBEAT_S):
                el = self._t.perf_counter() - t0
                st = live_state(self.path) if self.path is not None else {}
                done = [f"{n} done in {fmt(st[n] - st.get('start', st[n]))}" for n in ("FLOSS", "capa") if n in st]
                run = [n for n in ("FLOSS", "capa") if n not in st]
                prog = {n: live_progress(self.path, n.lower()) for n in run} if self.path is not None else {}
                what = "; ".join(f"{n}: {p}" for n, p in prog.items() if p)
                what = f" [{what}]" if what else ""
                if done and run:
                    self.say(f"{' + '.join(run)} running · {fmt(el)}{what} ({'; '.join(done)})")
                else:
                    self.say(f"FLOSS + capa running · {fmt(el)}{what}")
        self.say("FLOSS + capa…")
        th = _threading.Thread(target=beat, name="pe-tools-heartbeat", daemon=True)
        th.start()
        try:
            floss, capa = fn()
        finally:
            stop.set()
        wall = round(self._t.perf_counter() - t0, 2)
        for label, rec in (("FLOSS", floss), ("capa", capa)):
            st = str(rec.get("status") or "ok")
            cached = bool(rec.get("cached"))
            if cached:
                st, why = "ok", "from the cache (this exact file was analysed before)"
            elif rec.get("prefetched"):
                why = "started ahead while the rest of the case was scanned"
            else:
                why = ""
            detail = "; ".join(x for x in (str(rec.get("detail") or "")[:160], why) if x)
            self.rows.append({"name": f"{self.name} · {label}", "chain": label, "depth": 1, "kind": "tool",
                              "duration_s": 0 if cached else rec.get("duration_s", wall if st == "ok" else 0),
                              "status": st,
                              **({"detail": detail} if detail else {})})
        return floss, capa


def analyze(path: Path, rel: str, run_tools: bool = True, unpack_dir: Path | None = None,
            tools_budget_ok: bool = True) -> dict[str, Any]:
    """Static PE triage. ``run_tools`` enables the external tools (DIE, the
    unpackers, FLOSS, capa); ``unpack_dir`` is where a packed/installer PE is
    unpacked, and a padded PE debloated, next to it: the resulting files come
    back in ``item["_children"]`` (``{path, filename, origin, recipe,
    source}``) — the caller pops them and scans them as nested children. ``tools_budget_ok=False`` skips
    FLOSS/capa (used for the Nth nested PE so a big installer can't eat the
    whole case time limit)."""
    item: dict[str, Any] = {"kind": "pe", "file": rel, "findings": []}
    loc = f"file:{rel}"
    try:
        blob = path.read_bytes()[:_MAX_BYTES]
    except OSError as exc:
        item["error"] = str(exc)
        return item
    size = len(blob)
    item["size"] = size
    if blob[:2] != b"MZ":
        item["is_pe"] = False
        if blob[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00") and Path(rel).name.lower().startswith("icon."):
            # an MSI's Icon table: Windows Installer names its icon streams after the shortcut's
            # target (Icon._8F3….exe) — an icon, not a disguised program
            item["note"] = "MSI Icon-table stream (an icon named after the shortcut target)"
            return item
        item["findings"].append(_finding("pe_not_pe", "medium",
            f"'{Path(rel).suffix}' is not a PE image (no MZ header) — possible masquerade",
            loc, "", "T1036"))
        return item
    item["is_pe"] = True

    try:
        import pefile
    except Exception as exc:  # noqa: BLE001
        item["findings"].append(_finding("pe_image", "info",
            f"PE binary ({size} bytes) — pefile unavailable ({exc}); categorised only", loc))
        return item

    try:
        pe = pefile.PE(data=blob, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        ])
    except Exception as exc:  # noqa: BLE001
        item["findings"].append(_finding("pe_malformed", "medium",
            f"PE header present but malformed ({exc}) — possible anti-analysis", loc, "", "T1027"))
        return item

    f = item["findings"]
    strings_for_ioc: list[str] = []

    machine = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64", 0x1c4: "ARMv7"}.get(
        pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    subsystem = pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, "unknown")
    ts = pe.FILE_HEADER.TimeDateStamp
    repro = _reproducible(pe)
    compiled = "not a date (reproducible build: the timestamp is a hash)" if repro else _fmt_ts(ts)
    item.update(machine=machine, is_dll=is_dll, subsystem=subsystem, compiled=compiled, reproducible=repro,
                entrypoint=hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    f.append(_finding("pe_image", "info",
        f"PE {'DLL' if is_dll else 'EXE'} ({machine}, {subsystem}, {size} bytes, compiled {compiled})",
        loc, "", "T1204.002"))
    # a reproducible (deterministic) build stores a hash there, any value is normal
    if not repro and (ts == 0 or ts > 4_102_444_800 or (0 < ts < 946_684_800)):   # zero / >2100 / <2000
        f.append(_finding("pe_timestamp_anomaly", "low",
            f"suspicious compile timestamp ({ts})", loc, str(ts)))

    # --- sections: entropy, W+X, packer names ---
    sections = []
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = None
    high_entropy = 0
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        data = s.get_data()
        ent = _entropy(data)
        wx = bool(s.Characteristics & 0x80000000) and bool(s.Characteristics & 0x20000000)
        sections.append({"name": name, "vsize": s.Misc_VirtualSize, "rawsize": s.SizeOfRawData,
                         "entropy": ent, "wx": wx})
        if ent >= 7.2 and s.SizeOfRawData > 512:
            high_entropy += 1
        if wx:
            f.append(_finding("pe_section_wx", "medium",
                f"section '{name}' is writable AND executable (self-modifying / unpacking)",
                loc, name, "T1027"))
        packer = pe_rules.packer_of(name)
        if packer == "Enigma Protector" and b"EVB\0" in blob:
            packer = "Enigma Virtual Box"
        if packer and not any(x["rule"] == "pe_packer_section" for x in f):
            f.append(_finding("pe_packer_section", "medium",
                f"section '{name}' is named the way {packer} does (packed or protected program)", loc, name, "T1027.002"))
        if s.contains_rva(ep):
            ep_section = name
    item["sections"] = sections
    if high_entropy and high_entropy >= max(1, len(sections) // 2):
        f.append(_finding("pe_packed", "high",
            f"{high_entropy}/{len(sections)} sections have high entropy (≥7.2) — likely packed/encrypted",
            loc, "", "T1027.002"))
    if ep_section and ep_section.lower() not in (".text", "code") and ep_section.lower().lstrip("."):
        f.append(_finding("pe_entrypoint_section", "medium",
            f"entry point is in section '{ep_section}', not .text (packer/anomaly)", loc, ep_section, "T1027"))

    # --- imports ---
    dlls = [(entry.dll or b"").decode("latin-1", "replace") for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []]
    imported = pe_rules.import_names(pe)
    item["imports_dll"] = dlls
    item["imports_count"] = sum(len(entry.imports) for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
    for rule, sev, attack, label, apis in pe_rules.by_imports(imported):
        f.append(_finding(rule, sev, f"{label}: {', '.join(apis[:8])}", loc, ", ".join(apis[:20]), attack))
    dotnet = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress) if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 else False
    signed = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress)
    for rule, sev, attack, detail, ev in pe_rules.structure(pe, imported, size, dotnet=dotnet, signed=signed):
        f.append(_finding(rule, sev, detail, loc, ev, attack))
    disguise = pe_rules.disguised_name(Path(rel).name)
    if disguise:
        f.append(_finding("pe_disguised_name", "high", disguise[0], loc, Path(rel).name, disguise[1]))
    if not imported and not is_dll and not dotnet:       # (a 64-bit .NET program has none)
        f.append(_finding("pe_no_imports", "medium",
            "no readable imports (packed, or imports resolved dynamically / shellcode stub)",
            loc, "", "T1027.002"))
    try:
        pe_rules.commands(blob, lambda rule, sev, detail, ev: f.append(_finding(rule, sev, detail, loc, ev)))
    except Exception as exc:  # noqa: BLE001
        log.debug("commands of %s: %s", rel, exc)

    # --- exports (DLL) ---
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp is not None:
        names = [e.name.decode("latin-1", "replace") for e in exp.symbols if e.name]
        item["exports"] = names
        if any(n.lower() in ("dllregisterserver", "install", "start", "run", "main") for n in names):
            f.append(_finding("pe_dll_export", "info",
                f"DLL exports a likely entry: {', '.join(names[:6])}", loc, ", ".join(names[:10])))

    # --- TLS callbacks ---
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is not None and getattr(tls.struct, "AddressOfCallBacks", 0):
        f.append(_finding("pe_tls_callback", "low",
            "TLS callback(s) present — code runs before the entry point (anti-debug/early exec)",
            loc, "", "T1574"))

    # --- Authenticode ---
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    item["signed"] = bool(sec.VirtualAddress and sec.Size)
    if item["signed"]:
        f.append(_finding("pe_signed", "info", "carries an Authenticode signature (not verified here)", loc))

    # --- embedded PE in resources, overlay ---
    # (severity set after the Authenticode check below: a signed installer or
    # bootstrapper carrying its own binaries is normal)
    embedded_pe = _has_embedded_pe(pe, blob)
    overlay = pe.get_overlay_data_start_offset()
    if overlay is not None:
        before, after = overlay_parts(overlay, size, sec.VirtualAddress, sec.Size)
        item["overlay"] = {"offset": overlay, "before_signature": before, "after_signature": after}
        if before > 1024:
            f.append(_finding("pe_overlay", "low",
                f"overlay data appended after the last section ({before} bytes"
                + (", not counting the Authenticode signature" if item["signed"] else "") + ")", loc, str(before)))
        if after > 8:                            # beyond the 8-byte alignment padding
            f.append(_finding("pe_data_after_signature", "medium",
                f"{after} bytes appended after the Authenticode signature — outside what the signature "
                "covers (configuration stamped on a signed installer, or content added to a signed file)",
                loc, str(after), "T1027"))

    # --- version-info masquerade ---
    orig = _version_string(pe, "OriginalFilename")
    # Windows' API set files are all built as "apisetstub": tables without code
    api_set = (orig or "").lower() == "apisetstub" and not pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if orig and Path(rel).suffix and not api_set and not _same_name(orig, Path(rel).name) and not _tool_named(rel):
        f.append(_finding("pe_masquerade", "medium",
            f"OriginalFilename '{orig}' differs from the file name '{Path(rel).name}'",
            loc, orig, "T1036"))
    # --- export-name masquerade: a DLL called like a Windows / Visual C++ runtime DLL whose own export table
    # names another library (a Lua runtime shipped as vcruntime140.dll, a payload as version.dll) ---
    inner = _export_dll_name(pe)
    base = re.sub(r"^[0-9a-f]{8}_", "", Path(rel).name.lower())
    if inner and base.endswith(".dll") and not _same_name(inner, base) and not _tool_named(rel):
        from ..dynamic import setnames
        if setnames.RUNTIME.match(base) or setnames._SYSTEM.match(base):
            f.append(_finding("pe_masquerade", "high",
                f"named like a Windows / runtime DLL ('{Path(rel).name}') but its export table says it is "
                f"'{inner}': another library under a trusted name (side-loading or a bundled runtime in disguise)",
                loc, inner, "T1036.005"))
    for key in ("CompanyName", "ProductName", "OriginalFilename"):
        v = _version_string(pe, key)
        if v:
            strings_for_ioc.append(v)

    # --- LIEF: imphash, Rich header, PDB path, Authenticode verification,
    # manifest, mitigations, checksum, forwarded exports, overlay (own process).
    from . import lief_info
    clock = _Clock(rel, path)
    lf = clock.run("LIEF (imphash, Rich, PDB, signature)", lambda: lief_info.analyze(path, rel),
                   lambda r: {"status": r.get("status", "ok")} if isinstance(r, dict) else None)
    have = {x["rule"] for x in f}
    for x in lf.pop("findings", []):
        if x["rule"] == "lief_tls_callbacks" and "pe_tls_callback" in have:
            continue
        f.append(x)
    item["lief"] = lf
    try:                                     # a Rust binary: compiler, crates, the build machine's paths
        from .. import rustmeta
        rust = rustmeta.analyze(path)
        if rust:
            if not rust.get("rustc_version") and rust.get("rustc_commit"):
                rust["rustc_version"] = rustmeta._rustc_version(rust["rustc_commit"])
            item["rust"] = rust
            f.extend(rustmeta.findings(rust, loc, _finding))
    except Exception as exc:  # noqa: BLE001
        log.warning("rust metadata failed on %s: %s", rel, exc)
    try:
        from .. import fingerprints
        item["fingerprints"] = fingerprints.pe(lf)
    except Exception:  # noqa: BLE001  (presentation only)
        pass
    if embedded_pe:
        sig_ok = str(lf.get("signature_check") or "").upper().endswith("OK")
        if item["signed"] and sig_ok:
            f.append(_finding("pe_embedded_pe", "low",
                "embedded PE in a resource of a binary with a valid Authenticode signature — normal for "
                "installers and bootstrappers; what it carries is analysed as a child", loc, "", "T1027.009"))
        else:
            f.append(_finding("pe_embedded_pe", "medium" if item["signed"] else "high",
                "an embedded PE (MZ) was found in a resource — likely a dropper carrying a payload"
                + (" (signed, but the signature could not be verified)" if item["signed"] else ""),
                loc, "", "T1027.009"))
    projects = [p for p in lf.get("pdb") or [] if p.get("path")]
    if not projects:                                        # the debug entry was removed and the path stayed behind
        projects = [{"path": m[0].decode("latin-1")} for m in re.finditer(rb"[A-Za-z]:\\[\x20-\x7e]{3,200}?\.pdb(?![\w.])", blob)][:3]
    for p in projects:
        if p.get("path"):
            strings_for_ioc.append(p["path"])
            word = pe_rules.pdb_words(p["path"])
            if word:
                f.append(_finding("pe_pdb_words", "high", f"the project it was built from says what it is ('{word}')",
                                  loc, p["path"], "T1587.001"))

    # --- binary padding (T1027.001): strip the junk first; the real binary is
    # a nested child where the whole pipeline (unpack, FLOSS, capa…) runs.
    children: list[dict[str, Any]] = []
    deb: dict[str, Any] = {}
    if unpack_dir is not None and run_tools:
        from . import debloat_pe
        sha12 = hashlib.sha256(blob).hexdigest()[:12]
        out = unpack_dir.parent / "debloated" / sha12 / Path(rel).name
        try:
            deb = clock.run("debloat (binary padding)", lambda: debloat_pe.run(path, out),
                            lambda r: {"status": r.get("status", "ok"), "detail": r.get("detail", "")})
        except Exception as exc:  # noqa: BLE001  (never break the PE triage)
            deb = {"status": "error", "detail": str(exc)}
        item["debloat"] = deb
        if deb.get("status") == "debloated":
            f.append(debloat_pe.finding(deb, loc))
            children.append({"path": str(out), "filename": Path(rel).name, "source": "debloat",
                             "origin": f"debloated {Path(rel).name} ({deb.get('method')})",
                             "recipe": ["debloat", str(deb.get("method") or "")]})
    bloated = deb.get("status") == "debloated"

    # --- packer / installer: detect, then unpack STATICALLY (first, so the real
    # code is what FLOSS/capa/YARA/IOCs see). PyInstaller has its own pipeline.
    is_pyi = _is_pyinstaller(path)
    up: dict[str, Any] = {}
    if bloated:
        item["unpack"] = {"status": "skipped", "detail": "bloated: unpacking runs on the debloated child (Nested)",
                          "detected": [], "files": []}
    elif not is_pyi:
        from . import unpack
        try:
            dest = (unpack_dir / hashlib.sha256(blob).hexdigest()[:12]) if (unpack_dir and run_tools) else None
            up = clock.run("packer detection / static unpacking (DIE…)",
                           lambda: unpack.process(path, blob, pe, dest, use_die=run_tools),
                           lambda r: {"status": "ok" if r.get("status") in (None, "", "none") else r["status"],
                                      "detail": str(r.get("detail") or "")[:160]
                                      or ("no packer or installer detected" if r.get("status") in (None, "", "none")
                                          else "")})
        except Exception as exc:  # noqa: BLE001  (never break the PE triage)
            log.warning("packer detection/unpacking failed on %s: %s", rel, exc)
            up = {"status": "error", "detail": str(exc), "detected": [], "findings": []}
        files = up.pop("_files", [])
        for fp, fn in files:
            children.append({"path": fp, "filename": Path(fn).name, "source": "unpack",
                             "origin": f"unpacked from {Path(rel).name} ({up.get('tool') or up.get('family')})",
                             "recipe": ["unpack", str(up.get("family") or up.get("tool") or "")]})
        for x in up.get("findings", []):
            x["location"] = loc
            f.append(x)
        item["unpack"] = {k: v for k, v in up.items() if k != "findings"}
        if up.get("status") == "unpacked" and up.get("family") in unpack.INSTALLERS:
            _installer_context(f, up, item)
        if dest is not None and pe is not None and up.get("status") not in ("unpacked", "compiled") and not unpack._is_dotnet(pe):
            _emulated(blob, pe, dest / "emulated", item, f, children, loc, Path(rel).name, clock)

    # --- optional external static tools: FLOSS (strings) + capa (capabilities) ---
    if run_tools:
        skip_why = ""
        if bloated:
            skip_why = ("bloated (binary padding): FLOSS/capa run on the debloated binary instead — "
                        "see the Nested tab")
        elif is_pyi:
            skip_why = ("PyInstaller bundle: FLOSS/capa would only see the bootloader — "
                        "the payload logic is in the Python tab")
        elif up.get("status") == "unpacked":
            skip_why = (f"packed ({up.get('detail', '')}): FLOSS/capa run on the unpacked "
                        f"file(s) instead — see the Nested tab")
        elif up.get("status") in ("detected", "failed", "not_provisioned", "no_static"):
            skip_why = (f"packed/protected and not unpacked ({up.get('detail', '')}): "
                        f"FLOSS/capa would only see the stub")
        elif not tools_budget_ok:
            skip_why = "skipped: FLOSS/capa budget for this case already used (nested PE)"
        if skip_why:
            item["floss"] = {"status": "skipped", "detail": skip_why}
            item["capa"] = {"status": "skipped", "detail": skip_why}
        else:
            if _background_floss(path):
                # large: capa now, FLOSS as a background task (the case does not wait for it)
                from .. import flossbg
                # FLOSS first: it starts in the background before capa runs, not after
                floss = flossbg.start(_bg_root.get(), path, Path(rel).name, _sha(path) or "")
                clock.rows.append({"name": f"{clock.name} · FLOSS", "chain": "FLOSS", "depth": 1, "kind": "tool",
                                   "duration_s": 0, "status": "background",
                                   "detail": "running in the background (Tasks): the case did not wait for it; "
                                             "its strings, IOCs and findings arrive when it ends"})
                if CAPA_BACKGROUND and not _capa_cached(path):
                    # capa too: its capabilities (ATT&CK) reach the findings when it ends
                    capa = flossbg.start_capa(_bg_root.get(), path, Path(rel).name, _sha(path) or "", loc)
                    clock.rows.append({"name": f"{clock.name} · capa", "chain": "capa", "depth": 1, "kind": "tool",
                                       "duration_s": 0, "status": "background",
                                       "detail": "running in the background (Tasks): its capabilities and "
                                                 "ATT&CK reach the findings when it ends"})
                else:
                    capa = clock.run("capa", lambda: _capa_only(path),
                                     lambda r: {"status": r.get("status", "ok"),
                                                "detail": str(r.get("detail") or "")[:160]})
                if complete_needed(path):
                    # the fast analysis first; the complete one after it adds what it finds
                    item["vivisect_full"] = flossbg.start_complete(
                        _bg_root.get(), path, Path(rel).name, _sha(path) or "", loc,
                        [floss.get("task_id") or "", capa.get("task_id") or "" if capa.get("background") else ""])
                    clock.rows.append({"name": f"{clock.name} · complete analysis", "chain": "vivisect",
                                       "depth": 1, "kind": "tool", "duration_s": 0, "status": "background",
                                       "detail": "FLOSS and capa run first on a fast analysis; the complete one "
                                                 "follows in the background and adds what it finds"})
            else:
                floss, capa = clock.tools(lambda: tools_for(path))
            floss_strings = floss.pop("strings", [])
            item["floss"] = floss
            keep_floss_full(floss, floss_strings, Path(rel).name)
            if floss_strings:
                item["floss_strings"] = floss_strings[:_FLOSS_MAX_STRINGS]
                strings_for_ioc.extend(floss_strings)
                counts = floss.get("counts", {})
                # FIX: include static in the finding summary
                f.append(_finding("pe_floss_strings", "info",
                    f"FLOSS extracted {len(floss_strings)} string(s): "
                    f"{counts.get('static', 0)} static, "
                    f"{counts.get('decoded', 0)} decoded, "
                    f"{counts.get('stack', 0)} stack, "
                    f"{counts.get('tight', 0)} tight",
                    loc))

            item["capa"] = capa
            f.extend(capa_findings(capa, loc))

    if children:
        item["_children"] = children
    item["_strings_sample"] = strings_for_ioc[:200]
    try:
        pe.close()
    except Exception:  # noqa: BLE001
        pass
    if clock.rows:
        item["timings"] = clock.rows          # → sub-steps of the step (popped by the caller)
    return item


# What an installer stub always looks like: once the app recognised the installer and
# opened it, these say "installer", not "packed / anti-debug" — the payload is in Nested.
_INSTALLER_NORMAL = {
    "lief_overlay_encrypted": "the installer's compressed payload (opened: see Nested)",
    "pe_overlay": "the installer's payload (opened: see Nested)",
    "pe_entrypoint_section": "Delphi start-up code (.itext), as in every Inno Setup stub",
    "pe_tls_callback": "the compiler's TLS data (Delphi), as in every Inno Setup stub",
    "lief_tls_callbacks": "the compiler's TLS data (Delphi), as in every Inno Setup stub",
    "lief_checksum_mismatch": "installers are commonly built / signed without updating the PE checksum",
}


def _installer_context(findings: list[dict[str, Any]], up: dict[str, Any], item: dict[str, Any]) -> None:
    """Lower the stub's usual traits to info, saying why (only for an installer the app opened)."""
    delphi = any(s.get("name") == ".itext" for s in item.get("sections") or [])
    for x in findings:
        why = _INSTALLER_NORMAL.get(x.get("rule", ""))
        if not why or x.get("severity") == "info":
            continue
        if x["rule"] in ("pe_entrypoint_section", "pe_tls_callback", "lief_tls_callbacks") and not (
                delphi and up.get("family") == "inno"):
            continue
        x["severity"] = "info"
        x["detail"] = f"{x['detail']} — expected: {why}"


def _fmt_ts(ts: int) -> str:
    import datetime
    if not ts:
        return "0"
    try:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return str(ts)


def overlay_parts(overlay: int, size: int, cert_off: int, cert_size: int) -> tuple[int, int]:
    """(bytes of overlay before the Authenticode signature, bytes after it).

    pefile / LIEF count the certificate table as overlay — it sits after the
    sections — so a signed file always "has an overlay" of high entropy (the
    PKCS#7 blob). The signature is not an overlay: only what is around it is."""
    if not cert_off or not cert_size or cert_off < overlay or cert_off >= size:
        return max(0, size - overlay), 0
    end = min(size, cert_off + cert_size)
    return cert_off - overlay, size - end


# Imports every C / C++ runtime brings in: alone they are no lead.
def _reproducible(pe: Any) -> bool:
    """A reproducible / deterministic build (debug entry IMAGE_DEBUG_TYPE_REPRO):
    the linker writes a hash where the compile timestamp would be."""
    try:
        return any(getattr(d.struct, "Type", None) == 16 for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or [])
    except Exception:  # noqa: BLE001
        return False


def _export_dll_name(pe: Any) -> str:
    """The DLL's own name in its export directory ('' when none or not a usable name)."""
    try:
        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            pe.parse_data_directories(directories=[0])
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        raw = exp.name if exp is not None else None
    except Exception:  # noqa: BLE001
        return ""
    name = (raw or b"").decode("ascii", "replace").strip().rsplit("\\", 1)[-1]
    return name if re.fullmatch(r"[A-Za-z0-9._ -]{1,100}\.dll", name, re.IGNORECASE) else ""


def _same_name(orig: str, name: str) -> bool:
    """OriginalFilename vs the file's name, tolerant of what extraction does to names:
    a prefix (resource namespace, ``<sha>_``), a cut from either end, another extension."""
    o, n = orig.lower().strip(), name.lower().strip()
    if o == n or n.endswith(o) or o.endswith(n) or re.fullmatch(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", Path(n).stem):
        return True                      # (a file called by its hash was renamed by whoever collected it)
    so, sn = Path(o).stem, Path(n).stem
    return len(so) >= 4 and (so in n or (len(sn) >= 6 and sn in so))


# Folders where the app names the files itself (resources, hidden payloads, carved
# data): their names are labels, not names an attacker chose.
_TOOL_DIRS = ("hidden", "dotnet_resources", "carved", "images", "stego")


def _tool_named(rel: str) -> bool:
    parts = Path(rel).parts[:-1]
    if any(p in _TOOL_DIRS for p in parts):
        return True
    # stages DocuTraceX recovered from scripts without a name of their own ("decrypted_js-drop_<sha>.exe")
    return bool(re.match(r"decrypted_[\w-]+_[0-9a-f]{8}\.\w+$", Path(rel).name))


def _has_embedded_pe(pe: Any, blob: bytes) -> bool:
    try:
        rsrc = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if rsrc is None:
            return False
        for t in rsrc.entries:
            for nm in getattr(t.directory, "entries", []) or []:
                for lang in getattr(nm.directory, "entries", []) or []:
                    d = lang.data.struct
                    off = pe.get_offset_from_rva(d.OffsetToData)
                    if blob[off:off + 2] == b"MZ" and blob[off:off + 64].find(b"PE\x00\x00") == -1:
                        # MZ at the start of a resource; a nested stub often has PE later too
                        return True
                    if blob[off:off + 2] == b"MZ":
                        return True
    except Exception:  # noqa: BLE001
        return False
    return False


def _version_string(pe: Any, key: str) -> str:
    try:
        for fi in getattr(pe, "FileInfo", []) or []:
            for entry in fi:
                if getattr(entry, "Key", b"") == b"StringFileInfo":
                    for st in entry.StringTable:
                        for k, v in st.entries.items():
                            if k.decode("latin-1", "replace") == key:
                                return v.decode("latin-1", "replace")
    except Exception:  # noqa: BLE001
        pass
    return ""


def _emulated(blob: bytes, pe: Any, out: Path, item: dict[str, Any], f: list[dict[str, Any]], children: list[dict[str, Any]],
              loc: str, name: str, clock: Any) -> None:
    """What the program decrypts by itself, with its decryption routines on an emulated CPU: only if it is turned on."""
    from .. import appsettings
    if not appsettings.emulate_decryption():
        return
    from ..emulation import decrypt
    if why := decrypt.allowed():
        item["emulation"] = {"status": "skipped", "detail": why}
        return
    try:
        rec = clock.run("decryption routines, emulated", lambda: decrypt.recover(pe, blob, out),
                        lambda r: {"status": r["status"], "detail": r["detail"]})
    except Exception as exc:  # noqa: BLE001  (never break the PE triage)
        log.warning("emulating the decryption of %s failed: %s", name, exc)
        item["emulation"] = {"status": "error", "detail": str(exc)}
        return
    for path, fn in rec.pop("_files"):
        children.append({"path": path, "filename": fn, "source": "unpack", "origin": f"decrypted from {name} (emulated routine)",
                         "recipe": ["unpack", "emulation"]})
    for x in rec["findings"]:
        x["location"] = loc
        f.append(x)
    item["emulation"] = {k: v for k, v in rec.items() if k != "findings"}


def _is_pyinstaller(path: Path) -> bool:
    """True if the PyInstaller CArchive cookie is in the file tail (same check
    as analyze.py). FLOSS/capa are skipped then: they only see the bootloader."""
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            fh.seek(max(0, size - _PYI_TAIL))
            return _PYI_MAGIC in fh.read()
    except OSError:
        return False


# FLOSS / capa run by vivtools.py report their phase and n / N functions in a progress file,
# and FLOSS keeps its strings so far in a partial file: per binary + tool while the run lasts.
_live_runs: dict[tuple[str, str], dict[str, Path]] = {}
_live_lock = __import__("threading").Lock()


def _live_files(path: Path, name: str, cache: Path) -> dict[str, Path]:
    import uuid
    d = cache / "live"
    d.mkdir(parents=True, exist_ok=True)
    tag = uuid.uuid4().hex[:12]
    files = {"progress": d / f"{tag}.{name}.progress.json", "partial": d / f"{tag}.{name}.partial.json"}
    with _live_lock:
        _live_runs[(str(path), name)] = files
    return files


def _live_done(path: Path, name: str) -> None:
    with _live_lock:
        files = _live_runs.pop((str(path), name), None)
    if files:
        files["progress"].unlink(missing_ok=True)
        if name != "floss":
            files["partial"].unlink(missing_ok=True)
        else:                                       # kept until _take_partial reads it (timeout)
            with _live_lock:
                _partials[str(path)] = files["partial"]


_partials: dict[str, Path] = {}


def _take_partial(path: Path) -> str:
    with _live_lock:
        f = _partials.pop(str(path), None)
    if f is None:
        return ""
    try:
        return f.read_text(encoding="utf-8")
    except OSError:
        return ""
    finally:
        f.unlink(missing_ok=True)


def live_progress(path: Path, name: str) -> str:
    """"stack strings 1200/4800" while ``name`` (floss / capa) runs on ``path``; "" otherwise."""
    import json
    with _live_lock:
        files = _live_runs.get((str(path), name))
    if not files:
        return ""
    try:
        p = json.loads(files["progress"].read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    total = int(p.get("total") or 0)
    return f"{p.get('phase', '')}" + (f" {int(p.get('done') or 0)}/{total}" if total else "")


def _run_tool(name: str, exe: Path | None, args: list[str], path: Path,
              timeout: int | None, cancel: Any = None) -> tuple[dict[str, Any], str]:
    """Run a standalone tool binary on ``path``. Returns (status record, stdout).

    The record always has ``status`` (ok / not_provisioned / timeout / error)
    and a human ``detail``, so the Binary tab can say why a result is missing.
    Failures are logged; never raises.
    """
    from .. import isolation
    from ..proctools import run_bounded

    if exe is None:
        return ({"status": "not_provisioned",
                 "detail": f"{name} not provisioned (tools/{name}/) — run "
                           f"scripts/setup_portable_python.py"}, "")
    # Hard limit + whole-tree kill: a standalone floss.exe / capa.exe is PyInstaller onefile
    # (bootloader + child); a plain subprocess.run could hang on the orphan.
    cmd = [str(exe), *args, str(path)]
    case = None if isolation.inside() else isolation.case_of(path)     # from the web service (background, Deep FLOSS): its container
    if case is not None and not isolation.usable():
        case = None
    if exe.suffix == ".py":       # vivtools.py: the libraries on the portable Python (-I: isolated)
        from ..config import settings
        py = settings.portable_python()
        if py is None:
            return {"status": "not_provisioned", "detail": "portable Python not provisioned"}, ""
        cache = isolation.cache_dir(case)
        own = ["--cache", str(cache / "viv")]
        if name == "capa" and settings.capa_rules_dir():
            own += ["--rules", str(settings.capa_rules_dir())]
        if _vivfast.get():
            own += ["--fast", "1"]
        live = _live_files(path, name, cache)
        own += ["--progress", str(live["progress"])]
        if name == "floss":
            own += ["--partial", str(live["partial"])]
        cmd = [str(py), "-I", str(exe), name, *own, "--", *[a for a in args if a != "--"], str(path)]
        if name == "floss":       # FLOSS's own "--" (its options take several values) stays last
            cmd = [*cmd[:-1], "--", str(path)]
    try:
        r = isolation.bounded(cmd, case, timeout, cancel) if case is not None else \
            run_bounded(cmd, timeout, cancel=cancel) if cancel is not None else run_bounded(cmd, timeout)
    finally:
        _live_done(path, name)
    part = _take_partial(path) if exe.suffix == ".py" and name == "floss" else ""
    if r.get("timed_out") and part:                # what FLOSS had found when its time ran out
        if part:
            log.warning("%s timed out after %ss on %s: keeping its partial results", name, timeout, path.name)
            return ({"status": "ok", "partial": True, "duration_s": r.get("duration_s", timeout),
                     "detail": f"{name} timed out after {timeout}s"}, part)
    if r.get("cancelled"):
        return {"status": "cancelled", "detail": f"{name} cancelled by the analyst",
                "duration_s": r.get("duration_s")}, ""
    if r.get("timed_out"):
        log.warning("%s timed out after %ss on %s", name, timeout, path.name)
        return ({"status": "timeout", "detail": f"{name} timed out after {timeout}s",
                 "duration_s": r.get("duration_s", timeout)}, "")
    if r.get("error"):
        log.warning("%s could not run on %s: %s", name, path.name, r["error"])
        return {"status": "error", "detail": f"{name} could not run: {r['error']}"}, ""
    rec: dict[str, Any] = {"status": "ok", "returncode": r["rc"], "duration_s": r["duration_s"]}
    if r["rc"] != 0 or not (r.get("out") or "").strip():
        err = (r.get("err") or "").strip()[-400:]
        log.warning("%s failed on %s (exit %s): %s", name, path.name, r["rc"], err)
        rec.update(status="error",
                   detail=f"{name} exited {r['rc']}" + (f": {err}" if err else ""))
        return rec, ""
    return rec, r["out"]


# --- FLOSS + capa scheduling -----------------------------------------------------
# Both tools analyse the whole binary on their own (vivisect), so on one PE they
# run at the same time, and the PEs of a nested batch are started ahead
# (``prefetch``) on a small pool while the rest of the scan goes on: when the
# PE triage reaches its tools the results are usually ready. The pool size is
# bounded (each binary = 2 tool processes; vivisect is memory-hungry):
# DOCUTRACEX_TOOLS_PARALLEL binaries at once (default 2, never above CPUs - 1).
import threading as _threading  # noqa: E402
import time as _time  # noqa: E402
from concurrent.futures import Future, ThreadPoolExecutor  # noqa: E402

_pool: ThreadPoolExecutor | None = None
_pending: dict[str, Future] = {}
_lock = _threading.Lock()
PREFETCH_MAX = 64


def _tools_workers() -> int:
    from ..objects import workers
    try:
        cap = int(_os.environ.get("DOCUTRACEX_TOOLS_PARALLEL", "2"))
    except ValueError:
        cap = 2
    return workers(cap, cap)


# FLOSS's "tight strings" (emulating every tight loop) is what takes minutes — hours on
# large, code-dense binaries. The automatic run skips them (decoded + stack + static strings
# stay); the code analysis runs them on its priority functions, and *Deep FLOSS* (Code view)
# on every function with no time limit. DOCUTRACEX_FLOSS_LARGE_MB=N keeps them on files up to
# N MB (0, the default: never in the automatic run).
FLOSS_LARGE_BYTES = int(_os.environ.get("DOCUTRACEX_FLOSS_LARGE_MB", "0")) * 1024 * 1024
FLOSS_LARGE_ARGS = ["--no", "tight"]
# Valid Authenticode from these publishers = library / runtime code (python3x.dll,
# vcruntime, Qt…): FLOSS / capa would spend minutes on code nobody suspects.
# DOCUTRACEX_TOOLS_SKIP_TRUSTED=0 analyses them anyway.
TRUSTED_PUBLISHERS = (
    "Microsoft Corporation", "Microsoft Windows", "Python Software Foundation", "Oracle America", "Google LLC",
    "Mozilla Corporation", "Adobe Inc.", "Intel Corporation", "NVIDIA Corporation", "VMware, Inc.", "Broadcom Inc.",
    "The Qt Company", "Apple Inc.", "Dell Inc.", "Cisco Systems", "Amazon.com Services LLC", "JetBrains s.r.o.",
    "OpenJS Foundation", "Node.js Foundation", "Advanced Micro Devices", "Citrix Systems", "Zoom Video Communications",
)


def _trusted_signer(path: Path) -> str | None:
    """Publisher name when ``path`` has a VALID Authenticode signature from a
    trusted publisher (verified by Windows; elsewhere nothing is skipped)."""
    if _os.environ.get("DOCUTRACEX_TOOLS_SKIP_TRUSTED", "1") == "0":
        return None
    try:
        from . import authenticode
        res = authenticode.verify(path)
    except Exception:  # noqa: BLE001
        return None
    if res.get("status") != "valid":
        return None
    subj = str((res.get("signer") or {}).get("subject") or "")
    org = next((v.strip() for k, v in (x.split("=", 1) for x in subj.split(",") if "=" in x)
                if k.strip().upper() in ("O", "CN") and any(t.lower() == v.strip().lower() for t in TRUSTED_PUBLISHERS)), None)
    return org


def _tool_id(exe: Path | None) -> str:
    if exe is not None and exe.suffix == ".py":          # the libraries: their pinned versions
        from ..config import settings
        return f"lib:{settings.FLOSS_LIB}:{settings.CAPA_LIB}:rules-{settings.CAPA_RULES_VERSION}"
    try:
        st = exe.stat() if exe else None
        return f"{exe.name}:{st.st_size}:{int(st.st_mtime)}" if st else "none"
    except OSError:
        return "none"


def _cache_file(sha: str, tool: str) -> Path:
    from ..isolation import cache_dir
    return cache_dir() / sha[:2] / f"{sha}.{tool}.json"


def _cache_get(path: Path, tool: str, exe: Path | None, extra: list[str]) -> dict[str, Any] | None:
    import json
    sha = _sha(path)
    if not sha:
        return None
    try:
        got = json.loads(_cache_file(sha, tool).read_text(encoding="utf-8"))
        if got.get("_key") == f"{_tool_id(exe)}|{' '.join(extra)}":
            rec = got["record"]
            rec["cached"] = True
            return rec
    except (OSError, ValueError, KeyError):
        pass
    return None


def _cached(path: Path, tool: str, exe: Path | None, extra: list[str], run) -> dict[str, Any]:  # noqa: ANN001
    """A FLOSS / capa result by SHA-256 across cases (same tool build, same
    options): a re-analysis, or the same DLL in another case, is instant."""
    import json
    sha = _sha(path)
    key = f"{_tool_id(exe)}|{' '.join(extra)}"
    f = _cache_file(sha, tool) if sha else None
    got = _cache_get(path, tool, exe, extra)
    if got is not None:
        return got
    rec = run()
    if f is not None and rec.get("status") == "ok" and not rec.get("partial"):   # partial: run again next time
        try:
            f.parent.mkdir(parents=True, exist_ok=True)
            tmp = f.with_suffix(".tmp")
            tmp.write_text(json.dumps({"_key": key, "record": rec}, default=str), encoding="utf-8")
            tmp.replace(f)
        except OSError:
            pass
    return dict(rec)


# FLOSS / capa of a binary in flight: when each started and finished (monotonic), keyed by
# SHA-256, so the PE triage's heartbeat can say which one is still running.
_live: dict[str, dict[str, float]] = {}


def _live_for(path: Path) -> dict[str, float]:
    sha = _sha(path) or str(path)
    with _lock:
        rec = _live.setdefault(sha, {})
        rec.setdefault("start", _time.monotonic())
        if len(_live) > 256:                       # never grows without bound
            for k in list(_live)[:128]:
                _live.pop(k, None)
        return rec


def live_state(path: Path) -> dict[str, float]:
    with _lock:
        return dict(_live.get(_sha(path) or str(path)) or {})


def _floss_plan(path: Path) -> tuple[str, list[str]]:
    """Which FLOSS run a file gets: (cache key, extra args). Tight strings off unless the
    file is under DOCUTRACEX_FLOSS_LARGE_MB; a Deep FLOSS already run on it is reused."""
    from ..config import settings
    try:
        large = path.stat().st_size > FLOSS_LARGE_BYTES or FLOSS_LARGE_BYTES == 0
    except OSError:
        large = False
    if large and _cache_get(path, "floss_full", settings.floss_executable(), []) is not None:
        return "floss_full", []         # the analyst already ran Deep FLOSS on it: reuse that
    return ("floss", FLOSS_LARGE_ARGS) if large else ("floss", [])


def floss_full_text(floss: dict[str, Any], strings: list[str], name: str) -> str:
    """FLOSS's complete output of one binary, as text: the decoded / stack / tight strings
    with the function that builds or decodes them, then every string it found."""
    out = [f"# FLOSS {floss.get('version') or ''} — {name}", str(floss.get("detail") or ""), ""]
    loc = [x for x in floss.get("located") or [] if isinstance(x, dict)]
    for kind in ("decoded", "stack", "tight"):
        items = [x for x in loc if str(x.get("kind", "")).startswith(kind)]
        out += [f"## {kind} strings ({len(items)})", ""]
        for x in items:
            fn, rt = x.get("function"), x.get("routine")
            where = " ".join(p for p in ((f"function 0x{fn:x}" if isinstance(fn, int) else ""),
                                          (f"routine 0x{rt:x}" if isinstance(rt, int) else "")) if p)
            out.append(f"{x.get('string')}\t[{where}]" if where else str(x.get("string")))
        out.append("")
    out += [f"## all strings ({len(strings)}: static, language, decoded, stack, tight)", ""]
    out += [str(s) for s in strings]
    return "\n".join(out) + "\n"


def keep_floss_full(floss: dict[str, Any], strings: list[str], name: str, case_root: Path | None = None) -> None:
    """Keep FLOSS's complete output in the case (``floss["output_full"]``): the module result
    keeps the first strings for the UI, the export and the Markdown report read them all."""
    if floss.get("status") != "ok" and not strings:
        return
    from .. import toolrun
    try:
        full = toolrun.keep_full(floss_full_text(floss, strings, name), f"floss {name}", case_root)
    except Exception:  # noqa: BLE001  (an export only)
        full = None
    if full:
        floss["output_full"] = full
        floss["strings_total"] = len(strings)


def floss_record(path: Path, cancel: Any = None, fast: bool = False) -> dict[str, Any]:
    """The automatic FLOSS run of one file on its own (the background job), cached like
    the one ``_both`` runs. ``fast``: on the fast vivisect analysis (a complete result
    already cached is used instead)."""
    from ..config import settings
    key, fextra = _floss_plan(path)
    exe = settings.floss_executable()
    if fast and fast_capable() and _cache_get(path, key, exe, fextra) is None:
        tok = _vivfast.set(True)
        try:
            rec = dict(_cached(path, key, exe, [*fextra, FAST_KEY], lambda: _run_floss(path, fextra, cancel=cancel)))
        finally:
            _vivfast.reset(tok)
        rec["fast"] = True
    else:
        rec = dict(_cached(path, key, exe, fextra, lambda: _run_floss(path, fextra, cancel=cancel)))
    if fextra and rec.get("status") == "ok":
        rec["tight_skipped"] = True
    return rec


def _floss_cached(path: Path) -> bool:
    from ..config import settings
    key, fextra = _floss_plan(path)
    return _cache_get(path, key, settings.floss_executable(), fextra) is not None


def capa_findings(capa: dict[str, Any], loc: str) -> list[dict[str, Any]]:
    """Only capabilities that matter for triage become findings (low+); the full list
    (incl. "info" ones) is shown in the Binary tab."""
    out = []
    for cap in capa.get("capabilities", []):
        sev = _capa_severity(cap)
        if sev == "info":
            continue
        attack = ", ".join(a["id"] for a in cap.get("attack", []) if a.get("id"))
        out.append(_finding("pe_capa_capability", sev,
                            f"capa: {cap['name']}" + (f" [{cap['namespace']}]" if cap.get("namespace") else ""),
                            loc, f"{cap.get('matches', 0)} match(es)", attack))
    return out


# capa goes to the background with FLOSS (large binaries): DOCUTRACEX_CAPA_BACKGROUND=0 keeps it inline
CAPA_BACKGROUND = _os.environ.get("DOCUTRACEX_CAPA_BACKGROUND", "1") != "0"


def _capa_cached(path: Path) -> bool:
    from ..config import settings
    return _cache_get(path, "capa", settings.capa_executable(), []) is not None


def _capa_only(path: Path, cancel: Any = None, fast: bool = False) -> dict[str, Any]:
    from ..config import settings
    exe = settings.capa_executable()
    run = lambda: _run_capa(path, cancel) if cancel is not None else _run_capa(path)  # noqa: E731
    if fast and fast_capable() and _cache_get(path, "capa", exe, []) is None:
        tok = _vivfast.set(True)
        try:
            rec = dict(_cached(path, "capa", exe, [FAST_KEY], run))
        finally:
            _vivfast.reset(tok)
        rec["fast"] = True
        return rec
    return dict(_cached(path, "capa", exe, [], run))


# The case's own binary above this size gets FLOSS as a background job (flossbg): the case
# does not wait for it. 0 disables. Set by msi.analyze for the top-level file only.
FLOSS_BACKGROUND_BYTES = int(float(_os.environ.get("DOCUTRACEX_FLOSS_BACKGROUND_MB", "2")) * 1024 * 1024)
_bg_root: ContextVar[Path | None] = ContextVar("dtx_floss_bg_root", default=None)

# Fast vivisect analysis for the background FLOSS / capa of a large binary: without the
# per-function emulation pass (amd64.emulation / i386.calling), ~10x faster (34 min → 3 on
# a 6 MB x64 binary) at the cost of a few results; the complete analysis then runs in the
# background and adds what it finds (flossbg.start_complete). DOCUTRACEX_VIVISECT_FAST=0: off.
VIVISECT_FAST = _os.environ.get("DOCUTRACEX_VIVISECT_FAST", "1") != "0"
FAST_KEY = "vivisect-fast"
_vivfast: ContextVar[bool] = ContextVar("dtx_vivfast", default=False)


def fast_capable() -> bool:
    """The fast analysis exists only for the libraries (vivtools.py), not a standalone .exe."""
    from ..config import settings
    exe = settings.floss_executable()
    return VIVISECT_FAST and exe is not None and exe.suffix == ".py"


def complete_needed(path: Path) -> bool:
    """A fast result is (or will be) all the case has: the complete analysis must follow."""
    from ..config import settings
    key, fextra = _floss_plan(path)
    return fast_capable() and (_cache_get(path, key, settings.floss_executable(), fextra) is None
                               or _cache_get(path, "capa", settings.capa_executable(), []) is None)


def tight_cached(path: Path, addrs: list[int]) -> bool:
    from ..config import settings
    hexes = [hex(a) for a in sorted(set(int(a) for a in addrs))[:PRIORITY_TIGHT_MAX]]
    return _cache_get(path, "floss_tight", settings.floss_executable(), ["--only", "tight", "--functions", *hexes]) \
        is not None


def background_size(path: Path) -> bool:
    """Large enough for FLOSS work to go to the background (and the tools are there)."""
    try:
        return bool(FLOSS_BACKGROUND_BYTES) and path.stat().st_size > FLOSS_BACKGROUND_BYTES and _tools_available()
    except OSError:
        return False


def _background_floss(path: Path) -> bool:
    if _bg_root.get() is None or not FLOSS_BACKGROUND_BYTES or not _tools_available():
        return False
    try:
        if path.stat().st_size <= FLOSS_BACKGROUND_BYTES:
            return False
    except OSError:
        return False
    sha = _sha(path)
    with _lock:
        if sha in _pending:
            return False
    return not _floss_cached(path) and _trusted_signer(path) is None


def _both(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """FLOSS and capa on one binary: from the cache when this exact file was
    analysed before, skipped for libraries signed by a trusted publisher, else
    both at the same time (two processes), FLOSS without tight strings on large files."""
    from ..config import settings
    pub = _trusted_signer(path)
    if pub:
        why = (f"signed by {pub} (valid Authenticode): library / runtime code — FLOSS/capa skipped to save time "
               f"(DOCUTRACEX_TOOLS_SKIP_TRUSTED=0 analyses it)")
        return {"status": "skipped", "detail": why, "trusted_signer": pub}, \
               {"status": "skipped", "detail": why, "trusted_signer": pub}
    key, fextra = _floss_plan(path)
    large = bool(fextra) or key == "floss_full"
    live = _live_for(path)

    def timed(name: str, fn):  # noqa: ANN001, ANN202
        def go():  # noqa: ANN202
            try:
                return fn()
            finally:
                live[name] = _time.monotonic()        # this one is done: the heartbeat says so
        return go
    with ThreadPoolExecutor(max_workers=2) as ex:
        ff = ex.submit(timed("FLOSS", lambda: _cached(
            path, key, settings.floss_executable(),
            fextra, lambda: _run_floss(path, fextra) if fextra else _run_floss(path))))
        cf = ex.submit(timed("capa", lambda: _cached(path, "capa", settings.capa_executable(), [],
                                                     lambda: _run_capa(path))))
        floss = ff.result()
        if large and fextra and floss.get("status") == "ok":
            floss["note"] = ("tight strings skipped in the automatic run (they emulate every tight loop: "
                             "minutes to hours); decoded, stack and static strings extracted. The code analysis "
                             "runs them on its priority functions; Deep FLOSS (Code view) on every function, "
                             "with no time limit")
            floss["tight_skipped"] = True
        return floss, cf.result()


PRIORITY_TIGHT_MAX = int(_os.environ.get("DOCUTRACEX_FLOSS_PRIORITY_FUNCS", "128") or 128)


def tight_on_functions(path: Path, addrs: list[int], cancel: Any = None) -> dict[str, Any]:
    """FLOSS tight strings of only these functions (``--only tight --functions``):
    what a large file skipped on the whole binary, recovered where it matters.
    Cached by SHA-256 + function list like the full run."""
    from ..config import settings
    addrs = sorted(set(int(a) for a in addrs))[:PRIORITY_TIGHT_MAX]
    if not addrs:
        return {"status": "skipped", "detail": "no priority function"}
    hexes = [hex(a) for a in addrs]

    def run() -> dict[str, Any]:
        # FLOSS releases call the filter --functions; newer builds --analyze-functions
        kw = {"cancel": cancel} if cancel is not None else {}
        r = _run_floss(path, ["--only", "tight", "--functions", *hexes], **kw)
        if r.get("status") == "error" and "unrecognized arguments" in str(r.get("detail") or ""):
            r = _run_floss(path, ["--only", "tight", "--analyze-functions", *hexes], **kw)
        return r
    extra = ["--only", "tight", "--functions", *hexes]
    rec = _cached(path, "floss_tight", settings.floss_executable(), extra, run)
    rec.pop("strings", None)
    rec["functions"] = len(addrs)
    return rec


def full_floss(path: Path, cancel: Any = None) -> dict[str, Any]:
    """Deep FLOSS: every string type, tight strings on every function, with NO time limit
    (it takes what it takes; ``cancel`` stops it). Cached: the next analysis of the file
    reuses it instead of the lighter automatic run."""
    from ..config import settings
    return _cached(path, "floss_full", settings.floss_executable(), [],
                   lambda: _run_floss(path, timeout=None, cancel=cancel))


def _sha(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _worth_prefetch(path: Path) -> bool:
    """A PE whose tools will most likely run: not PyInstaller, not obviously
    packed (an executable section near entropy 8), not huge. A wrong guess only
    costs a background run; the triage still decides."""
    try:
        if path.stat().st_size > 64 * 1024 * 1024 or _is_pyinstaller(path):
            return False
        import pefile
        pe = pefile.PE(str(path), fast_load=True)
        try:
            if getattr(pe, "OPTIONAL_HEADER", None) is None:
                return False
            for sec in pe.sections:
                if sec.Characteristics & 0x20000000 and sec.SizeOfRawData > 4096 and sec.get_entropy() > 7.3:
                    return False
            return True
        finally:
            pe.close()
    except Exception:  # noqa: BLE001
        return False


def _tools_available() -> bool:
    from ..config import settings
    return settings.floss_executable() is not None or settings.capa_executable() is not None


def prefetch(paths: list[Path]) -> int:
    """Start FLOSS + capa in the background for the PEs of a batch that is about
    to be scanned. Returns how many were queued."""
    if not _tools_available():
        return 0
    global _pool
    n = 0
    for p in paths:
        try:
            with Path(p).open("rb") as fh:
                if fh.read(2) != b"MZ":
                    continue
        except OSError:
            continue
        if not _worth_prefetch(Path(p)):
            continue
        sha = _sha(Path(p))
        with _lock:
            if not sha or sha in _pending or len(_pending) >= PREFETCH_MAX:
                continue
            if _pool is None:
                _pool = ThreadPoolExecutor(max_workers=_tools_workers(), thread_name_prefix="floss-capa")
            _pending[sha] = _pool.submit(_both, Path(p))
            n += 1
    return n


def tools_for(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """FLOSS + capa records of one PE: the prefetched run if there is one
    (waiting for it), else both now, concurrently."""
    sha = _sha(path)
    with _lock:
        fut = _pending.pop(sha, None) if sha else None
    if fut is not None:
        try:
            floss, capa = fut.result()
            floss = dict(floss)
            if "strings" in floss:
                floss["strings"] = list(floss["strings"])
            floss["prefetched"] = capa["prefetched"] = True
            return floss, dict(capa)
        except Exception as exc:  # noqa: BLE001
            log.warning("prefetched FLOSS/capa failed on %s: %s", path.name, exc)
    return _both(path)


def _run_floss(path: Path, extra: list[str] | None = None, timeout: int | None = -1,
               cancel: Any = None) -> dict[str, Any]:
    """FLOSS (standalone binary): static / decoded / stack / tight strings.
    Returns a status record plus ``strings`` (list[str]) when it ran."""
    import json

    from ..config import settings

    exe = settings.floss_executable()
    args = ["--json", "--quiet", *FLOSS_EXTRA_ARGS, *(extra or [])]
    # "--" before the sample: --no / --only / --analyze-functions take several
    # values (nargs="+") and would swallow the path otherwise
    tmo_s = FLOSS_TIMEOUT if timeout == -1 else timeout        # None: no limit (Deep FLOSS)
    rec, out = _run_tool("floss", exe, [*args, "--"], path, tmo_s, cancel)
    retry_note = ""
    if rec["status"] == "error" and _floss_language_crash(rec.get("detail") or ""):
        # Only this known crash is retried (never a timeout, a missing tool or
        # any other error), and only once.
        first = rec.get("detail") or ""
        log.info("floss: language-specific string extraction crashed on %s; "
                 "retrying with --language none", path.name)
        rec, out = _run_tool("floss", exe, [*args, *FLOSS_NO_LANGUAGE_ARGS, "--"], path, tmo_s, cancel)
        if rec["status"] != "ok":
            rec["detail"] = (f"{rec.get('detail') or 'floss failed'} (retried with --language none "
                             f"after a Go/Rust string extraction crash; first run: {first[-160:]})")
            return rec
        retry_note = ("Go/Rust (language-specific) string extraction crashed in FLOSS, "
                      "so it ran again without it (--language none)")
    if rec["status"] != "ok":
        return rec
    try:
        data = json.loads(out)
    except ValueError as exc:
        log.warning("floss returned non-JSON output on %s: %s", path.name, exc)
        rec.update(status="error", detail=f"floss output is not JSON ({exc})")
        return rec
    strings: list[str] = []
    counts: dict[str, int] = {}
    block = data.get("strings") or {}
    # FIX: include static_strings — previously omitted, causing the bulk of
    # FLOSS output to be silently discarded. decoded/stack/tight are kept too.
    # Rust / Go keep their strings back to back without a NUL: FLOSS's language strings are
    # them split apart; the static strings that merely glue several of them together (the
    # blob .rdata reads as) are left out, or their URLs would run into the next string
    lang = [x for x in block.get("language_strings") or [] if isinstance(x, dict) and isinstance(x.get("string"), str)]
    lang_offs = sorted(int(x["offset"]) for x in lang if isinstance(x.get("offset"), int))
    import bisect

    def glued(x: Any) -> bool:
        if not lang_offs or not isinstance(x, dict) or not isinstance(x.get("offset"), int):
            return False
        a = int(x["offset"])
        b = a + len(str(x.get("string") or "").encode("utf-8", "replace"))
        return bisect.bisect_left(lang_offs, b) - bisect.bisect_left(lang_offs, a) >= 2
    for key in ("static_strings", "language_strings", "decoded_strings", "stack_strings", "tight_strings"):
        items = [x for x in (block.get(key) or []) if not (key == "static_strings" and glued(x))]
        vals = [x.get("string") if isinstance(x, dict) else x for x in items]
        vals = [v for v in vals if isinstance(v, str) and v.strip()]
        if key != "language_strings" or vals:
            counts[key.split("_")[0]] = len(vals)
        strings.extend(vals)
    rec["counts"] = counts
    meta = data.get("metadata") or {}
    if lang or str(meta.get("language") or "") not in ("", "unknown"):
        rec["language"] = str(meta.get("language") or "")
        if meta.get("language_version") and meta.get("language_version") != "unknown":
            rec["language_version"] = str(meta["language_version"])
    # decoded / stack / tight strings with the function that builds or decodes
    # them, so the code analysis can show them next to that function
    located = []
    for key in ("decoded_strings", "stack_strings", "tight_strings"):
        for s in block.get(key) or []:
            if isinstance(s, dict) and isinstance(s.get("string"), str) and s["string"].strip():
                fn = s.get("function") if isinstance(s.get("function"), int) else s.get("decoding_routine")
                located.append({"kind": key.split("_")[0], "string": s["string"],
                                "function": fn if isinstance(fn, int) else None,
                                "routine": s.get("decoding_routine") if isinstance(s.get("decoding_routine"), int) else None})
    if located:
        rec["located"] = located
    rec["version"] = str((data.get("metadata") or {}).get("version") or "")
    # FIX: detail now reflects all four categories including static
    rec["detail"] = (f"{len(strings)} string(s): {counts.get('static', 0)} static, "
                     + (f"{counts['language']} {rec.get('language') or 'language'} (split), " if counts.get("language") else "")
                     + f"{counts.get('decoded', 0)} decoded, "
                     f"{counts.get('stack', 0)} stack, "
                     f"{counts.get('tight', 0)} tight")
    if retry_note:
        rec["detail"] += f" · {retry_note}"
        rec["language_strings"] = "disabled (crashed)"
    if rec.get("partial"):
        phases = [k for k in ("static", "stack", "tight", "decoded") if counts.get(k)]
        rec["detail"] = (f"PARTIAL — FLOSS timed out after {rec.get('duration_s') or '?'}s; kept what it had "
                         f"found ({', '.join(phases) or 'nothing'}): " + rec["detail"])
    rec["strings"] = strings
    return rec


def _floss_language_crash(detail: str) -> bool:
    """True when FLOSS died in its language-specific (Go / Rust) string
    extraction — the one failure worth a retry with ``--language none``."""
    d = detail.lower()
    return any(m.lower() in d for m in _FLOSS_LANGUAGE_CRASH)


def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _run_capa(path: Path, cancel: Any = None) -> dict[str, Any]:
    """capa (standalone binary, embedded rules): matched capabilities with their
    namespace, ATT&CK and MBC ids. Returns a status record plus
    ``capabilities`` (list of dicts) when it ran."""
    import json

    from ..config import settings

    rec, out = _run_tool("capa", settings.capa_executable(), ["-j", "-q"], path, CAPA_TIMEOUT, cancel)
    if rec["status"] != "ok" and _is_elf(path) and any(x in str(rec.get("detail") or "")
                                                       for x in ("--os linux", "exited 18")):
        # an ELF that does not say which OS it is for (no ABI note / interpreter): Linux
        rec, out = _run_tool("capa", settings.capa_executable(), ["-j", "-q", "--os", "linux"], path,
                             CAPA_TIMEOUT, cancel)
        if rec["status"] == "ok":
            rec["os_assumed"] = "linux"
    if rec["status"] != "ok":
        return rec
    try:
        data = json.loads(out)
    except ValueError as exc:
        log.warning("capa returned non-JSON output on %s: %s", path.name, exc)
        rec.update(status="error", detail=f"capa output is not JSON ({exc})")
        return rec
    caps: list[dict[str, Any]] = []
    for name, rm in (data.get("rules") or {}).items():
        meta = (rm or {}).get("meta") or {}
        # capa's JSON uses field names (lib, is_subscope_rule, attack); accept
        # the rule-file aliases too in case a future version dumps by alias.
        if (meta.get("lib") or meta.get("is_subscope_rule")
                or meta.get("capa/subscope-rule")):
            continue  # helper rules, not capabilities
        attack = [{"id": attack_ids.current(a.get("id", "")), "tactic": a.get("tactic", ""),
                   "technique": a.get("technique", ""), "subtechnique": a.get("subtechnique", "")}
                  for a in (meta.get("attack") or meta.get("att&ck") or []) if isinstance(a, dict)]
        mbc = [m.get("id", "") for m in (meta.get("mbc") or []) if isinstance(m, dict)]
        caps.append({"name": meta.get("name") or name,
                     "namespace": meta.get("namespace") or "",
                     "attack": attack, "mbc": [m for m in mbc if m],
                     "matches": len((rm or {}).get("matches") or [])})
    caps.sort(key=lambda c: (c["namespace"], c["name"]))
    meta = data.get("meta") or {}
    rec["version"] = str(meta.get("version") or "")
    rec["total"] = len(caps)
    rec["attack_ids"] = sorted({a["id"] for c in caps for a in c["attack"] if a["id"]})
    rec["capabilities"] = caps[:_CAPA_MAX_RULES]
    rec["detail"] = (f"{len(caps)} capabilit{'y' if len(caps) == 1 else 'ies'}, "
                     f"{len(rec['attack_ids'])} ATT&CK technique(s)")
    return rec


# Namespaces whose capabilities are worth more than "info" in triage.
_CAPA_HIGH_NS = ("anti-analysis", "host-interaction/process/inject", "persistence",
                 "collection/keylog", "impact", "load-code/shellcode")
_CAPA_MEDIUM_NS = ("communication", "host-interaction/process/create", "data-manipulation/encryption",
                   "load-code", "linking/runtime-linking", "executable/installer",
                   "host-interaction/registry", "host-interaction/service")


def _capa_severity(cap: dict[str, Any]) -> str:
    ns = (cap.get("namespace") or "").lower()
    if any(ns.startswith(p) for p in _CAPA_HIGH_NS):
        return "medium"
    if any(ns.startswith(p) for p in _CAPA_MEDIUM_NS) or cap.get("attack"):
        return "low"
    return "info"
