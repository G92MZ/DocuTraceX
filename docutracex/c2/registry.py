"""Extractor Registry (C2 roadmap 3.2 / 6.1): what each C2 extractor is, what it
needs and what it tries to recover. Every extractor runs on every object and
says what happened (6.2):

* ``extracted`` — a configuration was recovered;
* ``partial`` — some of it;
* ``indicators`` — traces of the family, no configuration;
* ``not_found`` — the object is in its scope, nothing of the family in it;
* ``not_applicable`` — the object is not in its scope (its quick test said no);
* ``unsupported_format`` — in scope but in a form it cannot read;
* ``missing_dependency`` — a library it cannot work without is not installed
  (the others still ran; Diagnostics says what to install);
* ``error`` — the extractor failed (the others still ran).
"""

from __future__ import annotations

from typing import Any

STATUSES = ("extracted", "partial", "indicators", "not_found", "not_applicable", "unsupported_format",
            "missing_dependency", "error")

# id → descriptor. ``version`` is the extractor's own version (bumped when what
# it recovers changes), stored with each result and each normalized field.
EXTRACTORS: dict[str, dict[str, Any]] = {
    "cobalt": {
        "name": "Cobalt Strike", "families": ["Cobalt Strike"], "version": "2.0",
        "formats": ["PE / DLL beacon", "raw shellcode", "stager", "memory dump", "decoded PowerShell / HTA stages"],
        "engines": ["1768.py (Didier Stevens)", "dissect.cobaltstrike (Fox-IT)", "shellcode reader", "reflective DLL carving"],
        "dependencies": ["tools/didier/1768.py", "dissect.cobaltstrike (Python)"],
        "fields": ["C2", "URIs", "User-Agent", "sleep / jitter", "watermark", "version", "DNS channel",
                   "process injection", "evasion", "guardrails", "pipe", "RSA public key", "malleable profile"],
        "output": "configuration (beacon / stager) or indicators",
        "limits": "a beacon only decrypted in memory by a custom loader needs that layer decoded first (or a memory dump)",
    },
    "remcos": {
        "name": "Remcos", "families": ["Remcos"], "version": "1.0", "formats": ["PE"],
        "engines": ["PE resources", "RC4"], "dependencies": ["pefile"],
        "fields": ["C2 (host:port:TLS)", "campaign", "mutex", "install"], "output": "configuration",
        "limits": "",
    },
    "dotnet": {
        "name": "AsyncRAT / DcRAT / QuasarRAT", "families": ["AsyncRAT", "DcRAT", "QuasarRAT"], "version": "1.0",
        "formats": [".NET assembly"], "engines": [".NET metadata", "AES + HMAC (PBKDF2)", "rat-king-parser (jeFF0Falltrades)"],
        "dependencies": ["pefile", "cryptography", "rat-king-parser (Python, optional)"],
        "fields": ["hosts", "ports", "version", "mutex", "group", "certificate", "install"], "output": "configuration",
        "limits": "",
    },
    "metasploit": {
        "name": "Metasploit / Meterpreter", "families": ["Metasploit / Meterpreter"], "version": "1.1",
        "formats": ["shellcode", "encoded shellcode (shikata_ga_nai, x64/xor)", "PE with shellcode"],
        "engines": ["block_api shapes", "encoder stub emulation (Unicorn, no OS)"], "dependencies": [],
        "fields": ["LHOST", "LPORT", "transport", "URI"], "output": "stager configuration", "limits": "",
    },
    "dotnet_more": {
        "name": "njRAT / XWorm / NanoCore / RedLine / Snake / DarkGate…", "version": "1.0",
        "families": ["njRAT", "XWorm", "NanoCore", "RedLine / META", "Snake Keylogger", "Raccoon Stealer v2",
                     "Warzone / AveMaria", "DarkGate"],
        "formats": [".NET assembly", "PE"], "engines": [".NET strings", "AES / DES / RC4", "custom base64"],
        "dependencies": ["cryptography"], "fields": ["C2", "campaign", "mutex", "install", "exfiltration"],
        "output": "configuration", "limits": "NanoCore: identification only",
    },
    "rmm": {
        "name": "RMM / remote-access tools", "version": "1.0",
        "families": ["ScreenConnect", "AnyDesk", "TeamViewer", "Atera", "NetSupport Manager", "Splashtop",
                     "Remote Utilities", "MeshCentral", "Tactical RMM", "SimpleHelp", "RustDesk", "Level", "NinjaOne",
                     "Datto RMM", "N-able", "Kaseya VSA", "Zoho Assist", "GoTo / LogMeIn", "PDQ Connect",
                     "ManageEngine"],
        "formats": ["MSI / setup EXE", "the client itself", "scripts / launch parameters", "client32.ini"],
        "engines": ["product strings (ASCII / UTF-16)", "LOLRMM catalogue (magicsword-io, Apache-2.0)",
                    "installer and launch parameters"], "dependencies": ["LOLRMM catalogue (downloaded, optional)"],
        "fields": ["product", "relay / server / gateway / API", "account / company / site", "session type"],
        "output": "configuration (the instance it is bound to), or indicators (product only)",
        "limits": "legitimate software: the product alone is no proof of an intrusion; an instance set at run time "
                  "(typed by the victim, downloaded later) is not in the file",
    },
    "go": {
        "name": "Go implants", "families": ["Sliver", "Merlin", "Mythic (Go agent)", "Go implant", "Aurora Stealer", "Titan Stealer", "eCh0raix"], "version": "1.2",
        "formats": ["Go PE / ELF / Mach-O"],
        "engines": ["own Go parser (BuildInfo, pclntab)", "texts of the author's own functions (x86, x64, ARM, ARM64)", "Go module: code strings per function, go:embed, crypto, Garble"],
        "dependencies": ["the Go module's results when it ran (optional)"],
        "fields": ["C2 (with provenance)", "framework", "Go version", "module", "network functions", "crypto"],
        "output": "configuration, or indicators (framework without endpoints)",
        "limits": "a bare literal is never taken as the C2 on its own; endpoints built at run time are not seen",
    },
    "modern": {
        "name": "Lumma / Brute Ratel / Havoc / Kharon / Pure family / IceXLoader / Latrodectus / Bumblebee / GuLoader / PlugX / Formbook", "version": "1.7",
        "families": ["Lumma Stealer", "Brute Ratel C4 (badger)", "Havoc (Demon)", "Kharon (AdaptixC2)", "Pure family", "IceXLoader", "Latrodectus", "Bumblebee", "GuLoader", "PlugX", "Formbook / XLoader"],
        "formats": ["PE", "shellcode / raw badger", ".NET assembly"],
        "engines": ["base64 + 32-byte XOR (Lumma)", "base64 + RC4 (Brute Ratel)", "Demon configuration buffer (Havoc)", "web profile (Kharon)",
                    "base64 + (GZip) + protobuf (Pure)", "string constants of a Nim program (IceXLoader)",
                    "string records, AES-256-CTR or XOR (Latrodectus)", "RC4 with the key beside the settings (Bumblebee)",
                    "constants of a shellcode, folded (GuLoader)", "RC4 with the number before the settings (PlugX)"],
        "dependencies": ["capstone (GuLoader)"], "fields": ["C2", "dead drop", "URIs", "user agent", "sleep / jitter", "spawn-to",
                                       "injection", "protobuf settings"],
        "output": "configuration, or indicators",
        "limits": "Lumma builds with ChaCha20 / flattened code, encrypted Havoc builds and Brute Ratel with a key "
                  "not in the file give traces or nothing; validate against real samples",
    },
    "stealers": {
        "name": "AgentTesla-style stealers, Raccoon / StealC / Vidar, macOS stealers", "families": ["AgentTesla",
                     "Umbral Stealer", "Discord-webhook grabbers", "Raccoon Stealer v2", "StealC", "Vidar", "Atomic Stealer (AMOS)", "MacSync Stealer"],
        "version": "1.4", "formats": [".NET assembly", "PE", "AppleScript", "Mach-O", "memory dump"], "engines": ["strings"], "dependencies": [],
        "fields": ["SMTP / FTP / Telegram / Discord webhook exfiltration", "accounts"], "output": "exfiltration channel",
        "limits": "builds that encrypt their strings need the .NET string decryption or a memory dump",
    },
    "darkcloud": {
        "name": "DarkCloud", "families": ["DarkCloud"], "version": "1.0",
        "formats": ["VB6 PE (the stealer, once a crypter / injector layer is decoded)"],
        "engines": ["VB6 string constants (BSTR pool)", "builder placeholders", "RC4 with per-string keys"],
        "dependencies": [],
        "fields": ["Telegram bot token / chat id", "SMTP server, port, SSL, account, recipient", "FTP",
                   "panel (gate) URL", "version", "build ID", "install path", "VB project path", "what it steals"],
        "output": "exfiltration channels (configuration) or indicators",
        "limits": "a build that encrypts its strings another way than RC4 per string, or a stealer still inside "
                  "its crypter: decode that layer first (or a memory dump)",
    },
    "family_yara": {
        "name": "Family YARA (CAPE / ditekSHen)", "version": "1.0", "families": ["any family the rules name"],
        "formats": ["any object (unpacked payloads match best)"],
        "engines": ["CAPE YARA rules (kevoreilly/CAPEv2, GPL-3.0)", "ditekSHen malware.yar (BSD-2-Clause)"],
        "dependencies": ["yara-python", "the rule sets (downloaded, refreshed weekly)"],
        "fields": ["family", "rules that matched"],
        "output": "identification (indicators), or the corroboration of a configuration an extractor recovered",
        "limits": "names the family only; a packed or encrypted payload matches little — the rules are written for "
                  "unpacked code",
    },
}


# Dependency policy (decided): every extractor dependency is OPTIONAL WITH A WARNING.
# A missing *required* one only switches that extractor off (status
# ``missing_dependency``); a missing *optional* one leaves it working with less
# (``degraded``). The case, the other extractors and the app always run;
# Diagnostics lists what is missing and how to get it.
# (kind, name, required?, what it is for)
REQUIRES: dict[str, list[tuple[str, str, bool, str]]] = {
    "cobalt": [("python", "dissect.cobaltstrike", False, "second parser and malleable profile (built-in fallback)"),
               ("file", "1768.py", False, "Didier Stevens' parser, the first engine (built-in fallback)")],
    "remcos": [("python", "pefile", True, "PE resources (SETTINGS)")],
    "dotnet": [("python", "pefile", True, "PE / .NET reading"), ("python", "cryptography", True, "AES + HMAC settings"),
               ("python", "rat_king_parser", False, "second engine (AsyncRAT / DcRAT / Venom / Quasar / XWorm clones)")],
    "metasploit": [("python", "unicorn", False, "encoder stubs (shikata_ga_nai, x64/xor) decoded by emulation")],
    "dotnet_more": [("python", "cryptography", True, "AES / DES / RC4 settings")],
    "stealers": [("python", "pefile", False, "PE resources"), ("python", "cryptography", False, "3DES-encrypted strings")],
    "modern": [],
    "darkcloud": [],
    "go": [],
    "family_yara": [("python", "yara", True, "YARA matching"),
                    ("feed", "family YARA rules", False, "CAPE / ditekSHen rule sets (C2 view: Refresh now)")],
    "rmm": [("feed", "LOLRMM catalogue", False, "current product list (Settings → C2: Refresh; built-in list without it)")],
}


def _available(kind: str, name: str) -> bool:
    import importlib.util
    if kind == "python":
        try:
            return importlib.util.find_spec(name) is not None
        except (ImportError, ValueError):
            return False
    if kind == "feed" and name == "LOLRMM catalogue":
        try:
            from .. import lolrmm
            return lolrmm.products() is not None
        except Exception:  # noqa: BLE001
            return False
    if kind == "feed" and name == "family YARA rules":
        try:
            from . import familyrules
            return familyrules.status()["downloaded"]
        except Exception:  # noqa: BLE001
            return False
    if kind == "file" and name == "1768.py":
        try:
            from ..parsers.didier import didier_dir
            return (didier_dir() / "1768.py").is_file()
        except Exception:  # noqa: BLE001
            return False
    return True


_DEP_CACHE: dict[str, dict[str, list[str]]] = {}


def dependency_status(extractor: str, refresh: bool = False) -> dict[str, list[str]]:
    """{missing_required: [...], missing_optional: [...]} for one extractor."""
    if refresh or extractor not in _DEP_CACHE:
        req, opt = [], []
        for kind, name, required, why in REQUIRES.get(extractor, []):
            if not _available(kind, name):
                (req if required else opt).append(f"{name} ({why})")
        _DEP_CACHE[extractor] = {"missing_required": req, "missing_optional": opt}
    return _DEP_CACHE[extractor]


def status_of(found: list[dict[str, Any]], applicable: bool, error: str = "") -> str:
    if error:
        return "error"
    if not applicable:
        return "not_applicable"
    if not found:
        return "not_found"
    kinds = {c.get("kind") for c in found}
    if kinds == {"indicators"}:
        return "indicators"
    if any(str(c.get("status") or "").startswith("partial") for c in found):
        return "partial"
    return "extracted"


def descriptors() -> list[dict[str, Any]]:
    return [{"id": k, **v, "requires": [{"kind": a, "name": b, "required": c, "for": d} for a, b, c, d in REQUIRES.get(k, [])],
             "dependency_status": dependency_status(k)} for k, v in EXTRACTORS.items()]
