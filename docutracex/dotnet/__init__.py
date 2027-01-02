""".NET analysis (phase 1: identification and metadata).

Every .NET assembly of the case (the original and every nested object,
unpacked / extracted / dropped) is read with ``dnfile`` (MIT, pure Python):
runtime and assembly identity, referenced assemblies, types and methods,
P/Invoke imports (the native APIs the managed code calls), the framework
APIs it references (WebClient, Process.Start, Assembly.Load…), resources,
the user strings (#US) and obfuscator / packer traits. Static only: the
assembly is parsed, never loaded or run.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
import zlib
from pathlib import Path
from typing import Any

from ..logging_config import get_logger

log = get_logger(__name__)

MAX_SIZE = 128 * 1024 * 1024
MAX_STRINGS = 1_000_000      # every #US string
MAX_TYPES = 1_000_000        # every type

# framework APIs worth pointing out: (TypeRef namespace.name or member, category, label)
APIS: list[tuple[str, str, str]] = [
    ("System.Net.WebClient", "network", "web client"), ("System.Net.Http.HttpClient", "network", "HTTP client"),
    ("System.Net.HttpWebRequest", "network", "HTTP request"), ("System.Net.Sockets.TcpClient", "network", "TCP client"),
    ("System.Net.Sockets.Socket", "network", "socket"), ("System.Net.Mail.SmtpClient", "network", "SMTP (exfiltration?)"),
    ("System.Net.FtpWebRequest", "network", "FTP (exfiltration?)"), ("System.Net.Dns", "network", "DNS"),
    ("System.Diagnostics.Process", "exec", "process start / enumeration"),
    ("System.Reflection.Assembly", "process", "Assembly.Load / reflection (in-memory payload?)"),
    ("System.Reflection.MethodBase", "process", "reflection invoke"),
    ("System.Runtime.InteropServices.Marshal", "process", "unmanaged memory (shellcode?)"),
    ("Microsoft.Win32.Registry", "persistence", "registry"), ("Microsoft.Win32.RegistryKey", "persistence", "registry"),
    ("System.Security.Cryptography", "crypto", "cryptography"), ("System.IO.Compression", "transform", "compression"),
    ("System.Convert", "transform", "Base64 conversion"), ("System.Management", "recon", "WMI queries"),
    ("System.Windows.Forms.Clipboard", "recon", "clipboard"), ("System.Drawing.Graphics", "recon", "screen capture (CopyFromScreen?)"),
    ("System.Environment", "recon", "environment / user / machine"), ("System.IO.File", "files", "file access"),
    ("System.IO.Directory", "files", "directory enumeration"), ("System.Threading.Mutex", "recon", "mutex (single instance)"),
]
OBFUSCATORS: list[tuple[str, re.Pattern]] = [
    ("ConfuserEx", re.compile(r"ConfusedByAttribute|ConfuserEx", re.IGNORECASE)),
    ("SmartAssembly", re.compile(r"SmartAssembly\.|PoweredByAttribute", re.IGNORECASE)),
    ("Dotfuscator", re.compile(r"DotfuscatorAttribute|PreEmptive", re.IGNORECASE)),
    ("Babel .NET", re.compile(r"BabelObfuscatorAttribute|BabelAttribute", re.IGNORECASE)),
    ("Eazfuscator.NET", re.compile(r"Eazfuscator", re.IGNORECASE)),
    ("Agile.NET / CliSecure", re.compile(r"AgileDotNetRT|CliSecureRt|ObfuscatedByAgile", re.IGNORECASE)),
    ("Crypto Obfuscator", re.compile(r"CryptoObfuscator", re.IGNORECASE)),
    (".NET Reactor", re.compile(r"\.NET Reactor|__\.NET Reactor|Eziriz", re.IGNORECASE)),
    ("KoiVM", re.compile(r"KoiVM|\bKoi\b", re.IGNORECASE)),
    ("Costura.Fody (embedded assemblies)", re.compile(r"Costura\.AssemblyLoader|^costura\.", re.IGNORECASE)),
    ("ILMerge / ILRepack", re.compile(r"ILRepack|ILMerge", re.IGNORECASE)),
]
INJECTION = {"virtualalloc", "virtualallocex", "virtualprotect", "writeprocessmemory", "createremotethread",
             "createthread", "ntcreatethreadex", "queueuserapc", "rtlmovememory", "ntunmapviewofsection",
             "setthreadcontext", "resumethread", "openprocess"}


def available() -> bool:
    import importlib.util
    return importlib.util.find_spec("dnfile") is not None


def _s(x: Any) -> str:
    v = getattr(x, "value", x)
    if isinstance(v, bytes):
        v = v.decode("utf-8", "replace")
    return str(v) if v is not None else ""


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = [0] * 256
    for x in b:
        c[x] += 1
    return round(-sum(n / len(b) * math.log2(n / len(b)) for n in c if n), 2)


def _odd(name: str) -> bool:
    """Renamed by an obfuscator: invisible / non-ASCII characters or random junk."""
    return bool(name) and any(ord(c) > 0x7E or ord(c) < 0x20 for c in name)


def parse(data: bytes) -> dict[str, Any]:
    import dnfile
    pe = dnfile.dnPE(data=data)
    try:
        n = pe.net
        if n is None or n.mdtables is None:
            return {"error": "no CLR metadata"}
        t = n.mdtables
        out: dict[str, Any] = {"runtime": _s(n.metadata.struct.Version).rstrip("\x00") if n.metadata else "",
                               "flags": [], "references": [], "types": [], "pinvoke": [], "apis": [],
                               "resources": [], "strings": [], "obfuscators": [], "traits": []}
        fl = n.struct.Flags if n.struct else 0
        flags = int(getattr(fl, "value", fl) or 0) if not hasattr(fl, "CLR_ILONLY") else 0
        if hasattr(fl, "CLR_ILONLY"):
            out["flags"] = [k for k in ("CLR_ILONLY", "CLR_32BITREQUIRED", "CLR_STRONGNAMESIGNED", "CLR_32BITPREFERRED")
                            if getattr(fl, k, False)]
        elif flags:
            out["flags"] = [k for k, v in (("CLR_ILONLY", 1), ("CLR_32BITREQUIRED", 2), ("CLR_STRONGNAMESIGNED", 8),
                                           ("CLR_32BITPREFERRED", 0x20000)) if flags & v]
        if t.Assembly and t.Assembly.num_rows:
            a = t.Assembly[0]
            out["assembly"] = {"name": _s(a.Name), "version": f"{a.MajorVersion}.{a.MinorVersion}.{a.BuildNumber}.{a.RevisionNumber}",
                               "culture": _s(a.Culture)}
        if t.Module and t.Module.num_rows:
            out["module"] = _s(t.Module[0].Name)
        for r in t.AssemblyRef or []:
            out["references"].append({"name": _s(r.Name), "version": f"{r.MajorVersion}.{r.MinorVersion}.{r.BuildNumber}.{r.RevisionNumber}"})
        # types and methods
        pin = {}
        for im in t.ImplMap or []:
            try:
                meth = im.MemberForwarded.row
                pin[_s(meth.Name)] = (_s(im.ImportScope.row.Name), _s(im.ImportName))
            except AttributeError:
                continue
        odd = total = 0
        entry_tok = int(getattr(n.struct, "EntryPointTokenOrRva", 0) or 0)
        for ti, td in enumerate(t.TypeDef or []):
            name, ns = _s(td.TypeName), _s(td.TypeNamespace)
            methods = []
            for mref in td.MethodList or []:
                m = mref.row
                mn = _s(m.Name)
                total += 1
                odd += _odd(mn)
                rec = {"name": mn, "rva": int(m.Rva or 0)}
                if mn in pin and not m.Rva:
                    rec["pinvoke"] = {"dll": pin[mn][0], "entry": pin[mn][1]}
                methods.append(rec)
            total += 1
            odd += _odd(name)
            if ti < MAX_TYPES:
                out["types"].append({"namespace": ns, "name": name, "methods": methods[:500]})
        if entry_tok and (entry_tok >> 24) == 0x06:
            idx = entry_tok & 0xFFFFFF
            k = 0
            for ty in out["types"]:
                for m in ty["methods"]:
                    k += 1
                    if k == idx:
                        out["entry_point"] = f"{ty['namespace'] + '.' if ty['namespace'] else ''}{ty['name']}::{m['name']}"
        for meth, (dll, ep) in pin.items():
            low = (ep or meth).lower()
            from ..codeanalysis.priority import CATEGORIES
            cats = [k for k, c in CATEGORIES.items() if any(x in low for x in c.get("api", ()))]
            out["pinvoke"].append({"method": meth, "dll": dll, "entry": ep or meth, "categories": cats,
                                   "injection": low.rstrip("aw") in INJECTION or low in INJECTION})
        # referenced framework types / members
        refs = set()
        for tr in t.TypeRef or []:
            refs.add(f"{_s(tr.TypeNamespace)}.{_s(tr.TypeName)}".strip("."))
        members = {}
        for mr in t.MemberRef or []:
            try:
                cls = mr.Class.row
                full = f"{_s(cls.TypeNamespace)}.{_s(cls.TypeName)}".strip(".")
                members.setdefault(full, set()).add(_s(mr.Name))
                if full in ("System.Reflection.Assembly", "System.AppDomain") and _s(mr.Name) in ("Load", "ReflectionOnlyLoad") \
                        and b"\x1d\x05" in bytes(getattr(mr.Signature, "value", mr.Signature) or b""):       # Load(byte[] …)
                    out["loads_bytes"] = True
            except AttributeError:
                continue
        for full in sorted(refs):
            for pre, cat, label in APIS:
                if full == pre or full.startswith(pre + ".") or (pre.endswith("Cryptography") and full.startswith(pre)):
                    out["apis"].append({"type": full, "category": cat, "label": label,
                                        "members": sorted(members.get(full, set()))[:20]})
                    break
        out["typerefs"] = sorted(refs)[:2000]
        # resources
        res_rva = int(getattr(n.struct, "ResourcesRva", 0) or 0)
        offsets = {_s(m.Name): int(m.Offset or 0) for m in (t.ManifestResource or []) if not m.Implementation}
        for r in n.resources or []:
            raw = r.data if isinstance(r.data, (bytes, bytearray)) else b""
            if not raw and res_rva and _s(r.name) in offsets:   # dnfile parsed a .resources: take the raw bytes
                try:
                    at = res_rva + offsets[_s(r.name)]
                    ln = int.from_bytes(pe.get_data(at, 4), "little")
                    raw = bytes(pe.get_data(at + 4, ln)) if 0 < ln <= MAX_SIZE else b""
                except Exception:  # noqa: BLE001
                    raw = b""
            out["resources"].append({"name": _s(r.name), "size": len(raw), "public": bool(getattr(r, "public", True)),
                                     "entropy": _entropy(raw[:1 << 20]), "sha256": hashlib.sha256(raw).hexdigest() if raw else "",
                                     "head": raw[:8].hex(), "_data": bytes(raw)})
        # user strings
        us = n.user_strings
        if us is not None:
            off, size = 1, len(us.__data__) if hasattr(us, "__data__") else 0
            while off < size and len(out["strings"]) < MAX_STRINGS:
                try:
                    item = us.get(off)
                except Exception:  # noqa: BLE001
                    break
                if item is None or not getattr(item, "raw_size", 0):
                    break
                v = _s(item)
                if v:
                    out["strings"].append(v[:2000])
                off += item.raw_size
        # obfuscators / packers
        hay = "\n".join(list(refs) + [f"{t['namespace']}.{t['name']}" for t in out["types"]]
                        + [r["name"] for r in out["resources"]] + out["strings"][:2000] + [out.get("module", "")])
        for name, rx in OBFUSCATORS:
            m = rx.search(hay)
            if m:
                out["obfuscators"].append({"name": name, "evidence": m.group(0)[:80]})
        if total and odd / total > 0.3:
            out["traits"].append(f"{round(100 * odd / total)}% of type / method names are unreadable (renamed by an obfuscator)")
        if any(r["entropy"] > 7.5 and r["size"] > 4096 for r in out["resources"]):
            out["traits"].append("high-entropy resource(s): encrypted / compressed payload?")
        try:
            from .cil import disassemble
            c = disassemble(pe)
            out["_cil_strings"] = c.pop("_strings")
            meths = c.pop("_methods")
            out["_cil_methods"] = meths
            try:
                from .strdec import decrypt
                c["decrypted"] = decrypt(meths)
            except Exception as exc:  # noqa: BLE001
                c["decrypted_error"] = f"string decryption: {exc}"[:200]
            try:
                from .confuser import constants
                cx = constants(meths, any(o["name"] == "ConfuserEx" for o in out["obfuscators"]))
                if cx:
                    c["confuser_constants"] = {"initializer": cx["initializer"], "mode": cx["mode"], "how": cx["how"],
                                               "records_bytes": cx["records"], "strings": len(cx["strings"])}
                    c.setdefault("decrypted", []).extend(
                        {"decryptor": f"ConfuserEx constants ({cx['initializer']})", "caller": x["caller"] or cx["initializer"],
                         "input": x["id"], "output": x["output"][:4000], "how": cx["how"]} for x in cx["strings"])
            except Exception as exc:  # noqa: BLE001
                c["confuser_error"] = f"ConfuserEx constants: {exc}"[:200]
            # .NET Reactor: its strings and resources, behind two routines that its own virtual machine runs
            rx = None
            try:
                from . import reactor
                rx = reactor.open_assembly(data)
            except Exception as exc:  # noqa: BLE001
                c["reactor_error"] = f".NET Reactor: {exc}"[:200]
            if rx:
                if not any(o["name"] == ".NET Reactor" for o in out["obfuscators"]):
                    out["obfuscators"].append({"name": ".NET Reactor", "evidence": f"string decoder over the resource {rx['resource']}"[:80]})
                c["reactor"] = {"decoder": rx["decoder"], "resource": rx["resource"], "strings": len(rx["strings"]),
                                "assemblies": len(rx["assemblies"]), "payloads": len(rx["payloads"]), "methods": rx["methods"],
                                "how": rx["how"], **({"stopped": rx["error"]} if rx["error"] else {})}
                c.setdefault("decrypted", []).extend(
                    {"decryptor": ".NET Reactor strings", "caller": rx["decoder"], "input": f"string {i}", "output": s[:MAX_LITERAL],
                     "how": rx["how"]} for i, s in enumerate(rx["strings"], 1))
                out["_reactor"] = rx
            # Babel .NET: strings, assemblies and methods in encrypted resources with a header of their own
            bx = None
            if not (rx and rx["payloads"]) and any(x["_data"][:2] == b"\x30\0" for x in out["resources"]):
                try:
                    from . import babel
                    bx = babel.open_assembly(data)
                except Exception as exc:  # noqa: BLE001
                    c["babel_error"] = f"Babel .NET: {exc}"[:200]
            if bx and (bx["strings"] or bx["assemblies"]):
                if not any(o["name"] == "Babel .NET" for o in out["obfuscators"]):
                    out["obfuscators"].append({"name": "Babel .NET", "evidence": ("encrypted resource(s) " + ", ".join(bx["resources"]))[:80]})
                c["babel"] = {"resources": bx["resources"], "strings": len(bx["strings"]), "assemblies": len(bx["assemblies"]),
                              "how": bx["how"]}
                c.setdefault("decrypted", []).extend(
                    {"decryptor": "Babel .NET strings", "caller": ", ".join(bx["resources"]), "input": f"string {i}",
                     "output": s[:MAX_LITERAL], "how": bx["how"]} for i, s in enumerate(bx["strings"], 1))
                out["_babel_assemblies"] = bx["assemblies"]
            # mutated ConfuserEx (flattened control flow, the key derivation inlined in the module
            # initializer): the constants come out by interpreting the CIL, not by its patterns
            confuser = any(o["name"] == "ConfuserEx" for o in out["obfuscators"])
            encoded = _encoded_literals(out["strings"])
            in_plain = _in_plain(out["resources"])
            # (Reactor's strings alone do not close the case: a large resource still encrypted goes on to be read)
            opened = rx and (rx["assemblies"] or rx["payloads"] or (rx["strings"] and not _resource_payload(t, out["resources"])))
            if not opened and not in_plain and not c.get("babel") and (
                    (confuser and (c.get("confuser_constants") or {}).get("mode") != "Normal")
                    or encoded >= 5 or _resource_table(t, out["strings"]) or _resource_payload(t, out["resources"])
                    or _string_pool(data, out["strings"])):
                try:
                    from .cilemu import confuser_strings
                    em = confuser_strings(data)
                    if em and em.get("readers"):
                        out["_payload_readers"] = em["readers"]
                    if em and (rx or (not confuser and not _really_decoded(em["strings"], out["strings"], data))):
                        em["strings"] = []   # out already, or text that anyone can read in the file
                    if em and (em["strings"] or em["assemblies"]):
                        if confuser:
                            c["confuser_constants"] = {
                                "initializer": "<Module>::.cctor", "mode": "emulated", "how": em["how"],
                                "records_bytes": 0, "strings": len(em["strings"]), "assemblies": len(em["assemblies"]),
                                **({"stopped": em["error"]} if em["error"] else {})}
                        else:                     # an obfuscator of its own: encoded literals and their decoder
                            c["emulated_strings"] = {"how": em["how"], "strings": len(em["strings"]),
                                                     "encoded_literals": encoded}
                        label = "ConfuserEx constants (CIL emulation)" if confuser else "string decoder (CIL emulation)"
                        c.setdefault("decrypted", []).extend(
                            {"decryptor": label, "caller": x["caller"],
                             "input": x["id"], "output": x["output"][:4000], "how": em["how"]} for x in em["strings"])
                        out["_confuser_assemblies"] = em["assemblies"]
                        out["_decoder_inputs"] = em.get("inputs") or []
                        out["_confuser_payloads"] = em.get("payloads") or []
                        if em.get("payloads") and confuser:
                            c["confuser_constants"]["payloads"] = len(em["payloads"])
                    elif em and em.get("error"):
                        c["confuser_error"] = f"ConfuserEx constants (CIL emulation): {em['error']}"[:200]
                except Exception as exc:  # noqa: BLE001
                    c["confuser_error"] = f"ConfuserEx constants (CIL emulation): {exc}"[:200]
            # a packer's payload compiled in as a static array and decrypted in place by its own code
            # (a program behind .NET Reactor can be a packer itself: its strings alone do not close the case)
            if not out.get("_confuser_payloads") and not in_plain and not (rx and (rx["payloads"] or rx["assemblies"])) and not c.get("babel"):
                try:
                    from .cilemu import keyed_arrays, packed_array, unpack_payloads
                    size = packed_array(pe)
                    readers = out.pop("_payload_readers", None)
                    pls = keyed_arrays(pe, meths) if size else []
                    if pls:              # opened with the key kept beside it: nothing to emulate
                        c["packed_array"] = {"size": size, "source": "static array", "payloads": len(pls), "keyed": True,
                                             "how": " → ".join(pls[0][1])}
                    if readers and not pls:          # methods that read a large resource: run again with a large budget
                        pls = unpack_payloads(data, readers=readers)
                        if pls:
                            c["packed_array"] = {"size": 0, "source": "resource", "payloads": len(pls),
                                                 "how": pls[0][1][0]}
                    if size and not pls:
                        pls = unpack_payloads(data)
                        c["packed_array"] = {"size": size, "source": "static array", "payloads": len(pls),
                                             **({"how": pls[0][1][0]} if pls else {})}
                    if pls:
                        out["_packed_payloads"] = pls
                except Exception as exc:  # noqa: BLE001
                    c["packed_error"] = f"packed array (CIL emulation): {exc}"[:200]
            out.pop("_payload_readers", None)
            out["cil"] = c
        except Exception as exc:  # noqa: BLE001  (CIL is best effort)
            out["cil"] = {"error": f"CIL disassembly: {exc}"[:200]}
        out["counts"] = {"types": len(t.TypeDef or []), "methods": total - len(t.TypeDef or []),
                         "pinvoke": len(out["pinvoke"]), "resources": len(out["resources"]), "strings": len(out["strings"])}
        return out
    finally:
        pe.close()


_JUNKY = re.compile(r"^[^\s]{16,}$")


_TABLE_CALLS = {"GetManifestResourceStream", "CreateDecryptor", "GetString"}


def _resource_table(t, strings: list[str]) -> bool:  # noqa: ANN001
    """Its strings kept as a table in an encrypted resource (as .NET Reactor and crypters do): almost no
    literal in #US, and the calls that read a resource, decrypt it and turn bytes into text."""
    if len(strings) > 40:
        return False
    names = {str(m.Name) for m in t.MemberRef or []}
    return _TABLE_CALLS <= names


_READ_CALLS = {"GetManifestResourceStream", "GetObject"}
_RUN_CALLS = {"Load", "GetDelegateForFunctionPointer", "Invoke", "CreateDelegate"}


def _resource_payload(t, resources: list[dict[str, Any]]) -> bool:  # noqa: ANN001
    """A large encrypted resource that the assembly's code reads and then loads or runs (a crypter stage):
    the CIL emulation follows the code that opens it."""
    if not any(r.get("size", 0) >= 16 * 1024 and r.get("entropy", 0) >= 7.2 for r in resources):
        return False
    names = {str(m.Name) for m in t.MemberRef or []}
    return bool(names & _READ_CALLS) and bool(names & _RUN_CALLS)


_CLIENTS = {"System.Net.WebClient", "System.Net.Http.HttpClient", "System.Net.WebRequest", "System.Net.HttpWebRequest", "System.Net.Sockets.TcpClient"}


def _runs_in_memory(r: dict[str, Any], loc: str) -> list[dict[str, Any]]:
    """A program that starts another one inside itself: it loads an assembly and calls its entry point. Development tools do
    it with what is on the disk; the ones that first decrypt it, or that bring it from the network, are loaders."""
    apis = {a["type"]: set(a["members"]) for a in r.get("apis") or []}
    asm = apis.get("System.Reflection.Assembly", set())
    if "get_EntryPoint" not in asm or not (r.get("loads_bytes") or asm & {"Load", "LoadFile", "LoadFrom", "UnsafeLoadFrom"}) \
            or not any("Invoke" in apis.get(t, ()) for t in ("System.Reflection.MethodBase", "System.Reflection.MethodInfo")):
        return []
    out = []
    if any("CreateDecryptor" in m for m in apis.values()):
        out.append({"rule": "dotnet:decrypts_and_runs", "severity": "high", "tool": "dotnet", "location": loc,
                    "detail": "loader: it decrypts data, loads an assembly and starts it inside itself (EntryPoint.Invoke)",
                    "evidence": "CreateDecryptor → Assembly.Load → EntryPoint.Invoke", "attack": "T1620"})
    net = sorted(_CLIENTS & set(r.get("typerefs") or [])) + sorted({str(p.get("dll")).lower() for p in r.get("pinvoke") or []
                                                                    if re.match(r"(?i)(?:winhttp|wininet|urlmon)", str(p.get("dll")))})
    if net:
        out.append({"rule": "dotnet:downloads_and_runs", "severity": "high" if len(r.get("types") or []) <= 40 else "medium", "tool": "dotnet", "location": loc,
                    "detail": "it connects, loads an assembly and starts it inside itself (EntryPoint.Invoke): a program that can bring another",
                    "evidence": ", ".join(net), "attack": "T1105"})
    return out


def _really_decoded(got: list[dict[str, Any]], literals: list[Any], data: bytes) -> bool:
    """Did the method decode anything? Ordinary code also has methods that return a string for another one: a text of its
    resources, a message with colours around it, an expression put together from pieces. What those return can be read in
    the file as it is, whole or in part."""
    plain = [v for v in (_s(x) for x in literals) if len(v) >= 6 and " " in v.strip() or len(v) >= 12][:4000]
    hidden = 0
    for x in got:
        t = x["output"]
        if t.encode("utf-8", "replace") in data or t.encode("utf-16-le", "replace") in data or any(v in t for v in plain):
            continue
        hidden += 1
    return hidden > 0 and hidden * 4 >= len(got)


def _encoded_literals(strings: list[str]) -> int:
    """User strings that read as encoded text rather than words: 16+ characters, no space, and a fifth
    of them symbols — or one long run of capital letters (hex written with other letters)."""
    n = 0
    for v in strings[:3000]:
        if not _JUNKY.match(v) or v.startswith(("http", "\\", "C:\\")):
            continue
        sym = sum(1 for ch in v if not ch.isalnum())
        if sym >= len(v) * 0.2 and not re.fullmatch(r"[A-Za-z0-9+/=]+", v) or re.fullmatch(r"[A-P]{24,}", v):
            n += 1
    return n


def _findings(item: dict[str, Any]) -> list[dict[str, Any]]:
    r = item.get("result") or {}
    loc = item["label"]
    out = [{"rule": "dotnet:identified", "severity": "info", "tool": "dotnet", "location": loc,
            "detail": f".NET assembly {((r.get('assembly') or {}).get('name') or r.get('module') or '')} "
                      f"(runtime {r.get('runtime', '?')}, {r.get('counts', {}).get('types', 0)} types)", "evidence": ""}]
    for o in r.get("obfuscators") or []:
        if o["name"].startswith(("ILMerge", "Costura")):    # hides nothing: ordinary programs are put in one file that way
            out.append({"rule": "dotnet:merged_libraries", "severity": "info", "tool": "dotnet", "location": loc,
                        "detail": f"libraries put inside the program with {o['name']}", "evidence": o["evidence"]})
            continue
        out.append({"rule": "dotnet:obfuscator", "severity": "medium", "tool": "dotnet", "location": loc,
                    "detail": f"obfuscator / packer: {o['name']}", "evidence": o["evidence"], "attack": "T1027"})
    inj = [p for p in r.get("pinvoke") or [] if p["injection"]]
    if len({p["entry"].lower() for p in inj}) >= 2:
        out.append({"rule": "dotnet:pinvoke_injection", "severity": "high", "tool": "dotnet", "location": loc,
                    "detail": "P/Invoke of memory / thread APIs used for shellcode loading or injection (T1055)",
                    "evidence": ", ".join(f"{p['dll']}!{p['entry']}" for p in inj[:8]), "attack": "T1055"})
    if r.get("loads_bytes") or any(a["type"] == "System.Reflection.Assembly" and ({"Load", "LoadFile", "LoadFrom"} & set(a["members"]))
                                   for a in r.get("apis") or []):
        # by name or from a file is how any program with plug-ins works; from bytes in memory, few
        mem = bool(r.get("loads_bytes"))
        out.append({"rule": "dotnet:assembly_load", "severity": "medium" if mem else "low", "tool": "dotnet", "location": loc,
                    "detail": "loads an assembly from bytes in memory (Assembly.Load(byte[])) (T1620)" if mem
                              else "loads an assembly at run time, by its name or from a file (Assembly.Load) (T1620)",
                    "evidence": "System.Reflection.Assembly.Load", "attack": "T1620"})
    out += _runs_in_memory(r, loc)
    cil = r.get("cil") or {}
    loaders = [m for m in cil.get("interesting") or [] if "loader" in m["categories"]
               and any(c.startswith("System.Reflection.Assembly::Load") for c in m["calls"])]
    for o in out:
        if o["rule"] == "dotnet:assembly_load" and loaders:
            o["evidence"] = "; ".join(f"{m['method']} → {', '.join(c for c in m['calls'] if '::Load' in c)}"
                                      for m in loaders[:4])
    for x in r.get("resources") or []:
        for e in x.get("entries") or []:
            if e.get("stego"):
                out.append({"rule": "dotnet:bitmap_payload", "severity": "high", "tool": "dotnet", "location": loc,
                            "detail": f"{e['stego']['type'].upper()} hidden in the pixels of the Bitmap {x['name']} › {e['name']}"
                                      f" ({e['stego']['size']} bytes) — steganographic loader",
                            "evidence": e["stego"]["how"], "attack": "T1027.003"})
            if e.get("decrypted"):
                d = e["decrypted"]
                out.append({"rule": "dotnet:resource_decrypted", "severity": "high" if d["type"] == "exe" else "medium",
                            "tool": "dotnet", "location": loc,
                            "detail": f"encrypted resource {x['name']} › {e['name']} decrypted statically → {d['type']} "
                                      f"({d['size']} bytes): the loader's next stage", "evidence": d["how"],
                            "attack": "T1140"})
        if x.get("decrypted"):
            out.append({"rule": "dotnet:resource_decrypted", "severity": "high" if x["decrypted"]["type"] == "exe" else "medium",
                        "tool": "dotnet", "location": loc,
                        "detail": f"encrypted resource {x['name']} decrypted statically → {x['decrypted']['type']} "
                                  f"({x['decrypted']['size']} bytes)", "evidence": x["decrypted"]["how"], "attack": "T1140"})
    cx = cil.get("confuser_constants")
    if cx:
        ok = cx.get("mode") in ("Normal", "emulated")
        how = "by CIL emulation" if cx.get("mode") == "emulated" else "statically"
        extra = (f", {cx['assemblies']} embedded assembly(ies) out" if cx.get("assemblies") else "") + (
            f", {cx['payloads']} payload(s) decrypted from them" if cx.get("payloads") else "")
        out.append({"rule": "dotnet:confuser_constants", "severity": "medium" if ok else "low", "tool": "dotnet",
                    "location": loc, "attack": "T1027",
                    "detail": (f"ConfuserEx constants protection decrypted {how}: {cx['strings']} literal(s) recovered{extra}"
                               if ok else f"ConfuserEx constants protection ({cx['mode']})"),
                    "evidence": f"{cx['how']} — initializer {cx['initializer']}"})
    pa = cil.get("packed_array")
    if pa:
        out.append({"rule": "dotnet:packed_payload", "severity": "high" if pa["payloads"] else "medium",
                    "tool": "dotnet", "location": loc, "attack": "T1027.002",
                    "detail": (("packer: an encrypted resource" if pa.get("source") == "resource" else
                                f"packer: a {pa['size']}-byte encrypted static array")
                               + ((", decrypted with the key the assembly keeps beside it into " if pa.get("keyed") else
                                   ", decrypted by the assembly's own code (CIL emulation) into ")
                                  + f"{pa['payloads']} PE payload(s) — Nested child" if pa["payloads"]
                                  else " (its payload, not opened)")),
                    "evidence": pa.get("how", "")})
    em = cil.get("emulated_strings")
    if em:
        out.append({"rule": "dotnet:strings_emulated", "severity": "medium", "tool": "dotnet", "location": loc,
                    "attack": "T1027",
                    "detail": f"{em['encoded_literals']} encoded literal(s) and the assembly's own decoder: "
                              f"{em['strings']} string(s) recovered by CIL emulation", "evidence": em["how"]})
    rx = cil.get("reactor")
    if rx:
        got = [f"{rx[k]} {what}" for k, what in (("strings", "string(s)"), ("assemblies", "hidden assembly(ies)"),
                                                 ("payloads", "payload(s) opened with the keys among them"),
                                                 ("methods", "method body(ies) put back")) if rx.get(k)]
        out.append({"rule": "dotnet:reactor", "severity": "high" if rx.get("payloads") else "medium", "tool": "dotnet",
                    "location": loc, "attack": "T1140",
                    "detail": ".NET Reactor undone by interpreting its own routines: " + ", ".join(got) if got
                              else ".NET Reactor: its strings could not be read" + (f" ({rx['stopped']})" if rx.get("stopped") else ""),
                    "evidence": f"{rx['how']} — {rx['decoder']}, resource {rx['resource']}"})
    bx = cil.get("babel")
    if bx:
        out.append({"rule": "dotnet:babel", "severity": "medium", "tool": "dotnet", "location": loc, "attack": "T1140",
                    "detail": f"Babel .NET undone by interpreting its own routines: {bx['strings']} string(s)"
                              + (f", {bx['assemblies']} hidden assembly(ies)" if bx["assemblies"] else ""),
                    "evidence": f"{bx['how']} — {', '.join(bx['resources'][:6])}"})
    dec = cil.get("decrypted") or []
    if dec:
        out.append({"rule": "dotnet:strings_decrypted", "severity": "medium", "tool": "dotnet", "location": loc,
                    "detail": f"{len(dec)} encrypted string(s) decrypted statically "
                              f"({', '.join(sorted({d['decryptor'] for d in dec})[:3])})",
                    "evidence": "; ".join(f"{d['output'][:60]} ({d['how']})" for d in dec[:5]), "attack": "T1140"})
    for x in r.get("resources") or []:
        for e in x.get("entries") or []:
            if e.get("pe"):
                lib = bool(e.get("library"))      # a program that brings its libraries inside is common; another program, not
                out.append({"rule": "dotnet:resource_pe", "severity": "medium" if lib else "high", "tool": "dotnet", "location": loc,
                            "detail": f"{'library (DLL)' if lib else 'program (EXE)'} embedded in managed resource {x['name']} › {e['name']} ({e['type']})",
                            "evidence": f"{e['size']} bytes", "attack": "T1027.009"})
    return out


def _is_dll(blob: bytes) -> bool:
    at = int.from_bytes(blob[0x3C:0x40], "little")
    return blob[at:at + 4] == b"PE\0\0" and bool(int.from_bytes(blob[at + 22:at + 24], "little") & 0x2000)


RES_DIR = "dotnet_resources"
MIN_RESOURCE = 16
MAX_LITERAL = 1 << 16        # a decrypted literal may be a whole configuration
MAX_CHILDREN = 10**9   # every resource carved becomes a nested child (no cap)


def _resource_child(root: Path, sha: str, label: str, x: dict[str, Any], raw: bytes) -> dict[str, Any] | None:
    """Write a managed resource under extracted/dotnet_resources/ for the nested
    analysis; Costura's ``*.compressed`` resources are deflated first."""
    import zlib

    from .. import inflate
    if len(raw) < MIN_RESOURCE:
        return None
    name = x["name"]
    recipe = ["dotnet-resource", name]
    data = raw
    if name.lower().startswith("costura.") and name.lower().endswith(".compressed"):
        try:
            data = inflate.unzlib(raw, -15)
            name = name[:-len(".compressed")]
            recipe.append("deflate")
            x["costura"] = True
        except zlib.error:
            pass
    safe = re.sub(r"[^\w.\-]+", "_", name).strip("._") or "resource.bin"
    if len(safe) > 100:                      # cut the middle: the name and its extension stay readable
        stem, dot, ext = safe.rpartition(".")
        safe = (stem[:100 - len(ext) - 1] + dot + ext) if dot and len(ext) <= 8 else safe[:100]
    out = root / "extracted" / RES_DIR / sha[:12] / safe
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    except OSError:
        return None
    x["stored_path"] = out.relative_to(root).as_posix()
    return {"path": str(out), "filename": safe, "origin": f".NET resource {x['name']} of {label}",
            "recipe": recipe, "source": "code-resources"}


from .resources import is_resources, parse as parse_resources  # noqa: E402

_STATIC: dict[str, list[str]] = {}


def _backwards(raw: bytes) -> tuple[str, bytes, str] | None:
    """(how, plain, ext) of a resource stored from its last byte to its first: ``Reverse()`` and GZip, or the program."""
    from .. import inflate
    flip = raw[::-1]
    if flip[:3] == b"\x1f\x8b\x08":
        try:
            flip, how = inflate.ungzip(flip), "bytes in reverse order, GZip"
        except (zlib.error, OSError, EOFError, ValueError):
            return None
    elif flip[:2] == b"MZ" and b"PE\0\0" in flip[:4096]:
        how = "bytes in reverse order"
    else:
        return None
    return how, flip, "exe" if flip[:2] == b"MZ" else "bin"


MAX_JSON = 96 * 1024 * 1024


def _plain_program(raw: bytes, inside: bool = False) -> tuple[str, bytes, str] | None:
    """(how, program, ext) of a program kept without encryption: as base64 text, backwards, compressed, in a field of a JSON, or several of them."""
    from .. import inflate
    if len(raw) < 1024:
        return None
    for start, said in ((raw, []), (raw[::-1], ["text in reverse order"])):
        d = _from_base64(start)
        if d is None:
            if said:
                continue
            d, steps = raw, []
        else:
            steps = [*said, "base64"]
        for way, name in ((d, []), (d[::-1], ["bytes in reverse order"])):
            how = [*steps, *name]
            if way[:3] == b"\x1f\x8b\x08":
                try:
                    way, how = inflate.ungzip(way), [*how, "GZip"]
                except (zlib.error, OSError, EOFError, ValueError):
                    continue
            if (how or inside) and way[:2] == b"MZ" and b"PE\0\0" in way[:4096]:
                return ", ".join(how), way, "dll" if _is_dll(way) else "exe"
            if not inside and way[:1] == b"{" and len(way) <= MAX_JSON and (got := _json_field(way)):
                return ", ".join([*how, *got[0]]), *got[1:]
    return None


def _json_field(raw: bytes) -> tuple[list[str], bytes, str] | None:
    """The program in a field of the settings of a crypter (``{"1": …, "33": "<base64>"}``)."""
    import json
    try:
        rows = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return None
    for name, v in list(rows.items())[:200] if isinstance(rows, dict) else []:
        if isinstance(v, str) and len(v) >= 1024 and (got := _plain_program(v.encode("utf-8", "replace"), True)):
            return [f"field {name[:20]!r} of its settings (JSON)", *([got[0]] if got[0] else [])], got[1], got[2]
    return None


def _in_plain(resources: list[dict[str, Any]]) -> bool:
    """A resource is a program that needs no key (:func:`_plain_program`): there is nothing to run to open it."""
    for x in resources:
        raw = x.get("_data") or b""
        if _plain_program(raw):
            return True
        if len(raw) >= 1024 and is_resources(raw) and any(_plain_program(e.get("_data") or b"") for e in parse_resources(raw).get("entries") or []):
            return True
    return False


def _from_base64(raw: bytes) -> bytes | None:
    """What a resource that is one long base64 text holds."""
    import base64
    import binascii
    if len(raw) < 1024 or not re.fullmatch(rb"[A-Za-z0-9+/\r\n]{1000}", raw[:1000]):
        return None
    try:
        return base64.b64decode(b"".join(raw.split()), validate=True)
    except (binascii.Error, ValueError):
        return None


def _keyed(raw: bytes, strings: list[Any]) -> tuple[str, bytes, str] | None:
    """(how, plain, ext) of a resource under AES or 3DES whose key and IV the program has written in base64 among its strings."""
    import base64
    import binascii

    from .. import decrypted
    keys: list[bytes] = []
    for s in strings:
        if isinstance(s, str) and 12 <= len(s) <= 44 and len(s) % 4 == 0:
            try:
                k = base64.b64decode(s, validate=True)
            except (binascii.Error, ValueError):
                continue
            # (a word of the right length decodes too: a key has few repeated bytes and is not text)
            if len(k) in (8, 16, 24, 32) and k not in keys and len(set(k)) >= len(k) * 3 // 4:
                keys.append(k)
    if len(raw) < 1024 or not any(len(k) > 8 for k in keys):
        return None
    got = decrypted.try_keys(raw, {"arrays": keys[:12], "strings": []})
    if not got:
        return None
    plain, steps = got
    if decrypted.sized_gzip(plain):
        plain = plain[4:]
    plain = decrypted._inflate(plain) or plain
    ext = decrypted._magic_ext(plain)
    if not ext:
        return None
    return f"{steps[0]}, key among the program's strings in base64", plain, (decrypted._pe_ext(plain) if ext == ".exe" else ext).lstrip(".")


def _string_pool(data: bytes, strings: list[Any]) -> bool:
    """An assembly with (almost) no plain strings whose code calls one static method many times with
    constant arguments: the strings live in an encrypted pool that getter decodes (XWorm builds of 2025:
    a char array XOR-decoded into a StringBuilder)."""
    if len(strings) >= 20:
        return False
    try:
        import dnfile

        from .cilemu import Emu, _sites
        sites = _sites(Emu(dnfile.dnPE(data=data)))
    except Exception:  # noqa: BLE001
        return False
    return any(len(v) >= 20 for v in sites.values())


def static_strings(data: bytes) -> list[str]:
    """Strings of an assembly that are not plain in its #US heap: the ones
    decrypted statically from the CIL and the string entries of its
    .resources (cached per sample: the C2 extractors ask for every object)."""
    key = hashlib.sha256(data).hexdigest()
    if key in _STATIC:
        return _STATIC[key]
    out: list[str] = []
    if available():
        from ..codeanalysis.case import is_dotnet
        if is_dotnet(data):
            try:
                r = parse(data)
            except Exception:  # noqa: BLE001
                r = {}
            out = _hidden(r)
    return _remember(key, out)


def _hidden(r: dict[str, Any]) -> list[str]:
    out = [d["output"] for d in (r.get("cil") or {}).get("decrypted") or []]
    out += r.get("_decoder_inputs") or []              # a chained decoder's input (XWorm: the AES settings)
    for x in r.get("resources") or []:
        raw = x.get("_data") or b""
        if is_resources(raw):
            out += [e["value"] for e in parse_resources(raw).get("entries") or [] if e.get("type") == "string"
                    and e.get("value")]
    return list(dict.fromkeys(out))


_SLOW: dict[str, dict[str, Any]] = {}
SLOW_SECONDS, MAX_SLOW, MAX_SLOW_SIZE = 3.0, 12, 32 * 1024 * 1024


def _parse_once(sha: str, data: bytes) -> dict[str, Any]:
    """:func:`parse`, kept when it was slow: each layer that comes out of a case has all its programs looked at again."""
    import copy
    if sha in _SLOW:
        return copy.deepcopy(_SLOW[sha])
    t0 = time.monotonic()
    r = parse(data)
    if time.monotonic() - t0 >= SLOW_SECONDS and len(data) <= MAX_SLOW_SIZE:
        while len(_SLOW) >= MAX_SLOW:
            _SLOW.pop(next(iter(_SLOW)))
        _SLOW[sha] = copy.deepcopy(r)
    return r


def _remember(key: str, strings: list[str]) -> list[str]:
    if len(_STATIC) > 256:
        _STATIC.clear()
    _STATIC[key] = strings
    return strings


def remembered() -> dict[str, list[str]]:
    """What is already known, for a worker process that would read it all again."""
    return dict(_STATIC)


def recall(known: dict[str, list[str]]) -> None:
    _STATIC.update(known)


def analyze_case(root: Path, original: Path, nested_tree: list[dict[str, Any]]) -> dict[str, Any]:
    from .. import golang
    from ..codeanalysis.case import is_dotnet
    res: dict[str, Any] = {"module": "dotnet", "objects": [], "findings": [], "warnings": [], "status": "ok"}
    if not available():
        res.update(status="unavailable")
        res["warnings"].append("dnfile is not installed in the portable Python (Diagnostics → Retry tool-deps)")
        return res
    from . import reactor
    from . import crypter
    reactor.new_case(str(root))
    seen: set[str] = set()
    pieces: list[tuple[str, str, str, int, bytes]] = []      # files cut in pictures, and the keys of the case: in different programs
    keys16: list[bytes] = []
    for t in golang.targets(root, original, nested_tree):
        p: Path = t["path"]
        try:
            if p.stat().st_size > MAX_SIZE:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if not is_dotnet(data):
            continue
        sha = hashlib.sha256(data).hexdigest()
        item: dict[str, Any] = {"label": t["label"], "stored_path": t["stored_path"], "original": bool(t.get("original")),
                                "sha256": sha}
        if sha in seen:
            item["duplicate"] = True
            res["objects"].append(item)
            continue
        seen.add(sha)
        try:
            r = _parse_once(sha, data)
        except Exception as exc:  # noqa: BLE001  (a malformed assembly never breaks the case)
            log.warning(".NET metadata failed on %s: %s", p.name, exc)
            r = {"error": f"metadata parser: {exc}"[:300]}
        _remember(sha, _hidden(r))                      # the C2 step asks for them
        res_strings: list[tuple[str, str]] = []
        meths = r.pop("_cil_methods", None) or []
        r.pop("_decoder_inputs", None)
        rx = r.pop("_reactor", None) or {}
        keys16 += [bytes(a) for m in meths for a in m.get("_arrays") or [] if len(a) in (16, 24, 32)] + (rx.get("arrays") or [])
        pictures: list[tuple[str, bytes]] = []
        for name, what, recipe, blobs in (
                ("reactor_assembly", "assembly with the resources .NET Reactor hides in", ["the ResourceResolve handler (CIL emulation)"],
                 [(b, []) for b in rx.get("assemblies") or []]),
                ("reactor_payload", "payload opened with the keys among the strings of", [".NET Reactor strings (CIL emulation)"],
                 rx.get("payloads") or []),
                ("reactor_methods", "the program with the method bodies .NET Reactor took out of", ["method bodies put back"],
                 [(rx["bodies"], [])] if rx.get("bodies") else []),
                ("babel_assembly", "assembly hidden in an encrypted Babel .NET resource of", ["Babel .NET resource (CIL emulation)"],
                 [(b, []) for b in r.pop("_babel_assemblies", None) or []])):
            for n_rx, (blob, steps) in enumerate(blobs, 1):
                child = _resource_child(root, sha, t["label"], {"name": f"{name}_{n_rx}.{'exe' if blob[:2] == b'MZ' else 'bin'}"}, blob)
                if child:
                    child["origin"] = f"{what} {t['label']}"
                    child["recipe"] = [*recipe, *steps]
                    res.setdefault("_children", []).append(child)
        for n_asm, blob in enumerate(r.pop("_confuser_assemblies", None) or [], 1):
            child = _resource_child(root, sha, t["label"], {"name": f"confuser_assembly_{n_asm}.dll"}, blob)
            if child:
                child["origin"] = f"assembly ConfuserEx loads at start (Assembly.Load) in {t['label']}"
                child["recipe"] = ["ConfuserEx module initializer (CIL emulation)", "LZMA", "Assembly.Load"]
                res.setdefault("_children", []).append(child)
        for n_pl, (blob, recipe) in enumerate(r.pop("_confuser_payloads", None) or [], 1):
            child = _resource_child(root, sha, t["label"], {"name": f"confuser_payload_{n_pl}.bin"}, blob)
            if child:
                child["origin"] = f"payload kept in the ConfuserEx constants of {t['label']}"
                child["recipe"] = ["ConfuserEx constants (CIL emulation)", *recipe]
                res.setdefault("_children", []).append(child)
        for n_pl, (blob, recipe) in enumerate(r.pop("_packed_payloads", None) or [], 1):
            child = _resource_child(root, sha, t["label"], {"name": f"packed_payload_{n_pl}.exe"}, blob)
            if child:
                child["origin"] = f"payload {t['label']} keeps as a static array and decrypts in place"
                child["recipe"] = recipe
                res.setdefault("_children", []).append(child)
        for x in r.get("resources") or []:
            raw = x.pop("_data", b"")
            text = _from_base64(raw)
            simple = _plain_program(raw) if not is_resources(raw) else None
            if simple or meths and (x.get("entropy", 0) >= 7.0 or text is not None) and not is_resources(raw) and not x["name"].lower().startswith("costura."):
                from .strdec import decrypt_blob
                got = simple or decrypt_blob(raw, meths) or _backwards(raw) or _keyed(raw, r.get("strings") or [])
                if not got and text is not None:
                    got = decrypt_blob(text, meths) or _keyed(text, r.get("strings") or [])
                    got = got and (f"base64, {got[0]}", *got[1:])
                if got:
                    how, plain, ext = got
                    x["decrypted"] = {"how": how, "size": len(plain), "type": ext}
                    sub = {"name": f"{x['name']}.decrypted.{ext}"}
                    child = _resource_child(root, sha, t["label"], sub, plain)
                    if child:
                        child["recipe"] = ["dotnet-resource", x["name"], "decrypt: " + how.split(" (")[0]]
                        x["decrypted"]["stored_path"] = sub.get("stored_path", "")
                        res.setdefault("_children", []).append(child)
            if is_resources(raw):
                rs = parse_resources(raw)
                if not rs.get("error"):
                    x["entries"] = []
                    for e in rs["entries"]:
                        blob = e.pop("_data", None)
                        if e.get("type") == "string" and e.get("value"):
                            res_strings.append((f"{x['name']} › {e['name']}", e["value"]))
                        if blob and "Bitmap" in str(e.get("type")) and len(pictures) < 2000:
                            pictures.append((str(e.get("name")), blob))
                        if blob and (e.get("carved") == "png" or "Bitmap" in str(e.get("type"))):
                            from .stego import extract as stego_extract
                            keys = [k for k in (r.get("strings") or []) if 4 <= len(k) <= 64]
                            keys += [a for m in meths for a in m.get("_arrays") or []]
                            got = stego_extract(blob, keys)
                            if got:
                                how, payload, kind = got
                                e["stego"] = {"how": how, "size": len(payload), "type": kind}
                                sub = {"name": f"{x['name']}.{e['name']}.pixels.{kind}"}
                                child = _resource_child(root, sha, t["label"], sub, payload)
                                if child:
                                    child["recipe"] = ["dotnet-resource", x["name"], e["name"], "bitmap pixels: " + how]
                                    e["stego"]["stored_path"] = sub.get("stored_path", "")
                                    res.setdefault("_children", []).append(child)
                        simple = _plain_program(blob) if blob and not e.get("carved") else None
                        if simple or blob and meths and not e.get("carved") and blob[:2] != b"MZ" and len(blob) >= 64 \
                                and _entropy(blob) >= 7.0:
                            from .strdec import decrypt_blob
                            got = simple or decrypt_blob(blob, meths) or _backwards(blob)
                            if got:
                                how, plain, ext = got
                                e["decrypted"] = {"how": how, "size": len(plain), "type": ext}
                                sub = {"name": f"{x['name']}.{e['name']}.decrypted.{ext}"}
                                child = _resource_child(root, sha, t["label"], sub, plain)
                                if child:
                                    child["recipe"] = ["dotnet-resource", x["name"], e["name"],
                                                       "decrypt: " + how.split(" (")[0]]
                                    e["decrypted"]["stored_path"] = sub.get("stored_path", "")
                                    res.setdefault("_children", []).append(child)
                        if blob:
                            e["pe"] = blob[:2] == b"MZ"
                            e["library"] = e["pe"] and _is_dll(blob)
                            ext = e.get("carved") or ("exe" if e["pe"] else "bin")
                            sub = {"name": f"{x['name']}.{e['name']}.{ext}"}
                            child = _resource_child(root, sha, t["label"], sub, blob)
                            if child:
                                e["stored_path"] = sub.get("stored_path", "")
                                res.setdefault("_children", []).append(child)
                        x["entries"].append(e)
                    x["resources_format"] = f"ResourceReader v{rs['version']}, {rs['count']} entries"
                    continue
                x["resources_error"] = rs["error"]
            child = _resource_child(root, sha, t["label"], x, raw)
            if child:
                res.setdefault("_children", []).append(child)
        pieces += [(sha, t["label"], *g) for g in crypter.gather(pictures)]
        item["result"] = r
        cil_strings = r.pop("_cil_strings", None) or []
        located = {s for _, s in cil_strings}
        item["ioc_sources"] = (
            [{"location": f"{t['label']} › {m}", "text": s} for m, s in cil_strings[:3000]]
            + [{"location": f"{t['label']} › decrypted › {d['caller']}", "text": d["output"]}
               for d in ((r.get("cil") or {}).get("decrypted") or [])]
            + [{"location": f"{t['label']} › resources › {n}", "text": v} for n, v in res_strings[:2000]]
            + [{"location": f"{t['label']} › #US", "text": s} for s in (r.get("strings") or [])[:3000] if s not in located])
        res["objects"].append(item)
        if not r.get("error"):
            res["findings"].extend(_findings(item))
    for sha, label, name, count, data in pieces:
        got = crypter.open_pictures(data, keys16)
        if not got:
            continue
        values = crypter.settings(got[0])
        how = [f"{count} pictures ({name}…) joined", "AES-ECB, key kept in the DLL it loads"]
        kids = [_resource_child(root, sha, label, {"name": f"pictures_{k.strip('%')}.{'exe' if v[:2] == b'MZ' else 'bin'}"}, v)
                for k, v in values.items() if isinstance(v, bytes)]
        for kid in [k for k in kids if k]:
            kid["origin"] = f"file cut in {count} pictures inside {label}"
            kid["recipe"] = how
            res["_children"] = [kid, *(res.get("_children") or [])]
        set_up = crypter.told(values)
        next(o for o in res["objects"] if o["sha256"] == sha)["crypter"] = {"pictures": count, "how": how, "settings": set_up}
        res["findings"].append({
            "rule": "dotnet:crypter", "severity": "high", "tool": "dotnet", "location": label, "attack": "T1027.009",
            "detail": f"The program this loader runs is cut in {count} pictures of its own resources; put together and decrypted (Nested)"
                      + (f". How it was set up: {'; '.join(set_up)}" if set_up else ""),
            "evidence": " → ".join(how)})
    res["_children"] = (res.get("_children") or [])[:MAX_CHILDREN]
    res["counts"] = {"objects": len(res["objects"]), "findings": len(res["findings"])}
    return res
