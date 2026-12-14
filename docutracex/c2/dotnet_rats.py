"""AsyncRAT / DcRAT / QuasarRAT (and forks) configuration from .NET assemblies.

Their ``Settings`` class keeps every value as a base64 string encrypted with
the same scheme (Quasar 1.4 → AsyncRAT → DcRAT):
``base64( HMAC-SHA256[32] | IV[16] | AES-256-CBC(ciphertext) )`` with
``key | hmac_key = PBKDF2-SHA1(master key, salt, 50000 iterations)``. The master
key is another string of the same class (AsyncRAT/DcRAT: base64 of an ASCII
key; Quasar: plain). All of them are user strings (#US heap), so the
extractor reads that heap, tries every plausible master key against one
encrypted value (the HMAC says when it is right) and then decrypts the rest.
Older Quasar (1.3) used AES-128-CBC with ``MD5(key)`` and no HMAC: tried too.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import itertools
import re
import struct
from typing import Any

from . import familyspec

SALTS = (
    ("Quasar / AsyncRAT", bytes.fromhex("bfeb1e56fbcd973bb219022430a57843003d5644d21e62b9d4f180e7e6c33941")),
    ("DcRAT", b"DcRatByqwqdanchun"),
)
ITERATIONS = 50000
MAX_KEYS = 60
MARKERS = (("VenomRAT", (b"VenomRAT", b"V\x00e\x00n\x00o\x00m\x00R\x00A\x00T", b"V\x00e\x00n\x00o\x00m\x00 \x00R\x00A\x00T")),
           ("DcRAT", (b"DcRat", b"D\x00c\x00R\x00a\x00t")),
           ("AsyncRAT", (b"AsyncClient", b"AsyncRAT", b"A\x00s\x00y\x00n\x00c\x00R\x00A\x00T", b"Pastebin")),
           ("QuasarRAT", (b"Quasar", b"Q\x00u\x00a\x00s\x00a\x00r", b"xClient")))
_HOST = re.compile(r"^(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$|^\d{1,3}(?:\.\d{1,3}){3}$")
_B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _clr_metadata(data: bytes) -> bytes | None:
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]          # CLR runtime header
        if not d.VirtualAddress:
            return None
        cor = pe.get_data(d.VirtualAddress, 72)
        md_rva, md_size = struct.unpack_from("<II", cor, 8)
        return pe.get_data(md_rva, md_size)
    except Exception:  # noqa: BLE001
        return None


def user_strings(data: bytes) -> list[str]:
    """Every string of the #US heap of a .NET assembly, plus the ones the .NET
    analysis decrypts statically (CIL decryptors, .resources string entries):
    the extractors then see the settings an obfuscated builder hides."""
    heap = heap_user_strings(data)
    if not heap and not (data[:2] == b"MZ" and b"BSJB" in data):
        return heap                     # (an obfuscator may empty #US: its strings are decrypted below)
    try:
        from ..dotnet import static_strings
        extra = [s for s in static_strings(data) if s not in set(heap)]
    except Exception:  # noqa: BLE001  (decryption is a bonus, never a failure)
        extra = []
    return heap + extra


def heap_user_strings(data: bytes) -> list[str]:
    """Every string of the #US heap of a .NET assembly."""
    md = _clr_metadata(data)
    if not md or md[:4] != b"BSJB":
        return []
    vlen = struct.unpack_from("<I", md, 12)[0]
    pos = 16 + vlen + 2
    nstreams = struct.unpack_from("<H", md, pos)[0]
    pos += 2
    us = None
    for _ in range(nstreams):
        off, size = struct.unpack_from("<II", md, pos)
        name_end = md.index(b"\x00", pos + 8)
        name = md[pos + 8:name_end]
        pos = pos + 8 + ((name_end - (pos + 8)) // 4 + 1) * 4
        if name == b"#US":
            us = md[off:off + size]
    if not us:
        return []
    out, i = [], 1
    while i < len(us):
        b = us[i]
        if b & 0x80 == 0:
            n, i = b, i + 1
        elif b & 0xC0 == 0x80 and i + 1 < len(us):
            n, i = ((b & 0x3F) << 8) | us[i + 1], i + 2
        elif i + 3 < len(us):
            n, i = ((b & 0x1F) << 24) | (us[i + 1] << 16) | (us[i + 2] << 8) | us[i + 3], i + 4
        else:
            break
        if n == 0:
            continue
        raw = us[i:i + n - 1] if n % 2 else us[i:i + n]
        out.append(raw.decode("utf-16-le", "replace"))
        i += n
    return out


def settings_fields(data: bytes) -> tuple[dict[str, list[str]], str]:
    """(string literal → the static fields a ``.cctor`` stores it in, the class): the
    names of the settings (``Hosts``, ``Ports``, ``MTX``…) for the values decrypted
    from them. Read from the IL (``ldstr`` then ``stsfld``) with dnfile + dncil;
    empty when they are not installed or the assembly is unreadable — the values
    are then named by what they look like."""
    try:
        import dnfile
        from dncil.cil.body import CilMethodBody

        from ..dotnet.cil import _owners, _reader_class
    except ImportError:
        return {}, ""
    try:
        pe = dnfile.dnPE(data=data)
        t = pe.net.mdtables
        us = pe.net.user_strings
        fields = [str(f.Name) for f in t.Field or []]
        owners = _owners(t)
        reader = _reader_class(pe)
    except Exception:  # noqa: BLE001
        return {}, ""
    best: tuple[dict[str, list[str]], str] = ({}, "")
    for rid, m in enumerate(t.MethodDef or [], 1):
        if str(m.Name) != ".cctor" or not m.Rva:
            continue
        try:
            body = CilMethodBody(reader(m.Rva))
        except Exception:  # noqa: BLE001
            continue
        out: dict[str, list[str]] = {}
        pending = None
        for insn in body.instructions:
            op = insn.opcode.name
            if op == "ldstr" and us is not None:
                try:
                    v = us.get(insn.operand.rid)
                    pending = str(v.value) if v is not None and v.value is not None else None
                except Exception:  # noqa: BLE001
                    pending = None
                continue
            if op == "stsfld" and pending is not None and getattr(insn.operand, "table", None) == 0x04:
                rid_f = insn.operand.rid
                if 0 < rid_f <= len(fields):
                    out.setdefault(pending, []).append(fields[rid_f - 1])
            pending = None
        cls = owners.get(rid, "").split("::", 1)[0]
        if _settings_score(out, cls) > _settings_score(best[0], best[1]):
            best = (out, cls)
    return best


def salt_literals(data: bytes) -> list[bytes]:
    """Salts a fork sets in its crypto class (``Salt = Encoding.X.GetBytes("…")``: ``ldstr``, a
    ``GetBytes`` call, ``stsfld`` in a ``.cctor``) — forks (VenomRAT…) replace AsyncRAT's salt with
    their own string, so it is read from the IL rather than listed per family."""
    try:
        import dnfile
        from dncil.cil.body import CilMethodBody

        from ..dotnet.cil import _reader_class
        pe = dnfile.dnPE(data=data)
        t = pe.net.mdtables
        us = pe.net.user_strings
        reader = _reader_class(pe)
        refs = [str(r.Name) for r in t.MemberRef or []]
    except Exception:  # noqa: BLE001
        return []
    out: list[bytes] = []
    for m in t.MethodDef or []:
        if str(m.Name) != ".cctor" or not m.Rva:
            continue
        try:
            insns = list(CilMethodBody(reader(m.Rva)).instructions)
        except Exception:  # noqa: BLE001
            continue
        for a, b, c in zip(insns, insns[1:], insns[2:]):
            if (a.opcode.name != "ldstr" or b.opcode.name not in ("call", "callvirt") or c.opcode.name != "stsfld"
                    or getattr(b.operand, "table", None) != 0x0A or not 0 < b.operand.rid <= len(refs)
                    or refs[b.operand.rid - 1] != "GetBytes"):
                continue
            try:
                v = us.get(a.operand.rid)
                lit = str(v.value) if v is not None and v.value is not None else ""
            except Exception:  # noqa: BLE001
                continue
            if 4 <= len(lit) <= 128:
                out.append(lit.encode("utf-8"))
    return list(dict.fromkeys(out))[:8]


_FOLDERS = {0: "Desktop", 2: "Programs", 5: "MyDocuments", 7: "Startup", 26: "ApplicationData",
            28: "LocalApplicationData", 35: "CommonApplicationData", 36: "Windows", 37: "System",
            38: "ProgramFiles", 40: "UserProfile", 42: "ProgramFilesX86"}
_LDC = {f"ldc.i4.{i}": i for i in range(9)} | {"ldc.i4.m1": -1}


def settings_constants(data: bytes, cls: str) -> list[tuple[str, str, str]]:
    """The settings a builder stores as constants, not encrypted strings (reconnect delay, install /
    startup / hide flags, the special folder to install into): ``(field, kind, value)`` in the order
    the settings class's ``.cctor`` sets them. Field types from their signatures: bool, int, enum
    (read as Environment.SpecialFolder when it is one of its values) — what rat-king-parser lists
    and the own decoder used to leave out."""
    try:
        import dnfile
        from dncil.cil.body import CilMethodBody

        from ..dotnet.cil import _owners, _reader_class
        pe = dnfile.dnPE(data=data)
        t = pe.net.mdtables
        owners = _owners(t)
        reader = _reader_class(pe)
    except Exception:  # noqa: BLE001
        return []
    flds = list(t.Field or [])

    def ftype(rid: int) -> str:
        sig = getattr(flds[rid - 1], "Signature", None)
        raw = getattr(sig, "value", sig)
        raw = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
        et = raw[1] if len(raw) > 1 and raw[0] == 0x06 else 0
        return {0x02: "bool", 0x08: "int", 0x09: "uint", 0x0A: "long", 0x11: "enum"}.get(et, "")
    out: list[tuple[str, str, str]] = []
    for rid, m in enumerate(t.MethodDef or [], 1):
        if str(m.Name) != ".cctor" or not m.Rva or owners.get(rid, "").split("::", 1)[0] != cls:
            continue
        try:
            insns = list(CilMethodBody(reader(m.Rva)).instructions)
        except Exception:  # noqa: BLE001
            return []
        for prev, ins in itertools.pairwise(insns):
            if ins.opcode.name != "stsfld" or getattr(ins.operand, "table", None) != 0x04:
                continue
            op = prev.opcode.name
            val = _LDC.get(op)
            if val is None and op in ("ldc.i4", "ldc.i4.s"):
                val = int(prev.operand)
            frid = ins.operand.rid
            if val is None or not 0 < frid <= len(flds):
                continue
            kind = ftype(frid)
            if kind == "bool":
                shown = "True" if val else "False"
            elif kind == "enum" and val in _FOLDERS:
                kind, shown = "special folder", _FOLDERS[val]
            elif kind in ("int", "uint", "long", "enum"):
                shown = str(val)
            else:
                continue
            out.append((str(flds[frid - 1].Name), kind, shown))
        break
    return out[:60]


def _settings_score(out: dict[str, list[str]], cls: str) -> int:
    """How much a ``.cctor`` looks like a RAT's settings: encrypted base64 values weigh most, a class
    named ``Settings`` helps (a big library's constant tables — BouncyCastle — do not win)."""
    if not out:
        return -1
    enc = sum(1 for lit in out if (b := _b64(lit)) is not None and len(b) >= 32)
    name = cls.rsplit(".", 1)[-1]
    lib = cls.startswith(("Org.BouncyCastle", "System.", "Microsoft.", "Newtonsoft.", "Google.Protobuf"))
    return enc * 10 + sum(map(len, out.values())) + (40 if name in ("Settings", "Config", "Configuration") else 0) \
        - (1000 if lib else 0)


def prefilter(data: bytes) -> bool:
    return data[:2] == b"MZ" and b"BSJB" in data


def _b64(s: str) -> bytes | None:
    if len(s) < 8 or len(s) % 4 or not _B64.match(s):
        return None
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def _aes_cbc(key: bytes, iv: bytes, ct: bytes) -> bytes | None:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        pt = d.update(ct) + d.finalize()
    except Exception:  # noqa: BLE001
        return None
    pad = pt[-1] if pt else 0
    if not 1 <= pad <= 16 or pt[-pad:] != bytes([pad]) * pad:
        return None
    return pt[:-pad]


def _derive(master: bytes, salt: bytes) -> tuple[bytes, bytes]:
    k = hashlib.pbkdf2_hmac("sha1", master, salt, ITERATIONS, 96)
    return k[:32], k[32:]


def _dec_v14(blob: bytes, key: bytes, auth: bytes) -> str | None:
    if len(blob) < 64 or (len(blob) - 48) % 16:
        return None
    if not hmac.compare_digest(hmac.new(auth, blob[32:], hashlib.sha256).digest(), blob[:32]):
        return None
    pt = _aes_cbc(key, blob[32:48], blob[48:])
    return pt.decode("utf-8", "replace") if pt is not None else None


def _dec_v13(blob: bytes, master: bytes) -> str | None:
    if len(blob) < 32 or len(blob) % 16:
        return None
    pt = _aes_cbc(hashlib.md5(master).digest(), blob[:16], blob[16:])
    if pt is None:
        return None
    try:
        s = pt.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if s and all(c.isprintable() for c in s) else None


_FILE_EXT = {"exe", "dll", "dat", "bin", "txt", "log", "ps1", "vbs", "js", "bat", "cmd", "lnk", "zip",
             "tmp", "sys", "scr", "json", "xml", "db", "ini", "cfg", "pdb", "config"}


def _is_host(s: str) -> bool:
    if not _HOST.match(s):
        return False
    tld = s.rsplit(".", 1)[-1].lower()
    if tld.isdigit():
        return True
    if tld in _FILE_EXT:
        return False
    try:
        from ..tlds import is_known
        return is_known(tld)
    except Exception:  # noqa: BLE001
        return True


def _classify(values: list[str]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    hosts: list[str] = []
    for v in values:
        parts = [p.strip() for p in re.split(r"[;,]", v) if p.strip()]
        hp = [p for p in parts if ":" in p and _is_host(p.rsplit(":", 1)[0]) and p.rsplit(":", 1)[1].isdigit()]
        if hp:
            summary.setdefault("C2", []).extend(hp)
            hosts += [p.rsplit(":", 1)[0] for p in hp]
        elif parts and all(_is_host(p) for p in parts):
            summary.setdefault("Hosts", []).extend(parts)
            hosts += parts
        elif parts and all(p.isdigit() and 0 < int(p) < 65536 for p in parts):
            summary.setdefault("Ports", []).extend(parts)
        elif re.match(r"^v?\d+(\.\d+){1,3}$", v):
            summary.setdefault("Version", v)
        elif "mutex" in v.lower() or re.match(r"^[A-Za-z]+_[A-Za-z0-9]{6,}$", v):
            summary.setdefault("Mutex", v)
        elif v.lower().startswith("http"):
            summary.setdefault("URL", v)
        elif v.startswith("%") and v.endswith("%"):
            summary.setdefault("Install folder", v)
    if "Hosts" in summary and "Ports" in summary and "C2" not in summary:
        summary["C2"] = [f"{h}:{p}" for h in summary["Hosts"] for p in summary["Ports"]]
    return {"summary": summary, "hosts": list(dict.fromkeys(hosts))}


def _family(data: bytes, salt_name: str) -> str:
    if salt_name == "DcRAT":
        return "DcRAT"
    for name, marks in MARKERS:
        if any(m in data for m in marks):
            return name
    return "AsyncRAT / Quasar family"


def extract(data: bytes) -> dict[str, Any] | None:
    if not prefilter(data):
        return None
    strings = user_strings(data)
    if not strings:
        return None
    blobs = {s: b for s in strings for b in [_b64(s)] if b and len(b) >= 32}
    enc14 = [s for s, b in blobs.items() if len(b) >= 64 and (len(b) - 48) % 16 == 0]
    keys: list[bytes] = []
    # the settings' own literals first (the master key sits with them), then the strings around the
    # encrypted values in the heap — a big assembly's libraries would push it past the limit
    names, _cls = settings_fields(data) if enc14 or blobs else ({}, "")
    enc14.sort(key=lambda s: s not in names)        # the probe from the settings, not a library's hex table
    pos = {s: i for i, s in enumerate(strings)}
    near = sorted({j for e in enc14[:20] for j in range(pos[e] - 40, pos[e] + 41) if 0 <= j < len(strings)})
    ordered = list(dict.fromkeys([lit for lit in names if lit not in enc14] + [strings[j] for j in near] + strings))
    for s in ordered:
        if 8 <= len(s) <= 128:
            b = blobs.get(s) or _b64(s)
            if b and 8 <= len(b) <= 96 and all(32 <= c < 127 for c in b):
                keys.append(b)              # AsyncRAT / DcRAT: base64 of the key string
            keys.append(s.encode("utf-8"))   # Quasar: the key string itself
    keys = list(dict.fromkeys(keys))[:MAX_KEYS]
    if enc14:
        probe = blobs[enc14[0]]
        known = {salt for _, salt in SALTS}
        salts = list(SALTS) + [(f"salt {lit.decode('utf-8', 'replace')!r} from the IL", lit)
                               for lit in salt_literals(data) if lit not in known]
        for salt_name, salt in salts:
            for master in keys:
                key, auth = _derive(master, salt)
                if _dec_v14(probe, key, auth) is None:
                    continue
                values = {s: v for s in enc14 for v in [_dec_v14(blobs[s], key, auth)] if v is not None}
                names, cls_name = settings_fields(data)
                key_lit = next((lit for lit in strings if lit in names and (blobs.get(lit) == master or
                                                                               lit.encode() == master)), None)
                if key_lit:
                    values[key_lit] = master.decode("latin-1")
                how = "AES-256-CBC + HMAC-SHA256, PBKDF2 key" + (f" ({salt_name})" if salt_name.startswith("salt ") else "")
                return _result(data, values, salt_name, how, master,
                               names, cls_name)
    enc13 = [s for s, b in blobs.items() if len(b) % 16 == 0]
    for master in keys:
        values = {s: v for s in enc13 for v in [_dec_v13(blobs[s], master)] if v is not None}
        if len(values) >= 2:
            names, cls_name = settings_fields(data)
            return _result(data, values, "", "AES-128-CBC, MD5(key) (Quasar 1.3)", master, names, cls_name)
    return quasar_fork(data) or traces(data)


def quasar_fork(data: bytes) -> dict[str, Any] | None:
    """A Quasar fork whose settings are not AES strings but literals hidden by an obfuscator of its own,
    decoded by the .NET analysis (CIL emulation): Quasar's message layer (``*.Common.Messages`` with
    its ``TypeRegistry``) even when every name is changed, and a ``host:port`` among the decoded
    strings. The rest is named by its shape (mutex, install folder / name, version | tag)."""
    if b"Common.Messages" not in data or b"TypeRegistry" not in data:
        return None
    try:
        from ..dotnet import static_strings
        dec = [v for v in static_strings(data) if v]
    except Exception:  # noqa: BLE001
        return None
    cls = _classify(dec)
    if not cls["hosts"]:
        return None
    summary = dict(cls["summary"])
    for v in dec:
        if v.startswith(("Global\\", "Local\\", "QSR_MUTEX_")) and "Mutex" not in summary:
            summary["Mutex"] = v
        elif re.fullmatch(r"[\w .-]{1,64}\.exe", v, re.IGNORECASE) and "Install name" not in summary:
            summary["Install name"] = v
        elif "|" in v and len(v) <= 40 and "Version | tag" not in summary and not v.startswith(("<", "$")):
            summary["Version | tag"] = v
        elif re.fullmatch(r"[0-9A-F]{32,64}", v) and "Key" not in summary:
            summary["Key"] = v
    named = any(m in data for m in (b"Quasar", b"Q\x00u\x00a\x00s\x00a\x00r"))
    summary["Note"] = ("Quasar's message layer with its names changed (a fork): the settings were hidden by the "
                       "assembly's own string obfuscation and decoded by emulating its decoder")
    return {"family": "QuasarRAT", "kind": "RAT",
            "method": "Quasar fork: settings decoded by the assembly's own string decoder (CIL emulation)",
            "confidence": "high" if named else "medium", "summary": summary, "c2": cls["hosts"],
            "fields": {f"value {i + 1}": v[:300] for i, v in enumerate(dec[:60])}}


# Values the public builders write unless the operator changes them: no
# attribution, only "this was left as it came".
DEFAULTS: dict[str, dict[str, str]] = {
    "MTX": {"AsyncMutex_6SI8OkPnk": "AsyncRAT builder default mutex", "DcRatMutex_qwqdanchun": "DcRAT builder default mutex"},
    "Group": {"Default": "builder default group", "Office04": "Quasar builder default tag"},
    "Startup key": {"Quasar Client Startup": "Quasar builder default startup name"},
    "Install name": {"Client.exe": "Quasar builder default install name"},
    "Certificate CN": {"AsyncRAT Server": "AsyncRAT builder default certificate", "DcRat Server": "DcRAT builder default certificate",
                       "VenomRAT Server": "VenomRAT builder default certificate",
                       "Quasar Server CA": "Quasar builder default certificate"},
}
_ON = familyspec.ON
_SPECIAL = familyspec.SPECIAL


def _certificate(b64: str) -> dict[str, str]:
    """The server certificate the client pins (base64 X.509): who it claims to be and its fingerprint."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.x509.oid import NameOID
        der = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        c = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        return {}

    def cn(n: Any) -> str:
        v = n.get_attributes_for_oid(NameOID.COMMON_NAME)
        return str(v[0].value) if v else n.rfc4514_string()
    nb = getattr(c, "not_valid_before_utc", None) or c.not_valid_before
    na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after
    return {"Certificate CN": cn(c.subject), "Certificate issuer": cn(c.issuer),
            "Certificate valid": f"{nb:%Y-%m-%d} → {na:%Y-%m-%d}",
            "Certificate SHA-1": c.fingerprint(hashes.SHA1()).hex(),
            "Certificate serial": f"{c.serial_number:x}"}


ASYNCRAT = familyspec.Spec(
    family="AsyncRAT",
    fields={"hosts": "hosts", "ports": "ports", "pastebin": "dead_drop", "version": "version", "group": "group",
            "mtx": "mutex", "install": "install", "installfolder": "install_folder", "installfile": "install_name",
            "certificate": "certificate", "anti": "anti", "bdos": "bdos", "delay": "delay"},
    options={"anti": ("flag", "anti-analysis: quits on VMs, sandboxes and debuggers"),
             "bdos": ("flag", "BDOS: marks itself a critical process — killing it blue-screens the machine"),
             "delay": ("seconds", "waits {v} s before starting")},
    persistence="install_name",
    persistence_text=('scheduled task "{name}" at logon, highest privileges (when run as admin)',
                      familyspec.RUN_KEY + "\\{name} (otherwise)"),
    defaults={}, traces=(), min_traces=3)

QUASAR = familyspec.Spec(
    family="QuasarRAT",
    fields={"hosts": "hosts", "version": "version", "tag": "group", "mutex": "mutex", "install": "install",
            "directory": "install_folder", "subdirectory": "install_subdir", "installname": "install_name",
            "hidefile": "install_hidden", "startup": "startup", "startupkey": "startup_name",
            "servercertificatestr": "certificate", "enablelogger": "keylogger", "logdirectoryname": "log_dir",
            "hidelogdirectory": "log_hidden", "reconnectdelay": "reconnect", "unattendedmode": "unattended"},
    options={"keylogger": ("flag", "keylogger on"),
             "reconnect": ("ms", "reconnects every {v} s"),
             "unattended": ("flag", "unattended mode: remote actions without asking the user")},
    persistence="startup_name", defaults={}, traces=(), min_traces=3)


def _named(named: dict[str, str]) -> tuple[dict[str, Any], list[str]]:
    """Settings by field name → card summary + C2 hosts, through the common family
    layer. Two layouts: AsyncRAT / DcRAT / Venom (Hosts, Ports, MTX, Group,
    Install / InstallFolder / InstallFile…) and Quasar (HOSTS = host:port;…,
    MUTEX, TAG, DIRECTORY / SUBDIRECTORY / INSTALLNAME, STARTUP…)."""
    named = {k.replace("_", "") or k: v for k, v in named.items()}    # VenomRAT: H_osts, P_orts, M_TX…
    low = {k.lower() for k in named}
    spec = QUASAR if {"installname", "subdirectory", "startupkey", "enablelogger"} & low else ASYNCRAT
    return familyspec.interpret(spec, named, _certificate)


def _result(data: bytes, values: dict[str, str], salt_name: str, method: str, master: bytes,
            names: dict[str, list[str]] | None = None, cls_name: str = "") -> dict[str, Any] | None:
    plain = [v for v in values.values() if v]
    named = {f: v for lit, v in values.items() for f in (names or {}).get(lit, [])}
    consts = settings_constants(data, cls_name) if cls_name else []
    if named:                                   # the constants (delay, flags, folder) read like the strings
        named.update({f: v for f, _k, v in consts if f not in named})
    summary, hosts = _named(named) if named else ({}, [])
    if named and not hosts:
        # names that say nothing (an obfuscator renamed the fields: "\u0002", "a"…): read the values
        # by what they look like, as when there are no names — never worse than without them
        named = {}
    if named:
        fields = {f: (v if len(v) <= 300 else v[:300] + "…") for f, v in named.items()
                  if f.lower() not in ("certificate", "serversignature", "servercertificatestr")}
        fields["Settings class"] = cls_name
        how = f"{method} — {len(named)} settings decrypted and named from {cls_name or 'the settings class'}"
    else:
        cls = _classify(plain)
        if not cls["hosts"]:
            return traces(data)
        summary, hosts = cls["summary"], cls["hosts"]
        fields = {f"value {i + 1}": (v if len(v) <= 300 else v[:300] + "…") for i, v in enumerate(plain)}
        how = (f"{method} — {len(plain)} values decrypted (named by what they look like"
               + ("; the settings fields are renamed" if names else "") + ")")
    if not named:                               # renamed fields: the constants by position and type
        for i, (fld, kind, val) in enumerate(consts, 1):
            label = fld if fld.isidentifier() and fld.isascii() and len(fld) > 2 else f"constant {i}"
            fields.setdefault(f"{label} ({kind})", val)
    fields["master key"] = master.decode("latin-1")
    fam = _family(data, salt_name)
    return {"family": fam, "kind": "RAT", "method": how,
            "confidence": "high", "summary": summary, "c2": hosts, "fields": fields}


# Traces of the family when the settings do not decrypt (a modified builder, another salt)
_TRACES = ((b"Client.Settings", "settings class Client.Settings"), (b"Anti_Analysis", "class Anti_Analysis"),
           (b"MessagePackLib", "MessagePackLib (the C2 protocol)"), (b"AsyncClient", "assembly AsyncClient"),
           (b"P\x00a\x00s\x00t\x00e\x00b\x00i\x00n\x00", "Pastebin setting"), (b"Pastebin", "Pastebin setting"),
           (b"DcRat", "DcRat"), (b"Serversignature", "field Serversignature"), (b"InstallFolder", "field InstallFolder"))


for _spec in (ASYNCRAT, QUASAR):                  # the defaults are shared by the builders' lineage
    _spec.defaults = {"mutex": DEFAULTS["MTX"], "group": DEFAULTS["Group"], "certificate_cn": DEFAULTS["Certificate CN"],
                      "startup_name": DEFAULTS["Startup key"], "install_name": DEFAULTS["Install name"]}
    _spec.default_prefixes = (("mutex", "QSR_MUTEX_", "Quasar builder mutex pattern (QSR_MUTEX_ + random)"),)
ASYNCRAT.traces = _TRACES
# InstallFolder, Pastebin and MessagePackLib are in ordinary .NET programs: one of these is needed too
ASYNCRAT.strong_traces = frozenset({"settings class Client.Settings", "class Anti_Analysis", "assembly AsyncClient",
                                    "DcRat", "field Serversignature"})


def traces(data: bytes) -> dict[str, Any] | None:
    """Indicators only: at least three distinct traces of the AsyncRAT family, no configuration."""
    hits = [what for needle, what in _TRACES if needle in data]
    return familyspec.traces(ASYNCRAT, data, "DcRAT" if "DcRat" in hits else "AsyncRAT")
