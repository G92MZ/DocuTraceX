"""Protectors and virtualizers that keep an implant's configuration out of static reach.

When no configuration is found in an object, the C2 tab says *why* if the object
is protected: a .NET virtualizer (KoiVM, ConfuserEx's VM), a native protector
(Themida / WinLicense, VMProtect, Enigma…) or an obfuscator that encrypts the
strings. The code that would decrypt the settings runs inside the protector's
VM or after its unpacking stub, so reading it needs the program to run — out of
scope for a static tool. Seen in the real-sample validation on AsyncRAT and
RedLine (KoiVM) and XWorm (Themida).

Markers are the protectors' own names and section names; Detect It Easy's
"protector" verdicts (when DIE ran on the object) are added.
"""

from __future__ import annotations

from typing import Any

# name → (kind, byte markers); a marker must be the protector's own (not generic code)
MARKERS: dict[str, tuple[str, tuple[bytes, ...]]] = {
    "KoiVM": ("virtualizer", (b"KoiVM", b"#Koi\x00")),
    "ConfuserEx": ("obfuscator", (b"ConfusedByAttribute",)),
    ".NET Reactor": ("protector", (b"Eziriz", b"E\x00z\x00i\x00r\x00i\x00z\x00")),
    "Eazfuscator.NET": ("obfuscator", (b"Eazfuscator",)),
    "SmartAssembly": ("obfuscator", (b"SmartAssembly.Attributes", b"PoweredByAttribute")),
    "Babel Obfuscator": ("obfuscator", (b"BabelObfuscatorAttribute",)),
    "Agile.NET": ("protector", (b"AgileDotNetRT",)),
    "DNGuard HVM": ("virtualizer", (b"HVMRuntm", b"DNGuard")),
    "Themida / WinLicense": ("protector", (b".themida", b".winlice")),
    "VMProtect": ("virtualizer", (b".vmp0\x00", b".vmp1\x00")),
    "Enigma Protector": ("protector", (b".enigma1", b".enigma2")),
    "Obsidium": ("protector", (b"Obsidium",)),
    # packers with no static unpacker here (UPX is unpacked by the app; these are not)
    "MPRESS": ("packer", (b".MPRESS",)),
    "ASPack": ("packer", (b".aspack\x00", b".adata\x00\x00")),
    "PECompact": ("packer", (b"PEC2TO", b"PECompact2")),
    "NsPack": ("packer", (b".nsp0\x00", b".nsp1\x00")),
}
# Themida 3 renames its sections to spaces / random words but keeps the taggant section
_THEMIDA3 = b".taggant"

SAYS = {"virtualizer": "its code runs inside a virtual machine of the protector",
        "protector": "its code is encrypted and only unpacked when it runs",
        "obfuscator": "its strings and settings are encrypted by the obfuscator's own routines",
        "packer": "it is compressed by a packer that only unpacks itself when it runs (no static unpacker here)"}


def _structural(data: bytes) -> list[dict[str, str]]:
    """ent8 (by name, signature or layout) and native code virtualisers found by the layout and code of the PE, not by
    a name (VMProtect 3.x gives its section a random one): the PE analysis's protection check, so both tabs say the
    same. A virtualised PE is
    ``partial`` when only some of its functions are: its strings and imports are still readable."""
    if data[:2] != b"MZ":
        return []
    try:
        import pefile

        from ..parsers import codeobf, unpack
        pe = pefile.PE(data=data, fast_load=True)
        e8 = unpack.ent8(pe)
        if e8 and not e8.get("clear"):                 # the whole program is encrypted: nothing else to look at
            return [{"name": e8["label"], "kind": "protector",
                     "evidence": e8["evidence"] + "; the program is opened and looked at in Nested, except the "
                     "functions that run in its own virtual machine"}]
        found = [x for x in unpack.code_protection(pe) if x["kind"] == "virtualiser"]
        if not found:
            found = [{"label": t["label"], "evidence": t["detail"], "functions": t["functions"], "whole": False}
                     for t in codeobf.scan(data)["techniques"] if t["id"] == "interpreter"]
    except Exception:  # noqa: BLE001
        return []
    out = []
    for x in found:
        n = x.get("functions") or 0
        out.append({"name": x["label"], "kind": "virtualizer", "partial": "" if x.get("whole") else "1",
                    "evidence": x["evidence"] + (f"; {'at least ' if x.get('lower_bound') else ''}{n} function(s) virtualised"
                                                 if n and not x.get("whole") else "")})
    return out


def detect(data: bytes, die_detects: list[dict[str, Any]] | None = None) -> list[dict[str, str]]:
    """[{name, kind, evidence}] — the protectors found in one object."""
    out: list[dict[str, str]] = []
    head = data[:64 * 1024 * 1024]
    for name, (kind, marks) in MARKERS.items():
        # as an identifier (#Strings, sections) or as a .NET user string (UTF-16)
        zone = head[:4096] if kind == "packer" else head            # packers: section names in the PE header
        hit = next((m for m in marks if m in zone or (kind != "packer" and m[:1] != b"."
                                                      and m.rstrip(b"\x00").decode("latin-1").encode("utf-16-le") in head)),
                   None)
        if hit:
            out.append({"name": name, "kind": kind,
                        "evidence": f"marker {hit.decode('latin-1').strip(chr(0)).replace(chr(0), '')!r}"})
    if _THEMIDA3 in head[:4096] and not any(p["name"].startswith("Themida") for p in out):
        out.append({"name": "Themida / WinLicense", "kind": "protector",
                    "evidence": "section .taggant (Themida 3.x renames the others)"})
    for p in _structural(data):
        if not any(p["name"].lower().split()[0] in q["name"].lower() for q in out):
            out.append(p)
    for d in die_detects or []:
        if str(d.get("type", "")).lower() not in ("protector", "virtualizer", "cryptor"):
            continue
        name = str(d.get("name") or "").strip()
        if name and not any(name.lower() in p["name"].lower() or p["name"].lower() in name.lower() for p in out):
            out.append({"name": name, "kind": "protector", "evidence": f"Detect It Easy: {d.get('string') or name}"})
    return out


def note_decrypted(found: list[dict[str, str]], n: int) -> str:
    names = ", ".join(p["name"] for p in found)
    return (f"protected with {names}, but its constants were decrypted statically ({n} string(s): .NET tab, "
            "IOCs): no configuration of a known family in them — what it does is in those strings (an injector, "
            "a downloader…) and in its next stage.")


def note(found: list[dict[str, str]]) -> str:
    names = ", ".join(p["name"] for p in found)
    if found and all(p.get("partial") for p in found):
        return (f"protected with {names}: some of its functions run inside a virtual machine of the protector. "
                "The rest of the program, its strings and imports included, is readable statically, but what the "
                "virtualised functions do — any configuration they decrypt among it — is seen in a dynamic analysis.")
    why = SAYS.get(found[0]["kind"], SAYS["protector"]) if found else ""
    return (f"protected with {names}: {why}, so the configuration cannot be read statically — "
            "only the family's traces, if any. Unpacking it needs the program to run (a sandbox).")
