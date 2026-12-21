"""Enigma Protector (x64) unpacker by emulation: ``python -I run_enigma_unpack.py <protected.exe> <out.exe>``.

Runs the protector's loader in speakeasy (a Windows user-mode emulator on Unicorn) until the first instruction
of the original program runs, takes the memory image at that moment (the program is decrypted and the loader has
filled the import table), and writes it back as a PE: the original sections, the entry point where the program starts
and a new import table made from the addresses the loader resolved. Self-contained (no DocuTraceX imports): it runs in
a child process of whichever interpreter has ``speakeasy`` and ``pefile``.

Prints one JSON line: ``{"status": "ok"|"error", "detail": ..., "oep": rva, "imports": n, ...}``.
Limits: PE32+ only; a program that checks its own license / hardware id may stop the loader before it gets there;
the code that Enigma itself virtualised or rewrote in the program (its "VM" and "markers") stays as the loader left it.
"""
from __future__ import annotations

import json
import struct
import sys
import time

TIME_LIMIT = 150          # seconds of emulation (the loader needs ~10-20 s once the tracing hooks are off)
PAGE = 0x1000
FILE_ALIGN = 0x200


def _up(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def original_sections(pe) -> int:
    """How many sections, from the first, are the program's own: the loader's workspace is one with a huge virtual
    size and little on disk, and the section that holds the protector's entry point comes with the loader."""
    n = len(pe.sections)
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    for i, s in enumerate(pe.sections):
        big = s.Misc_VirtualSize >= 0x100000 and s.Misc_VirtualSize >= 8 * max(s.SizeOfRawData, 1)
        has_ep = s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if big or has_ep:
            return i
    return n


def emulate(path: str, keep: int) -> dict:
    import pefile
    import speakeasy
    import speakeasy.config as cfg
    from speakeasy.winenv.api import api as _api
    from speakeasy.winenv.api.usermode import ntdll as _n
    from speakeasy.winenv.arch import CALL_CONV_STDCALL as STD

    pe = pefile.PE(path, fast_load=True)
    base, size = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.SizeOfImage
    lo = base + pe.sections[0].VirtualAddress
    hi = base + pe.sections[keep].VirtualAddress - 1        # the range end is inclusive

    def dos_to_nt(self, emu, argv, ctx=_api.NO_CONTEXT):
        # not in speakeasy: the loader opens its own file with it and ZwCreateFile fails on an empty name
        dos, nt = argv[0], argv[1]
        name = ("\\??\\" + self.read_mem_string(dos, 2)).encode("utf-16le") if dos else b""
        buf = emu.mem_map(len(name) + 2, tag="api.dtx.ntpath")
        emu.mem_write(buf, name + b"\0\0")
        emu.mem_write(nt, struct.pack("<HHIQ", len(name), len(name) + 2, 0, buf))
        return 1
    dos_to_nt.__name__ = "dtx_RtlDosPathNameToNtPathName_U"
    if not hasattr(_n.Ntdll, "dtx_RtlDosPathNameToNtPathName_U"):
        _n.Ntdll.dtx_RtlDosPathNameToNtPathName_U = _api.ApiHandler.apihook(
            "RtlDosPathNameToNtPathName_U", argc=4, conv=STD)(dos_to_nt)

    conf = cfg.get_default_config_dict()
    conf["limits"].update(per_run_time=TIME_LIMIT, api_calls=5_000_000, api_loop_calls=5_000_000)
    conf["code"]["coverage"] = False          # no Python callback per instruction: 40x faster
    conf["memory"]["accesses"] = False
    se = speakeasy.Speakeasy(config=conf)
    mod = se.load_module(path)
    emu = se.emu
    got: dict = {}

    def first_exec(e, addr, sz):
        got["oep"] = addr - base
        got["image"] = bytes(e.mem_read(base, size))
        got["symbols"] = {a: v for a, v in e.get_symbols().items()}
        e.stop()
        return False
    emu.add_code_hook(first_exec, begin=lo, end=hi)
    t0 = time.time()
    se.run_module(mod)
    got["seconds"] = round(time.time() - t0, 1)
    return got


def find_runs(image: bytes, sections, keep: int, symbols: dict) -> list[tuple[int, list[tuple[str, str]]]]:
    """Import slots the loader filled: runs of 8-byte values that are all API addresses, ended by a zero."""
    runs = []
    for s in sections[:keep]:
        a, n = s.VirtualAddress, s.Misc_VirtualSize
        i = a
        while i + 8 <= a + n:
            v = struct.unpack_from("<Q", image, i)[0]
            if v in symbols:
                j, run = i, []
                while j + 8 <= a + n:
                    w = struct.unpack_from("<Q", image, j)[0]
                    if w not in symbols:
                        break
                    run.append(symbols[w])
                    j += 8
                runs.append((i, run))
                i = j
            else:
                i += 8
    return runs


def _pdata(image: bytes, sections, keep: int, size: int) -> tuple[int, int]:
    best = (0, 0)
    for s in sections[:keep]:
        a, n = s.VirtualAddress, s.Misc_VirtualSize
        k = 0
        while k * 12 + 12 <= n:
            b, e, u = struct.unpack_from("<III", image, a + k * 12)
            if not (0 < b < e <= size and 0 < u < size):
                break
            k += 1
        if k >= 2 and k * 12 > best[1]:
            best = (a, k * 12)
    return best


def rebuild(path: str, got: dict, keep: int) -> tuple[bytes, dict]:
    import pefile
    pe = pefile.PE(path, fast_load=True)
    image, oep = got["image"], got["oep"]
    secs = pe.sections[:keep]
    runs = find_runs(image, pe.sections, keep, got["symbols"])
    imports = sum(len(r) for _, r in runs)

    # import table in a section of its own after the program's, the slots stay where they are
    new_va = _up(max(s.VirtualAddress + s.Misc_VirtualSize for s in secs), PAGE)
    groups: list[tuple[str, int, list[str]]] = []          # (dll, first slot rva, names)
    for rva, run in runs:
        for k, (dll, name) in enumerate(run):
            dll = dll.lower() if dll.lower().endswith(".dll") else dll.lower() + ".dll"
            if groups and groups[-1][0] == dll and groups[-1][1] + 8 * len(groups[-1][2]) == rva + 8 * k:
                groups[-1][2].append(name)
            else:
                groups.append((dll, rva + 8 * k, [name]))
    nd = len(groups)
    desc_size = 20 * (nd + 1)
    blob = bytearray(desc_size)
    descs, slots_write = [], []
    for dll, slot, names in groups:
        int_off = len(blob)
        blob += b"\0" * (8 * (len(names) + 1))
        hn = []
        for nm in names:
            hn.append(new_va + len(blob))
            blob += b"\0\0" + nm.encode() + b"\0"
            if len(blob) % 2:
                blob += b"\0"
        for k, r in enumerate(hn):
            struct.pack_into("<Q", blob, int_off + 8 * k, r)
            slots_write.append((slot + 8 * k, r))
        dn = new_va + len(blob)
        blob += dll.encode() + b"\0"
        descs.append((new_va + int_off, dn, slot))
    for k, (oft, dn, slot) in enumerate(descs):
        struct.pack_into("<IIIII", blob, 20 * k, oft, 0, 0, dn, slot)
    img = bytearray(image[:new_va])
    for slot, r in slots_write:                             # unbound, as on disk
        struct.pack_into("<Q", img, slot, r)

    pdata_va, pdata_sz = _pdata(image, pe.sections, keep, new_va)
    rsrc = pe.OPTIONAL_HEADER.DATA_DIRECTORY[2]
    code_i = next((i for i, s in enumerate(secs) if s.VirtualAddress <= oep < s.VirtualAddress + s.Misc_VirtualSize), 0)
    iat_lo = min((r for r, _ in runs), default=0)
    iat_hi = max((r + 8 * len(x) for r, x in runs), default=0)

    def role(i, s):
        a, b = s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize
        if i == code_i:
            return ".text", 0x60000020
        if rsrc.VirtualAddress and a <= rsrc.VirtualAddress < b:
            return ".rsrc", 0x40000040
        if pdata_va and a <= pdata_va < b:
            return ".pdata", 0x40000040
        if iat_lo and a <= iat_lo < b:
            return ".rdata", 0x40000040
        return f".s{i}", 0xC0000040
    sec_rows = []
    foff = _up(0x400, FILE_ALIGN)
    body = bytearray()
    for i, s in enumerate(secs):
        data = bytes(img[s.VirtualAddress:s.VirtualAddress + s.Misc_VirtualSize]).rstrip(b"\0")
        raw = _up(len(data), FILE_ALIGN)
        name, ch = role(i, s)
        sec_rows.append((name, s.Misc_VirtualSize, s.VirtualAddress, raw, foff + len(body) if raw else 0, ch))
        body += data.ljust(raw, b"\0")
    raw_new = _up(len(blob), FILE_ALIGN)
    sec_rows.append((".idata", len(blob), new_va, raw_new, foff + len(body), 0xC0000040))
    body += bytes(blob).ljust(raw_new, b"\0")

    hdr = bytearray(image[:0x400])
    e_lfanew = struct.unpack_from("<I", image, 0x3C)[0]
    nsec_off = e_lfanew + 6
    struct.pack_into("<H", hdr, nsec_off, len(sec_rows))
    opt = e_lfanew + 24
    struct.pack_into("<I", hdr, opt + 16, oep)
    struct.pack_into("<I", hdr, opt + 32, PAGE)                       # SectionAlignment
    struct.pack_into("<I", hdr, opt + 36, FILE_ALIGN)
    struct.pack_into("<I", hdr, opt + 56, _up(new_va + len(blob), PAGE))   # SizeOfImage
    struct.pack_into("<I", hdr, opt + 60, 0x400)                       # SizeOfHeaders
    struct.pack_into("<I", hdr, opt + 64, 0)                           # CheckSum
    dll_ch = struct.unpack_from("<H", hdr, opt + 70)[0] & ~(0x0040 | 0x0020)   # no ASLR (no relocations kept)
    struct.pack_into("<H", hdr, opt + 70, dll_ch)
    fch = struct.unpack_from("<H", hdr, e_lfanew + 22)[0] | 0x0001     # RELOCS_STRIPPED
    struct.pack_into("<H", hdr, e_lfanew + 22, fch)
    dd = opt + 112
    dirs = {1: (new_va, desc_size), 3: (pdata_va, pdata_sz), 12: (iat_lo, iat_hi - iat_lo) if iat_lo else (0, 0),
            2: (rsrc.VirtualAddress, rsrc.Size)}
    for k in range(16):
        struct.pack_into("<II", hdr, dd + 8 * k, *dirs.get(k, (0, 0)))
    sec_off = opt + struct.unpack_from("<H", hdr, e_lfanew + 20)[0]
    hdr[sec_off:sec_off + 40 * 16] = b"\0" * (40 * 16)
    for k, (name, vs, va, raw, ptr, ch) in enumerate(sec_rows):
        struct.pack_into("<8sIIIIIIHHI", hdr, sec_off + 40 * k, name.encode(), vs, va, raw, ptr, 0, 0, 0, 0, ch)
    out = bytes(hdr[:0x400].ljust(0x400, b"\0")) + bytes(body)
    return out, {"oep": oep, "imports": imports, "dlls": len({g[0] for g in groups}), "sections": len(sec_rows)}


def main(argv: list[str]) -> int:
    src, dst = argv[1], argv[2]
    try:
        import pefile
        pe = pefile.PE(src, fast_load=True)
        if pe.OPTIONAL_HEADER.Magic != 0x20B:
            raise ValueError("only 64-bit (PE32+) programs are emulated")
        keep = original_sections(pe)
        if keep < 1:
            raise ValueError("no section of the program itself found before the loader's")
        got = emulate(src, keep)
        if "oep" not in got:
            raise ValueError("the loader never reached the program's code (stopped by an API the emulator lacks, "
                             "or by a check of the protector)")
        out, info = rebuild(src, got, keep)
        with open(dst, "wb") as f:
            f.write(out)
        print(json.dumps({"status": "ok", "seconds": got["seconds"], **info}))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"status": "error", "detail": f"{type(exc).__name__}: {exc}"[:300]}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
