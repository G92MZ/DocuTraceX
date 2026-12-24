"""Start one program inside a Windows AppContainer (see ``isolation.py``), wait for it, return its exit code.

    python -I -S isolate_launch.py <spec.json> -- <program> <arguments…>

``spec.json``: ``{"name": the container, "capabilities": [capability SIDs], "cwd": folder}``. The program gets
this process' standard handles and nothing else, no network capability, and a job that ends it with this process.
Only the standard library: it runs before anything of DocuTraceX. When the container cannot be started nothing has
run: it prints :data:`FAILED` and why, and returns :data:`RC_FAILED`.

Windows wants a container registered for the user before it starts one (no administrator rights): :func:`profile` does
it, and undoes it when the last process of the case ends. The SIDs are computed here as Windows does: they are hashes
of the names.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import struct
import subprocess
import sys

FAILED = "@@DTX_ISOLATION_FAILED "
RC_FAILED = 0x5D71                     # with the line above: an analysis could end with any code


def _dwords(name: str, n: int) -> str:
    return "-".join(str(x) for x in struct.unpack("<8I", hashlib.sha256(name.encode("utf-16-le")).digest())[:n])


def package_sid(name: str) -> str:
    """What DeriveAppContainerSidFromAppContainerName gives for ``name``."""
    return "S-1-15-2-" + _dwords(name.lower(), 7)


def capability_sid(name: str) -> str:
    """What DeriveCapabilitySidsFromName gives for ``name``."""
    return "S-1-15-3-1024-" + _dwords(name.upper(), 8)


def profile(name: str, create: bool) -> None:
    """Register the container ``name`` for this user, or forget it with its folder. Both are fine if already so."""
    u = ctypes.WinDLL("userenv")  # type: ignore[attr-defined]
    if create:
        sid = ctypes.c_void_p()
        hr = u.CreateAppContainerProfile(ctypes.c_wchar_p(name), ctypes.c_wchar_p(name), ctypes.c_wchar_p("DocuTraceX: the analysis of one case"),
                                         None, 0, ctypes.byref(sid)) & 0xFFFFFFFF
        if hr not in (0, 0x800700B7):                  # 0x800700B7: it exists
            raise OSError(f"CreateAppContainerProfile: {hr:#010x}")
        if sid:
            f = ctypes.WinDLL("advapi32").FreeSid  # type: ignore[attr-defined]
            f.argtypes = [ctypes.c_void_p]
            f(sid)
    else:
        u.DeleteAppContainerProfile(ctypes.c_wchar_p(name))


class _SidAttr(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]


class _SecurityCapabilities(ctypes.Structure):
    _fields_ = [("AppContainerSid", ctypes.c_void_p), ("Capabilities", ctypes.c_void_p),
                ("CapabilityCount", ctypes.c_uint32), ("Reserved", ctypes.c_uint32)]


class _StartupInfo(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32), ("lpReserved", ctypes.c_wchar_p), ("lpDesktop", ctypes.c_wchar_p), ("lpTitle", ctypes.c_wchar_p),
                *[(n, ctypes.c_uint32) for n in ("dwX", "dwY", "dwXSize", "dwYSize", "dwXCountChars", "dwYCountChars", "dwFillAttribute", "dwFlags")],
                ("wShowWindow", ctypes.c_uint16), ("cbReserved2", ctypes.c_uint16), ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", ctypes.c_void_p), ("hStdOutput", ctypes.c_void_p), ("hStdError", ctypes.c_void_p),
                ("lpAttributeList", ctypes.c_void_p)]


class _ProcessInfo(ctypes.Structure):
    _fields_ = [("hProcess", ctypes.c_void_p), ("hThread", ctypes.c_void_p), ("dwProcessId", ctypes.c_uint32), ("dwThreadId", ctypes.c_uint32)]


ATTR_HANDLE_LIST, ATTR_MITIGATIONS, ATTR_SECURITY_CAPABILITIES = 0x20002, 0x20007, 0x20009
# no old-style extension DLLs, no DLL from a network share
MITIGATIONS = (1 << 32) | (1 << 52)
CREATE_SUSPENDED, EXTENDED_STARTUPINFO, CREATE_NO_WINDOW, BELOW_NORMAL = 0x4, 0x80000, 0x08000000, 0x4000


def run(spec: dict, argv: list[str]) -> int:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    adv = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    P, D, V = ctypes.c_void_p, ctypes.c_uint32, ctypes.byref
    for f, res, args in (
            (k32.GetStdHandle, P, [D]), (k32.CloseHandle, ctypes.c_int, [P]), (k32.SetHandleInformation, ctypes.c_int, [P, D, D]),
            (k32.InitializeProcThreadAttributeList, ctypes.c_int, [P, D, D, P]), (k32.CreateJobObjectW, P, [P, P]),
            (k32.UpdateProcThreadAttribute, ctypes.c_int, [P, D, ctypes.c_size_t, P, ctypes.c_size_t, P, P]),
            (k32.CreateProcessW, ctypes.c_int, [P, ctypes.c_wchar_p, P, P, ctypes.c_int, D, P, ctypes.c_wchar_p, P, P]),
            (k32.SetInformationJobObject, ctypes.c_int, [P, ctypes.c_int, P, D]), (k32.AssignProcessToJobObject, ctypes.c_int, [P, P]),
            (k32.ResumeThread, D, [P]), (k32.TerminateProcess, ctypes.c_int, [P, D]), (k32.WaitForSingleObject, D, [P, D]),
            (k32.GetExitCodeProcess, ctypes.c_int, [P, P]), (adv.ConvertStringSidToSidW, ctypes.c_int, [ctypes.c_wchar_p, P])):
        f.restype, f.argtypes = res, args

    def check(ok: object, what: str) -> None:
        if not ok:
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise OSError(err, f"{what}: {ctypes.FormatError(err)}")  # type: ignore[attr-defined]

    def sid(s: str) -> ctypes.c_void_p:
        p = P()
        check(adv.ConvertStringSidToSidW(s, V(p)), "ConvertStringSidToSid")
        return p
    caps = (_SidAttr * max(1, len(spec["capabilities"])))(*[_SidAttr(sid(c).value, 4) for c in spec["capabilities"]])      # 4: enabled
    sec = _SecurityCapabilities(sid(package_sid(spec["name"])).value, ctypes.cast(caps, P).value, len(spec["capabilities"]), 0)
    std = [k32.GetStdHandle(D(n & 0xFFFFFFFF)) for n in (-10, -11, -12)]
    keep = list(dict.fromkeys(h for h in std if h and h != P(-1).value))
    for h in keep:
        check(k32.SetHandleInformation(h, 1, 1), "SetHandleInformation")
    handles, mitigations = (P * max(1, len(keep)))(*keep), ctypes.c_uint64(MITIGATIONS)
    attrs = [(ATTR_SECURITY_CAPABILITIES, V(sec), ctypes.sizeof(sec)), (ATTR_MITIGATIONS, V(mitigations), 8)]
    if keep:
        attrs.append((ATTR_HANDLE_LIST, handles, ctypes.sizeof(P) * len(keep)))
    size = ctypes.c_size_t()
    k32.InitializeProcThreadAttributeList(None, len(attrs), 0, V(size))
    buf = ctypes.create_string_buffer(size.value)
    check(k32.InitializeProcThreadAttributeList(buf, len(attrs), 0, V(size)), "InitializeProcThreadAttributeList")
    for what, val, n in attrs:
        check(k32.UpdateProcThreadAttribute(buf, 0, what, val, n, None, None), f"UpdateProcThreadAttribute({what:#x})")
    si, pi = _StartupInfo(), _ProcessInfo()
    si.cb, si.dwFlags, si.lpAttributeList = ctypes.sizeof(si), 0x100, ctypes.addressof(buf)                                # 0x100: the handles below
    si.hStdInput, si.hStdOutput, si.hStdError = std

    job = k32.CreateJobObjectW(None, None)
    check(job, "CreateJobObject")
    info = (ctypes.c_uint8 * 144)()                    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, only its LimitFlags
    struct.pack_into("<I", info, 16, 0x2000)           # kill on close
    check(k32.SetInformationJobObject(job, 9, info, 144), "SetInformationJobObject")
    check(k32.CreateProcessW(None, ctypes.create_unicode_buffer(subprocess.list2cmdline(argv)), None, None, bool(keep),
                             CREATE_SUSPENDED | EXTENDED_STARTUPINFO | CREATE_NO_WINDOW | BELOW_NORMAL, None, spec.get("cwd"), V(si), V(pi)),
          "CreateProcess in the container")
    if not k32.AssignProcessToJobObject(job, pi.hProcess):
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        k32.TerminateProcess(pi.hProcess, 1)
        raise OSError(err, "AssignProcessToJobObject")
    k32.ResumeThread(pi.hThread)
    k32.WaitForSingleObject(pi.hProcess, 0xFFFFFFFF)
    rc = D()
    k32.GetExitCodeProcess(pi.hProcess, V(rc))
    return rc.value


def main(argv: list[str]) -> int:
    try:
        with open(argv[0], encoding="utf-8") as fh:
            spec = json.load(fh)
        return run(spec, argv[2:])
    except Exception as exc:  # noqa: BLE001 - nothing ran: whoever called decides
        print(FAILED + str(exc).replace("\n", " "), file=sys.stderr, flush=True)
        return RC_FAILED


if __name__ == "__main__":
    rc = main(sys.argv[1:])
    ctypes.windll.kernel32.ExitProcess(rc)             # the 32 bits as they are: 0xC0000005 is a crash of the program
