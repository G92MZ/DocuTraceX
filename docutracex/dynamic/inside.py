# Runs INSIDE the disposable sandbox distro, as the non-root user dtx, under the tool's venv python.
# It is not imported by DocuTraceX: its source is sent on stdin with the sample after it (see runs.py), so
# nothing is written to the image and the sample never touches a Windows path.
# Globals given by the bootstrap: D = 4-byte length + JSON config + sample bytes.
import ctypes
import errno
import json
import os
import platform
import signal
import struct
import sys
import threading
import time

# ---- seccomp: before anything of the sample is touched, deny the syscalls kernel exploits are built on.
# speakeasy and Qiling emulate everything in Python / unicorn and need none of them. Fail closed: if the filter
# cannot be installed, nothing runs. Namespace-creating clone() flags are refused too; clone3 answers ENOSYS
# so glibc falls back to clone, whose flags can be inspected. socket(AF_VSOCK) is refused (Hyper-V socket to
# Windows).
DENY = {
    "x86_64": (0xC000003E, {"mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "unshare": 272,
                            "setns": 308, "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
                            "bpf": 321, "perf_event_open": 298, "keyctl": 250, "add_key": 248, "request_key": 249,
                            "userfaultfd": 323, "io_uring_setup": 425, "io_uring_enter": 426,
                            "io_uring_register": 427, "init_module": 175, "finit_module": 313,
                            "delete_module": 176, "kexec_load": 246, "kexec_file_load": 320, "swapon": 167,
                            "swapoff": 168, "reboot": 169, "acct": 163, "open_by_handle_at": 304,
                            "name_to_handle_at": 303, "open_tree": 428, "move_mount": 429, "fsopen": 430,
                            "fsconfig": 431, "fsmount": 432, "fspick": 433, "mount_setattr": 442},
               56, 435, 41),
    "aarch64": (0xC00000B7, {"mount": 40, "umount2": 39, "pivot_root": 41, "chroot": 51, "unshare": 97,
                             "setns": 268, "ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271,
                             "bpf": 280, "perf_event_open": 241, "keyctl": 219, "add_key": 217, "request_key": 218,
                             "userfaultfd": 282, "io_uring_setup": 425, "io_uring_enter": 426,
                             "io_uring_register": 427, "init_module": 105, "finit_module": 273,
                             "delete_module": 106, "kexec_load": 104, "kexec_file_load": 294, "swapon": 224,
                             "swapoff": 225, "reboot": 142, "acct": 89, "open_by_handle_at": 265,
                             "name_to_handle_at": 264, "open_tree": 428, "move_mount": 429, "fsopen": 430,
                             "fsconfig": 431, "fsmount": 432, "fspick": 433, "mount_setattr": 442},
                220, 435, 198),
}
NS_FLAGS = 0x7E020000          # CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET


def seccomp():
    arch = platform.machine().lower()
    if arch not in DENY:
        raise RuntimeError(f"no seccomp profile for {arch}")
    audit, deny, clone_nr, clone3_nr, socket_nr = DENY[arch]
    LD, JEQ, JSET, JGE, RET = 0x20, 0x15, 0x45, 0x35, 0x06
    ALLOW, KILL = 0x7FFF0000, 0x80000000
    eperm, enosys = 0x00050000 | errno.EPERM, 0x00050000 | errno.ENOSYS
    prog = [(LD, 0, 0, 4), (JEQ, 1, 0, audit), (RET, 0, 0, KILL), (LD, 0, 0, 0)]
    if arch == "x86_64":
        prog += [(JGE, 0, 1, 0x40000000), (RET, 0, 0, eperm)]          # x32 ABI
    for nr in sorted(set(deny.values())):
        prog += [(JEQ, 0, 1, nr), (RET, 0, 0, eperm)]
    prog += [(JEQ, 0, 1, clone3_nr), (RET, 0, 0, enosys)]
    # AF_VSOCK (40): the Hyper-V socket WSL uses to talk to Windows (interop and its other channels);
    # not covered by the network namespace. Inherited across execve, so it also binds a WSLInterop /init.
    prog += [(JEQ, 0, 3, socket_nr), (LD, 0, 0, 16), (JEQ, 0, 1, 40), (RET, 0, 0, eperm), (LD, 0, 0, 0)]
    prog += [(JEQ, 0, 3, clone_nr), (LD, 0, 0, 16), (JSET, 0, 1, NS_FLAGS), (RET, 0, 0, eperm)]
    prog += [(RET, 0, 0, ALLOW)]
    buf = ctypes.create_string_buffer(b"".join(struct.pack("<HBBI", *i) for i in prog))
    fprog = struct.pack("<HxxxxxxQ", len(prog), ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    if libc.prctl(38, 1, None, 0, 0) != 0:                                 # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    fp = ctypes.create_string_buffer(fprog)
    if libc.prctl(22, 2, ctypes.addressof(fp), 0, 0) != 0:                # PR_SET_SECCOMP, FILTER
        raise OSError(ctypes.get_errno(), "PR_SET_SECCOMP")
    return len(deny)


def _readonly_root():
    try:
        with open("/etc/.dtx-probe", "w"):
            pass
        os.unlink("/etc/.dtx-probe")
        return False
    except OSError:
        return True


try:
    SANDBOX = {"seccomp_denied": seccomp(), "root_read_only": _readonly_root(), "uid": os.getuid(),
               "pid": os.getpid()}
except Exception as _e:  # noqa: BLE001
    sys.stdout.write("@@DTX error " + json.dumps({"error": f"sandbox not applied, nothing ran: {_e!r}"}) + "\n")
    sys.stdout.flush()
    raise SystemExit(3) from None

CFG_LEN = int.from_bytes(D[:4], "big")  # noqa: F821
CFG = json.loads(D[4:4 + CFG_LEN])  # noqa: F821
SAMPLE = D[4 + CFG_LEN:]  # noqa: F821
# A set (EXE + its DLLs / data files): the companions come after the sample, in the order of CFG["companions"].
COMPANIONS = []
if CFG.get("companions"):
    _main = len(SAMPLE) - sum(int(c["size"]) for c in CFG["companions"])
    _at = _main
    for _c in CFG["companions"]:
        COMPANIONS.append((_c["name"], SAMPLE[_at:_at + int(_c["size"])]))
        _at += int(_c["size"])
    SAMPLE = SAMPLE[:_main]
T0 = time.time()
STATE = {"phase": "loading"}
STOP = threading.Event()
STOPPERS = []


def _on_stop(_sig, _frm):
    # Stop button / time limit: end the emulation but still report everything seen so far.
    STOP.set()
    for f in STOPPERS:
        try:
            f()
        except Exception:  # noqa: BLE001, S110
            pass


# Stop must work even while the emulator is inside native code (unicorn's C loop): a Python signal handler only
# runs when the main thread gets back to Python, so SIGUSR1 is blocked everywhere and a thread waits for it.
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})


def _stop_waiter():
    signal.sigwait({signal.SIGUSR1})
    _on_stop(None, None)
    if not DONE.wait(rescue_after()):
        rescue()


EMIT = threading.Lock()
DONE = threading.Event()


def emit(kind, obj):
    line = "@@DTX " + kind + " " + json.dumps(obj, default=str) + "\n"
    with EMIT:
        if kind in ("result", "error"):
            if DONE.is_set():
                return
            DONE.set()
        sys.stdout.write(line)
        sys.stdout.flush()


LIVE = {}


def _live():
    # speakeasy's current run: API calls, instructions and the last API (best effort, read-only)
    try:
        r = LIVE["se"].emu.curr_run
        STATE["calls"], STATE["instructions"] = r.num_apis, r.instr_cnt
        ev = getattr(r, "events", None) or []
        if ev:
            last = ev[-1]
            STATE["last"] = str(getattr(last, "api_name", None) or (last.get("api_name") if isinstance(last, dict) else ""))[:120]
    except Exception:  # noqa: BLE001, S110
        pass


def ticker():
    while True:
        time.sleep(2)
        if "se" in LIVE:
            _live()
        emit("progress", dict(STATE, elapsed=round(time.time() - T0, 1)))


# ---- memory dump of the sample's process: every region that belongs to the sample (its image, what it
# allocates or writes, heaps, stack, regions in a process it injects into), none of the emulator's own
# (decoy system DLLs, PEB / TEB / GDT / LDR structures, argument and environment blocks).
EMU_TAGS = ("emu.struct.", "emu.module_arg", "emu.shellcode_arg", "emu.export_", "emu.service_main_argv",
            "emu.segment.", "emu.gdt", "emu.tls.", "emu.object.", "emu.COM.", "emu.api_traps", "emu.KiSystemCall",
            "api.envp", "api.argv", "api.msvcrt.command_line", "api.command_line", "api.environment", "api.struct.",
            "api.object", "api.msvcrt._")
MAX_REGION = 256 << 20
MAX_DUMP_RAW = 2 << 30
MAX_DUMP_ZIP = 200 << 20
PERMS = {0: "---", 1: "r--", 2: "-w-", 3: "rw-", 4: "--x", 5: "r-x", 6: "-wx", 7: "rwx"}


def _origin(tag):
    t = tag.lower()
    if t.startswith("emu.module."):
        return "image"
    if t.startswith("emu.stack"):
        return "stack"
    if "heap" in t or "alloc" in t and "virtual" not in t:
        return "heap"
    if "virtualalloc" in t or "allocatevirtualmemory" in t or "mapviewof" in t:
        return "allocation"
    return "other"


MEM_KEEP = {}                              # companion DLLs: in the dump although no process owns their module


def memdump(se):
    import io
    import zipfile
    perms = {}
    try:                                   # unicorn's own view: (begin, end, prot bits r=1 w=2 x=4)
        for b, e, p in se.emu.emu_eng.emu.mem_regions():
            perms[b] = PERMS.get(p & 7, "")
    except Exception:  # noqa: BLE001, S110
        pass
    buf = io.BytesIO()
    index, raw, skipped = [], 0, []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for tag, base, size, free, proc, data in se.get_memory_dumps():
            tag = tag or "untagged"
            if free or tag.startswith(EMU_TAGS):
                continue
            if tag.startswith("emu.module.") and getattr(proc, "pid", None) is None and not any(
                    tag[len("emu.module."):].lower().startswith(k + ".") for k in MEM_KEEP):
                continue                   # speakeasy's decoy system DLLs belong to no process; the sample does
            if not data or not data.strip(b"\0"):
                continue
            if len(data) > MAX_REGION or raw + len(data) > MAX_DUMP_RAW:
                skipped.append(f"{tag} ({len(data)} bytes): over the size limit")
                continue
            fname = f"{base:#010x}_{_origin(tag)}.bin"
            z.writestr(fname, data)
            raw += len(data)
            index.append({"file": fname, "tag": tag, "base": hex(base), "size": len(data), "origin": _origin(tag),
                          "perms": perms.get(base, ""),
                          "pid": getattr(proc, "pid", None)})
            img0 = (LIVE.get("img0") or {}).get(base)
            if img0 and img0 == __import__("hashlib").sha256(data).hexdigest():
                index[-1]["unchanged"] = True      # a module image the run did not touch: its strings are static
            if buf.tell() > MAX_DUMP_ZIP:
                skipped.append("further regions: compressed dump over 200 MB")
                break
        z.writestr("index.json", json.dumps({"regions": index, "skipped": skipped}, indent=1))
    return buf.getvalue(), index, skipped


# ---- exports plan (begin) --------------------------------------------------------------------------------
# speakeasy runs a module's exports after its entry point, at most its first 10 in table order. A DLL built for
# side-loading copies the 100+ exports of the real one and hides its payload in one of them: run the one the
# analyst named, or the likely ones first.
import re as _re

EXPORT_LIMIT = 20
LIKELY = _re.compile(r"^(DllRegisterServer|DllInstall|DllUnregisterServer|ServiceMain\w*|SvchostPushServiceGlobals|"
                     r"(Start|Run|Main|Entry|Init|Exec|Execute|Load|Launch|Install|Setup|Update|Plugin|Go|Work)\w*)$",
                     _re.IGNORECASE)


def plan_exports(exports, wanted=""):
    """(ordered exports to run, info). ``exports``: objects with name / ordinal / kind / forwarder."""
    funcs = [e for e in exports if getattr(e, "kind", "function") == "function" and not getattr(e, "forwarder", None)
             and (e.name or "") != "DllMain"]
    info = {"functions": len(funcs), "forwarded_or_data": len(exports) - len(funcs), "requested": wanted or ""}
    if wanted:
        w = wanted.strip().lstrip("#")
        pick = [e for e in funcs if (e.name or "").lower() == w.lower() or (w.isdigit() and e.ordinal == int(w))]
        if not pick:
            raise LookupError(f"export {wanted!r} not found; exported functions: "
                              + ", ".join((e.name or f"#{e.ordinal}") for e in funcs[:60]))
        ordered = pick[:1]
    else:
        ordered = sorted(funcs, key=lambda e: 0 if LIKELY.match(e.name or "") else 1)[:EXPORT_LIMIT]
    info["ran"] = [e.name or f"#{e.ordinal}" for e in ordered]
    info["not_run"] = max(0, len(funcs) - len(ordered)) if not wanted else len(funcs) - 1
    return ordered, info
# ---- exports plan (end) ----------------------------------------------------------------------------------


# ---- set of files (begin) -----------------------------------------------------------------------------------
GUEST_DIR = "C:\\Users\\Public\\Downloads"


def write_set(main_name, main, companions, base):
    """The sample and its companions side by side in a private folder (the run's own /tmp); returns the
    sample's path and {dll stem: bytes} of the companion DLLs (PE files with the DLL flag)."""
    import os
    safe = [_re.sub(r"[^A-Za-z0-9._ -]+", "_", n).strip(" .")[:100] or "file" for n, _ in companions]
    mname = _re.sub(r"[^A-Za-z0-9._ -]+", "_", main_name).strip(" .")[:100] or "sample.exe"
    os.makedirs(base, exist_ok=True)
    with open(os.path.join(base, mname), "wb") as f:
        f.write(main)
    dlls = {}
    for n, (_orig, data) in zip(safe, companions):
        with open(os.path.join(base, n), "wb") as f:
            f.write(data)
        if data[:2] == b"MZ":
            try:
                e = int.from_bytes(data[0x3C:0x40], "little")
                if data[e:e + 4] == b"PE\0\0" and int.from_bytes(data[e + 22:e + 24], "little") & 0x2000:
                    dlls[n.lower().removesuffix(".dll")] = data
            except (IndexError, ValueError):
                pass
    return os.path.join(base, mname), dlls


def command_line(main_name, arguments):
    """The command line of the run: the sample's path in GUEST_DIR (quoted) and the arguments as given."""
    mname = _re.sub(r"[^A-Za-z0-9._ -]+", "_", main_name).strip(" .")[:100] or "sample.exe"
    return f'"{GUEST_DIR}\\{mname}" {arguments}'.rstrip()


def use_real_dlls(dlls):
    """speakeasy gives every DLL a stand-in (decoys for common ones, stubs for the rest); make it map the
    companions instead, for static imports and LoadLibrary alike, from the sample's folder (side-loading)."""
    import speakeasy.windows.winemu as W
    orig = W.WindowsEmulator.load_module_by_name

    def load(self, name, emu_path=None, base=None, native_path=None, data=None):
        key = W.module_name(name).lower()
        key = key.removesuffix(".dll")
        if data is None and key in dlls and self.get_mod_by_name(key) is None:
            return orig(self, key, emu_path=f"{GUEST_DIR}\\{key}.dll", base=base, native_path=None, data=dlls[key])
        return orig(self, name, emu_path=emu_path, base=base, native_path=native_path, data=data)
    W.WindowsEmulator.load_module_by_name = load
# ---- set of files (end) -------------------------------------------------------------------------------------


# ---- C runtime calls speakeasy has no handler for: by default it answers 1 to them ("stub"), which for
# feof / ferror means "end of file" and "error" right after fopen, so a program that reads a file (an
# interpreter reading its script) gives up. These answer from the emulated file instead.
STUBBED = {}


def crt_file_hooks(se):
    import io as _io

    from speakeasy.winenv.arch import CALL_CONV_CDECL

    def _file(stream):
        mod, _f = se.emu.get_api_handler("msvcrt", "fread")
        hfile = mod.file_streams.get(stream) if mod else None
        return mod.file_get(hfile) if hfile is not None else None

    def feof(emu, name, func, argv):
        f = _file(argv[0])
        return 1 if f is None or f.tell() >= f.get_size() else 0

    def ferror(emu, name, func, argv):
        return 0

    def clearerr(emu, name, func, argv):
        return 0

    def rewind(emu, name, func, argv):
        f = _file(argv[0])
        if f is not None:
            f.seek(0, _io.SEEK_SET)
        return 0

    def ftelli64(emu, name, func, argv):
        f = _file(argv[0])
        return f.tell() if f is not None else -1
    for name, cb in (("feof", feof), ("ferror", ferror), ("clearerr", clearerr), ("rewind", rewind),
                     ("_ftelli64", ftelli64)):
        se.add_api_hook(cb, "*", name, argc=1, call_conv=CALL_CONV_CDECL)


def note_stubs(se):
    """Record the APIs that had no emulation at all (speakeasy returned 1 blindly): what follows them may be off."""
    emu = se.emu
    orig = emu._handle_api_stub

    def rec(call):
        STUBBED[call.api_name] = STUBBED.get(call.api_name, 0) + 1
        return orig(call)
    emu._handle_api_stub = rec


def image_hashes(se):
    """sha256 of each module image right after loading: a region still equal at the end was not touched."""
    import hashlib
    out = {}
    for tag, base, _size, free, _proc, data in se.get_memory_dumps():
        if not free and data and str(tag or "").startswith("emu.module."):
            out[base] = hashlib.sha256(data).hexdigest()
    return out


def _before_run(se):
    try:
        note_stubs(se)
    except Exception:  # noqa: BLE001, S110
        pass
    if CFG.get("memdump"):
        try:
            LIVE["img0"] = image_hashes(se)
        except Exception:  # noqa: BLE001, S110
            pass


def run_speakeasy():
    import speakeasy
    from speakeasy.config import get_default_config_dict
    conf = get_default_config_dict()
    set_dlls = {}
    if COMPANIONS and CFG["kind"] == "pe":
        import tempfile
        main_path, set_dlls = write_set(CFG["name"], SAMPLE, COMPANIONS, tempfile.mkdtemp(prefix="dtx-set-"))
        conf["process"]["current_dir"] = GUEST_DIR      # the sample and its files live together there
        conf["modules"]["user"] = [m for m in conf["modules"]["user"] if str(m.get("name", "")).lower() not in set_dlls]
        use_real_dlls(set_dlls)
        MEM_KEEP.update(set_dlls)
    if CFG.get("arguments") and CFG["kind"] == "pe":
        # as the dropper would launch it: the program's path in its folder, then the arguments (GetCommandLine, argv)
        proc = conf.setdefault("process", {})
        proc["command_line"] = command_line(CFG["name"], CFG["arguments"])
        proc["current_dir"] = GUEST_DIR                 # relative paths in the arguments: next to the sample
    conf["limits"].update(per_run_time=CFG["timeout"], total_time=CFG["timeout"], api_calls=CFG["max_api_calls"],
                          api_loop_calls=CFG["max_api_calls"], instructions=0)
    se = LIVE["se"] = speakeasy.Speakeasy(config=conf, exit_event=STOP)
    STOPPERS.append(lambda: LIVE["se"].emu.emu_eng.stop())   # uc_emu_stop: thread-safe, ends the native loop
    try:
        crt_file_hooks(se)
    except Exception as e:  # noqa: BLE001
        STATE["note"] = f"C runtime file hooks not set: {e!r}"
    STATE["phase"] = "running"
    exports_info = None
    if CFG["kind"] == "pe":
        # with companions: from its folder, so speakeasy mounts them next to it (data files it opens by name)
        mod = se.load_module(path=main_path) if set_dlls or COMPANIONS else se.load_module(data=SAMPLE, filename=CFG["name"])
        all_exports = list(mod.get_exports() or [])
        if all_exports or CFG.get("export"):
            ordered, exports_info = plan_exports(all_exports, CFG.get("export") or "")
            import speakeasy.windows.win32 as _w32
            _w32.MAX_EXPORTS_TO_EMULATE = len(ordered)
            mod.get_exports()[:] = ordered           # speakeasy runs the module's exports list, in its order
        _before_run(se)
        se.run_module(mod)
    else:
        addr = se.load_shellcode(data=SAMPLE, arch=CFG.get("arch") or "x86", filename=CFG["name"])
        _before_run(se)
        se.run_shellcode(addr)
    STATE["phase"] = "collecting"
    report = json.loads(se.get_json_report())
    files = se.create_file_archive() or b""
    import base64
    out = {"tool": "speakeasy", "report": report, "dropped_zip_b64": base64.b64encode(files).decode()}
    if exports_info:
        out["exports"] = exports_info
    if STUBBED:
        out["stubbed"] = dict(STUBBED)
    if CFG.get("memdump"):
        STATE["phase"] = "dumping memory"
        try:
            z, index, skipped = memdump(se)
            out.update(memdump_zip_b64=base64.b64encode(z).decode(), memdump_regions=len(index),
                       memdump_skipped=skipped)
        except Exception as e:  # noqa: BLE001
            out["memdump_error"] = repr(e)
    return out


ROOTFS = {(62, 2): "x8664_linux", (3, 1): "x86_linux", (40, 1): "arm_linux", (183, 2): "arm64_linux",
          (8, 1): "mips32el_linux"}


def run_qiling():
    import logging
    import os
    import tempfile

    from qiling import Qiling
    from qiling.const import QL_VERBOSE
    key = (int.from_bytes(SAMPLE[18:20], "little"), SAMPLE[4])
    if key not in ROOTFS:
        raise RuntimeError(f"ELF architecture not supported by the Qiling rootfs: e_machine {key[0]} class {key[1]}")
    work = tempfile.mkdtemp(prefix="dtx-")
    path = os.path.join(work, CFG["name"] or "sample")
    with open(path, "wb") as f:
        f.write(SAMPLE)
    os.chmod(path, 0o500)
    lines = []

    class Keep(logging.Handler):
        def emit(self, record):
            if len(lines) < CFG["max_api_calls"]:
                lines.append(record.getMessage())
                STATE["last"] = lines[-1][:120]
                STATE["calls"] = len(lines)
    ql = Qiling([path], "/opt/dtx/qiling-rootfs/" + ROOTFS[key], verbose=QL_VERBOSE.DEFAULT)
    ql.log.addHandler(Keep())
    STOPPERS.append(ql.emu_stop)
    STATE["phase"] = "running"
    try:
        ql.run(timeout=int(CFG["timeout"] * 1_000_000))
    except Exception as e:  # noqa: BLE001
        lines.append(f"emulation stopped: {e!r}")
    return {"tool": "qiling", "rootfs": ROOTFS[key], "syscalls": lines}


# ---- extended mode: scripts run by their own sandboxing tools, inside this sandbox (the script really runs here)
_XT = CFG.get("xtools") or {}               # tests point these at stand-ins; runs never set them
BOXJS = _XT.get("boxjs") or "/opt/dtx/box-js/node_modules/box-js/run.js"
PWSH = _XT.get("pwsh") or "/opt/dtx/pwsh/pwsh"
BOXPS = _XT.get("boxps") or "/opt/dtx/box-ps/box-ps.ps1"
SCRIPT_MAX = 64 << 20        # what a tool leaves behind and is sent back


def _clip(o, n=4096):
    """Big values (file contents written by the script, byte arrays) cut down for the report; the files themselves
    go in the zip."""
    if isinstance(o, str):
        return o if len(o) <= n else o[:n] + f"… [{len(o)} chars]"
    if isinstance(o, list):
        if len(o) > 64 and all(isinstance(x, int) for x in o[:64]):
            return f"[{len(o)} bytes]"
        return [_clip(x, n) for x in o[:2000]]
    if isinstance(o, dict):
        return {k: _clip(v, n) for k, v in o.items()}
    return o


def run_script():
    import base64
    import hashlib
    import io
    import os
    import re
    import subprocess
    import tempfile
    import zipfile
    work = tempfile.mkdtemp(prefix="dtx-")
    name = _re.sub(r"[^A-Za-z0-9._ -]+", "_", CFG["name"]).strip(" .")[:100] or "sample"
    src, out = os.path.join(work, name), os.path.join(work, "out")
    with open(src, "wb") as f:
        f.write(SAMPLE)
    os.mkdir(out)
    limit = max(30, int(CFG["timeout"]) - 30)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": work, "LANG": "C.UTF-8", "TMPDIR": work,
           "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
           "POWERSHELL_UPDATECHECK": "Off", "NO_UPDATE_NOTIFIER": "1"}
    if CFG["kind"] == "js":
        tool = "box-js"
        if not os.path.isfile(BOXJS):
            raise RuntimeError("box-js is not installed in this image: run prepare_dtx.sh again and create a new image")
        # never --download: box-js then only pretends to fetch URLs; shell commands are logged, not run
        cmd = [_XT.get("node") or "node", BOXJS, src, "--output-dir=" + out, "--no-kill", "--no-shell-error", "--no-echo",
               f"--timeout={limit}"]
    else:
        tool = "box-ps"
        if not (os.path.isfile(PWSH) and os.path.isfile(BOXPS)):
            raise RuntimeError("PowerShell / box-ps are not installed in this image: run prepare_dtx.sh again and create a new image")
        cmd = [PWSH, "-NoProfile", "-NonInteractive", "-File", BOXPS, "-InFile", src, "-OutDir", out + "/r",
               "-Timeout", str(limit)]
    STATE["phase"] = "running"
    STATE["last"] = tool
    log_path = os.path.join(work, "tool.log")
    with open(log_path, "wb") as logf:
        proc = subprocess.Popen(cmd, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                                start_new_session=True)
        STOPPERS.append(lambda: os.killpg(proc.pid, 9))
        while proc.poll() is None:
            if STOP.wait(1):
                break
            STATE["calls"] = sum(len(fs) for _r, _d, fs in os.walk(out))
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, 9)
            proc.wait()
    with open(log_path, "rb") as f:
        log = f.read()[-20000:].decode("utf-8", "replace")
    res = {"tool": tool, "exit_code": proc.returncode, "log": log}
    files, total = [], 0

    def keep(arc, data, origin):
        nonlocal total
        if data and total + len(data) <= SCRIPT_MAX and not any(a == arc for a, _d, _o in files):
            files.append((arc, data, origin))
            total += len(data)
    if tool == "box-js":
        rdir = next((os.path.join(out, d) for d in os.listdir(out) if d.endswith(".results")), "")
        iocs = []
        if rdir and os.path.isfile(os.path.join(rdir, "IOC.json")):
            with open(os.path.join(rdir, "IOC.json"), encoding="utf-8", errors="replace") as f:
                iocs = json.load(f)
        names = {}
        for i in iocs:
            v = i.get("value") if isinstance(i, dict) else None
            if i.get("type") == "NewResource" and isinstance(v, dict) and v.get("md5"):
                names.setdefault(v["md5"], str(v.get("path") or ""))
            elif i.get("type") == "FileWrite" and isinstance(v, dict) and isinstance(v.get("contents"), str):
                # box-js keeps binary contents as a latin-1 string; its NewResource md5 is not of the file bytes
                c = v["contents"]
                try:
                    raw = c.encode("latin-1")
                except UnicodeEncodeError:
                    raw = c.encode("utf-8")
                names[hashlib.md5(raw).hexdigest()] = str(v.get("file") or "")
        for fn in sorted(os.listdir(rdir)) if rdir else []:
            p = os.path.join(rdir, fn)
            if not os.path.isfile(p) or fn.endswith((".json", ".log")):
                continue
            with open(p, "rb") as f:
                data = f.read()
            if fn.endswith(".js"):
                keep(f"snippets/{fn}", data, "code the script built and ran (eval / Function / new script)")
                continue
            path = names.get(hashlib.md5(data).hexdigest(), "")
            base = re.sub(r"[^A-Za-z0-9._ -]+", "_", path.replace("/", "\\").rsplit("\\", 1)[-1]).strip(" .") or fn
            keep(f"written/{hashlib.sha256(data).hexdigest()[:8]}_{base}", data,
                 f"file written by the script: {path}" if path else
                 "kept by box-js (a command, download or stream it could not tie to a file name)")
        res["report"] = _clip(iocs)
    else:
        rep = os.path.join(out, "r", "report.json")
        report = {}
        if os.path.isfile(rep):
            with open(rep, encoding="utf-8", errors="replace") as f:
                report = json.load(f)
        paths = {}
        for a in report.get("Actions") or []:
            props = a.get("BehaviorProps") or {}
            content = props.get("content")
            if isinstance(content, list) and content and all(isinstance(x, int) for x in content[:64]):
                try:
                    sha = hashlib.sha256(bytes(content)).hexdigest().upper()
                    paths[sha] = (props.get("paths") or [""])[0]
                except ValueError:
                    pass
        adir = os.path.join(out, "r", "artifacts")
        for fn in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
            with open(os.path.join(adir, fn), "rb") as f:
                data = f.read()
            path = paths.get(fn.upper(), "")
            base = re.sub(r"[^A-Za-z0-9._ -]+", "_", path.replace("/", "\\").rsplit("\\", 1)[-1]).strip(" .") or fn[:16] + ".bin"
            keep(f"written/{fn[:8].lower()}_{base}", data, f"artifact of the script: {path or 'code / bytes it produced'}")
        lay = os.path.join(out, "r", "layers.ps1")
        if os.path.isfile(lay):
            with open(lay, "rb") as f:
                keep("snippets/layers.ps1", f.read(), "every layer of code the script ran (deobfuscated)")
        res["report"] = _clip(report)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for arc, data, _o in files:
            z.writestr(arc, data)
    res["dropped_zip_b64"] = base64.b64encode(buf.getvalue()).decode() if files else ""
    res["origins"] = {arc: o for arc, _d, o in files}
    return res


def rescue_after():  # seconds after Stop: no report from the emulator by then → send what was seen
    return float(CFG.get("rescue") or 30)


def rescue():
    """Stop was asked and the emulator did not come back (stuck in native code or in a long API handler): report
    what it saw so far from this thread, then end the process. Best effort: the emulator is still busy."""
    out = {"tool": {"elf": "qiling", "js": "box-js", "ps": "box-ps"}.get(CFG["kind"], "speakeasy"), "partial": True,
           "rescued": f"the emulator did not stop within {rescue_after():g} s of Stop: this is what it had seen until then"}
    se = LIVE.get("se")
    if se is not None:
        try:
            out["report"] = json.loads(se.get_json_report())
        except Exception as e:  # noqa: BLE001
            out["report_error"] = repr(e)
        try:
            import base64
            out["dropped_zip_b64"] = base64.b64encode(se.create_file_archive() or b"").decode()
        except Exception:  # noqa: BLE001, S110
            pass
        if CFG.get("memdump"):
            out["memdump_error"] = "skipped: the emulator did not stop"
    out.update(elapsed=round(time.time() - T0, 1), stopped=True, sandbox=SANDBOX)
    emit("result", out)
    os._exit(0)


threading.Thread(target=_stop_waiter, daemon=True).start()
threading.Thread(target=ticker, daemon=True).start()
try:
    out = (run_script() if CFG["kind"] in ("js", "ps") else run_qiling() if CFG["kind"] == "elf"
           else run_speakeasy())
    out["elapsed"] = round(time.time() - T0, 1)
    out["stopped"] = STOP.is_set()
    out["sandbox"] = SANDBOX
    emit("result", out)
except Exception as e:  # noqa: BLE001
    import traceback
    emit("error", {"error": repr(e), "trace": traceback.format_exc()[-4000:]})
