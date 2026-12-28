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
# A set (EXE + its DLLs / data files): the companions come after the sample, in the order of CFG["companions"];
# then the files to answer its downloads with (simulated network responses), in the order of CFG["responses"].
COMPANIONS = []
RESPONSES = []
SERVED = []
if CFG.get("companions") or CFG.get("responses"):
    _main = len(SAMPLE) - sum(int(c["size"]) for c in (CFG.get("companions") or []) + (CFG.get("responses") or []))
    _at = _main
    for _c in CFG.get("companions") or []:
        COMPANIONS.append((_c["name"], SAMPLE[_at:_at + int(_c["size"])]))
        _at += int(_c["size"])
    for _c in CFG.get("responses") or []:
        RESPONSES.append((str(_c.get("match") or "").strip().lower(), _c.get("name") or "", SAMPLE[_at:_at + int(_c["size"])]))
        _at += int(_c["size"])
    SAMPLE = SAMPLE[:_main]
T0 = time.time()
STATE = {"phase": "loading"}
STOP = threading.Event()
STOPPERS = []


# ---- the run watches itself (no eBPF, no privileges: /proc of its own PID namespace). Any process of the run's
# tree that is not one of the tools the runner starts, and any network socket (TCP / UDP / raw) one of them holds,
# is something the emulators and models should never let happen: a possible escape attempt, reported as such.
import re as _wre
WATCH = {"processes": [], "sockets": []}
WATCH_SEEN = {"p": set(), "s": set()}
WATCH_TOOLS = _wre.compile(r"^(python[0-9.]*|mono(-sgen)?|mcs|csc|java|javac|jar|node(js)?|pwsh|dotnet)$")
WATCH_EVERY = 0.5
_NET = ("tcp", "tcp6", "udp", "udp6", "raw", "raw6")
_TCP_STATE = {"01": "established", "02": "syn-sent", "03": "syn-recv", "04": "fin-wait1", "05": "fin-wait2",
              "06": "time-wait", "07": "close", "08": "close-wait", "09": "last-ack", "0A": "listen", "0B": "closing"}


def _proc_stat(root, pid):
    try:
        with open(f"{root}/{pid}/stat", "rb") as f:
            raw = f.read().decode("utf-8", "replace")
        comm = raw[raw.index("(") + 1:raw.rindex(")")]
        ppid = int(raw[raw.rindex(")") + 2:].split()[1])
        return comm, ppid
    except (OSError, ValueError, IndexError):
        return None


def _addr(hexaddr):
    ip, _, port = hexaddr.partition(":")
    try:
        b = bytes.fromhex(ip)
        if len(b) == 4:
            host = ".".join(str(x) for x in b[::-1])
        else:
            words = [b[i:i + 4][::-1] for i in range(0, 16, 4)]
            host = ":".join(w.hex() for w in words)
        return f"{host}:{int(port, 16)}"
    except ValueError:
        return hexaddr


def watch_once(root="/proc", me=None, seen=None):
    """One look at the run's processes: the new unexpected ones and the network sockets of any of them. ``root``
    and ``me``: tests point them at a made-up /proc."""
    import os
    me = me if me is not None else os.getpid()
    seen = seen if seen is not None else {"p": set(), "s": set()}
    procs = {}
    try:
        names = os.listdir(root)
    except OSError:
        return [], []
    for n in names:
        if n.isdigit():
            st = _proc_stat(root, int(n))
            if st:
                procs[int(n)] = st
    mine = {me}                                  # the runner's descendants (the whole namespace when it is near
    if me < 50:                                  # its root: something that daemonised is re-parented to pid 1)
        mine |= set(procs)
    grew = True
    while grew:
        grew = False
        for pid, (_c, ppid) in procs.items():
            if pid not in mine and ppid in mine:
                mine.add(pid)
                grew = True
    up, cur = set(), me                          # the launch chain above the runner is not the run
    while cur in procs and cur not in up:
        up.add(cur)
        cur = procs[cur][1]
    new_p, new_s = [], []
    pat = WATCH_TOOLS
    for pid in sorted(mine - up - {me}):
        comm, ppid = procs[pid]
        if pat.match(comm) or pid in seen["p"] or len(seen["p"]) >= 200:
            continue
        seen["p"].add(pid)
        try:
            with open(f"{root}/{pid}/cmdline", "rb") as f:
                cmd = f.read(2000).replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            cmd = ""
        new_p.append({"pid": pid, "ppid": ppid, "comm": comm, "cmdline": cmd,
                      "parent": procs.get(ppid, ("?", 0))[0], "t": round(time.time() - T0, 1)})
    for pid in sorted(mine - (up - {me})):
        try:
            fds = os.listdir(f"{root}/{pid}/fd")
        except OSError:
            continue
        inodes = set()
        for fd in fds:
            try:
                link = os.readlink(f"{root}/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                inodes.add(link[8:-1])
        if not inodes:
            continue
        for proto in _NET:
            try:
                with open(f"{root}/{pid}/net/{proto}", encoding="ascii", errors="replace") as f:
                    rows = f.read().splitlines()[1:]
            except OSError:
                continue
            for row in rows:
                c = row.split()
                if len(c) < 10 or c[9] not in inodes or (proto, c[9]) in seen["s"] or len(seen["s"]) >= 200:
                    continue
                seen["s"].add((proto, c[9]))
                new_s.append({"proto": proto, "local": _addr(c[1]), "remote": _addr(c[2]),
                              "state": _TCP_STATE.get(c[3], c[3]) if proto.startswith("tcp") else "",
                              "pid": pid, "comm": procs[pid][0], "t": round(time.time() - T0, 1)})
    return new_p, new_s


def watcher():
    while not DONE.is_set():
        try:
            p, s = watch_once(seen=WATCH_SEEN)
            WATCH["processes"] += p
            WATCH["sockets"] += s
        except Exception:  # noqa: BLE001, S110 - best effort, never stops the run
            pass
        time.sleep(WATCH_EVERY)


def watch_report():
    """What the watch saw, for the result ({} when nothing)."""
    try:
        p, s = watch_once(seen=WATCH_SEEN)      # a last look: what started since the previous one
        WATCH["processes"] += p
        WATCH["sockets"] += s
    except Exception:  # noqa: BLE001, S110
        pass
    return {k: v for k, v in WATCH.items() if v}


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


SET_FOLDERS = {}                           # {dll stem: its sub-folder} of the companion DLLs not next to the sample


def safe_rel(name):
    """A companion's relative path with safe characters: its sub-folders kept, never out of the folder."""
    parts = [_re.sub(r"[^A-Za-z0-9._ -]+", "_", p).strip(" .")[:100] for p in str(name).replace("\\", "/").split("/")]
    return "/".join([p for p in parts if p][-8:]) or "file"


def place(base, name, data):
    """A companion written under ``base``, in its sub-folder; what is already there is never replaced. Its relative
    path, or '' when it was not written."""
    import os
    rel = safe_rel(name)
    for r in dict.fromkeys((rel, rel.rpartition("/")[2])):       # a file with the folder's name: next to the sample
        p = os.path.join(base, *r.split("/"))
        try:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "xb") as f:
                f.write(data)
            return r
        except FileExistsError:
            if os.path.isfile(p):
                return ""
        except OSError:
            pass
    return ""


def write_set(main_name, main, companions, base):
    """The sample and its companions in a private folder (the run's own /tmp), each in its sub-folder; returns the
    sample's path and {dll stem: bytes} of the companion DLLs (PE files with the DLL flag; one next to the sample
    before one in a sub-folder)."""
    import os
    mname = _re.sub(r"[^A-Za-z0-9._ -]+", "_", main_name).strip(" .")[:100] or "sample.exe"
    os.makedirs(base, exist_ok=True)
    with open(os.path.join(base, mname), "wb") as f:
        f.write(main)
    dlls = {}
    SET_FOLDERS.clear()
    for orig, data in sorted(companions, key=lambda c: safe_rel(c[0]).count("/")):
        rel = place(base, orig, data)
        folder, _, n = rel.rpartition("/")
        stem = n.lower().removesuffix(".dll")
        if rel and data[:2] == b"MZ" and stem not in dlls:
            try:
                e = int.from_bytes(data[0x3C:0x40], "little")
                if data[e:e + 4] == b"PE\0\0" and int.from_bytes(data[e + 22:e + 24], "little") & 0x2000:
                    dlls[stem] = data
                    if folder:
                        SET_FOLDERS[stem] = folder.replace("/", "\\")
            except (IndexError, ValueError):
                pass
    return os.path.join(base, mname), dlls


def subfolder_files(base):
    """speakeasy mounts the files next to the sample, not those in its sub-folders: their entries."""
    import os
    out = []
    for d, _dirs, names in os.walk(base):
        rel = os.path.relpath(d, base)
        if rel != ".":
            out += [{"mode": "full_path", "emu_path": "\\".join([GUEST_DIR, *rel.split(os.sep), n]),
                     "path": os.path.join(d, n)} for n in sorted(names)]
    return out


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
            folder = GUEST_DIR + ("\\" + SET_FOLDERS[key] if key in SET_FOLDERS else "")
            return orig(self, key, emu_path=f"{folder}\\{key}.dll", base=base, native_path=None, data=dlls[key])
        return orig(self, name, emu_path=emu_path, base=base, native_path=native_path, data=data)
    W.WindowsEmulator.load_module_by_name = load
# ---- set of files (end) -------------------------------------------------------------------------------------


# ---- C runtime calls speakeasy has no handler for. Unknown APIs get a blind stub that answers 1 and, on
# x86, pops four stack slots as if stdcall: for a cdecl C runtime call that is a wrong answer AND a broken stack.
# feof / ferror answering 1 right after fopen made every program that reads a file in a loop give up (an
# interpreter reading its script). These are real handlers, added to speakeasy's msvcrt (the UCRT api sets map
# to it) before the emulator starts. MATH computes the floating-point ones (xmm0 / x87); for the rest of APPROX
# the result is not computed, only the stack stays right.
STUBBED = {}
MATH = ("ldexp", "frexp", "modf", "sqrt", "log", "log10", "exp", "sin", "cos", "tan", "atan", "atan2", "strtod",
        "atof")
APPROX = ("difftime", "strtof", "pow", "fmod", "floor", "ceil", "_gcvt", "_ecvt", "_fcvt", "bsearch")


def patch_msvcrt():
    import calendar
    import io as _io
    import math
    import ntpath
    import re as _re
    import struct
    import time as _time

    from speakeasy.winenv.api import api as _api
    from speakeasy.winenv.api.usermode import msvcrt as _m
    from speakeasy.winenv.arch import CALL_CONV_CDECL as C

    M = _m.Msvcrt
    hook = _api.ApiHandler.apihook

    def add(name, argc, fn):
        if name in getattr(M, "_dtx_added", ()) or any(getattr(getattr(M, a, None), "__apihook__", (None,))[0] == name
                                                      for a in dir(M) if not a.startswith("__")):
            return                                     # speakeasy has it (a newer version): keep its own
        def handler(self, emu, argv, ctx=_api.NO_CONTEXT, _fn=fn):
            return _fn(self, emu, argv, ctx)
        handler.__name__ = "dtx_" + name.strip("_")
        setattr(M, "dtx_" + name, hook(name, argc=argc, conv=C)(handler))
        M._dtx_added = (*getattr(M, "_dtx_added", ()), name)

    def fobj(self, stream):
        hfile = self.file_streams.get(stream)
        return self.file_get(hfile) if hfile is not None else None

    def _disp(ctx, i, v):
        try:
            ctx.args[i].display = v
        except Exception:  # noqa: BLE001, S110
            pass

    def ret64(self, v):
        """A 64-bit result: rax, or edx:eax on x86."""
        v &= (1 << 64) - 1
        if self.get_ptr_size() == 4:
            try:
                from speakeasy.winenv.arch import X86_REG_EDX
                self.emu.reg_write(X86_REG_EDX, v >> 32)
            except Exception:  # noqa: BLE001, S110
                pass
            return v & 0xFFFFFFFF
        return v

    def int64_args(self, argv, rest):
        """(value, *rest) of a call whose first argument is 64-bit: two slots on x86."""
        if self.get_ptr_size() == 4:
            return ((argv[0] & 0xFFFFFFFF) | ((argv[1] & 0xFFFFFFFF) << 32), *argv[2:2 + rest])
        return (argv[0], *argv[1:1 + rest])

    def cwd(self):
        return getattr(self.emu, "cd", "") or GUEST_DIR

    def put_str(self, s, buf, size, width):
        data = self.encode_string(s + "\x00", width) if hasattr(self, "encode_string") else \
            (s + "\x00").encode("utf-16-le" if width == 2 else "latin-1", "replace")
        if not buf:
            buf = self.heap_alloc(max(len(data), (size or 0) * width), heap="HeapAlloc")
        elif size and len(data) > size * width:
            return 0
        self.mem_write(buf, data)
        return buf

    # -- files / streams
    def feof(self, emu, argv, ctx=_api.NO_CONTEXT):
        f = fobj(self, argv[0])
        return 1 if f is None or f.tell() >= f.get_size() else 0
    add("feof", 1, feof)
    add("ferror", 1, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)
    add("clearerr", 1, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)

    def rewind(self, emu, argv, ctx=_api.NO_CONTEXT):
        f = fobj(self, argv[0])
        if f is not None:
            f.seek(0, _io.SEEK_SET)
        return 0
    add("rewind", 1, rewind)

    def ftelli64(self, emu, argv, ctx=_api.NO_CONTEXT):
        f = fobj(self, argv[0])
        return ret64(self, f.tell() if f is not None else -1)
    add("_ftelli64", 1, ftelli64)

    def filelengthi64(self, emu, argv, ctx=_api.NO_CONTEXT):
        hfile = self.fds.get(argv[0])
        f = self.file_get(hfile) if hfile is not None else None
        return ret64(self, f.get_size() if f is not None else -1)
    add("_filelengthi64", 1, filelengthi64)

    def fgetwc(self, emu, argv, ctx=_api.NO_CONTEXT):
        f = fobj(self, argv[0])
        d = f.get_data(size=2) if f is not None else b""
        return int.from_bytes(d, "little") if len(d) == 2 else 0xFFFF
    add("fgetwc", 1, fgetwc)
    add("_fgetwc_nolock", 1, fgetwc)

    def fgetws(self, emu, argv, ctx=_api.NO_CONTEXT):
        buf, n, stream = argv
        f = fobj(self, stream)
        n &= 0xFFFFFFFF
        if not buf or not 1 < n < 0x40000000 or f is None:
            return 0
        pos = f.tell()
        data = f.get_data(size=(n - 1) * 2)
        if len(data) < 2:
            return 0
        data = data[:len(data) // 2 * 2]
        text = data.decode("utf-16-le", "replace")
        if "\n" in text:
            text = text[:text.index("\n") + 1]
        f.seek(pos + len(text.encode("utf-16-le")), _io.SEEK_SET)
        self.mem_write(buf, text.encode("utf-16-le") + b"\x00\x00")
        return buf
    add("fgetws", 3, fgetws)

    def get_osfhandle(self, emu, argv, ctx=_api.NO_CONTEXT):
        h = self.fds.get(argv[0])
        return h if h is not None else 0xFFFFFFFF if self.get_ptr_size() == 4 else (1 << 64) - 1
    add("_get_osfhandle", 1, get_osfhandle)

    def dup(self, emu, argv, ctx=_api.NO_CONTEXT):
        h = self.fds.get(argv[0])
        return self.new_fd(h) if h is not None else 0xFFFFFFFF
    add("_dup", 1, dup)
    add("_dup2", 2, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)
    add("_locking", 3, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)
    add("_chsize_s", 3, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)

    def tmpname(self):
        tmp = next((v for k, v in self.emu.get_env().items() if k.lower() == "temp"), "C:\\Windows\\Temp")
        return ntpath.join(tmp, f"dtx{int(_time.time() * 1000) & 0xFFFF:04x}.tmp")

    def tmpfile(self, emu, argv, ctx=_api.NO_CONTEXT):
        return self.open_stream(tmpname(self), "w+b", "api.msvcrt.tmpfile")
    add("tmpfile", 0, tmpfile)

    def tmpnam(self, emu, argv, ctx=_api.NO_CONTEXT):
        name = tmpname(self)
        _disp(ctx, 0, name)
        return put_str(self, name, argv[0], 0, 1)
    add("tmpnam", 1, tmpnam)

    def tempnam(self, emu, argv, ctx=_api.NO_CONTEXT):
        d = self.read_mem_string(argv[0], 1) if argv[0] else ""
        pre = self.read_mem_string(argv[1], 1) if argv[1] else ""
        name = ntpath.join(d or ntpath.dirname(tmpname(self)), f"{pre}{int(_time.time() * 1000) & 0xFFFF:x}")
        return put_str(self, name, 0, 0, 1)
    add("_tempnam", 2, tempnam)

    def wrename(self, emu, argv, ctx=_api.NO_CONTEXT):
        old, new = (self.read_wide_string(a) if a else "" for a in argv[:2])
        _disp(ctx, 0, old)
        _disp(ctx, 1, new)
        return 0 if old and new and emu.get_file_manager().move_file(old, new) is not None else 0xFFFFFFFF
    add("_wrename", 2, wrename)

    def waccess_s(self, emu, argv, ctx=_api.NO_CONTEXT):
        return 0 if self.access_path(argv[:2], 2, ctx) == 0 else 2
    add("_waccess_s", 2, waccess_s)

    # -- directory / environment / process
    def getcwd(width):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            return put_str(self, cwd(self), argv[0], argv[1], width)
        return f
    add("_getcwd", 2, getcwd(1))
    add("_wgetcwd", 2, getcwd(2))

    def chdir(self, emu, argv, ctx=_api.NO_CONTEXT):
        d = self.read_mem_string(argv[0], 1) if argv[0] else ""
        _disp(ctx, 0, d)
        if d:
            self.emu.cd = _m.get_full_path(cwd(self), d)
        return 0
    add("_chdir", 1, chdir)

    def wfullpath(self, emu, argv, ctx=_api.NO_CONTEXT):
        rel = self.read_wide_string(argv[1]) if argv[1] else ""
        return put_str(self, _m.get_full_path(cwd(self), rel or "."), argv[0], argv[2], 2)
    add("_wfullpath", 3, wfullpath)

    def env_value(self, key):
        return next((v for k, v in self.emu.get_env().items() if k.lower() == key.lower()), None)

    def wgetenv(self, emu, argv, ctx=_api.NO_CONTEXT):
        key = self.read_wide_string(argv[0]) if argv[0] else ""
        _disp(ctx, 0, key)
        val = env_value(self, key)
        return 0 if val is None else put_str(self, val, 0, 0, 2)
    add("_wgetenv", 1, wgetenv)

    def getenv_s(self, emu, argv, ctx=_api.NO_CONTEXT):
        pret, buf, n, name = argv
        key = self.read_mem_string(name, 1) if name else ""
        _disp(ctx, 3, key)
        val = env_value(self, key)
        need = 0 if val is None else len(val) + 1
        if pret:
            self.mem_write(pret, need.to_bytes(self.get_ptr_size(), "little"))
        if val is not None and buf and n >= need:
            self.mem_write(buf, val.encode("latin-1", "replace") + b"\x00")
        elif buf and n:
            self.mem_write(buf, b"\x00")
        return 0 if val is None or not buf or n >= need else 34      # ERANGE
    add("getenv_s", 4, getenv_s)

    def putenv(self, emu, argv, ctx=_api.NO_CONTEXT):
        _disp(ctx, 0, self.read_mem_string(argv[0], 1) if argv[0] else "")
        return 0
    add("_putenv", 1, putenv)

    def wsystem(self, emu, argv, ctx=_api.NO_CONTEXT):
        cmd = self.read_wide_string(argv[0]) if argv[0] else ""
        _disp(ctx, 0, cmd)
        return 0 if cmd else 1
    add("_wsystem", 1, wsystem)

    def spawn_like(rv):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            first = 1 if self.get_ptr_size() and argv and argv[0] < 0x10 else 0   # _spawnl(mode, path, …)
            args = []
            for a in argv[first:first + 6]:
                if not a:
                    break
                args.append(self.read_mem_string(a, 1))
            _disp(ctx, first, " ".join(args))
            return rv
        return f
    add("_spawnl", 6, spawn_like(0))
    add("_execl", 6, spawn_like(0xFFFFFFFF))
    add("_kbhit", 0, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)
    add("_getch", 0, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0x0D)
    add("_getwch", 0, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0x0D)

    # -- strings / numbers
    add("snprintf", 3, lambda self, emu, argv, ctx=_api.NO_CONTEXT: self._snprintf(emu, argv, ctx))
    add("vsnprintf", 4, lambda self, emu, argv, ctx=_api.NO_CONTEXT: self._vsnprintf(emu, argv, ctx))

    def strtoll(width, signed):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            s, end, base = argv[:3]
            text = self.read_cstr(s, width=width) if width == 2 else self.read_cstr(s)
            val, used = _m.parse_c_integer(text, base, width) if width == 2 else _m.parse_c_integer(text, base)
            if end:
                self.write_ptr(end, s + used)
            if signed and width == 1:
                return ret64(self, max(-(1 << 63), min(val, (1 << 63) - 1)))
            if width == 2:                         # wcstol: 32-bit long
                return max(-0x80000000, min(val, 0x7FFFFFFF)) & 0xFFFFFFFF
            return ret64(self, val)
        return f
    add("strtoll", 3, strtoll(1, True))
    add("wcstol", 3, strtoll(2, True))

    def xtoa(width, signed64):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            v, buf, radix = int64_args(self, argv, 2)
            if signed64 and v >= 1 << 63:
                v -= 1 << 64
            digits, n, neg = "0123456789abcdefghijklmnopqrstuvwxyz", abs(v), v < 0 and radix == 10
            radix = radix if 2 <= radix <= 36 else 10
            out = ""
            while True:
                out = digits[n % radix] + out
                n //= radix
                if not n:
                    break
            s = ("-" if neg else "") + out
            (self.write_wide_string if width == 2 else self.write_string)(s, buf)
            return buf
        return f
    add("_i64toa", 4, xtoa(1, True))
    add("_ui64toa", 4, xtoa(1, False))
    add("_i64tow", 4, xtoa(2, True))

    def ultoa(self, emu, argv, ctx=_api.NO_CONTEXT):
        v, buf, radix = argv[:3]
        return xtoa(1, False)(self, emu, [v & 0xFFFFFFFF, 0, buf, radix] if self.get_ptr_size() == 4
                              else [v & 0xFFFFFFFF, buf, radix], ctx)
    add("_ultoa", 3, ultoa)

    def tok_s(width):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            s, delim, context = argv
            ps = self.get_ptr_size()
            if not s:
                s = int.from_bytes(self.mem_read(context, ps), "little") if context else 0
            if not s or not delim:
                return 0
            d = set(self.read_mem_string(delim, width))
            txt = self.read_mem_string(s, width)
            i = 0
            while i < len(txt) and txt[i] in d:
                i += 1
            if i >= len(txt):
                self.mem_write(context, (0).to_bytes(ps, "little"))
                return 0
            j = i
            while j < len(txt) and txt[j] not in d:
                j += 1
            start = s + i * width
            if j < len(txt):
                self.mem_write(s + j * width, b"\x00" * width)
                nxt = s + (j + 1) * width
            else:
                nxt = 0
            self.mem_write(context, nxt.to_bytes(ps, "little"))
            return start
        return f
    add("strtok_s", 3, tok_s(1))
    add("wcstok_s", 3, tok_s(2))

    def upper(width):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            if argv[0]:
                txt = self.read_mem_string(argv[0], width).upper()
                (self.write_wide_string if width == 2 else self.write_string)(txt, argv[0])
            return argv[0]
        return f
    add("_strupr", 1, upper(1))
    add("_wcsupr", 1, upper(2))

    # -- time
    def ftime64(self, emu, argv, ctx=_api.NO_CONTEXT):
        now = _time.time()
        if argv[0]:
            self.mem_write(argv[0], int(now).to_bytes(8, "little") + int(now * 1000 % 1000).to_bytes(2, "little")
                           + (0).to_bytes(2, "little") + (0).to_bytes(2, "little"))
        return 0
    add("_ftime64", 1, ftime64)

    def mkgmtime64(self, emu, argv, ctx=_api.NO_CONTEXT):
        try:
            v = [int.from_bytes(self.mem_read(argv[0] + 4 * i, 4), "little", signed=True) for i in range(6)]
            return ret64(self, calendar.timegm((v[5] + 1900, v[4] + 1, v[3], v[2], v[1], v[0], 0, 0, 0)))
        except Exception:  # noqa: BLE001
            return ret64(self, -1)
    add("_mkgmtime64", 1, mkgmtime64)

    def ctime_like(size):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            t = int.from_bytes(self.mem_read(argv[0], size), "little") if argv[0] else int(_time.time())
            return put_str(self, _time.strftime("%a %b %d %H:%M:%S %Y\n", _time.gmtime(t)), 0, 0, 1)
        return f
    add("ctime", 1, ctime_like(8))
    add("_ctime64", 1, ctime_like(8))

    def asctime(self, emu, argv, ctx=_api.NO_CONTEXT):
        try:
            v = [int.from_bytes(self.mem_read(argv[0] + 4 * i, 4), "little", signed=True) for i in range(7)]
            t = _time.struct_time((v[5] + 1900, v[4] + 1, v[3], v[2], v[1], v[0], (v[6] - 1) % 7, 1, 0))
            s = _time.strftime("%a %b %d %H:%M:%S %Y\n", t)
        except Exception:  # noqa: BLE001
            s = ""
        return put_str(self, s, 0, 0, 1)
    add("asctime", 1, asctime)

    def get_timezone(self, emu, argv, ctx=_api.NO_CONTEXT):
        if argv[0]:
            self.mem_write(argv[0], (0).to_bytes(4, "little"))
        return 0
    add("_get_timezone", 1, get_timezone)
    add("_set_abort_behavior", 2, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)
    add("_fpreset", 0, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 0)
    add("_resetstkoflw", 0, lambda self, emu, argv, ctx=_api.NO_CONTEXT: 1)

    # -- floating point computed: doubles come in xmm0-3 (x64) or on the stack (x86), the result goes back in
    # xmm0 / st(0). LuaJIT parses number literals with ldexp: a blind answer corrupts the script's constants.
    from speakeasy.winenv import arch as _arch
    F = _arch.CALL_CONV_FLOAT

    def fargs(emu, spec):
        """The arguments by type: 'd' a double, 'i' an int or pointer."""
        out = []
        if emu.get_arch() == _arch.ARCH_AMD64:
            gpr = (_arch.AMD64_REG_RCX, _arch.AMD64_REG_RDX, _arch.AMD64_REG_R8, _arch.AMD64_REG_R9)
            xmm = (_arch.X86_REG_XMM0, _arch.X86_REG_XMM1, _arch.X86_REG_XMM2, _arch.X86_REG_XMM3)
            for i, t in enumerate(spec):
                v = emu.reg_read(xmm[i] if t == "d" else gpr[i]) & 0xFFFFFFFFFFFFFFFF
                out.append(struct.unpack("<d", v.to_bytes(8, "little"))[0] if t == "d" else v)
            return out
        sp = emu.reg_read(_arch.X86_REG_ESP) + 4
        for t in spec:
            n = 8 if t == "d" else 4
            b = bytes(emu.mem_read(sp, n))
            out.append(struct.unpack("<d", b)[0] if t == "d" else int.from_bytes(b, "little"))
            sp += n
        return out

    def dbl(x):
        return struct.unpack("<Q", struct.pack("<d", x))[0]

    def fadd(name, spec, fn):
        if name in getattr(M, "_dtx_added", ()) or any(getattr(getattr(M, a, None), "__apihook__", (None,))[0] == name
                                                      for a in dir(M) if not a.startswith("__")):
            return
        def handler(self, emu, argv, ctx=_api.NO_CONTEXT, _fn=fn, _spec=spec):
            try:
                return dbl(_fn(self, emu, *fargs(emu, _spec)))
            except (ValueError, OverflowError, struct.error):
                return dbl(float("nan"))
        handler.__name__ = "dtx_" + name.strip("_")
        setattr(M, "dtx_" + name, hook(name, argc=len(spec), conv=F)(handler))
        M._dtx_added = (*getattr(M, "_dtx_added", ()), name)

    def i32(v):
        v &= 0xFFFFFFFF
        return v - (1 << 32) if v >> 31 else v
    fadd("ldexp", "di", lambda self, emu, x, e: math.ldexp(x, max(-2000, min(2000, i32(e)))))

    def frexp(self, emu, x, p):
        m, e = math.frexp(x)
        if p:
            self.mem_write(p, (e & 0xFFFFFFFF).to_bytes(4, "little"))
        return m
    fadd("frexp", "di", frexp)

    def modf(self, emu, x, p):
        f, i = math.modf(x)
        if p:
            self.mem_write(p, struct.pack("<d", i))
        return f
    fadd("modf", "di", modf)
    for name, fn in (("sqrt", math.sqrt), ("log", math.log), ("log10", math.log10), ("exp", math.exp),
                     ("sin", math.sin), ("cos", math.cos), ("tan", math.tan), ("atan", math.atan)):
        fadd(name, "d", lambda self, emu, x, _f=fn: _f(x))
    fadd("atan2", "dd", lambda self, emu, y, x: math.atan2(y, x))
    num = _re.compile(rb"\s*([+-]?(?:0[xX](?:[0-9a-fA-F]+\.?[0-9a-fA-F]*|\.[0-9a-fA-F]+)(?:[pP][+-]?\d+)?|"
                      rb"(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|inf(?:inity)?|nan))", _re.IGNORECASE)

    def parse(self, s):
        raw = bytes(self.mem_read(s, 128)).split(b"\0", 1)[0] if s else b""
        m = num.match(raw)
        if not m:
            return 0.0, 0
        t = m.group(1).decode()
        hexa = t.lower().lstrip("+-").startswith("0x")
        return (float.fromhex(t) if hexa else float(t)), m.end()

    def strtod(self, emu, s, end):
        v, n = parse(self, s)
        if end:
            self.mem_write(end, (s + n).to_bytes(emu.get_ptr_size(), "little"))
        return v
    fadd("strtod", "ii", strtod)
    fadd("atof", "i", lambda self, emu, s: parse(self, s)[0])

    # -- floating point: the result is not computed (x87 / xmm), but the call returns with the stack intact
    def approx(name):
        def f(self, emu, argv, ctx=_api.NO_CONTEXT):
            STUBBED["≈" + name] = STUBBED.get("≈" + name, 0) + 1
            return 0
        return f
    for name, argc in (("difftime", 4), ("strtof", 2), ("pow", 4), ("fmod", 4), ("floor", 2),
                       ("ceil", 2), ("_gcvt", 4), ("_ecvt", 5), ("_fcvt", 5), ("bsearch", 5)):
        add(name, argc, approx(name))


# ExitProcess ends the whole process on Windows. speakeasy ends only the current run and still runs the other threads
# (to the end of per_run_time), so a program's own exit was followed by minutes of the protector's watchdog thread (Enigma:
# GetTickCount / Sleep / NtSetInformationThread in a loop), thousands of calls of noise and a run that always ended on the
# time limit. After the first exit the threads that had not run get a short grace period (what a real process would have
# had before the exit), not the whole time.
EXIT_GRACE = 10


def patch_exit_process():
    from speakeasy.windows.win32 import Win32Emulator
    if getattr(Win32Emulator, "_dtx_exit", False):
        return
    orig = Win32Emulator.exit_process

    def exit_process(self):
        if not getattr(self, "_dtx_exited", False):
            self._dtx_exited = True
            try:                                    # the config is frozen: a copy with the shorter limit
                lim = self.config.limits
                grace = min(lim.per_run_time or EXIT_GRACE, EXIT_GRACE)
                self.config = self.config.model_copy(update={"limits": lim.model_copy(update={"per_run_time": grace})})
            except Exception:  # noqa: BLE001 - never break ExitProcess for this
                pass
        return orig(self)
    Win32Emulator.exit_process = exit_process
    Win32Emulator._dtx_exit = True


# NtQueryVirtualMemory is not in speakeasy: the blind stub answers STATUS_SUCCESS and leaves the structure as the
# program cleared it (base 0, size 0), so a program that walks memory region by region (to find what to patch:
# AMSI, ETW, EDR hooks; shellcode looking for a module) asks about address 0 forever. Answered like VirtualQuery.
STATUS = {"ok": 0, "info_length": 0xC0000004, "invalid_parameter": 0xC000000D, "invalid_info_class": 0xC0000003}


def patch_ntdll():
    from speakeasy.winenv.api import api as _api
    from speakeasy.winenv.api.usermode import ntdll as _n
    from speakeasy.winenv.arch import CALL_CONV_STDCALL as STD

    N = _n.Ntdll

    def has(name):
        return any(getattr(getattr(N, a, None), "__apihook__", (None,))[0] == name for a in dir(N) if not a.startswith("__"))

    if not has("RtlDosPathNameToNtPathName_U"):
        def dos_to_nt(self, emu, argv, ctx=_api.NO_CONTEXT):
            """BOOLEAN RtlDosPathNameToNtPathName_U(PCWSTR DosName, PUNICODE_STRING NtName, ...) — speakeasy has no
            emulation, and a blind success leaves NtName empty: a protector's loader (Enigma) that opens its own file
            with it then calls ZwCreateFile with no name and the run dies on a null call."""
            dos, nt = argv[0], argv[1]
            name = ("\\??\\" + self.read_mem_string(dos, 2)).encode("utf-16le") if dos else b""
            buf = emu.mem_map(len(name) + 2, tag="api.dtx.ntpath")
            emu.mem_write(buf, name + b"\0\0")
            emu.mem_write(nt, struct.pack("<HHIQ", len(name), len(name) + 2, 0, buf))
            return 1
        dos_to_nt.__name__ = "dtx_RtlDosPathNameToNtPathName_U"
        N.dtx_RtlDosPathNameToNtPathName_U = _api.ApiHandler.apihook(
            "RtlDosPathNameToNtPathName_U", argc=4, conv=STD)(dos_to_nt)

    if any(getattr(getattr(N, a, None), "__apihook__", (None,))[0] == "NtQueryVirtualMemory"
           for a in dir(N) if not a.startswith("__")):
        return                                         # speakeasy has it (a newer version): keep its own

    def query(self, emu, argv, ctx=_api.NO_CONTEXT):
        """NTSTATUS NtQueryVirtualMemory(HANDLE, PVOID BaseAddress, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T,
        PSIZE_T ReturnLength) — MemoryBasicInformation (0) through kernel32's VirtualQuery / VirtualQueryEx."""
        hproc, addr, cls, buf, length, ret_len = (list(argv) + [0] * 6)[:6]
        if cls != 0:
            return STATUS["invalid_info_class"]
        k32 = emu.api.load_api_handler("kernel32")
        ptr = emu.get_ptr_size()
        need = 0x30 if ptr == 8 else 0x1C
        if length < need or not buf:
            if ret_len:
                self.mem_write(ret_len, need.to_bytes(ptr, "little"))
            return STATUS["info_length"]
        current = hproc in (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF, 0) or hproc == (1 << (8 * ptr)) - 1
        got = (k32.VirtualQuery(emu, [addr, buf, length]) if current
               else k32.VirtualQueryEx(emu, [hproc, addr, buf, length]))
        if not got:
            return STATUS["invalid_parameter"]         # past the top of user space, as Windows answers
        if ret_len:
            self.mem_write(ret_len, int(got).to_bytes(ptr, "little"))
        return STATUS["ok"]
    query.__name__ = "dtx_NtQueryVirtualMemory"
    hooked = _api.ApiHandler.apihook("NtQueryVirtualMemory", argc=6, conv=STD)(query)
    N.dtx_NtQueryVirtualMemory = hooked
    zw = _api.ApiHandler.apihook("ZwQueryVirtualMemory", argc=6, conv=STD)(
        lambda self, emu, argv, ctx=_api.NO_CONTEXT: query(self, emu, argv, ctx))
    N.dtx_ZwQueryVirtualMemory = zw


# A program going round the same call with the same arguments, and no new call site in between, is not getting
# anywhere: usually an API the emulator answers wrong (a blind "success" with nothing filled in). For an API with no
# emulation, its answer changes to a failure once (the code usually checks it and leaves the loop); still going
# round, or an emulated API, ends the run with the loop named instead of waiting for the time limit.
LOOP_SAME = 2000
LOOP_WORK = 5000                                       # instructions per round above which the loop is real work
FLIPPED = {}                                           # api → the answer it gives after the loop was seen
UNSTUCK = []
SIGNED = {}                                            # api → the answer speakeasy gives from its signature only
_CUR = [""]
NT_NOT_IMPLEMENTED = 0xC0000002


def _native(api_name):
    """ntdll's Nt* / Zw* (an NTSTATUS answer)."""
    dll, _, fn = api_name.partition(".")
    return dll.lower().startswith("ntdll") and fn[:2] in ("Nt", "Zw")


def watch_loops(se):
    emu = se.emu
    orig = emu.log_api
    seen_sites = set()
    counts = {}
    base = [0]

    def instructions():
        run = getattr(emu, "curr_run", None)
        return int(getattr(run, "instr_cnt", 0) or 0)

    def stop(api, ra, n):
        STATE["stuck"] = {"api": api, "return_address": hex(ra or 0), "calls": n,
                          "emulated": api not in STUBBED}
        _on_stop(None, None)

    def log(pc, imp_api, rv, args, *a, **kw):
        out = orig(pc, imp_api, rv, args, *a, **kw)
        try:
            ra = kw.get("return_address")
            site = (imp_api, ra)
            if site not in seen_sites:
                seen_sites.add(site)
                counts.clear()                         # a new call site: the program moved on
                base[0] = instructions()
                return out
            sig = (imp_api, ra, repr(args))
            n = counts[sig] = counts.get(sig, 0) + 1
            if n >= LOOP_SAME and "stuck" not in STATE:
                flip = _failure_for(imp_api) if imp_api not in FLIPPED else None
                per_round = (instructions() - base[0]) / n
                if flip is not None:
                    FLIPPED[imp_api] = flip
                    UNSTUCK.append({"api": imp_api, "after": n, "answer": hex(flip),
                                    "how": "no emulation" if imp_api in STUBBED else "signature only"})
                    counts.clear()
                    base[0] = instructions()
                elif per_round <= LOOP_WORK:
                    stop(imp_api, ra, n)
                else:                                  # real work between the calls: let it run
                    counts.clear()
                    base[0] = instructions()
        except Exception:  # noqa: BLE001, S110 - never let the watch break the run
            pass
        return out
    emu.log_api = log


def _failure_for(api):
    """The failure an API with no real emulation gives after a loop on it, or None (nothing better to answer)."""
    if api in STUBBED:
        return NT_NOT_IMPLEMENTED if _native(api) else 0
    if api in SIGNED:
        d = SIGNED[api]
        if d == 1:
            return 0                                   # BOOL success → FALSE
        if d == 0 and _native(api):
            return NT_NOT_IMPLEMENTED                  # NTSTATUS success → not implemented
        if d not in (0, None):
            return 0                                   # a handle → NULL
    return None


def note_signatures(se):
    """APIs speakeasy runs from their signature only (success, out buffers zeroed): their answer can change too."""
    emu = se.emu
    orig_run, orig_rv = emu._handle_api_from_signature, emu._default_return_for_signature

    def run(dll, name, sig, call_pc):
        _CUR[0] = f"{dll}.{name}"
        return orig_run(dll, name, sig, call_pc)

    def rv(sig):
        d = orig_rv(sig)
        SIGNED.setdefault(_CUR[0], d)
        return FLIPPED.get(_CUR[0], d)
    emu._handle_api_from_signature, emu._default_return_for_signature = run, rv


def _stub_answer(api_name):
    if api_name in FLIPPED:
        return FLIPPED[api_name]
    return NT_NOT_IMPLEMENTED if _native(api_name) else 1


def note_stubs(se):
    """Record the APIs that had no emulation at all (speakeasy returned 1 blindly): what follows them may be off.
    ntdll's Nt* / Zw* answer STATUS_NOT_IMPLEMENTED instead (a "success" with nothing filled in sends callers
    round in loops); after a loop on it, any of them answers a failure."""
    emu = se.emu
    orig = emu._handle_api_stub

    def rec(call):
        STUBBED[call.api_name] = STUBBED.get(call.api_name, 0) + 1
        rv = _stub_answer(call.api_name)
        dll = call.api_name.split(".", 1)[0].lower()
        if dll.startswith(("msvcrt", "ucrtbase", "api-ms-win-crt", "msvcr", "vcruntime")):
            # the C runtime is cdecl: answer 1 but leave the stack to the caller (the stub pops it as stdcall)
            from speakeasy.winenv.api import sigfmt
            from speakeasy.winenv.arch import CALL_CONV_CDECL
            argv = emu.get_func_argv(CALL_CONV_CDECL, 4)
            call.frame.argc, call.frame.convention, call.frame.result = 4, CALL_CONV_CDECL, rv
            emu.log_api(call.call_pc, call.api_name, rv, sigfmt.get_slot_args(argv), run=call.run,
                        return_address=call.return_address)
            emu.do_call_return(4, call.return_address, rv, conv=CALL_CONV_CDECL)
            return None
        if rv == 1:
            return orig(call)
        from speakeasy.winenv.api import sigfmt
        from speakeasy.winenv.arch import CALL_CONV_STDCALL
        argv = emu.get_func_argv(CALL_CONV_STDCALL, 4)          # as speakeasy's own stub: stdcall, 4 arguments
        call.frame.argc, call.frame.convention, call.frame.result = 4, CALL_CONV_STDCALL, rv
        emu.log_api(call.call_pc, call.api_name, rv, sigfmt.get_slot_args(argv), run=call.run,
                    return_address=call.return_address)
        emu.do_call_return(4, call.return_address, rv, conv=CALL_CONV_STDCALL)
        return None
    emu._handle_api_stub = rec


def image_hashes(se):
    """sha256 of each module image right after loading: a region still equal at the end was not touched."""
    import hashlib
    out = {}
    for tag, base, _size, free, _proc, data in se.get_memory_dumps():
        if not free and data and str(tag or "").startswith("emu.module."):
            out[base] = hashlib.sha256(data).hexdigest()
    return out


def count_by_block(se):
    """Count instructions a basic block at a time (its instructions disassembled once, cached) instead of one
    Python callback per instruction: same counts, a fraction of the cost. Measured on an x64 loop: 3.3 → 7.1 M
    instructions/s (0.9 with speakeasy's defaults, which also hook every instruction for coverage and accesses)."""
    import capstone
    from speakeasy.winenv import arch as _arch
    emu = se.emu
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if emu.get_arch() == _arch.ARCH_AMD64
                     else capstone.CS_MODE_32)
    cache = {}

    def add(debugger=None):
        if debugger is not None:
            return orig(debugger)                      # a debugger steps one instruction at a time

        def count_block(_uc, addr, size, _ud=None):
            n = cache.get((addr, size))
            if n is None:
                try:
                    n = sum(1 for _ in md.disasm_lite(bytes(emu.mem_read(addr, size)), addr)) or 1
                except Exception:  # noqa: BLE001
                    n = 1
                cache[(addr, size)] = n
            run = emu.curr_run
            if run is not None:
                run.instr_cnt += n
        return emu.add_block_hook(cb=count_block)
    orig = emu._add_counting_hook
    emu._add_counting_hook = add
    emu.counts_instructions = lambda: True             # since 2.2 speakeasy only counts with an instruction limit


def run_exports(mod, ordered):
    """The module's exports to run, in this order: speakeasy takes its own list, up to a limit of its own."""
    import speakeasy.windows.win32 as _w32
    import speakeasy.windows.winemu as _we
    _w32.MAX_EXPORTS_TO_EMULATE = _we.MAX_EXPORTS_TO_EMULATE = len(ordered)      # read in win32, in winemu since 2.2
    mod.get_exports()[:] = ordered


def _before_run(se):
    try:
        count_by_block(se)
    except Exception:  # noqa: BLE001, S110 - speakeasy's own per-instruction count stays
        pass
    try:
        note_stubs(se)
    except Exception:  # noqa: BLE001, S110
        pass
    try:
        note_signatures(se)
        watch_loops(se)
    except Exception:  # noqa: BLE001, S110
        pass
    if CFG.get("memdump"):
        try:
            LIVE["img0"] = image_hashes(se)
        except Exception:  # noqa: BLE001, S110
            pass


def pick_response(url):
    """The file that answers a download of ``url``: a match contained in the URL first, then one that is the
    URL's extension (``.bin``), then the one for any URL (empty match). ``None``: speakeasy's own answer."""
    u = (url or "").lower()
    path = u.split("?", 1)[0].split("#", 1)[0]
    by_part = [r for r in RESPONSES if r[0] and not _is_ext(r[0]) and r[0] in u]
    by_ext = [r for r in RESPONSES if _is_ext(r[0]) and path.endswith(r[0])]
    anyurl = [r for r in RESPONSES if not r[0]]
    got = (by_part or by_ext or anyurl or [None])[0]
    builtin = False
    if got is None and CFG.get("builtin_responses"):
        got = builtin_response(path)
        builtin = got is not None
    if got is not None and len(SERVED) < 500:
        import hashlib
        SERVED.append({"url": url[:500], "match": got[0] or "(any URL)", "file": got[1], "size": len(got[2]),
                       **({"builtin": True, "sha256": hashlib.sha256(got[2]).hexdigest()} if builtin else {})})
    return got


_BUILTIN = {}
_NOTE = "DocuTraceX simulated download: inert, made by the sandbox (not what the server sends)"


def _stub_pe(dll):
    """A minimal PE32 that does nothing: the EXE returns 0 from its entry point, the DLL's DllMain returns TRUE.
    No imports; the note is in its data so the analyst recognises it."""
    code = b"\xb8\x01\x00\x00\x00\xc2\x0c\x00" if dll else b"\x31\xc0\xc3"
    sect = code + b"\x00" * (16 - len(code)) + _NOTE.encode() + b"\x00"
    raw = sect + b"\x00" * (-len(sect) % 0x200)
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x2102 if dll else 0x0103)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 1, 0, len(raw), 0, 0, 0x1000, 0x1000, 0x1000,
                      0x10000000 if dll else 0x400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x2000, 0x200, 0, 2,
                      0x0140 if dll else 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + b"\x00" * 128
    shdr = struct.pack("<8sIIIIIIHHI", b".text", 0x1000, 0x1000, len(raw), 0x200, 0, 0, 0, 0, 0xE0000060)
    hdr = dos + b"PE\x00\x00" + coff + opt + shdr
    return hdr + b"\x00" * (0x200 - len(hdr)) + raw


def _builtin_table():
    if _BUILTIN:
        return _BUILTIN
    import io as _io
    import zipfile as _zf
    import zlib as _zl
    exe, dll = _stub_pe(False), _stub_pe(True)
    text = (_NOTE + "\n").encode()
    z = _io.BytesIO()
    with _zf.ZipFile(z, "w") as zf:
        zf.writestr("readme.txt", text)
    def png():
        def chunk(t, d):
            return struct.pack(">I", len(d)) + t + d + struct.pack(">I", _zl.crc32(t + d) & 0xFFFFFFFF)
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
                + chunk(b"IDAT", _zl.compress(b"\x00\x00")) + chunk(b"IEND", b""))
    pdf = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n"
           b"% " + _NOTE.encode() + b"\ntrailer<</Root 1 0 R>>\n%%EOF\n")
    import gzip as _gz
    import tarfile as _tar

    def zipped(files):
        b = _io.BytesIO()
        with _zf.ZipFile(b, "w") as zf:
            for n, d in files:
                zf.writestr(n, d)
        return b.getvalue()
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/'
          'package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.'
          'relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/{p}" '
          'ContentType="application/vnd.openxmlformats-officedocument.{t}"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.'
            'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{p}"/></Relationships>')
    docx = zipped([("[Content_Types].xml", ct.format(p="word/document.xml", t="wordprocessingml.document.main+xml")),
                   ("_rels/.rels", rels.format(p="word/document.xml")),
                   ("word/document.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document '
                    'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>'
                    + _NOTE + "</w:t></w:r></w:p></w:body></w:document>")])
    xlsx = zipped([("[Content_Types].xml", ct.format(p="xl/workbook.xml", t="spreadsheetml.sheet.main+xml")),
                   ("_rels/.rels", rels.format(p="xl/workbook.xml")),
                   ("xl/workbook.xml", ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://'
                                        'schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>')),
                   ("docProps/note.txt", _NOTE)])
    jar = zipped([("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nCreated-By: " + _NOTE + "\r\n\r\n")])
    tb = _io.BytesIO()
    with _tar.open(fileobj=tb, mode="w") as tf:
        ti = _tar.TarInfo("readme.txt")
        ti.size = len(text)
        tf.addfile(ti, _io.BytesIO(text))
    tar = tb.getvalue()
    tail = b"\x00" * 20                                   # an empty 7z: no files, a valid start header
    sevenz = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", _zl.crc32(tail) & 0xFFFFFFFF) + tail
    # CAB: one folder, one stored (uncompressed) text file, no checksum
    fname = b"readme.txt\x00"
    hdr_len, fold_len, file_len = 36, 8, 16 + len(fname)
    data_off = hdr_len + fold_len + file_len
    cab_body = struct.pack("<IHH", 0, len(text), len(text)) + text
    cab = (b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, data_off + len(cab_body), 0, hdr_len + fold_len, 0, 3, 1, 1, 1,
                                 0, 0, 0)
           + struct.pack("<IHH", data_off, 1, 0)
           + struct.pack("<IIHHHH", len(text), 0, 0, 0x5A21, 0, 0x20) + fname + cab_body)

    def rar5_block(kind):
        body = bytes([3, kind, 0, 0])                         # size, type, header flags, archive / end flags
        return struct.pack("<I", _zl.crc32(body) & 0xFFFFFFFF) + body
    rar = b"Rar!\x1a\x07\x01\x00" + rar5_block(1) + rar5_block(5)          # an empty RAR5: main + end headers
    # signature only: the header a program checks, the rest empty
    msi = (bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
           + b"\x00" * 10 + struct.pack("<IIIIIII", 0, 0xFFFFFFFE, 0, 0x1000, 0xFFFFFFFE, 0, 0xFFFFFFFE) + b"\x00" * 4)
    msi = msi + b"\xff" * (512 - len(msi)) + _NOTE.encode()
    iso = (b"\x00" * 0x8000 + (b"\x01CD001\x01" + b"\x00" * 2041) + (b"\xffCD001\x01" + b"\x00" * 2041)
           + _NOTE.encode())
    name = _NOTE.encode()[:200]                              # a shortcut with no target, only its note as name
    lnk = (struct.pack("<I", 0x4C) + bytes.fromhex("0114020000000000c000000000000046") + struct.pack("<II", 0x4, 0)
           + b"\x00" * 24 + struct.pack("<IIIHHII", 0, 0, 1, 0, 0, 0, 0) + struct.pack("<H", len(name)) + name
           + b"\x00\x00\x00\x00")
    for exts, label, data in (
            ((".exe", ".scr", ".com"), "inert EXE (does nothing)", exe),
            ((".dll", ".ocx", ".cpl"), "inert DLL (DllMain returns TRUE)", dll),
            ((".ps1",), "inert PowerShell", f"# {_NOTE}\r\nWrite-Output 'ok'\r\n".encode()),
            ((".js", ".jse"), "inert JScript", f"// {_NOTE}\r\nvar ok = 1;\r\n".encode()),
            ((".vbs", ".vbe"), "inert VBScript", f"' {_NOTE}\r\nDim ok : ok = 1\r\n".encode()),
            ((".bat", ".cmd"), "inert batch", f"@echo off\r\nrem {_NOTE}\r\n".encode()),
            ((".hta", ".html", ".htm"), "inert HTML", f"<html><!-- {_NOTE} --><body>ok</body></html>".encode()),
            ((".txt", ".cfg", ".ini", ".log"), "text", text),
            ((".json",), "JSON", b'{"status": "ok", "note": "' + _NOTE.encode() + b'"}'),
            ((".xml",), "XML", b'<?xml version="1.0"?><ok note="' + _NOTE.encode() + b'"/>'),
            ((".zip",), "ZIP with a text file", z.getvalue()),
            ((".png",), "1x1 PNG", png()),
            ((".pdf",), "empty PDF", pdf),
            ((".docx", ".docm"), "Word document with one line", docx),
            ((".xlsx", ".xlsm"), "empty workbook", xlsx),
            ((".jar",), "JAR with only a manifest", jar),
            ((".7z",), "empty 7z", sevenz),
            ((".gz", ".tgz"), "gzip of a text file", _gz.compress(tar, mtime=0)),
            ((".tar",), "tar with a text file", tar),
            ((".lnk",), "shortcut with no target", lnk),
            ((".cab",), "CAB with a text file", cab),
            ((".rar",), "empty RAR", rar),
            ((".msi", ".msp"), "signature only: an MSI header with nothing in it", msi),
            ((".iso", ".img"), "signature only: ISO 9660 descriptors with nothing in it", iso),
            ((".url",), "Internet shortcut to nowhere", ("[InternetShortcut]\r\nURL=about:blank\r\n; " + _NOTE
                                                          + "\r\n").encode()),
            ((".py", ".pyw"), "inert Python", f"# {_NOTE}\nok = 1\n".encode()),
            ((".sh",), "inert shell", f"#!/bin/sh\n# {_NOTE}\nexit 0\n".encode()),
            ((".wsf",), "inert WSF", f'<job><!-- {_NOTE} --><script language="JScript">var ok = 1;</script></job>'
             .encode()),
            ((".psm1", ".psd1"), "inert PowerShell", f"# {_NOTE}\r\n".encode()),
            ((".reg",), "registry file with no keys", f"Windows Registry Editor Version 5.00\r\n\r\n; {_NOTE}\r\n"
             .encode()),
            ((".rtf",), "RTF with one line", ("{\\rtf1\\ansi " + _NOTE + "\\par}").encode()),
            ((".svg",), "SVG with no script", f'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"><!-- {_NOTE} --></svg>'
             .encode()),
            ((".csv",), "CSV", f"note\r\n{_NOTE}\r\n".encode()),
            ((".au3",), "inert AutoIt", f"; {_NOTE}\r\nLocal $ok = 1\r\n".encode()),
            ((".lua",), "inert Lua", f"-- {_NOTE}\nlocal ok = 1\n".encode())):
        for e in exts:
            _BUILTIN[e] = (e, f"built-in: {label}", data)
    return _BUILTIN


def builtin_response(path):
    """The built-in answer for a URL path by its extension (``None``: none for it)."""
    tail = path.rsplit("/", 1)[-1]
    if "." not in tail:
        return None
    return _builtin_table().get("." + tail.rsplit(".", 1)[-1])


def _is_ext(m):
    return m.startswith(".") and "/" not in m and len(m) <= 12


def install_responses(conf):
    """Simulated network responses: the files the analyst gave answer the sample's downloads (WinInet, WinHTTP,
    URLDownloadToFile / ToCacheFile) by URL; the one for any URL also answers raw sockets (winsock)."""
    if not RESPONSES and not CFG.get("builtin_responses"):
        return
    import io as _io
    import tempfile

    from speakeasy.windows import netman
    from speakeasy.winenv.api import api as _api
    from speakeasy.winenv.api.usermode import urlmon
    anyurl = next((r for r in RESPONSES if not r[0]), None)
    if anyurl is not None:
        p = os.path.join(tempfile.mkdtemp(prefix="dtx-net-"), "any.bin")
        with open(p, "wb") as f:
            f.write(anyurl[2])
        conf["network"]["winsock"]["responses"] = [{"mode": "default", "path": p, "byte_fill": None}]
    R = netman.WininetRequest
    if not getattr(R, "_dtx_orig", None):
        R._dtx_orig = R.get_response

        def get_response(self):
            if not self.response:
                o = self.objname
                srv = getattr(self.session, "server", "") or ""
                port = getattr(self.session, "port", 0) or 0
                scheme = "https" if port == 443 or self.is_secure() else "http"
                url = f"{scheme}://{srv}{o.path or '/'}" + (f"?{o.query}" if o.query else "")
                got = pick_response(url)
                if got is not None:
                    self.response = _io.BytesIO(got[2])
            return R._dtx_orig(self)
        R.get_response = get_response
    U = urlmon.Urlmon
    for name, argc, url_i, file_i in (("URLDownloadToFile", 5, 1, 2), ("URLDownloadToCacheFile", 6, 1, None)):
        attr = name
        old = getattr(U, attr, None)
        if old is None or getattr(old, "_dtx", False):
            continue
        orig = old.__apihook__[1]

        def handler(self, emu, argv, ctx=_api.NO_CONTEXT, _orig=orig, _url_i=url_i, _file_i=file_i, _name=name):
            rv = _orig(self, emu, argv, ctx)
            cw = self.get_char_width(ctx)
            try:
                url = self.read_mem_string(argv[_url_i], cw) if argv[_url_i] else ""
            except Exception:  # noqa: BLE001
                return rv
            got = pick_response(url)
            if got is None:
                return rv
            if _file_i is not None and argv[_file_i]:
                path = self.read_mem_string(argv[_file_i], cw)
            else:
                path = "C:\\Windows\\Temp\\urlcache.bin"   # where speakeasy says the cache file is
            fm = emu.get_file_manager()
            f = fm.create_file(path)
            fm.write_file(f, got[2])
            return rv
        handler.__name__ = name
        h = _api.ApiHandler.apihook(name, argc=argc)(handler)
        h._dtx = True
        setattr(U, attr, h)


def run_speakeasy():
    import speakeasy
    from speakeasy.config import get_default_config_dict
    conf = get_default_config_dict()
    set_dlls = {}
    if COMPANIONS and CFG["kind"] == "pe":
        import tempfile
        main_path, set_dlls = write_set(CFG["name"], SAMPLE, COMPANIONS, (base := tempfile.mkdtemp(prefix="dtx-set-")))
        conf["filesystem"]["files"] = subfolder_files(base) + conf["filesystem"]["files"]
        # Windows looks for a DLL next to the program, not in its sub-folders: its own one wins over those
        own = {str(m.get("name", "")).lower() for m in conf["modules"]["user"]}
        set_dlls = {k: v for k, v in set_dlls.items() if k not in SET_FOLDERS or k not in own}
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
    # Per-instruction hooks the trace does not use (code coverage, memory access counts): off, for speed. Code
    # generated at run time (its dumps) stays on; instructions are counted by block (count_by_block).
    conf.setdefault("code", {})["coverage"] = False
    conf.setdefault("memory", {})["accesses"] = False
    try:
        patch_msvcrt()                              # before the emulator builds its API handlers
        patch_ntdll()
        patch_exit_process()
    except Exception as e:  # noqa: BLE001
        STATE["note"] = f"C runtime additions not loaded: {e!r}"
    try:
        install_responses(conf)                     # before the emulator builds its API handlers too
    except Exception as e:  # noqa: BLE001
        STATE["note"] = (STATE.get("note", "") + f" Simulated network responses not installed: {e!r}").strip()
    se = LIVE["se"] = speakeasy.Speakeasy(config=conf, exit_event=STOP)
    STOPPERS.append(lambda: LIVE["se"].emu.emu_eng.stop())   # uc_emu_stop: thread-safe, ends the native loop
    STATE["phase"] = "running"
    exports_info = None
    if CFG["kind"] == "pe":
        # with companions: from its folder, so speakeasy mounts them next to it (data files it opens by name)
        mod = se.load_module(path=main_path) if set_dlls or COMPANIONS else se.load_module(data=SAMPLE, filename=CFG["name"])
        all_exports = list(mod.get_exports() or [])
        if all_exports or CFG.get("export"):
            ordered, exports_info = plan_exports(all_exports, CFG.get("export") or "")
            run_exports(mod, ordered)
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
    if STATE.get("stuck"):
        out["stuck"] = STATE["stuck"]
    if UNSTUCK:
        out["unstuck"] = list(UNSTUCK)
    if RESPONSES or CFG.get("builtin_responses"):
        out["served"] = list(SERVED)
    if STATE.get("note"):
        out["note"] = STATE["note"]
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
    import shlex
    argv = [path] + (shlex.split(CFG["arguments"]) if CFG.get("arguments") else [])   # as the dropper runs it
    ql = Qiling(argv, "/opt/dtx/qiling-rootfs/" + ROOTFS[key], verbose=QL_VERBOSE.DEFAULT)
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
OWN_JS: dict = {}                     # the own WSH model's events when box-js also runs


def _any_user(x: str) -> str:
    """A lower-case path or command with the profile folder's name taken out: each model invents its own user
    (box-js SYSOP1~1, ours user), so the same file under both must compare equal. Public / Default are real folders."""
    return _re.sub(r'\b([a-z]:\\+users\\+)(?!(?:public|default|all users)\\)[^\\/:*?"<>|]+(?=\\)', r"\1<user>", x)


def _boxjs_own(code: bytes, boilerplate: str) -> bool:
    """A .js box-js saved that is its own and not the script's: the whole program it runs (its patches and boilerplate
    around the sample), or a bare word that is the value of one of its boilerplate variables ("x64")."""
    if b"__PATCH_CODE_ADDED__" in code:
        return True
    word = code.strip().decode("latin-1")
    return bool(_re.fullmatch(r"[\w$.]{1,40}", word)) and (f'"{word}"' in boilerplate or f"'{word}'" in boilerplate)


def _ps_compare(report: dict, events: list) -> dict:
    """URLs, processes and written paths: box-ps's report against winmock's PowerShell recorders."""
    def norm(x) -> str:
        x = _re.sub(r"\s+", " ", str(x)).strip().strip("'\"").lower()
        m = _re.match(r"[\\/]([a-z])_drive(?=[\\/])(.*)", x)       # box-ps's stand-in for the disk: /C_DRIVE/…
        return _any_user(f"{m.group(1)}:" + m.group(2).replace("/", "\\") if m else x)[:300]
    theirs = set()
    for a in report.get("Actions") or [] if isinstance(report, dict) else []:
        props = a.get("BehaviorProps") or {}
        for k in ("uri", "url", "urls", "paths", "processes", "files"):
            v = props.get(k)
            for x in v if isinstance(v, list) else [v] if v else []:
                theirs.add(norm(x))
    ours = set()
    for e in events:
        api, args = str(e.get("api") or ""), e.get("args") or [""]
        if not api.startswith("powershell.") or api in ("powershell.output", "powershell.Invoke-Expression"):
            continue
        if any(t in api for t in ("WebRequest", "RestMethod", "WebClient.", "BitsTransfer", "Start-Process",
                                  ".Run", ".Exec", ".ShellExecute", "Set-Content", "Add-Content", "Out-File", "IO.File.")):
            ours.add(norm(args[0]))
    theirs.discard("")
    ours.discard("")
    return {"both": sorted(theirs & ours)[:200], "only_boxps": sorted(theirs - ours)[:200],
            "only_docutracex": sorted(ours - theirs)[:200]}


def _winmock_parts(work: str) -> None:
    """The files winmock.py loads from its own folder."""
    for name in ("pycompat", "psmock"):
        with open(os.path.join(work, name + ".py"), "w", encoding="utf-8") as f:
            f.write(globals().get(name.upper() + "_SRC") or "")


def _wsh_events(text: str) -> list:
    """The own WSH model's events (one JSON line each: {"event": {kind, name, args}})."""
    out = []
    for line in (text or "").splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("event"), dict):
            out.append(obj["event"])
    return out


def _wsh_keep(events: list, keep) -> None:
    """Files the script wrote (drop: text, drop_b64: bytes) kept as dumps."""
    import base64
    import hashlib
    for e in events:
        if e.get("kind") not in ("drop", "drop_b64"):
            continue
        a = (e.get("args") or [""])[0]
        try:
            data = base64.b64decode(a) if e["kind"] == "drop_b64" else str(a).encode("utf-8")
        except (ValueError, TypeError):
            continue
        path = str(e.get("name") or "")
        base = _re.sub(r"[^A-Za-z0-9._ -]+", "_", path.replace("/", "\\").rsplit("\\", 1)[-1]).strip(" .") or "file"
        keep(f"written/{hashlib.sha256(data).hexdigest()[:8]}_{base}", data,
             f"file written by the script: {path} (WSH model)")


def _wsh_compare(iocs: list, events: list) -> dict:
    """Commands, URLs and written files: box-js IOC.json against the own WSH model."""
    def norm(x) -> str:
        return _any_user(_re.sub(r"\s+", " ", str(x)).strip().lower())[:300]
    theirs = set()
    for i in iocs:
        v = i.get("value") if isinstance(i, dict) else None
        t = i.get("type") if isinstance(i, dict) else ""
        if t == "Run" and isinstance(v, dict):
            theirs.add(norm(v.get("command") or ""))
        elif t == "UrlFetch" and isinstance(v, dict):
            theirs.add(norm(v.get("url") or ""))
        elif t == "FileWrite" and isinstance(v, dict):
            theirs.add(norm(v.get("file") or ""))
    ours = set()
    for e in events:
        a = e.get("args") or [""]
        if e.get("kind") == "url":
            ours.add(norm(a[1] if len(a) > 1 else a[0]))
        elif e.get("kind") == "call" and _re.search(r"\.(Run|Exec|ShellExecute|Create)$", str(e.get("name"))):
            ours.add(norm(a[0]))
        elif e.get("kind") in ("drop", "drop_b64"):
            ours.add(norm(e.get("name")))
    theirs.discard("")
    ours.discard("")
    return {"both": sorted(theirs & ours)[:200], "only_boxjs": sorted(theirs - ours)[:200],
            "only_docutracex": sorted(ours - theirs)[:200]}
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


def _bytecode_python():
    """The Python that runs the script: the runner's own (winmock's venv), or for bytecode of another version its
    CPython in /opt/dtx/py/<version> (prepare_dtx.sh installs 3.8–3.14)."""
    import os
    ver = str(CFG.get("python") or "")
    if not ver:
        return sys.executable
    if not _re.fullmatch(r"[23]\.[0-9]{1,2}", ver):
        raise RuntimeError(f"bad Python version {ver[:20]!r}")
    py = os.path.join(_XT.get("pyroot") or "/opt/dtx/py", ver, "bin", "python2.7" if ver == "2.7" else "python3")
    if not os.access(py, os.X_OK):
        raise RuntimeError(f"Python {ver} is not installed in this image ({py}): run prepare_dtx.sh again (it "
                           "installs CPython 2.7 and 3.8–3.14) and create a new image")
    return py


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
    # a PowerShell script that calls Windows through P/Invoke (Add-Type [DllImport], function pointers) runs under
    # winmock's PowerShell adapter, so its memory, threads and processes reach the shared model; others: box-ps
    pinvoke = CFG["kind"] == "ps" and _re.search(rb"DllImport|GetDelegateForFunctionPointer", SAMPLE, _re.IGNORECASE)
    # without box-ps every PowerShell script runs under winmock's adapter, whose recorders log what the cmdlets
    # would do (DocuTraceX's own replacement for box-ps); with box-ps the adapter runs first and both are compared
    if CFG["kind"] == "ps" and not os.path.isfile(BOXPS) and os.path.isfile(PWSH):
        pinvoke = True
    # a script for Node that loads an FFI package (koffi, ffi-napi) calls Windows directly: winmock's Node adapter
    node_ffi = CFG["kind"] == "js" and _re.search(rb"""require\s*\(\s*['"`](?:koffi|ffi-napi|ffi|node-ffi|"""
                                                   rb"""@lwahonen/ffi-napi)['"`]""", SAMPLE)
    lang = "ps" if pinvoke else "node" if node_ffi else CFG["kind"]
    if CFG["kind"] == "java":
        # a .jar on the JVM with DtxAgent (shipped with the runner, compiled with javac): every class it loads has its
        # calls rewritten to the recorders (ASM); winmock's output format
        tool = "java"
        asm = "/usr/share/java/asm.jar"
        if not all(os.path.isfile(p) for p in ("/usr/bin/java", "/usr/bin/javac", "/usr/bin/jar", asm)):
            raise RuntimeError("the JDK / ASM are not installed in this image: run prepare_dtx.sh again and create a "
                               "new image")
        jsrc = os.path.join(work, "DtxAgent.java")
        with open(jsrc, "w", encoding="utf-8") as f:
            f.write(globals().get("DTXAGENT_SRC") or "")
        STATE["last"] = "compiling the Java agent"
        jenv = {k: v for k, v in env.items()}
        c = subprocess.run(["/usr/bin/javac", "-nowarn", "-cp", asm, "-d", os.path.join(work, "agent"), jsrc], cwd=work,
                           env=jenv, capture_output=True, timeout=180, check=False)
        with open(os.path.join(work, "agent.mf"), "w") as f:
            f.write(f"Premain-Class: DtxAgent\nClass-Path: {asm}\n")
        agent = os.path.join(work, "dtxagent.jar")
        if c.returncode == 0:
            c = subprocess.run(["/usr/bin/jar", "cfm", agent, os.path.join(work, "agent.mf"), "-C",
                                os.path.join(work, "agent"), "."], cwd=work, env=jenv, capture_output=True, timeout=120,
                               check=False)
        if c.returncode != 0 or not os.path.isfile(agent):
            raise RuntimeError("the Java agent did not build: " + (c.stdout + c.stderr).decode("utf-8", "replace")[-400:])
        for cname, cdata in COMPANIONS:           # its libraries next to it (a Class-Path in its manifest)
            place(work, cname, cdata)
        import shlex as _shlex
        cmd = ["/usr/bin/java", "-Xmx512m", "-XX:+UseSerialGC", "-XX:-UsePerfData", "-Djava.io.tmpdir=" + work,
               "-javaagent:" + agent + "=" + out, "-jar", src] + _shlex.split(CFG.get("arguments") or "")
    elif CFG["kind"] == "dotnet":
        # a .NET assembly on Mono: dtxnet.cs (shipped with the runner) compiled with mcs, its calls rewritten to the
        # recorders (Mono.Cecil) before they run; winmock's output format
        tool = "dotnet"
        if not (os.path.isfile("/usr/bin/mono") and os.path.isfile("/usr/bin/mcs")
                and os.path.isfile("/usr/lib/mono-cecil/Mono.Cecil.dll")):
            raise RuntimeError("Mono / mcs / Mono.Cecil are not installed in this image: run prepare_dtx.sh again and "
                               "create a new image")
        import shutil as _sh
        cs = os.path.join(work, "dtxnet.cs")
        with open(cs, "w", encoding="utf-8") as f:
            f.write(globals().get("DTXNET_SRC") or "")
        _sh.copy("/usr/lib/mono-cecil/Mono.Cecil.dll", os.path.join(work, "Mono.Cecil.dll"))
        host = os.path.join(work, "dtxnet.exe")
        STATE["last"] = "compiling the .NET host"
        c = subprocess.run(["/usr/bin/mcs", "-nologo", "-r:Mono.Cecil.dll", "-r:System.dll", "-r:System.Core.dll",
                            "-r:System.Net.Http.dll", "-out:" + host, cs], cwd=work, env=env, capture_output=True, timeout=120, check=False)
        if c.returncode != 0 or not os.path.isfile(host):
            raise RuntimeError("the .NET host did not compile: " + (c.stdout + c.stderr).decode("utf-8", "replace")[-400:])
        for cname, cdata in COMPANIONS:           # the assembly's own DLLs next to it
            place(work, cname, cdata)
        import shlex as _shlex
        cmd = ["/usr/bin/mono", host, out, src] + _shlex.split(CFG.get("arguments") or "")
    elif CFG["kind"] in ("vbs", "bat", "lnk", "hta", "wsf", "vba", "au3", "sh", "tcl", "applescript", "php",
                                                 "pl", "rb", "ahk", "reg", "url", "wsh", "inf", "msc", "chm", "msica"):
        # VBScript / batch / shortcut: DocuTraceX's own evaluators (shipped with the runner as a zip), in winmock's
        # output format; the image's Python, nothing installed
        tool = "evaluator"
        ev_py = os.path.join(work, "evalrun.py")
        with open(ev_py, "w", encoding="utf-8") as f:
            f.write(globals().get("EVALRUN_SRC") or "")
        ev_zip = os.path.join(work, "evaluators.zip")
        with open(ev_zip, "wb") as f:
            f.write(globals().get("EVAL_ZIP") or b"")
        cmd = [sys.executable, "-I", ev_py, ev_zip, CFG["kind"], src, out]
    elif CFG["kind"] in ("lua", "py") or pinvoke or node_ffi:
        tool = "winmock"
        if pinvoke:
            if not os.path.isfile(PWSH):
                raise RuntimeError("PowerShell is not installed in this image: run prepare_dtx.sh again and create a "
                                   "new image")
            env.update({"WINMOCK_PWSH": PWSH, "DOTNET_EnableWriteXorExecute": "0"})
        if CFG["kind"] == "lua":
            try:
                import lupa  # noqa: F401
            except ImportError:
                raise RuntimeError("lupa (LuaJIT for winmock) is not installed in this image: run prepare_dtx.sh "
                                   "again and create a new image") from None
        wm = os.path.join(work, "winmock.py")
        with open(wm, "w", encoding="utf-8") as f:
            f.write(globals().get("WINMOCK_SRC") or "")
        _winmock_parts(work)
        # the script's companions (its data files) next to it, as the host would find them
        for cname, cdata in COMPANIONS:
            place(work, cname, cdata)
        if str(CFG.get("python") or "") == "2.7":
            # Python 2.7 bytecode: winmock is Python 3, so its recorders in Python 2 (winmock27.py) run it
            wm = os.path.join(work, "winmock27.py")
            with open(wm, "w", encoding="utf-8") as f:
                f.write(globals().get("WINMOCK27_SRC") or "")
            cmd = [_bytecode_python(), "-E", "-s", wm, lang, src, out]       # 2.7 has no -I
        else:
            cmd = [_bytecode_python(), "-I", wm, lang, src, out]
    elif CFG["kind"] == "js":
        # DocuTraceX's own WSH / ActiveX model (js_sandbox on STPyV8) runs first; box-js, while it is still
        # in the image, runs next to it and the two are compared. Without STPyV8 only box-js runs.
        jsb = os.path.join(work, "js_sandbox.py")
        with open(jsb, "w", encoding="utf-8") as f:
            f.write(globals().get("JS_SANDBOX_SRC") or "")
        _winmock_parts(work)                           # what a command that looks at the machine answers
        # STPyV8 lives in the winmock venv (the js runner itself is the system Python)
        wm_py = _XT.get("wsh_python") or ("/opt/dtx/winmock/bin/python" if os.path.isfile("/opt/dtx/winmock/bin/python")
                                          else sys.executable)
        chk = subprocess.run([wm_py, "-I", "-c", "import STPyV8"], capture_output=True, check=False) \
            if globals().get("JS_SANDBOX_SRC") else None
        own_ok = bool(chk) and chk.returncode == 0
        if not own_ok:                           # said in the result: a run with box-js alone is a smaller one
            err = (chk.stderr.decode("utf-8", "replace").strip().splitlines() or ["?"])[-1] if chk else "not shipped"
            OWN_JS["why"] = f"the own WSH model (STPyV8) could not start: {err[:300]}"
        if own_ok and os.path.isfile(BOXJS):
            STATE["phase"] = "running"
            STATE["last"] = "WSH model"
            try:
                r = subprocess.run([wm_py, "-I", jsb, src], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=max(10, limit // 2), check=False)
                OWN_JS["events"] = _wsh_events(r.stdout.decode("utf-8", "replace"))
            except subprocess.TimeoutExpired as exc:
                OWN_JS["events"] = _wsh_events((exc.stdout or b"").decode("utf-8", "replace"))
                OWN_JS["timed_out"] = True
        if own_ok and not os.path.isfile(BOXJS):
            tool = "wsh-model"
            cmd = [wm_py, "-I", jsb, src]
        else:
            tool = "box-js"
            if not os.path.isfile(BOXJS):
                raise RuntimeError("neither STPyV8 (the own WSH model) nor box-js is installed in this image: run "
                                   "prepare_dtx.sh again and create a new image")
            # never --download: box-js then only pretends to fetch URLs; shell commands are logged, not run
            # --prepended-code=default: box-js 1.9.x only loads its WSH / DOM boilerplate when asked, but always
            # appends code that uses it (dynamicOnclickHandlers): without it every script fails
            cmd = [_XT.get("node") or "node", BOXJS, src, "--output-dir=" + out, "--prepended-code=default", "--no-kill",
                   "--no-shell-error",
                   "--no-echo", f"--timeout={limit}"]
    else:
        tool = "box-ps"
        if not (os.path.isfile(PWSH) and os.path.isfile(BOXPS)):
            raise RuntimeError("PowerShell / box-ps are not installed in this image: run prepare_dtx.sh again and create a new image")
        if globals().get("WINMOCK_SRC"):
            wm = os.path.join(work, "winmock.py")
            with open(wm, "w", encoding="utf-8") as f:
                f.write(globals()["WINMOCK_SRC"])
            _winmock_parts(work)
            own_out = os.path.join(work, "own_ps")
            os.makedirs(own_out, exist_ok=True)
            STATE["phase"] = "running"
            STATE["last"] = "PowerShell recorders"
            try:
                subprocess.run([sys.executable, "-I", wm, "ps", src, own_out], cwd=work, capture_output=True,
                               env=dict(env, WINMOCK_PWSH=PWSH, DOTNET_EnableWriteXorExecute="0"),
                               stdin=subprocess.DEVNULL, timeout=max(10, limit // 2), check=False)
            except subprocess.TimeoutExpired:
                pass
            OWN_JS["ps_dir"] = own_out
        cmd = [PWSH, "-NoProfile", "-NonInteractive", "-File", BOXPS, "-InFile", src, "-OutDir", out + "/r",
               "-Timeout", str(limit)]
        # .NET's W^X mode maps code through a memfd it ftruncates to a huge size: over the run's file-size limit
        # (prlimit --fsize) PowerShell dies of SIGXFSZ before printing anything. The sandbox is the barrier here.
        env["DOTNET_EnableWriteXorExecute"] = "0"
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
    if proc.returncode and proc.returncode < 0 and not STOP.is_set():
        import signal as _sig
        try:
            sname = _sig.Signals(-proc.returncode).name
        except ValueError:
            sname = f"signal {-proc.returncode}"
        res["tool_error"] = f"{tool} was killed by {sname}" + (" (the run's file-size limit)" if sname == "SIGXFSZ" else "")
    elif proc.returncode and not log.strip():
        res["tool_error"] = f"{tool} exited with code {proc.returncode} without writing anything"
    files, total = [], 0

    def keep(arc, data, origin):
        nonlocal total
        if data and total + len(data) <= SCRIPT_MAX and not any(a == arc for a, _d, _o in files):
            files.append((arc, data, origin))
            total += len(data)
    if tool in ("winmock", "evaluator", "dotnet", "java"):
        ev = {}
        if os.path.isfile(os.path.join(out, "events.json")):
            with open(os.path.join(out, "events.json"), encoding="utf-8", errors="replace") as f:
                ev = json.load(f)
        for it in ev.get("files") or []:
            p = os.path.join(out, "files", it["arc"].split("/", 1)[1])
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    keep(it["arc"], f.read(), it.get("origin") or "kept by winmock")
        res["report"] = _clip(ev.get("events") or [])
    elif tool == "wsh-model":
        with open(log_path, encoding="utf-8", errors="replace") as f:
            ev = _wsh_events(f.read())
        _wsh_keep(ev, keep)
        res["report"] = _clip(ev)
        res["log"] = ""
    elif tool == "box-js":
        if OWN_JS.get("why"):
            res["wsh_model_error"] = OWN_JS["why"]
        if OWN_JS.get("events") is not None:
            _wsh_keep(OWN_JS["events"], keep)
            res["wsh_model"] = _clip(OWN_JS["events"])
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
        boiler = ""
        try:
            with open(os.path.join(os.path.dirname(BOXJS), "boilerplate.js"), encoding="utf-8", errors="replace") as f:
                boiler = f.read()
        except OSError:
            pass
        for fn in sorted(os.listdir(rdir)) if rdir else []:
            p = os.path.join(rdir, fn)
            if not os.path.isfile(p) or fn.endswith((".json", ".log")):
                continue
            with open(p, "rb") as f:
                data = f.read()
            if fn.endswith(".js"):
                if not _boxjs_own(data, boiler):
                    keep(f"snippets/{fn}", data, "code the script built (eval / Function / new script) or held in a variable")
                continue
            path = names.get(hashlib.md5(data).hexdigest(), "")
            base = re.sub(r"[^A-Za-z0-9._ -]+", "_", path.replace("/", "\\").rsplit("\\", 1)[-1]).strip(" .") or fn
            keep(f"written/{hashlib.sha256(data).hexdigest()[:8]}_{base}", data,
                 f"file written by the script: {path}" if path else
                 "kept by box-js (a command, download or stream it could not tie to a file name)")
        res["report"] = _clip(iocs)
        if OWN_JS.get("events") is not None:
            res["boxjs_compare"] = _wsh_compare(iocs, OWN_JS["events"])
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
        own_dir = OWN_JS.get("ps_dir")
        if own_dir and os.path.isfile(os.path.join(own_dir, "events.json")):
            with open(os.path.join(own_dir, "events.json"), encoding="utf-8", errors="replace") as f:
                ev = json.load(f)
            for it in ev.get("files") or []:
                fp = os.path.join(own_dir, "files", it["arc"].split("/", 1)[1])
                if os.path.isfile(fp):
                    with open(fp, "rb") as f:
                        keep(it["arc"], f.read(), it.get("origin") or "kept by winmock")
            res["ps_model"] = _clip(ev.get("events") or [])
            res["boxps_compare"] = _ps_compare(report, ev.get("events") or [])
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
    out = {"tool": {"elf": "qiling", "js": "WSH model / box-js", "ps": "box-ps", "lua": "winmock", "py": "winmock",
                   **{k: "evaluator" for k in ("au3", "sh", "tcl", "applescript", "php", "pl", "rb", "ahk", "reg", "url", "wsh",
                                               "inf", "msc", "chm", "msica")}, "dotnet": "dotnet", "java": "java",
                   "vbs": "evaluator", "bat": "evaluator", "lnk": "evaluator",
                   "hta": "evaluator", "wsf": "evaluator", "vba": "evaluator"}.get(
               CFG["kind"], "speakeasy"), "partial": True,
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
    if any(WATCH.values()):
        out["watch"] = {k: v for k, v in WATCH.items() if v}
    emit("result", out)
    os._exit(0)


threading.Thread(target=_stop_waiter, daemon=True).start()
threading.Thread(target=ticker, daemon=True).start()
threading.Thread(target=watcher, daemon=True).start()
try:
    out = (run_script() if CFG["kind"] in ("js", "ps", "lua", "py", "vbs", "bat", "lnk", "hta", "wsf", "vba", "au3", "sh", "tcl", "applescript", "php",
                                                 "pl", "rb", "ahk", "reg", "url", "wsh", "inf", "msc", "chm", "msica", "dotnet", "java") else run_qiling() if CFG["kind"] == "elf"
           else run_speakeasy())
    out["elapsed"] = round(time.time() - T0, 1)
    out["stopped"] = STOP.is_set() and not STATE.get("stuck")       # a loop stop is the run's own end
    out["sandbox"] = SANDBOX
    w = watch_report()
    if w:
        out["watch"] = w
    emit("result", out)
except Exception as e:  # noqa: BLE001
    import traceback
    emit("error", {"error": repr(e), "trace": traceback.format_exc()[-4000:]})
