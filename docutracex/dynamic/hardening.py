r"""Hardening checks of a WSL distro before a sample may run in it. Read-only: the app never fixes anything.

One shell script runs inside the distro (``wsl.exe -d <name> -u root --exec sh -c ...``; ``--exec`` and not
``--``, which would hand the line to the distro's shell first and expand every ``$var`` in it) and prints raw facts
between ``@@`` markers; they are judged here so the rules are testable without WSL:

- **automount**: no Windows drive mounted (``drvfs`` / ``9p`` / ``virtiofs`` in ``/proc/mounts``) and
  ``[automount] enabled = false`` in ``/etc/wsl.conf`` so it stays that way after a restart.
- **interop**: Windows programs cannot be started (``WSLInterop`` binfmt absent or disabled) and
  ``[interop] enabled = false``.
- **network**: no default route and no interface up apart from ``lo``.
- **worker**: the non-root user ``dtx`` that runs the samples exists.
- **shared mounts**: no WSLg (``/mnt/wslg``, ``/tmp/.X11-unix``: the Windows desktop) and no ``/mnt/wsl``
  (shared by every WSL 2 distro).
- **really offline**: a TCP connection to the internet and to the nameservers, and a DNS lookup, all fail;
  no DNS-tunnelling address (``10.255.255.254``) on ``lo``.
- **nothing listening**, **no systemd**.
- **worker**: not in a privileged group (sudo, adm, docker…) nor in sudoers.
- **tools untouchable**: everything under ``/opt/dtx`` owned by root and not world-writable.
- **Windows side** (``%USERPROFILE%\.wslconfig``, global to every distro, so warnings that do not block):
  mirrored networking, WSLg, DNS tunnelling, no memory cap. Each run also gets its own empty network
  namespace (``unshare --net``), so these are a second layer.
- **tools**: speakeasy in ``/opt/dtx/speakeasy`` and Qiling in ``/opt/dtx/qiling`` (separate venvs: they need
  different unicorn versions), versions reported. prepare_dtx.sh installs them in parts (base, scripts, dotnet,
  java, python): a missing tool is a warning that names the part that adds it (``add_part``); the image records
  what it has and a run of a type it cannot run says the same.
"""

from __future__ import annotations

import configparser
import os
import re
from pathlib import Path

from . import sandbox, wsl

WORKER = "dtx"
# Versions the runner is tested with; prepare_dtx.sh installs exactly these.
PINNED = {"speakeasy-emulator": "2.2.0", "qiling": "1.4.6"}
# Extended mode (scripts): optional, a missing one only means those scripts cannot run.
XPINNED = {"box-js": ("box-js", "1.9.29"), "pwsh": ("PowerShell", "7.4.22"),
           "box-ps": ("box-ps", "f9d9498b98976b026e7ba13ec3e8404fa0e19557"), "lupa": ("winmock", "2.9"),
           "stpyv8": ("WSH model", "13.1.201.22")}
# CPython builds (python-build-standalone) in /opt/dtx/py/<minor>/, one per version: bytecode (.pyc, PyInstaller,
# py2exe, cx_Freeze) only runs on the Python version that compiled it. prepare_dtx.sh installs exactly these.
PY_PINNED = {"2.7": "2.7.18", "3.8": "3.8.20", "3.9": "3.9.25", "3.10": "3.10.20", "3.11": "3.11.15", "3.12": "3.12.13",
             "3.13": "3.13.14", "3.14": "3.14.6"}
PY_ROOT = "/opt/dtx/py"
# prepare_dtx.sh installs its tools in parts; a check of a missing tool says which part adds it
PARTS = {"base": "speakeasy + Qiling: Windows programs, shellcode, Linux ELF",
         "scripts": "box-js, the WSH model, PowerShell + box-ps, winmock: JScript, PowerShell, Lua, Python",
         "dotnet": "Mono: .NET assemblies", "java": "the JDK: .jar files",
         "python": "CPython 2.7 and 3.8–3.14: Python bytecode of each version"}


def add_part(part: str) -> str:
    """How to add a part to the sandbox distro (the image then has to be created again)."""
    return (f"Run prepare_dtx.sh again with the '{part}' part (… | sh -s -- {part}; with no part named it installs "
            "every part), then create a new image.")


TOOLS = {"speakeasy-emulator": ("speakeasy", "/opt/dtx/speakeasy"), "qiling": ("Qiling", "/opt/dtx/qiling")}
# sysctl → minimum value. Required ones must exist; the others only where this kernel has them.
SYSCTL_REQUIRED = {"user.max_user_namespaces": 0, "kernel.unprivileged_bpf_disabled": 1, "kernel.kptr_restrict": 2,
                   "kernel.dmesg_restrict": 1, "kernel.perf_event_paranoid": 2, "fs.suid_dumpable": 0,
                   "fs.protected_symlinks": 1, "fs.protected_hardlinks": 1}
SYSCTL_OPTIONAL = {"kernel.io_uring_disabled": 2, "kernel.yama.ptrace_scope": 2, "kernel.kexec_load_disabled": 1,
                   "fs.protected_fifos": 2, "fs.protected_regular": 2, "kernel.sysrq": 0}
SYSCTL_MAX = {"user.max_user_namespaces", "fs.suid_dumpable", "kernel.sysrq"}   # these must be at most the value
PRIVILEGED = {"sudo", "adm", "wheel", "admin", "docker", "lxd", "lxc", "root", "disk", "shadow"}
DNS_TUNNEL = "10.255.255.254"
PROBE = """
import os, socket
def t(h, p):
    try:
        socket.create_connection((h, p), 2).close()
        return 'open'
    except Exception:
        return 'fail'
print('internet', t('1.1.1.1', 443))
ns = [l.split()[1] for l in open('/etc/resolv.conf') if l.startswith('nameserver')] if os.path.exists('/etc/resolv.conf') else []
for n in ns[:3]:
    print('nameserver', n, t(n, 53))
try:
    socket.getaddrinfo('example.com', 80)
    print('dns ok')
except Exception:
    print('dns fail')
"""
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

SCRIPT = f"""
echo @@wslconf; cat /etc/wsl.conf 2>/dev/null
echo @@mounts; cat /proc/mounts 2>/dev/null
echo @@interop; for f in /proc/sys/fs/binfmt_misc/WSLInterop*; do [ -e "$f" ] && head -1 "$f"; done
echo @@route; cat /proc/net/route 2>/dev/null
echo @@links; for i in /sys/class/net/*; do echo "${{i##*/}} $(cat $i/operstate 2>/dev/null)"; done
echo @@worker; id -u {WORKER} 2>/dev/null
echo @@tools; for v in {" ".join(f"{p}:{d}" for p, (_l, d) in TOOLS.items())}; do p=${{v%%:*}}; d=${{v#*:}}
  "$d/bin/python" -c "import importlib.metadata as m, sys; print(sys.argv[1], m.version(sys.argv[1]))" "$p" 2>/dev/null \
    || echo "$p -"; done
echo @@xtools
echo "box-js $(node -p "require('/opt/dtx/box-js/node_modules/box-js/package.json').version" 2>/dev/null || echo -)"
echo "pwsh $(timeout 20 /opt/dtx/pwsh/pwsh --version 2>/dev/null | awk '{{print $2}}' | grep . || echo -)"
echo "box-ps $(git -C /opt/dtx/box-ps rev-parse HEAD 2>/dev/null || echo -)"
echo "lupa $(/opt/dtx/winmock/bin/python -c "import importlib.metadata as m; print(m.version('lupa'))" 2>/dev/null || echo -)"
echo "stpyv8 $(/opt/dtx/winmock/bin/python -c "import STPyV8, importlib.metadata as m; print(m.version('stpyv8'))" 2>/dev/null || echo -)"
echo "mono $(mono --version 2>/dev/null | head -1 | sed -n 's/.*version \\([0-9.]*\\).*/\\1/p' | grep . || echo -)"
echo "cecil $([ -f /usr/lib/mono-cecil/Mono.Cecil.dll ] && [ -x /usr/bin/mcs ] && [ -f /usr/lib/mono/4.5/System.Net.Http.dll ] && echo yes || echo -)"
echo "java $(java -version 2>&1 | sed -n 's/.*version "\\([0-9][0-9.]*\\)".*/\\1/p' | head -1 | grep . || echo -)"
echo "asm $([ -f /usr/share/java/asm.jar ] && [ -x /usr/bin/javac ] && [ -x /usr/bin/jar ] && echo yes || echo -)"
echo "pythons $(for p in {PY_ROOT}/*/bin/python3 {PY_ROOT}/2.7/bin/python2.7; do [ -x "$p" ] && "$p" -E -s -c "import sys; print('%d.%d.%d' % sys.version_info[:3])" 2>/dev/null; done | tr '\\n' ' ' | sed 's/ *$//; s/ /,/g' | grep . || echo -)"
echo "pyver $(/opt/dtx/winmock/bin/python -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>/dev/null || echo -)"
echo @@probe; timeout 12 python3 -c "{PROBE}" 2>/dev/null
echo @@lo; ip -o -4 addr show dev lo 2>/dev/null
echo @@tcp; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null
echo @@pid1; cat /proc/1/comm 2>/dev/null
echo @@groups; id -nG {WORKER} 2>/dev/null
echo @@sudoers; grep -rlsE '(^|[^#[:alnum:]_]){WORKER}([^[:alnum:]_]|$)' /etc/sudoers /etc/sudoers.d 2>/dev/null
echo @@optdtx; find /opt/dtx ! -type l \\( ! -user root -o -perm -002 \\) -print 2>/dev/null | head -5
echo @@listeners; ss -Htlnp 2>/dev/null
echo @@sysctl; for k in {" ".join([*SYSCTL_REQUIRED, *SYSCTL_OPTIONAL])}; do f=/proc/sys/$(echo "$k" | tr . /); [ -e "$f" ] && echo "$k $(cat "$f")"; done
echo @@kernel; uname -r
echo @@end
"""


def _vt(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in v.split("."))


def _sections(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    cur = None
    for line in text.split("\n"):
        if line.startswith("@@"):
            cur = line[2:].strip()
            out[cur] = []
        elif cur:
            out[cur].append(line.rstrip())
    return out


def _ini(lines: list[str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    sec = ""
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
        elif "=" in line:
            k, v = line.split("=", 1)
            out.setdefault(sec, {})[k.strip().lower()] = v.strip().strip('"').lower()
    return out


def _off(conf: dict, sec: str) -> bool:
    return conf.get(sec, {}).get("enabled") == "false"


def judge(text: str) -> list[dict]:
    s = _sections(text)
    conf = _ini(s.get("wslconf", []))
    checks = []

    def add(cid, label, ok, detail, fix="", warn=False):
        checks.append({"id": cid, "label": label, "ok": ok, "detail": detail, "fix": "" if ok else fix,
                       **({"warn": True} if warn else {})})

    win = [ln.split()[1] for ln in s.get("mounts", []) if len(ln.split()) > 2 and ln.split()[2] in ("drvfs", "9p", "virtiofs")
           and not ln.split()[1].startswith("/usr/lib/wsl")]
    add("automount", "Windows drives not mounted", not win and _off(conf, "automount"),
        f"mounted: {', '.join(win)}" if win else ("none mounted" if _off(conf, "automount")
                                                   else "none mounted now, but /etc/wsl.conf does not disable automount"),
        "Add [automount] enabled = false to /etc/wsl.conf and restart the distro (wsl --terminate <name>).")

    live = [ln for ln in s.get("interop", []) if ln.strip() == "enabled"]
    if live and _off(conf, "interop"):
        # binfmt_misc is kernel-wide on WSL's 6.6 kernel: another distro (or WSL itself) registers WSLInterop for
        # the whole VM even though this distro disables it. A run still cannot use it: interop sockets hidden,
        # AF_VSOCK refused by seccomp (inherited by the /init handler), empty environment.
        add("interop", "Windows programs cannot be started", False,
            "this distro disables interop, but WSLInterop is registered for the whole WSL VM (another distro "
            "with interop, or WSL itself)",
            "Runs cannot use it (interop sockets hidden, Hyper-V sockets blocked, see 'Each run is isolated'). "
            "To clear it, close the other distros (wsl --shutdown) before analysing.", warn=True)
    else:
        add("interop", "Windows programs cannot be started", not live and _off(conf, "interop"),
            "WSLInterop is enabled" if live else ("disabled" if _off(conf, "interop")
                                                  else "disabled now, but /etc/wsl.conf does not disable interop"),
            "Add [interop] enabled = false (and appendWindowsPath = false) to /etc/wsl.conf and restart the distro.")

    default = [ln.split()[0] for ln in s.get("route", [])[1:] if len(ln.split()) > 2 and ln.split()[1] == "00000000"]
    up = [ln.split()[0] for ln in s.get("links", []) if len(ln.split()) == 2 and ln.split()[0] != "lo"
          and ln.split()[1] in ("up", "unknown")]
    add("network", "No network", not default and not up,
        "; ".join(x for x in (f"default route via {', '.join(default)}" if default else "",
                              f"interfaces up: {', '.join(up)}" if up else "") if x) or "only loopback",
        'Add [boot] command = "/bin/sh /opt/dtx/boot.sh" to /etc/wsl.conf (prepare_dtx.sh writes both) '
        "and restart the distro.")

    uid = next((ln.strip() for ln in s.get("worker", []) if ln.strip()), "")
    add("worker", f"Non-root user '{WORKER}' for the runs", uid.isdigit() and uid != "0",
        f"uid {uid}" if uid else "missing", f"useradd -m -s /usr/sbin/nologin {WORKER}")

    tools = dict(ln.split(None, 1) for ln in s.get("tools", []) if len(ln.split()) == 2)
    for pkg, (label, venv) in TOOLS.items():
        v = tools.get(pkg, "-")
        add(f"tool:{label.lower()}", f"{label} installed", v != "-", v if v != "-" else
            f"not found in {venv}: {'Windows programs and shellcode' if pkg == 'speakeasy-emulator' else 'Linux ELF'} "
            "cannot run", add_part("base") + " See 'To run it again later' in How to prepare a sandbox distro.",
            warn=True)
        if v != "-" and v != PINNED[pkg]:
            add(f"pin:{label.lower()}", f"{label} is the tested version", False, f"{v} installed, tested {PINNED[pkg]}",
                "Run prepare_dtx.sh again (it installs the tested version).", warn=True)
    xt = dict(ln.split(None, 1) for ln in s.get("xtools", []) if len(ln.split()) == 2)
    for key, (label, want) in XPINNED.items():
        v = xt.get(key, "-")
        add(f"tool:{label.lower()}", f"{label} installed", v != "-",
            (v[:12] if key == "box-ps" else v) if v != "-" else "not installed: those scripts cannot run (extended mode: "
            "JScript, PowerShell, Lua / Python with winmock)", add_part("scripts"), warn=True)
        if v != "-" and v != want:
            add(f"pin:{label.lower()}", f"{label} is the tested version", False, f"{v[:12]} installed, tested {want[:12]}",
                "Run prepare_dtx.sh again (it installs the tested version).", warn=True)
    mono = xt.get("mono", "-") if xt.get("cecil", "-") != "-" else "-"
    add("tool:mono", "Mono (.NET assemblies)", mono != "-", mono if mono != "-" else
        "not installed: .NET assemblies cannot run", add_part("dotnet"), warn=True)
    java = xt.get("java", "-") if xt.get("asm", "-") != "-" else "-"
    add("tool:java", "Java (.jar)", java != "-", java if java != "-" else "not installed: .jar files cannot run",
        add_part("java"), warn=True)
    if xt.get("pyver", "-") != "-":               # bytecode (.pyc, PyInstaller) of this version runs as it is
        add("tool:python", "Python of the scripts (winmock)", True, xt["pyver"], "")
    pys = sorted({v for v in xt.get("pythons", "-").split(",") if re.fullmatch(r"\d+\.\d+\.\d+", v)}, key=_vt)
    have = {".".join(v.split(".")[:2]): v for v in pys}
    add("tool:pythons", "Pythons for bytecode (2.7, 3.8–3.14)", bool(pys), ", ".join(pys) if pys else
        "not installed: Python bytecode (.pyc, PyInstaller, py2exe, cx_Freeze) only runs when it is the winmock "
        "Python's version", add_part("python"), warn=True)
    if pys:
        off = [f"{m} missing" if m not in have else f"{have[m]} (tested {v})" for m, v in PY_PINNED.items()
               if have.get(m) != v]
        if off:
            add("pin:pythons", "Pythons are the tested versions", False, "; ".join(off),
                "Run prepare_dtx.sh again (it installs the tested versions), then create a new image.", warn=True)
    runners = [c["label"].split()[0] for c in checks if c["id"].startswith("tool:") and c["ok"]
               and c["id"] not in ("tool:python", "tool:pythons", "tool:box-ps")]
    add("tools", "Something to run samples with (at least one part)", bool(runners),
        ", ".join(runners) if runners else "no emulator, interpreter or runtime installed",
        "Run prepare_dtx.sh (with no part named it installs every part), then run the checks again.")
    mpoints = [ln.split()[1] for ln in s.get("mounts", []) if len(ln.split()) > 2]
    gui = [m for m in mpoints if m == "/mnt/wslg" or m.startswith(("/mnt/wslg/", "/tmp/.X11-unix"))]
    add("wslg", "WSLg not mounted in the distro", not gui, f"mounted: {', '.join(gui[:4])}" if gui else "not mounted",
        "WSL mounts it after the boot command. Runs never see it (detached in their own mount namespace: "
        "see 'Each run is isolated'); to remove it everywhere set guiApplications=false in .wslconfig.", warn=True)
    shared = [m for m in mpoints if m == "/mnt/wsl" or m.startswith("/mnt/wsl/")]
    add("shared", "/mnt/wsl (shared by every distro) not mounted in the distro", not shared,
        "mounted" if shared else "not mounted",
        "WSL mounts it after the boot command. Runs never see it (detached in their own mount namespace).", warn=True)

    probe = [ln.split() for ln in s.get("probe", []) if ln.strip()]
    inet = next((p[1] for p in probe if p[0] == "internet"), "")
    ns_open = [p[1] for p in probe if p[0] == "nameserver" and p[-1] == "open"]
    dns = next((p[1] for p in probe if p[0] == "dns"), "fail")
    lo_tunnel = any(DNS_TUNNEL in ln for ln in s.get("lo", []))
    really = inet == "fail" and not ns_open and dns != "ok" and not lo_tunnel
    bits = [f"internet {inet or 'not tried'}"] + [f"nameserver {n} reachable" for n in ns_open]
    bits += ["DNS lookup works" if dns == "ok" else "DNS fails"] + ([f"DNS tunnelling address {DNS_TUNNEL} on lo"] if lo_tunnel else [])
    add("offline", "Really offline (connection and DNS attempts fail)", really, "; ".join(bits),
        "prepare_dtx.sh: [network] generateResolvConf = false, no nameserver, and boot.sh removes the DNS "
        "tunnelling address; also dnsTunneling=false in .wslconfig.")

    listening = sorted({int(c[1].split(":")[1], 16) for c in (ln.split() for ln in s.get("tcp", []))
                        if len(c) > 3 and c[3] == "0A" and ":" in c[1]})
    owners = []
    for ln in s.get("listeners", []):
        parts = ln.split()
        m = re.search(r'users:\(\("([^"]+)"', ln)
        if len(parts) >= 4:
            # WSL's DNS relay lives outside the distro's PID namespace, so ss cannot name its owner: it is
            # recognised by its fixed address.
            who = m.group(1) if m else ("WSL DNS relay" if parts[3] == f"{DNS_TUNNEL}:53" else "?")
            owners.append(f"{parts[3]} ({who})")
    wsl_own = bool(owners) and all(o.endswith(("(init)", "(WSL DNS relay)")) or "(init(" in o for o in owners)
    add("listening", "Nothing listening in the distro", not listening,
        (", ".join(owners) if owners else f"TCP ports {', '.join(map(str, listening))}") if listening else "no listening socket",
        ("WSL's own init listens (DNS relay): unreachable from a run, which has its own empty network namespace; "
         "dnsTunneling=false in .wslconfig removes it." if wsl_own else
         "Stop whatever listens (ssh, …); prepare_dtx.sh turns systemd off. Runs cannot reach it (own network "
         "namespace), but it should not be there."), warn=wsl_own)
    pid1 = next((ln.strip() for ln in s.get("pid1", []) if ln.strip()), "")
    sysd = pid1 == "systemd" or conf.get("boot", {}).get("systemd") == "true"
    add("systemd", "No systemd (no services started)", not sysd, f"PID 1 is {pid1 or '?'}",
        "[boot] systemd = false in /etc/wsl.conf (prepare_dtx.sh writes it) and restart the distro.")
    groups = set(" ".join(s.get("groups", [])).split())
    bad = sorted(groups & PRIVILEGED)
    sudo = [ln.strip() for ln in s.get("sudoers", []) if ln.strip()]
    add("privileges", f"'{WORKER}' has no privileges (groups, sudo)", not bad and not sudo,
        "; ".join(x for x in (f"groups: {', '.join(bad)}" if bad else "", f"in {', '.join(sudo)}" if sudo else "") if x)
        or f"groups: {', '.join(sorted(groups)) or '-'}",
        f"gpasswd -d {WORKER} <group>, and remove {WORKER} from sudoers (prepare_dtx.sh does both).")
    loose = [ln.strip() for ln in s.get("optdtx", []) if ln.strip()]
    add("tools_owner", "Tools cannot be modified by the sample", not loose,
        f"not root-owned or world-writable: {', '.join(loose)}" if loose else "/opt/dtx owned by root, not world-writable",
        "chown -R root:root /opt/dtx && chmod -R go-w /opt/dtx")
    have = dict(ln.split(None, 1) for ln in s.get("sysctl", []) if len(ln.split()) == 2)
    weak = []
    for k, want in {**SYSCTL_REQUIRED, **SYSCTL_OPTIONAL}.items():
        v = have.get(k)
        if v is None:
            if k in SYSCTL_REQUIRED:
                weak.append(f"{k} missing")
            continue
        try:
            n = int(v.split()[0])
        except ValueError:
            weak.append(f"{k}={v}")
            continue
        if (n > want) if k in SYSCTL_MAX else (n < want):
            weak.append(f"{k}={n} (want {'≤' if k in SYSCTL_MAX else '≥'}{want})")
    kern = next((ln.strip() for ln in s.get("kernel", []) if ln.strip()), "?")
    add("kernel", "Kernel hardened against privilege escalation", not weak,
        f"kernel {kern}; " + ("; ".join(weak) if weak else f"{len(have)} settings applied"),
        "prepare_dtx.sh sets them at every boot (/opt/dtx/boot.sh); restart the distro.")
    if "end" not in s:
        checks.append({"id": "script", "label": "Checks completed", "ok": False,
                       "detail": "the check script did not finish", "fix": ""})
    return checks


def judge_sandbox(text: str) -> dict:
    """What a run sees, from inside the real launch chain (namespaces, read-only root, dtx, no capabilities)."""
    s = _sections(text)
    one = {k: next((ln.strip() for ln in v if ln.strip()), "") for k, v in s.items()}
    st = dict(ln.split(":", 1) for ln in s.get("status", []) if ":" in ln)
    st = {k.strip(): v.strip() for k, v in st.items()}
    mounts = [ln.strip() for ln in s.get("mounts", []) if ln.strip()]
    nets = [ln.strip() for ln in s.get("net", []) if ln.strip()]
    bad = []
    if not one.get("uid", "").isdigit() or one.get("uid") == "0":
        bad.append(f"uid {one.get('uid') or '?'}")
    if one.get("rw") != "read-only":
        bad.append("filesystem writable")
    if one.get("tmp") != "writable":
        bad.append("no private /tmp")
    if mounts:
        bad.append("still mounted: " + ", ".join(mounts[:4]))
    if nets != ["lo"]:
        bad.append("interfaces: " + (", ".join(nets) or "?"))
    if one.get("listen") not in ("0", ""):
        bad.append(f"{one.get('listen')} listening sockets reachable")
    if st.get("NoNewPrivs") != "1" or st.get("CapEff", "1").strip("0") or st.get("CapBnd", "1").strip("0"):
        bad.append("privileges left (NoNewPrivs / capabilities)")
    inter = [ln.strip() for ln in s.get("interop", []) if ln.strip()]
    if inter[:1] != ["0"]:
        bad.append("WSL interop sockets visible")
    if inter[1:2] != ["0"]:
        bad.append("WSL environment variables present")
    if not one.get("pids", "").isdigit() or int(one["pids"]) > 10:
        bad.append(f"sees {one.get('pids') or '?'} processes")
    if "end" not in s:
        bad.append("the probe did not finish (unshare / setpriv / prlimit missing?)")
    detail = "; ".join(bad) if bad else (f"uid {one['uid']}, read-only filesystem, private /tmp, only lo, no Windows "
                                         f"or shared mounts, no interop sockets, no capabilities, no_new_privs, {one['pids']} processes visible")
    return {"id": "run_sandbox", "label": "Each run is isolated (checked from inside a run)", "ok": not bad,
            "detail": detail, "fix": "" if not bad else "Make sure util-linux (unshare, setpriv, prlimit) is installed "
            "and the other checks pass; run prepare_dtx.sh again."}


def wslconfig_path() -> Path | None:
    """%USERPROFILE%\\.wslconfig on Windows (global WSL 2 settings); None elsewhere."""
    if os.name != "nt":
        return None
    return Path(os.environ.get("USERPROFILE") or Path.home()) / ".wslconfig"


def host_checks(path: Path | None) -> list[dict]:
    """Windows-side settings that apply to every WSL 2 distro. Warnings: they do not block, because each run
    also gets an empty network namespace and boot.sh unmounts WSLg, but they are the outer layer."""
    if path is None:
        return []
    cfg = configparser.ConfigParser(strict=False)
    try:
        cfg.read_string(path.read_text(encoding="utf-8-sig", errors="replace") if path.is_file() else "")
    except (configparser.Error, OSError):
        pass
    w = {k.lower(): v.strip().lower() for k, v in (cfg["wsl2"].items() if cfg.has_section("wsl2") else [])}
    out = []

    def warn(cid, label, ok, detail, fix):
        out.append({"id": cid, "label": label, "ok": ok, "warn": True, "detail": detail, "fix": "" if ok else fix})
    mode = w.get("networkingmode", "nat")
    warn("host:networking", "WSL networking is not mirrored", mode != "mirrored", f"networkingMode = {mode}",
         f"In {path}: [wsl2] networkingMode=nat (mirrored shares Windows' interfaces and localhost), then wsl --shutdown.")
    warn("host:gui", "WSLg off", w.get("guiapplications") == "false", f"guiApplications = {w.get('guiapplications', 'true (default)')}",
         f"In {path}: [wsl2] guiApplications=false (affects every distro), then wsl --shutdown Or run wslconfig_dtx.ps1 (setup steps).")
    warn("host:dns", "DNS tunnelling off", w.get("dnstunneling") == "false", f"dnsTunneling = {w.get('dnstunneling', 'true (default)')}",
         f"In {path}: [wsl2] dnsTunneling=false (affects every distro), then wsl --shutdown Or run wslconfig_dtx.ps1 (setup steps).")
    warn("host:memory", "Memory of the WSL VM capped", "memory" in w, f"memory = {w.get('memory', 'not set (half of the RAM)')}",
         f"In {path}: [wsl2] memory=4GB (or what you can spare), then wsl --shutdown Or run wslconfig_dtx.ps1 (setup steps).")
    return out


MIN_WSL = (2, 0, 0)


def wsl_version(run: wsl.Runner, exe: str) -> dict:
    """WSL from the Microsoft Store (2.x) gets security updates; the in-box 1.x / Windows component does not
    and has no ``--version``. A warning: it does not block."""
    try:
        _code, raw = run([exe, "--version"])
        text = wsl.decode(raw)
    except Exception:  # noqa: BLE001
        text = ""
    vers = re.findall(r"\b(\d+)\.(\d+)\.(\d+)(?:\.\d+)?\b", text)
    v = tuple(int(x) for x in vers[0]) if vers else None
    ok = v is not None and v >= MIN_WSL
    return {"id": "host:wsl_version", "label": "WSL up to date (Store version)", "ok": ok, "warn": True,
            "detail": f"WSL {'.'.join(map(str, v))}" + (f", kernel {'.'.join(vers[1])}" if len(vers) > 1 else "")
            if v else "wsl --version did not answer (old in-box WSL)",
            "fix": "" if ok else "wsl --update (and keep it updated: WSL and its kernel get security fixes)"}


BOOT_CHECKS = {"network", "offline"}      # what boot.sh does at every start: WSL can answer before it has finished


def blocking(checks: list[dict]) -> list[dict]:
    """The checks that stop a run (the warnings do not)."""
    return [c for c in checks if not c["ok"] and not c.get("warn")]


def failure(checks: list[dict]) -> str:
    """What stops the run, with what was seen (the warnings are not the reason, so they are not in it)."""
    return "; ".join(f"{c['label']} ({c['detail']})" if c.get("detail") else c["label"] for c in blocking(checks))


def check(name: str, run: wsl.Runner | None = None, exe: str | None = None, wslconfig: Path | None = None) -> dict:
    """{distro, ready, checks, error}. ``ready`` only when every check passes."""
    if not NAME_RE.match(name or ""):
        return {"distro": name, "ready": False, "checks": [], "error": "Invalid distro name."}
    exe = exe or wsl.executable()
    if not exe:
        return {"distro": name, "ready": False, "checks": [], "error": "WSL is not installed on this machine."}
    listed = {d["name"]: d for d in wsl.distros(run, exe)["distros"]}
    if name not in listed:
        return {"distro": name, "ready": False, "checks": [], "error": f"No WSL distro called {name}."}
    if not listed[name]["selectable"]:
        return {"distro": name, "ready": False, "checks": [], "error": listed[name]["reason"]}
    try:
        _code, raw = (run or wsl._run)([exe, "-d", name, "-u", "root", "--exec", "sh", "-c", SCRIPT])
    except Exception as e:  # noqa: BLE001
        return {"distro": name, "ready": False, "checks": [], "error": f"wsl.exe did not answer: {e}"}
    checks = judge(wsl.decode(raw))
    try:
        _c, praw = (run or wsl._run)(sandbox.chain(exe, name, ["sh", "-c", sandbox.PROBE]))
        checks.append(judge_sandbox(wsl.decode(praw)))
    except Exception as e:  # noqa: BLE001
        checks.append(judge_sandbox(f"@@error\n{e}"))
    checks += host_checks(wslconfig if wslconfig is not None else wslconfig_path())
    checks.append(wsl_version(run or wsl._run, exe))
    return {"distro": name, "ready": all(c["ok"] for c in checks if not c.get("warn")), "checks": checks, "error": ""}
