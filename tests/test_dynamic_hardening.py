"""Hardening checks of a WSL distro, with wsl.exe and the distro's answers simulated."""

from __future__ import annotations

from pathlib import Path

import pytest

from docutracex.dynamic import hardening

LIST = "  NAME          STATE      VERSION\n* dtx-sandbox   Stopped    2\n  legacy-box    Stopped    1\n"

HARDENED = """@@wslconf
[automount]
enabled = false
[interop]
enabled=false
appendWindowsPath = false
[boot]
command = "ip link set eth0 down"
@@mounts
none /usr/lib/wsl/drivers 9p ro 0 0
/dev/sdc / ext4 rw 0 0
none /mnt/wslx tmpfs rw 0 0
@@interop
@@route
Iface\tDestination\tGateway\tFlags
@@links
eth0 down
lo unknown
@@worker
1000
@@tools
speakeasy-emulator 2.1.0
qiling 1.4.6
@@probe
internet fail
dns fail
@@lo
1: lo    inet 127.0.0.1/8 scope host lo
@@tcp
  sl  local_address rem_address   st
@@pid1
init
@@groups
dtx
@@sudoers
@@optdtx
@@sysctl
user.max_user_namespaces 0
kernel.unprivileged_bpf_disabled 1
kernel.kptr_restrict 2
kernel.dmesg_restrict 1
kernel.perf_event_paranoid 3
fs.suid_dumpable 0
fs.protected_symlinks 1
fs.protected_hardlinks 1
kernel.io_uring_disabled 2
@@kernel
6.6.87.2-microsoft-standard-WSL2
@@end
"""

SANDBOX_OK = """@@uid
1001
@@rw
read-only
@@tmp
writable
@@mounts
@@net
lo
@@listen
0
@@status
NoNewPrivs:	1
CapEff:	0000000000000000
CapBnd:	0000000000000000
@@pids
3
@@interop
0
0
@@end
"""

OPEN = """@@wslconf
@@mounts
C:\\134 /mnt/c 9p rw 0 0
none /mnt/wslg tmpfs rw 0 0
none /tmp/.X11-unix tmpfs rw 0 0
none /mnt/wsl tmpfs rw 0 0
@@interop
enabled
@@route
Iface\tDestination\tGateway\tFlags
eth0\t00000000\t0100C633\t0003
@@links
eth0 up
lo unknown
@@worker
@@tools
speakeasy-emulator -
qiling -
@@probe
internet open
nameserver 10.255.255.254 open
dns ok
@@lo
1: lo    inet 127.0.0.1/8 scope host lo
1: lo    inet 10.255.255.254/32 brd 10.255.255.254 scope global lo
@@tcp
  sl  local_address rem_address   st
   0: 0100007F:0016 00000000:0000 0A
@@pid1
systemd
@@groups
dtx sudo docker
@@sudoers
/etc/sudoers.d/dtx
@@optdtx
/opt/dtx/qiling
@@sysctl
user.max_user_namespaces 15000
kernel.unprivileged_bpf_disabled 0
kernel.kptr_restrict 0
@@kernel
6.6.87.2-microsoft-standard-WSL2
@@end
"""


def _run(answer: str):
    calls = []

    def run(args):
        calls.append(args)
        if "unshare" in args:
            return 0, SANDBOX_OK.encode()
        if "--version" in args:
            return 0, "WSL version: 2.6.1.0\nKernel version: 6.6.87.2-1\n".encode("utf-16-le")
        return 0, (LIST if "--list" in args else answer).encode()
    return run, calls


def test_hardened_distro_is_ready() -> None:
    run, calls = _run(HARDENED)
    r = hardening.check("dtx-sandbox", run, exe="wsl.exe")
    assert r["ready"] and not r["error"], r
    assert calls[-3][:6] == ["wsl.exe", "-d", "dtx-sandbox", "-u", "root", "--exec"] and calls[-1] == ["wsl.exe", "--version"]
    assert "unshare" in calls[-2] and "setpriv" in calls[-2]
    d = {c["id"]: c["detail"] for c in r["checks"]}
    assert d["tool:speakeasy"] == "2.1.0" and "pin:speakeasy" not in d
    assert d["run_sandbox"].startswith("uid 1001, read-only filesystem")


def test_open_distro_lists_every_fix() -> None:
    r = hardening.check("dtx-sandbox", _run(OPEN)[0], exe="wsl.exe")
    bad = {c["id"]: c for c in r["checks"] if not c["ok"] and not c.get("warn")}
    warned = {c["id"] for c in r["checks"] if not c["ok"] and c.get("warn")}
    assert not r["ready"] and set(bad) == {"automount", "interop", "network", "worker", "tools",
                                           "offline", "listening", "systemd", "privileges", "tools_owner", "kernel"}
    assert {"wslg", "shared", "tool:speakeasy", "tool:qiling"} <= warned           # parts: base may be left out
    assert "user.max_user_namespaces=15000 (want ≤0)" in bad["kernel"]["detail"] and "fs.suid_dumpable missing" in bad["kernel"]["detail"]
    assert "/mnt/c" in bad["automount"]["detail"] and "default route" in bad["network"]["detail"]
    assert "DNS lookup works" in bad["offline"]["detail"] and "10.255.255.254 on lo" in bad["offline"]["detail"]
    assert bad["listening"]["detail"] == "TCP ports 22" and "docker, sudo" in bad["privileges"]["detail"]
    assert all(c["fix"] for c in bad.values())


def test_config_without_wsl_conf_is_not_enough() -> None:
    text = HARDENED.replace("[automount]\nenabled = false\n", "")
    (a,) = [c for c in hardening.judge(text) if c["id"] == "automount"]
    assert not a["ok"] and "does not disable automount" in a["detail"]


def test_refuses_bad_names_wsl1_and_unknown() -> None:
    run, calls = _run(HARDENED)
    assert "Invalid" in hardening.check("x; rm -rf /", run, exe="wsl.exe")["error"] and not calls
    assert "set-version" in hardening.check("legacy-box", run, exe="wsl.exe")["error"]
    assert "No WSL distro" in hardening.check("other", run, exe="wsl.exe")["error"]
    assert all("-d" not in c for c in calls)


def test_truncated_output_is_not_ready() -> None:
    r = hardening.check("dtx-sandbox", _run(HARDENED.replace("@@end\n", ""))[0], exe="wsl.exe")
    assert not r["ready"] and any(c["id"] == "script" for c in r["checks"])


def test_setup_steps_and_script() -> None:
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    c = TestClient(create_app())
    steps = c.get("/api/dynamic/setup").json()["steps"]
    assert any(s.get("download") == "/api/dynamic/setup/script" for s in steps)
    r = c.get("/api/dynamic/setup/script")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and "\r\n" not in r.text
    for need in ("[automount]\nenabled = false", "[interop]\nenabled = false", "/opt/dtx/boot.sh",
                 "generateResolvConf = false", "systemd = false", "ip addr del 10.255.255.254/32 dev lo",
                 "gpasswd -d dtx", "umount -l", "user.max_user_namespaces=0", "kernel.unprivileged_bpf_disabled=1",
                 "useradd -m -s /usr/sbin/nologin dtx", "/opt/dtx/speakeasy", "/opt/dtx/qiling"):
        assert need in r.text
    # what the script sets up is exactly what the checks look for
    assert all(d in r.text for _l, d in hardening.TOOLS.values())


def test_windows_side_settings_warn_without_blocking(tmp_path) -> None:
    cfg = tmp_path / ".wslconfig"
    cfg.write_text("[wsl2]\nnetworkingMode=mirrored\n")
    r = hardening.check("dtx-sandbox", _run(HARDENED)[0], exe="wsl.exe", wslconfig=cfg)
    host = {c["id"]: c for c in r["checks"] if c["id"].startswith("host:")}
    assert r["ready"] and all(c["warn"] for c in host.values())
    assert host["host:wsl_version"]["ok"] and host["host:wsl_version"]["detail"] == "WSL 2.6.1, kernel 6.6.87"
    assert not host["host:networking"]["ok"] and not host["host:gui"]["ok"] and not host["host:memory"]["ok"]
    cfg.write_text("[wsl2]\nguiApplications=false\ndnsTunneling=false\nmemory=4GB\n")
    assert all(c["ok"] for c in hardening.host_checks(cfg))


def test_setup_command_survives_powershell_crlf() -> None:
    """PowerShell's `type … |` re-emits lines with CRLF; the documented command strips them before sh."""
    import subprocess
    from docutracex.dynamic import setup
    src = setup.script()
    assert src.isascii() and "\r" not in src
    assert all("tr -d '\\r' | sh" in s["command"] for s in setup.STEPS if "prepare_dtx.sh |" in s.get("command", ""))
    crlf = src.replace("\n", "\r\n").encode()
    assert subprocess.run(["sh", "-n"], input=crlf, capture_output=True, check=False).returncode != 0
    assert subprocess.run(["sh", "-c", "tr -d '\\r' | sh -n"], input=crlf, capture_output=True, check=False).returncode == 0


def test_run_sandbox_probe_and_wsl_listener() -> None:
    bad = hardening.judge_sandbox(SANDBOX_OK.replace("read-only\n@@tmp", "writable\n@@tmp")
                                  .replace("@@mounts\n", "@@mounts\n/mnt/wsl tmpfs\n").replace("@@net\nlo", "@@net\nlo\neth0"))
    assert not bad["ok"] and "filesystem writable" in bad["detail"] and "/mnt/wsl" in bad["detail"] and "eth0" in bad["detail"]
    assert not hardening.judge_sandbox("@@uid\n1001\n")["ok"]                     # unfinished probe
    text = HARDENED.replace("@@tcp\n  sl  local_address rem_address   st\n",
                            "@@tcp\n  sl  local_address rem_address   st\n   0: FEFFFF0A:0035 00000000:0000 0A\n") \
                   .replace("@@end", '@@listeners\nLISTEN 0 4096 10.255.255.254:53 0.0.0.0:* users:(("init",pid=9,fd=7))\n@@end')
    (ls,) = [c for c in hardening.judge(text) if c["id"] == "listening"]
    assert ls.get("warn") and not ls["ok"] and "10.255.255.254:53 (init)" in ls["detail"] and "DNS relay" in ls["fix"]


def test_pinned_versions_match_the_script() -> None:
    from docutracex.dynamic import setup
    src = setup.script()
    assert f"SPEAKEASY={hardening.PINNED['speakeasy-emulator']}" in src and f"QILING={hardening.PINNED['qiling']}" in src
    assert "ROOTFS_COMMIT=" in src and "--upgrade pip speakeasy" not in src


def test_wsl_dns_relay_without_owner_is_a_warning() -> None:
    text = HARDENED.replace("@@tcp\n  sl  local_address rem_address   st\n",
                            "@@tcp\n  sl  local_address rem_address   st\n   0: FEFFFF0A:0035 00000000:0000 0A\n") \
                   .replace("@@end", "@@listeners\nLISTEN 0 4096 10.255.255.254:53 0.0.0.0:*\n@@end")
    (ls,) = [c for c in hardening.judge(text) if c["id"] == "listening"]
    assert ls.get("warn") and ls["detail"] == "10.255.255.254:53 (WSL DNS relay)"
    other = text.replace("10.255.255.254:53 0.0.0.0", "0.0.0.0:22 0.0.0.0")
    (ls,) = [c for c in hardening.judge(other) if c["id"] == "listening"]
    assert not ls.get("warn") and ls["detail"] == "0.0.0.0:22 (?)"


def test_wslconfig_script(tmp_path) -> None:
    """wslconfig_dtx.ps1 merges the three settings into [wsl2], keeps the rest and a user's memory cap."""
    import shutil
    import subprocess
    from fastapi.testclient import TestClient
    from docutracex.app import create_app
    r = TestClient(create_app()).get("/api/dynamic/setup/wslconfig")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and r.text.isascii()
    assert "\r\n" in r.text and "guiApplications" in r.text
    pwsh = shutil.which("pwsh")
    if not pwsh:
        return
    ps1 = tmp_path / "w.ps1"
    ps1.write_text(r.text)
    (tmp_path / ".wslconfig").write_text("[wsl2]\nmemory=8GB\nGUIApplications = true\n[experimental]\nsparseVhd=true\n")
    subprocess.run([pwsh, "-NoProfile", "-File", str(ps1)], env={**__import__("os").environ, "USERPROFILE": str(tmp_path)},
                   capture_output=True, check=True)
    out = (tmp_path / ".wslconfig").read_text().splitlines()
    assert out == ["[wsl2]", "memory=8GB", "guiApplications=false", "dnsTunneling=false", "[experimental]", "sparseVhd=true"]
    cfg = tmp_path / ".wslconfig"
    assert all(c["ok"] for c in hardening.host_checks(cfg))


def test_interop_registered_by_the_vm_is_a_warning() -> None:
    text = HARDENED.replace("@@interop\n@@route", "@@interop\nenabled\n@@route")
    (c,) = [c for c in hardening.judge(text) if c["id"] == "interop"]
    assert c.get("warn") and "whole WSL VM" in c["detail"]
    no_conf = text.replace("[interop]\nenabled=false\n", "")
    (c,) = [c for c in hardening.judge(no_conf) if c["id"] == "interop"]
    assert not c["ok"] and not c.get("warn")
    leaky = hardening.judge_sandbox(SANDBOX_OK.replace("@@interop\n0\n0", "@@interop\n2\n1"))
    assert not leaky["ok"] and "interop sockets visible" in leaky["detail"] and "environment" in leaky["detail"]


def test_setup_says_how_to_remove_the_distro() -> None:
    from docutracex.dynamic import setup
    last = setup.STEPS[-1]
    assert "from scratch" in last["title"] and f"wsl --unregister {setup.DISTRO}" in last["command"]
    assert "wsl --shutdown" in last["command"] and "every WSL distro" in last["text"]


def _parts(*args: str, env: dict | None = None) -> tuple[int, str]:
    """prepare_dtx.sh's choice of parts (its head, up to the "Parts:" line), run with sh."""
    import subprocess
    src = (Path(__file__).resolve().parent.parent / "docutracex" / "dynamic" / "prepare_dtx.sh").read_text()
    head = src[src.index("ALL_PARTS="):src.index('echo "Parts:')] + 'echo "Parts: $(echo $PARTS)"\n' \
        + 'for p in $ALL_PARTS; do want $p && echo "want $p"; done; exit 0\n'
    r = subprocess.run(["sh", "-c", "set -eu\n" + head, "sh", *args], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin", **(env or {})})
    return r.returncode, r.stdout


@pytest.mark.skipif(not Path("/bin/sh").exists(), reason="needs a POSIX sh")
def test_prepare_script_parts() -> None:
    code, out = _parts()
    assert code == 0 and "Parts: base scripts dotnet java python" in out
    code, out = _parts("base", "dotnet")
    assert code == 0 and "want base" in out and "want dotnet" in out and "want java" not in out
    code, out = _parts(env={"DTX_PARTS": "Java,python"})
    assert code == 0 and out.count("want ") == 2 and "want java" in out and "want python" in out
    code, out = _parts("mono")
    assert code == 1 and "Unknown part 'mono'" in out
    src = (Path(__file__).resolve().parent.parent / "docutracex" / "dynamic" / "prepare_dtx.sh").read_text()
    for part in hardening.PARTS:
        assert f"if want {part}; then" in src
    assert "else skip base; fi" in src


def test_missing_parts_say_how_to_add_them() -> None:
    c = {x["id"]: x for x in hardening.judge(HARDENED.replace("speakeasy-emulator 2.1.0", "speakeasy-emulator -")
                                             + "\n@@xtools\nmono 6.12\ncecil yes\njava -\n")}
    assert c["tool:speakeasy"]["warn"] and "'base' part" in c["tool:speakeasy"]["fix"]
    assert c["tool:java"]["warn"] and "sh -s -- java" in c["tool:java"]["fix"] and c["tools"]["ok"]
    assert "Mono" in c["tools"]["detail"]


def test_a_run_says_which_part_is_missing() -> None:
    from docutracex.dynamic import runs
    no_wsl = {"exe": "wsl.exe", "run": lambda a: (_ for _ in ()).throw(AssertionError("no WSL")),
              "long_run": lambda a: (_ for _ in ()).throw(AssertionError("no WSL"))}
    img = {"path": "/nonexistent.tar", "tools": {"Mono": "6.12", "Java": "21"}}
    out = runs._execute(b"MZ\x90\x00inert factura 2026-0187", "factura.exe", image=img, **no_wsl)
    assert out["state"] == "not_supported" and "'base' part" in out["error"] and "speakeasy" in out["error"]
    out = runs._execute(b"\x7fELF\x02\x01\x01" + b"\0" * 64, "factura", image=img, **no_wsl)
    assert out["state"] == "not_supported" and "Qiling" in out["error"]
    out = runs._execute(b"iex 1", "factura.ps1", image=img, **no_wsl)
    assert "'scripts' part" in out["error"]
