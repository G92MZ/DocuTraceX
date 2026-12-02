"""Hardening checks of a WSL distro, with wsl.exe and the distro's answers simulated."""

from __future__ import annotations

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
speakeasy-emulator 1.5.11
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
        if "--version" in args:
            return 0, "WSL version: 2.6.1.0\nKernel version: 6.6.87.2-1\n".encode("utf-16-le")
        return 0, (LIST if "--list" in args else answer).encode()
    return run, calls


def test_hardened_distro_is_ready() -> None:
    run, calls = _run(HARDENED)
    r = hardening.check("dtx-sandbox", run, exe="wsl.exe")
    assert r["ready"] and not r["error"], r
    assert calls[-2][:6] == ["wsl.exe", "-d", "dtx-sandbox", "-u", "root", "--exec"] and calls[-1] == ["wsl.exe", "--version"]
    assert {c["id"]: c["detail"] for c in r["checks"]}["tool:speakeasy"] == "1.5.11"


def test_open_distro_lists_every_fix() -> None:
    r = hardening.check("dtx-sandbox", _run(OPEN)[0], exe="wsl.exe")
    bad = {c["id"]: c for c in r["checks"] if not c["ok"]}
    assert not r["ready"] and set(bad) == {"automount", "interop", "network", "worker", "tool:speakeasy", "tool:qiling",
                                           "wslg", "shared", "offline", "listening", "systemd", "privileges", "tools_owner",
                                           "kernel"}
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
