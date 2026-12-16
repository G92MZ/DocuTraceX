"""How a command is launched inside the sandbox distro: the isolation every run gets, also used by the
hardening checks to verify that isolation from the inside (the same chain, with a probe instead of the runner)."""

from __future__ import annotations

LIMITS = ["--nproc=512", "--nofile=4096", "--fsize=4294967296", "--core=0"]
WORKER = "dtx"

# Inside the new namespaces, before dropping to dtx: every Windows-side or shared mount is detached (WSLg,
# /mnt/wsl, drvfs / 9p / virtiofs — WSL mounts some of them after the boot command, so the distro itself may
# still show them), WSL's interop sockets (/run/WSL) hidden, a private /tmp and /dev/shm in memory, and the
# whole filesystem read-only. The environment is emptied (no WSL_INTEROP / WSL_DISTRO_NAME…). The new network
# namespace has only ``lo``, and down: it is brought up (127.0.0.1 only, nothing leaves the namespace) because
# runners talk to themselves over it (box-js's synchronous downloads start a helper on 127.0.0.1).
SETUP = ("set -e; mount --make-rprivate /; ip link set lo up 2>/dev/null || true; "
         "awk '$2 ~ \"^(/mnt/wslg|/tmp/.X11-unix|/mnt/wsl)(/|$)\" || $3 ~ \"^(drvfs|9p|virtiofs)$\" {print $2}' /proc/mounts "
         "| sort -r | while read -r m; do umount -l \"$m\" 2>/dev/null || true; done; "
         "if [ -d /run/WSL ]; then mount -t tmpfs -o size=1m,mode=755 dtx-nowsl /run/WSL; fi; "
         "mount -t tmpfs -o size=2g,nosuid,nodev,mode=1777 dtx-tmp /tmp; "
         "mount -t tmpfs -o size=256m,nosuid,nodev,noexec,mode=1777 dtx-shm /dev/shm; "
         "mount -o remount,bind,ro /; "
         "if mountpoint -q /sys; then mount -o remount,bind,ro /sys 2>/dev/null || true; fi; "
         "cd /tmp; exec \"$@\"")


def chain(exe: str, distro: str, argv: list[str]) -> list[str]:
    return [exe, "-d", distro, "-u", "root", "--cd", "/tmp", "--exec",
            "unshare", "--net", "--mount", "--pid", "--ipc", "--uts", "--fork", "--mount-proc", "--",
            "sh", "-c", SETUP, "dtx-sandbox",
            "prlimit", *LIMITS, "--",
            "setpriv", f"--reuid={WORKER}", f"--regid={WORKER}", "--init-groups", "--no-new-privs",
            "--inh-caps=-all", "--bounding-set=-all", "--",
            "env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8", *argv]


# What a run sees, printed from inside the chain (as dtx, after SETUP).
PROBE = ("echo @@uid; id -u; "
         "echo @@rw; touch /etc/.dtx-probe 2>/dev/null && echo writable || echo read-only; "
         "echo @@tmp; touch /tmp/.dtx-probe 2>/dev/null && echo writable || echo read-only; "
         "echo @@mounts; awk '$2 ~ \"^(/mnt/wslg|/tmp/.X11-unix|/mnt/wsl|/mnt/[a-z])(/|$)\" || $3 ~ \"^(drvfs|9p|virtiofs)$\" "
         "{print $2, $3}' /proc/mounts; "
         "echo @@net; tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '; "
         "echo @@listen; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$4 == \"0A\"' | wc -l; "
         "echo @@status; grep -E '^(NoNewPrivs|CapEff|CapBnd):' /proc/self/status; "
         "echo @@pids; ls /proc | grep -c '^[0-9]'; "
         "echo @@interop; ls -A /run/WSL 2>/dev/null | wc -l; env | grep -c '^WSL' ; "
         "echo @@end")
