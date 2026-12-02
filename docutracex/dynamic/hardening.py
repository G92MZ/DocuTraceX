"""Hardening checks of a WSL distro before a sample may run in it. Read-only: the app never fixes anything.

One shell script runs inside the distro (``wsl.exe -d <name> -u root -- sh -c ...``) and prints raw facts
between ``@@`` markers; they are judged here so the rules are testable without WSL:

- **automount**: no Windows drive mounted (``drvfs`` / ``9p`` / ``virtiofs`` in ``/proc/mounts``) and
  ``[automount] enabled = false`` in ``/etc/wsl.conf`` so it stays that way after a restart.
- **interop**: Windows programs cannot be started (``WSLInterop`` binfmt absent or disabled) and
  ``[interop] enabled = false``.
- **network**: no default route and no interface up apart from ``lo``.
- **worker**: the non-root user ``dtx`` that runs the samples exists.
- **tools**: speakeasy and Qiling installed in ``/opt/dtx/venv`` (versions reported).
"""

from __future__ import annotations

import re

from . import wsl

WORKER = "dtx"
VENV = "/opt/dtx/venv"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

SCRIPT = f"""
echo @@wslconf; cat /etc/wsl.conf 2>/dev/null
echo @@mounts; cat /proc/mounts 2>/dev/null
echo @@interop; for f in /proc/sys/fs/binfmt_misc/WSLInterop*; do [ -e "$f" ] && head -1 "$f"; done
echo @@route; cat /proc/net/route 2>/dev/null
echo @@links; for i in /sys/class/net/*; do echo "${{i##*/}} $(cat $i/operstate 2>/dev/null)"; done
echo @@worker; id -u {WORKER} 2>/dev/null
echo @@tools; {VENV}/bin/python -c "
import importlib.metadata as m
for p in ('speakeasy-emulator', 'qiling'):
    try: print(p, m.version(p))
    except Exception: print(p, '-')" 2>/dev/null
echo @@end
"""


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

    def add(cid, label, ok, detail, fix=""):
        checks.append({"id": cid, "label": label, "ok": ok, "detail": detail, "fix": "" if ok else fix})

    win = [ln.split()[1] for ln in s.get("mounts", []) if len(ln.split()) > 2 and ln.split()[2] in ("drvfs", "9p", "virtiofs")
           and not ln.split()[1].startswith("/usr/lib/wsl")]
    add("automount", "Windows drives not mounted", not win and _off(conf, "automount"),
        f"mounted: {', '.join(win)}" if win else ("none mounted" if _off(conf, "automount")
                                                   else "none mounted now, but /etc/wsl.conf does not disable automount"),
        "Add [automount] enabled = false to /etc/wsl.conf and restart the distro (wsl --terminate <name>).")

    live = [ln for ln in s.get("interop", []) if ln.strip() == "enabled"]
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
        'Add [boot] command = "ip link set eth0 down" to /etc/wsl.conf and restart the distro.')

    uid = next((ln.strip() for ln in s.get("worker", []) if ln.strip()), "")
    add("worker", f"Non-root user '{WORKER}' for the runs", uid.isdigit() and uid != "0",
        f"uid {uid}" if uid else "missing", f"useradd -m -s /usr/sbin/nologin {WORKER}")

    tools = dict(ln.split(None, 1) for ln in s.get("tools", []) if len(ln.split()) == 2)
    for pkg, label in (("speakeasy-emulator", "speakeasy"), ("qiling", "Qiling")):
        v = tools.get(pkg, "-")
        add(f"tool:{label.lower()}", f"{label} installed", v != "-", v if v != "-" else f"not found in {VENV}",
            f"{VENV}/bin/pip install {pkg}")
    if "end" not in s:
        checks.append({"id": "script", "label": "Checks completed", "ok": False,
                       "detail": "the check script did not finish", "fix": ""})
    return checks


def check(name: str, run: wsl.Runner | None = None, exe: str | None = None) -> dict:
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
        _code, raw = (run or wsl._run)([exe, "-d", name, "-u", "root", "--", "sh", "-c", SCRIPT])
    except Exception as e:  # noqa: BLE001
        return {"distro": name, "ready": False, "checks": [], "error": f"wsl.exe did not answer: {e}"}
    checks = judge(wsl.decode(raw))
    return {"distro": name, "ready": all(c["ok"] for c in checks), "checks": checks, "error": ""}
