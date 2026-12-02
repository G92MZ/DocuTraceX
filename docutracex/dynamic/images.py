"""Crear imagen: export the prepared, hardened distro to a tar every run starts from.

Each image is ``<distro>-<UTC stamp>.tar`` plus a ``.json`` manifest (SHA-256, size, tool versions, the checks
it passed). Runs import a disposable copy from it and verify the hash first, so a tampered or half-written
image is never used. The export runs in the background (several GB, minutes); one at a time.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import threading
import time
from pathlib import Path

from .. import appsettings
from ..config import APP_ROOT
from . import hardening, wsl

EXPORT_TIMEOUT = 4 * 3600
_LOCK = threading.Lock()
JOB: dict = {}


def images_dir() -> Path:
    d = str(appsettings.load().get("dynamic", {}).get("images_dir") or "")
    return Path(d) if d else APP_ROOT / "data" / "dynamic"


def set_images_dir(path: str) -> Path:
    p = Path(path).expanduser()
    if not p.is_absolute():
        raise ValueError("The images folder must be an absolute path.")
    p.mkdir(parents=True, exist_ok=True)
    data = appsettings.load()
    data.setdefault("dynamic", {})["images_dir"] = str(p)
    appsettings.save(data)
    return p


def _run_long(args: list[str]) -> tuple[int, bytes]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    p = subprocess.run(args, capture_output=True, timeout=EXPORT_TIMEOUT, creationflags=flags, check=False)
    return p.returncode, p.stdout + p.stderr


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def images() -> list[dict]:
    out = []
    d = images_dir()
    for m in sorted(d.glob("*.json"), reverse=True) if d.is_dir() else []:
        try:
            info = json.loads(m.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        info["present"] = (d / info.get("file", "")).is_file()
        out.append(info)
    # newest first, whatever the distro (file names start with the distro name)
    return sorted(out, key=lambda i: str(i.get("created", "")), reverse=True)


def status() -> dict:
    job = dict(JOB)
    if job.get("state") == "running" and job.get("partial"):
        p = Path(job["partial"])
        job["bytes"] = p.stat().st_size if p.exists() else 0
    return {"dir": str(images_dir()), "images": images(), "job": job}


def _export(name: str, checks: dict, exe: str, run: wsl.Runner, long_run: wsl.Runner) -> None:
    d = images_dir()
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    tar = d / f"{name}-{stamp}.tar"
    part = tar.with_suffix(".tar.partial")
    JOB.update(partial=str(part), step="stopping the distro")
    try:
        d.mkdir(parents=True, exist_ok=True)
        run([exe, "--terminate", name])
        JOB["step"] = "exporting"
        code, raw = long_run([exe, "--export", name, str(part)])
        if code != 0 or not part.is_file() or part.stat().st_size == 0:
            raise RuntimeError(" ".join(wsl.decode(raw).split())[:300] or f"wsl --export exited with {code}")
        JOB["step"] = "hashing"
        digest = sha256(part)
        part.replace(tar)
        tools = {c["label"].split()[0]: c["detail"] for c in checks["checks"] if c["id"].startswith("tool:")}
        manifest = {"distro": name, "file": tar.name, "path": str(tar), "sha256": digest,
                    "size": tar.stat().st_size, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "tools": tools, "checks": [{"id": c["id"], "ok": c["ok"]} for c in checks["checks"]]}
        tar.with_suffix(".json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        JOB.update(state="done", step="", image=manifest, partial="")
    except Exception as e:  # noqa: BLE001
        part.unlink(missing_ok=True)
        JOB.update(state="failed", step="", error=str(e), partial="")


def create(name: str, run: wsl.Runner | None = None, exe: str | None = None,
           long_run: wsl.Runner | None = None, wait: bool = False) -> dict:
    """Start exporting ``name`` (only when every hardening check passes). Returns {started, error, job}."""
    with _LOCK:
        if JOB.get("state") == "running":
            return {"started": False, "error": f"An image of {JOB.get('distro')} is already being created.", "job": dict(JOB)}
        checks = hardening.check(name, run, exe)
        if not checks["ready"]:
            failed = [c["label"] for c in checks["checks"] if not c["ok"]]
            return {"started": False, "error": checks["error"] or "The distro does not pass the checks: " + "; ".join(failed),
                    "job": dict(JOB)}
        JOB.clear()
        JOB.update(state="running", distro=name, started=time.time(), error="")
        t = threading.Thread(target=_export, name="dtx-image", daemon=True,
                             args=(name, checks, exe or wsl.executable(), run or wsl._run, long_run or _run_long))
        t.start()
    if wait:
        t.join()
    return {"started": True, "error": "", "job": dict(JOB)}
