"""Crear imagen: export the prepared, hardened distro to a tar every run starts from.

Each image is ``<distro>-<UTC stamp>.tar`` plus a ``.json`` manifest (SHA-256, size, tool versions, the checks
it passed). Runs import a disposable copy from it and verify the hash first, so a tampered or half-written
image is never used. The export runs in the background (several GB, minutes); one at a time.
"""

from __future__ import annotations

import contextlib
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
PAUSE = 1.0                  # seconds per unit of the retry waits (tests set 0)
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
    p = subprocess.run(args, capture_output=True, timeout=EXPORT_TIMEOUT, creationflags=flags, check=False,
                       stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout + p.stderr


class Cancelled(Exception):
    """The run was stopped while the image was being read."""


def sha256(path: Path, cancel: threading.Event | None = None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4 << 20), b""):
            if cancel is not None and cancel.is_set():
                raise Cancelled
            h.update(chunk)
    return h.hexdigest()


def _stamp(path: Path) -> dict:
    st = path.stat()
    return {"size": st.st_size, "mtime_ns": st.st_mtime_ns}


def _verified_file(path: Path) -> Path:
    return path.with_name(path.name + ".verified.json")


def remember_verified(path: Path, digest: str) -> None:
    try:
        _verified_file(path).write_text(json.dumps({**_stamp(path), "sha256": digest}), encoding="utf-8")
    except OSError:
        pass


def verify(image: dict, cancel: threading.Event | None = None) -> tuple[bool, str]:
    """(ok, how). The full SHA-256 is computed once per image file; afterwards, while its size and modification
    time are those recorded right after that check, the file is not read again (2–3 GB on every run is what made
    the preparation slow). Any change → full hash again, and a mismatch is refused."""
    path = Path(image["path"])
    if not path.is_file():
        return False, "missing"
    try:
        seen = json.loads(_verified_file(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        seen = {}
    if seen.get("sha256") == image["sha256"] and {k: seen.get(k) for k in ("size", "mtime_ns")} == _stamp(path):
        return True, "unchanged since its last full check"
    digest = sha256(path, cancel)
    if digest != image["sha256"]:
        return False, "SHA-256 mismatch"
    remember_verified(path, digest)
    return True, "full SHA-256 check"


def images() -> list[dict]:
    out = []
    d = images_dir()
    for m in sorted(d.glob("*.json"), reverse=True) if d.is_dir() else []:
        if m.name.endswith(".verified.json"):
            continue
        try:
            info = json.loads(m.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        info["present"] = (d / info.get("file", "")).is_file()
        out.append(info)
    # newest first, whatever the distro (file names start with the distro name)
    return sorted(out, key=lambda i: str(i.get("created", "")), reverse=True)


_USED: dict[str, int] = {}
_USED_LOCK = threading.Lock()


@contextlib.contextmanager
def in_use(path: str):
    """A run holds its image: it cannot be deleted meanwhile."""
    key = str(Path(path).resolve())
    with _USED_LOCK:
        _USED[key] = _USED.get(key, 0) + 1
    try:
        yield
    finally:
        with _USED_LOCK:
            _USED[key] -= 1
            if not _USED[key]:
                del _USED[key]


def delete(sha: str) -> dict:
    """Delete an image (its disk / tar, manifest and hash cache). Refused while a run uses it or it is being
    created. Returns the image's manifest."""
    d = images_dir()
    for m in sorted(d.glob("*.json")) if d.is_dir() else []:
        if m.name.endswith(".verified.json"):
            continue
        try:
            info = json.loads(m.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if info.get("sha256") != sha:
            continue
        f = d / Path(str(info.get("file") or "")).name
        with _USED_LOCK:
            if str(f.resolve()) in _USED:
                raise ValueError("A run is using this image: wait for it to finish or stop it.")
        if JOB.get("state") == "running" and Path(str(JOB.get("partial") or "")).name.startswith(f.stem):
            raise ValueError("This image is being created.")
        for p in (f, _verified_file(f), m):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
        return info
    raise LookupError("No such image.")


def status() -> dict:
    job = dict(JOB)
    if job.get("state") == "running" and job.get("partial"):
        p = Path(job["partial"])
        job["bytes"] = p.stat().st_size if p.exists() else 0
    return {"dir": str(images_dir()), "images": images(), "job": job}


def _export(name: str, checks: dict, exe: str, run: wsl.Runner, long_run: wsl.Runner) -> None:
    d = images_dir()
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    # a virtual disk (.vhdx): each run imports it by copying the file, not by unpacking a tar
    tar = d / f"{name}-{stamp}.vhdx"
    part = d / f"{name}-{stamp}.partial.vhdx"
    fmt = "vhdx"
    JOB.update(partial=str(part), step="stopping the distro")
    try:
        d.mkdir(parents=True, exist_ok=True)
        run([exe, "--terminate", name])
        JOB["step"] = "exporting (virtual disk)"
        vhd_errors = []
        # The checks just started the distro: after --terminate the WSL VM keeps its ext4.vhdx attached for a
        # few seconds (ERROR_SHARING_VIOLATION). Wait and retry; then the newer spelling; as a last resort shut
        # WSL down (it closes every distro, as after each run).
        tries = [(["--vhd"], 0), (["--vhd"], 5), (["--vhd"], 15), (["--format", "vhd"], 0), (["--vhd"], -1)]
        for opt, wait in tries:
            if wait > 0:
                JOB["step"] = f"exporting (virtual disk): waiting {wait} s for WSL to release the disk"
                time.sleep(wait * PAUSE)
                run([exe, "--terminate", name])
            elif wait < 0:
                JOB["step"] = "exporting (virtual disk): shutting WSL down to release the disk"
                run([exe, "--shutdown"])
            JOB["step"] = "exporting (virtual disk)"
            code, raw = long_run([exe, "--export", name, str(part), *opt])
            if code == 0 and part.is_file() and part.stat().st_size > 0:
                break
            vhd_errors.append(f"{' '.join(opt)}: " + (" ".join(wsl.decode(raw).split())[:300] or f"exit {code}"))
            part.unlink(missing_ok=True)
        else:
            # no virtual-disk export on this WSL: a tar, as before, saying why
            tar, part, fmt = d / f"{name}-{stamp}.tar", d / f"{name}-{stamp}.tar.partial", "tar"
            JOB.update(partial=str(part), step="exporting (tar: the virtual-disk export failed)",
                       vhd_error=" | ".join(vhd_errors))
            code, raw = long_run([exe, "--export", name, str(part)])
        if code != 0 or not part.is_file() or part.stat().st_size == 0:
            raise RuntimeError(" ".join(wsl.decode(raw).split())[:300] or f"wsl --export exited with {code}")
        JOB["step"] = "hashing"
        digest = sha256(part)
        part.replace(tar)
        remember_verified(tar, digest)
        tools = {c["label"].split()[0]: c["detail"] for c in checks["checks"] if c["id"].startswith("tool:") and c["ok"]}
        manifest = {"distro": name, "file": tar.name, "path": str(tar), "sha256": digest, "format": fmt,
                    **({"vhd_error": JOB["vhd_error"]} if JOB.get("vhd_error") else {}),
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
