"""Unwrap: an archive that only carries the samples (MalwareBazaar's password-protected ZIPs, a RAR of
ZIPs) — every file inside becomes its own case, as if it had been uploaded on its own.

Archives inside the archive are opened too (up to ``MAX_DEPTH`` levels, with the same passwords), so a
RAR of per-sample ZIPs gives one case per sample. Nothing is executed: the archives are only extracted,
with the bounds and the password handling of ``unlock``.
"""

from __future__ import annotations

import hashlib
import shutil
import tempfile
from pathlib import Path
from typing import Any

from . import aside, unlock

MAX_DEPTH = 3
MAX_SAMPLES = 200


class UnwrapError(Exception):
    pass


class NotAnArchive(UnwrapError):
    """The file is not an archive at all (so there is nothing to unwrap: it is the sample itself)."""


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def program_zip(path: Path) -> str:
    """A ZIP that is one program, not a bag of samples: a Java archive (classes / a manifest) or a frozen Python
    distribution (an EXE with library.zip). Unwrapping it would run each class or module on its own."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            names = [n.lower() for n in z.namelist()]
    except (zipfile.BadZipFile, OSError, ValueError):
        return ""
    if "meta-inf/manifest.mf" in names or (names and sum(n.endswith(".class") for n in names) * 2 >= len(names)):
        return "Java archive"
    base = {n.rsplit("/", 1)[-1] for n in names}
    if ("library.zip" in base or "base_library.zip" in base) and any(n.endswith(".exe") for n in names):
        return "frozen Python program"
    return ""


_BAGS = (".zip", ".7z", ".rar")


@aside.apart(root=lambda path: Path(path).parent, timeout=300)
def sample_bag(path: Path) -> tuple[bool, str]:
    """Is this upload an archive that only carries samples (open it: each file its own case and run) or a
    sample in its own right (run it as it is)? For the Dynamic tab's "unwrap: auto".

    Opened: a password-protected ZIP / 7z / RAR (how samples are shared: MalwareBazaar, a RAR of ZIPs) and a
    plain one whose files are archives themselves. Run as it is: anything that is not an archive, a delivery
    container a victim opens (ISO / IMG / VHD / CAB / OneNote: Dynamic opens it as Explorer would), a .jar or a
    frozen Python program, an Office document, and a plain ZIP of loose files (Dynamic opens it as a victim
    would and runs the entry they would click)."""
    det = unlock.detect(path)
    kind = det.get("kind")
    if kind not in ("zip", "7z", "rar"):
        return False, f"not an archive of samples ({kind or 'a file'}): run as it is"
    what = program_zip(path) if kind == "zip" else ""
    if what:
        return False, f"a {what}: run as one program"
    if det.get("encrypted"):
        return True, "a password-protected archive: each file inside is a sample"
    if kind == "zip":
        import zipfile
        try:
            with zipfile.ZipFile(path) as z:
                names = [i.filename.lower() for i in z.infolist() if not i.is_dir()]
        except (zipfile.BadZipFile, OSError, ValueError):
            names = []
        if names and all(n.endswith(_BAGS) for n in names):
            return True, "an archive of archives: each file inside is a sample"
    return False, "a plain archive: run as a victim would open it (the entry they would click)"


def _of_its_own(found: Any, root: Path) -> Any:
    """Only the files it did leave in the work folder: they become cases, copied by the web service."""
    out, report = found
    kept = [s for s in out[:MAX_SAMPLES] if aside.files_in(root, [s.get("path")])]
    if not kept:
        raise UnwrapError("the archive carries no file to analyse")
    return kept, report


@aside.apart(root=lambda archive, *_a, **_k: Path(archive).parent, timeout=1800, mem_mb=4096, check=_of_its_own)
def samples(archive: Path, password: str = "", work: Path | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The files the archive carries: ``[{name, path, inner: [archive names]}]`` and a report
    ``{kind, password_source, skipped: [...]}``. Raises UnwrapError when it cannot be opened."""
    work = Path(work or tempfile.mkdtemp(prefix="dtx-unwrap-"))
    tries = unlock.candidates(user=password or None, kind="archive")
    out: list[dict[str, Any]] = []
    report: dict[str, Any] = {"skipped": [], "password_source": ""}

    def walk(path: Path, chain: list[str], depth: int) -> None:
        if depth == 0 and program_zip(path):
            raise NotAnArchive(f"{path.name} is a {program_zip(path)}: one sample, not an archive of samples")
        work.mkdir(parents=True, exist_ok=True)
        dest = work / f"x{len(list(work.iterdir()))}"
        rec = unlock.extract_archive(path, dest, tries, name=path.name)
        if depth == 0:
            report["kind"] = rec.get("kind")
        if rec.get("error") or (rec.get("encrypted") and not rec.get("decrypted")):
            if depth == 0:
                why = rec.get("error") or "wrong or missing password"
                err = NotAnArchive if why == "not a supported archive/container" else UnwrapError
                raise err(f"{path.name} could not be opened: {why}")
            report["skipped"].append({"name": " › ".join(chain), "why": rec.get("error") or "wrong or missing password"})
            return
        if rec.get("password_source") and not report["password_source"]:
            report["password_source"] = rec["password_source"]
        for e in rec.get("entries") or []:
            if not e.get("file"):
                report["skipped"].append({"name": " › ".join([*chain, e.get("name", "")]), "why": e.get("skipped", "")})
                continue
            p = Path(e["file"])
            name = Path(e["name"]).name or p.name
            if depth < MAX_DEPTH and unlock.detect(p).get("kind") in ("zip", "7z", "rar") and not program_zip(p):
                walk(p, [*chain, name], depth + 1)       # an archive inside: its files are the samples
                continue
            if len(out) >= MAX_SAMPLES:
                report["skipped"].append({"name": name, "why": f"more than {MAX_SAMPLES} samples"})
                continue
            out.append({"name": name, "path": p, "inner": chain[1:], "sha256": _sha256(p)})

    walk(Path(archive), [Path(archive).name], 0)
    if not out:
        raise UnwrapError(f"{Path(archive).name} carries no file to analyse")
    return out, report


def cleanup(work: Path) -> None:
    shutil.rmtree(work, ignore_errors=True)
