"""False-positive check of the C2 extractors on legitimate Windows binaries.

Downloads Windows wheels from PyPI and Windows packages from npm (DLLs, .pyd, EXEs: pywin32, numpy, Pillow,
cryptography, pythonnet's .NET assemblies, 7-Zip, esbuild's Go executables…), runs every C2 extractor on each PE
and lists any family it reports. On legitimate code every hit is a false positive.

    python scripts/benign_c2_check.py                 # cache in ./.benign_cache
    python scripts/benign_c2_check.py --cache DIR --keep

Needs network access to PyPI / npm. Nothing is executed: the files are only read.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

WHEELS = ["pywin32", "numpy", "pillow", "cryptography", "lxml", "psutil", "pyzmq", "grpcio", "pyarrow",
          "pythonnet", "clr_loader", "pyinstaller", "debugpy"]
NPM = ["7zip-bin", "@esbuild/win32-x64", "@esbuild/win32-ia32"]
EXTS = (".dll", ".pyd", ".exe")


def fetch(cache: Path) -> Path:
    dl = cache / "dl"
    dl.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--no-deps", "--only-binary=:all:",
                    "--platform", "win_amd64", "--python-version", "3.12", "-d", str(dl), *WHEELS], check=False)
    if shutil.which("npm"):
        subprocess.run(["npm", "pack", "-q", "--pack-destination", str(dl), *NPM], check=False)
    out = cache / "x"
    for f in dl.iterdir():
        dest = out / f.stem
        if dest.exists():
            continue
        dest.mkdir(parents=True)
        try:
            if f.suffix == ".whl":
                with zipfile.ZipFile(f) as z:
                    for m in z.namelist():
                        if m.lower().endswith(EXTS):
                            z.extract(m, dest)
            elif f.suffix == ".tgz":
                with tarfile.open(f) as t:
                    t.extractall(dest, members=[m for m in t.getmembers() if m.name.lower().endswith(EXTS)],
                                 filter="data")
        except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
            print(f"skip {f.name}: {exc}")
    return out


def scan(folder: Path) -> list[tuple[str, str, str]]:
    from docutracex import c2
    hits = []
    files = [p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in EXTS]
    for p in files:
        try:
            found = c2.scan_object(p, p.read_bytes()) or []
        except Exception as exc:  # noqa: BLE001
            print(f"error on {p.name}: {type(exc).__name__}: {exc}")
            continue
        hits += [(str(p.relative_to(folder)), c.get("family", ""), c.get("kind", "")) for c in found]
    print(f"{len(files)} legitimate PE files scanned, {len(hits)} C2 families reported")
    return hits


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cache", type=Path, default=ROOT / ".benign_cache")
    ap.add_argument("--keep", action="store_true", help="keep the downloaded files")
    a = ap.parse_args()
    try:
        hits = scan(fetch(a.cache))
    finally:
        if not a.keep:
            shutil.rmtree(a.cache, ignore_errors=True)
    for path, fam, kind in hits:
        print(f"FALSE POSITIVE  {fam} ({kind})  {path}")
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
