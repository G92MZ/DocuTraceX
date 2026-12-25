#!/usr/bin/env python3
"""The own Nuitka onefile reader against real Nuitka: builds a harmless program with the versions and options asked
for, and compares what the reader takes out of each executable with the folder that Nuitka packed into it.

    python scripts/nuitka_check.py 4.4.4 2.8.10 "4.4.4 --onefile-no-compression"

Each argument is a version of Nuitka (or "latest") and, after it, options for the build. Needs a C compiler (and patchelf on
Linux). Nuitka goes into a virtual environment of its own, in a temporary folder that is removed at the end."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

PROGRAM = '''import json, pathlib
print(json.loads((pathlib.Path(__file__).parent / "datos" / "factura.json").read_text())["factura"])
'''


def _tree(folder: Path) -> dict[str, str]:
    return {p.relative_to(folder).as_posix(): f"-> {os.readlink(p)}" if p.is_symlink() else hashlib.sha256(p.read_bytes()).hexdigest()
            for p in folder.rglob("*") if p.is_file() or p.is_symlink()}


def _nuitka(version: str, base: Path) -> Path:
    """The Python of a virtual environment that has that version."""
    env = base / f"nuitka-{version}"
    bindir = env / ("Scripts" if os.name == "nt" else "bin")
    python = bindir / ("python.exe" if os.name == "nt" else "python")
    if not env.is_dir():
        venv.create(env, with_pip=True)
        extra = [] if os.name == "nt" else ["patchelf"]
        subprocess.run([str(python), "-m", "pip", "install", "-q", "nuitka" if version == "latest" else f"nuitka=={version}", "zstandard", "ordered-set", *extra], check=True)
    return python


def check(spec: str, base: Path, n: int) -> bool:
    from docutracex.parsers import nuitka_read, unpack
    version, *options = spec.split()
    python = _nuitka(version, base)
    src, out = base / f"src{n}", base / f"out{n}"
    (src / "datos").mkdir(parents=True)
    (src / "factura.py").write_text(PROGRAM, encoding="utf-8")
    (src / "datos" / "factura.json").write_text('{"factura": "2026-0187"}', encoding="utf-8")
    (src / "datos" / "vacio.txt").write_bytes(b"")
    (src / "datos" / "año nuevo.txt").write_bytes(b"inerte\n")
    env = {**os.environ, "PATH": str(python.parent) + os.pathsep + os.environ.get("PATH", "")}
    r = subprocess.run([str(python), "-m", "nuitka", "--onefile", "--assume-yes-for-downloads", "--include-data-dir=datos=datos",
                        f"--output-dir={out}", *options, "factura.py"], cwd=src, env=env, capture_output=True, timeout=1800)
    exe = next((p for p in (out / "factura.exe", out / "factura.bin") if p.is_file()), None)
    if exe is None:
        print(f"[!] {spec}: Nuitka did not build it: " + r.stderr.decode("utf-8", "replace")[-600:])
        return False
    blob = exe.read_bytes()
    truth, res = _tree(out / "factura.dist"), nuitka_read.parse(blob)
    own = {f["name"].replace("\\", "/"): f"-> {f['link']}" if "link" in f else f.get("sha256", "") for f in res["files"]}
    named = any(h["family"] == "nuitka" for h in unpack.heuristics(blob, None))
    good = own == truth and not res["errors"] and named
    print(f"[{'+' if good else '!'}] {spec}: {sum(own.get(k) == v for k, v in truth.items())} of {len(truth)} files the same; "
          f"{res.get('layout')}, {res.get('where')}, {'compressed' if res.get('compressed') else 'plain'}"
          + ("" if named else "; NOT recognised as Nuitka onefile") + (f"; {res['errors']}" if res["errors"] else ""))
    for k in sorted(truth.keys() ^ own.keys())[:10]:
        print(f"    only in {'the folder' if k in truth else 'the reader'}: {k}")
    return good


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        return 0 if all([check(s, Path(tmp), n) for n, s in enumerate(argv)]) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
