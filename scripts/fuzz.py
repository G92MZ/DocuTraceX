"""Feed altered scripts and compressed data to the evaluators and unpackers, looking for a file that hangs or fills them.

    python scripts/fuzz.py                       # 60 s for each target
    python scripts/fuzz.py --seconds 600 --only ps_eval,js_eval --seeds DIR

Each target runs in a process of its own with a time and a memory limit, so a file that hangs is found, saved in
``--out`` and the rest goes on. It fails (exit 1) when it finds one. The seeds are the inert samples of
``samples/samples.zip`` unless ``--seeds`` says otherwise. ``--seed`` repeats a run.
"""

from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import io
import lzma
import multiprocessing as mp
import random
import struct
import sys
import time
import traceback
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SLOW = 110.0                # seconds for one file: the evaluators stop by themselves at 20 to 90
MEM_MB = 3072
MAX_SEED = 48 * 1024
# target -> extensions of its seeds ("" = compressed data made here)
SCRIPTS = {"ps_eval": ".ps1", "js_eval": ".js .jse", "vbs_eval": ".vbs", "bat_eval": ".bat .cmd", "sh_eval": ".sh", "py_eval": ".py",
           "tcl_eval": ".tcl", "as_eval": ".applescript", "au3_eval": ".au3", "vba_eval": ".bas .vba .vbs",
           "PHP": ".php", "Perl": ".pl", "Ruby": ".rb", "Lua": ".lua"}
BLOBS = ("inflate", "transforms", "aplib", "rtf", "autoit", "msap", "nuitka", "inno", "rtf_html", "pcode")
_NUMS = ("0", "-1", "1", "2", "255", "65536", "2147483647", "4294967296", "99999999999", "1e308", "0x7fffffff")


def _target(name: str) -> Callable[[bytes], Any]:
    import importlib
    if name in SCRIPTS:
        if name[0].isupper():
            from docutracex.resolve import dyn_eval
            f = dyn_eval.resolver(name)
            return lambda b: f(b.decode("utf-8", "replace"), "fuzz")
        mod = importlib.import_module(f"docutracex.resolve.{name}")
        return lambda b: mod.resolve(b.decode("utf-8", "replace"))
    from docutracex import inflate, msap
    from docutracex.parsers import evb_read, inno_read, msg_rtf, nuitka_read, vba_pcode
    from docutracex.resolve import transforms as T
    from docutracex.vendor.autoit_ripper import decompress as au3
    from docutracex.vendor.autoit_ripper.utils import ByteStream

    def every(*fns: Callable[[bytes], Any]) -> Callable[[bytes], Any]:
        def run(b: bytes) -> None:
            for f in fns:
                try:
                    f(b)
                except (ValueError, zlib.error, OSError, EOFError, lzma.LZMAError, IndexError, ZeroDivisionError,
                        nuitka_read.NuitkaError):
                    pass                                    # "this is not compressed": its answer
        return run
    return {
        "inflate": every(inflate.unzlib, inflate.ungzip, inflate.unbz2, inflate.unlzma),
        "transforms": every(T.decompress_any, T.lznt1, T.brotli_decompress),
        "aplib": every(evb_read.aplib_depack),
        "rtf": every(msg_rtf.decompress_rtf),
        "rtf_html": every(msg_rtf.html_from_rtf),
        "autoit": every(*(lambda b, m=m: au3.decompress(ByteStream(m + b)) for m in (b"EA05", b"EA06", b"JB00", b"JB01"))),
        "msap": every(lambda b: msap._decompress(b"\0" + b[:4] + msap.CAPI_MAGIC + b[4:])),
        "nuitka": every(lambda b: nuitka_read._unzstd(b"\x28\xb5\x2f\xfd" + b, 64 << 20)),
        "pcode": every(lambda b: vba_pcode.fuzzed(b)),
        "inno": every(lambda b: inno_read._lzma1(b, {"errors": []})),
    }[name]


def _packed(r: random.Random) -> list[bytes]:
    plain = [b"\0" * (32 << 20), b"MZ" + bytes(r.randrange(256) for _ in range(3000)), b"abc" * 9000, b"{\\rtf1\\fromhtml1 x}" * 50]
    out: list[bytes] = []
    for p in plain:
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = [zlib.compress(p, 9), gzip.compress(p), bz2.compress(p), lzma.compress(p), lzma.compress(p, lzma.FORMAT_ALONE),
             c.compress(p) + c.flush()]
        out += z + [zlib.compress(z[0]), gzip.compress(gzip.compress(z[1])), z[1] * 4, z[2] * 4]
        for name in ("brotli", "zstandard"):
            try:
                m = __import__(name)
                out.append(m.compress(p[:4 << 20]))
            except (ImportError, AttributeError):
                continue
        size = len(p).to_bytes(4, "little")
        out.append((len(p) + 12).to_bytes(4, "little") + size + b"LZFu" + b"\0" * 4 + p[:4000])
    out += [plain[3], b"{" * 20000, b"\\'41" * 9000, bytes(r.randrange(256) for _ in range(9000)), b"\xff" * 9000, b"\0" * 9000]
    return out


def _seeds(name: str, folder: Path | None, r: random.Random) -> list[bytes]:
    if name == "pcode":                                      # a VBA project and one of its modules, compiled
        import olefile
        with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
            doc = zipfile.ZipFile(io.BytesIO(z.read("word/sample_vba_stomped.docm", b"infected")))
        ole = olefile.OleFileIO(io.BytesIO(doc.read("word/vbaProject.bin")))
        project = ole.openstream("VBA/_VBA_PROJECT").read()
        return [struct.pack("<I", len(project)) + project + ole.openstream("VBA/NewMacros").read()]
    if name in BLOBS:
        return [s[:MAX_SEED] for s in _packed(r)]
    ext, got = tuple(SCRIPTS[name].split()), []
    if folder:
        got = [p.read_bytes() for p in sorted(folder.rglob("*")) if p.suffix.lower() in ext and p.is_file()]
    else:
        with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
            got = [z.read(n, b"infected") for n in sorted(z.namelist()) if n.lower().endswith(ext)]
    return [s[:MAX_SEED] for s in got] or [b"x = 1\n"]


def mutate(seed: bytes, other: bytes, r: random.Random, text: bool) -> bytes:
    b = bytearray(seed)
    for _ in range(r.choice((1, 1, 2, 4, 8))):
        n = len(b) or 1
        i, k = r.randrange(n), r.randrange(1, 65)
        what = r.randrange(9)
        if what == 0:
            b[i:i + k] = b""
        elif what == 1:
            b[i:i] = bytes(b[i:i + k]) * r.choice((2, 20, 200))
        elif what == 2 and other:
            j = r.randrange(len(other))
            b[i:i + k] = other[j:j + r.randrange(1, 400)]
        elif what == 3:
            b[i:i + 1] = bytes([r.randrange(32, 127) if text else r.randrange(256)])
        elif what == 4 and text:                          # another number where there was one
            import re
            m = r.choice(list(re.finditer(rb"\d+", b)) or [None])
            if m:
                b[m.start():m.end()] = r.choice(_NUMS).encode()
        elif what == 5:                                   # deep nesting
            o = r.choice((b"(", b"[", b"{", b"$(", b'"', b"`", b"%"))
            b[i:i] = o * r.choice((3, 50, 2000))
        elif what == 6 and text:                          # a line many times, or moved
            ls = bytes(b).split(b"\n")
            ln = r.choice(ls)[:2000]
            at = r.randrange(len(ls))
            ls[at:at] = [ln] * r.choice((1, 30, 300))
            b = bytearray(b"\n".join(ls))
        elif what == 7:
            del b[i:]
        elif text:                                        # a string that doubles
            b[i:i] = r.choice((b"\n$a=$a+$a\n", b"\na=a&a\n", b"\nx=x+x;\n", b"\nwhile(1){a=a+a}\n", b"\nX=$X$X\n", b"\nset a=%a%%a%\n"))
        else:
            b[i:i + 4] = r.choice((b"\xff\xff\xff\xff", b"\0\0\0\0", b"\xff\xff\xff\x7f"))
        del b[MAX_SEED * 2:]
    return bytes(b)


def _worker(name: str, conn: Any) -> None:
    import logging
    import os
    logging.disable(logging.CRITICAL)
    sys.stdout = sys.stderr = open(os.devnull, "w")  # noqa: SIM115
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (MEM_MB << 20, MEM_MB << 20))
    except (ImportError, ValueError, OSError):
        pass
    f = _target(name)
    conn.send("ready")
    while True:
        b = conn.recv_bytes()
        try:
            f(b)
            conn.send("")
        except MemoryError:
            conn.send("MEMORY " + "".join(traceback.format_exc()[-1500:]))
        except Exception:  # noqa: BLE001
            conn.send("ERROR " + "".join(traceback.format_exc()[-1500:]))


def run(name: str, seconds: float, folder: Path | None, seed: int, out: Path, slow: float = SLOW) -> dict[str, Any]:
    r = random.Random(f"{seed}{name}")
    seeds = _seeds(name, folder, r)
    ctx = mp.get_context("spawn")
    res: dict[str, Any] = {"target": name, "files": 0, "slowest": 0.0, "found": [], "errors": {}}
    proc = conn = None
    until, queue = time.time() + seconds, list(seeds)          # the seeds as they are, first
    while time.time() < until:
        if proc is None:
            conn, child = ctx.Pipe()
            proc = ctx.Process(target=_worker, args=(name, child), daemon=True)
            proc.start()
            conn.recv()
        b = queue.pop(0) if queue else mutate(r.choice(seeds), r.choice(seeds), r, name in SCRIPTS)
        t = time.time()
        conn.send_bytes(b)
        try:
            what = conn.recv() if conn.poll(slow) else f"HANG over {slow:g} s"
        except (EOFError, ConnectionError):
            what = "DIED"
        took = time.time() - t
        res["files"] += 1
        res["slowest"] = max(res["slowest"], round(took, 1))
        if what.startswith("ERROR"):
            key = what.strip().splitlines()[-1][:120]
            if key not in res["errors"]:
                out.mkdir(parents=True, exist_ok=True)
                (out / f"{name}-error-{hashlib.sha256(b).hexdigest()[:10]}").write_bytes(b)
                res["errors"][key] = what
        elif what:
            out.mkdir(parents=True, exist_ok=True)
            p = out / f"{name}-{what.split()[0].lower()}-{hashlib.sha256(b).hexdigest()[:10]}"
            p.write_bytes(b)
            res["found"].append((what.splitlines()[0], p.name, len(b)))
            proc.kill()
            proc = None
    if proc:
        proc.kill()
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--only", default="", help="targets, separated by commas: " + ", ".join([*SCRIPTS, *BLOBS]))
    ap.add_argument("--seeds", type=Path)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--slow", type=float, default=SLOW)
    ap.add_argument("--out", type=Path, default=Path("fuzz-found"))
    a = ap.parse_args()
    bad = 0
    for name in (a.only.split(",") if a.only else [*SCRIPTS, *BLOBS]):
        r = run(name.strip(), a.seconds, a.seeds, a.seed, a.out, a.slow)
        bad += len(r["found"])
        print(f"{name:11} {r['files']:6} files, slowest {r['slowest']} s, {len(r['found'])} hang/memory, {len(r['errors'])} kinds of error", flush=True)
        for f in r["found"]:
            print("   ", *f)
        for e, tb in r["errors"].items():
            where = [ln.strip() for ln in tb.splitlines() if "docutracex" in ln]
            print("    error:", e, "|", where[-1] if where else "")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
