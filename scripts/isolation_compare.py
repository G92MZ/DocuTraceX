#!/usr/bin/env python3
"""Does the isolated analysis (Windows AppContainer) see the same as the normal one?

    python scripts/isolation_compare.py [folder | archive.zip] [--limit N] [--out report.md]
    python scripts/isolation_compare.py --page        # what the web service reads by itself (docutracex/aside.py)
    python scripts/isolation_compare.py --emulation   # decryption routines: emulated in the container, never out of it

Every file is analysed twice, in throw-away cases: as always, and in its container. Then the two are compared: findings,
IOCs, extracted files, the state of every step and of every tool. Without an argument, the samples of the repository.
Ends with 1 when findings, files or steps differ (``DIFF``; ``text``: only in the detail), or when a container could not be used. Nothing in a sample is run.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_CODE = re.compile(r"sample_(go_code\.exe|dotnet_decompile\.exe|dotnet_obfuscated_names\.exe|dotnet_stealer\.exe|\w*(floss|crypto|loader)\w*\.(exe|dll))$")   # enough of them
_SKIP = re.compile(r"(?i)duration|elapsed|seconds|_utc$|^t$|_s$|time|cached|^pid$|memory|peak")


def _files(src: Path) -> list[tuple[str, bytes]]:
    if src.is_dir():
        return [(p.relative_to(src).as_posix(), p.read_bytes()) for p in sorted(src.rglob("*")) if p.is_file()]
    try:
        import pyzipper
        z: Any = pyzipper.AESZipFile(src)
    except ImportError:
        z = zipfile.ZipFile(src)
    return [(i.filename, z.read(i, pwd=b"infected")) for i in z.infolist() if not i.is_dir()]


def _clean(v: Any, root: Path) -> Any:
    """A result without what changes from one run to the next."""
    if isinstance(v, dict):
        return {k: _clean(x, root) for k, x in v.items() if not _SKIP.search(str(k))}
    if isinstance(v, list):
        return sorted((_clean(x, root) for x in v), key=lambda x: json.dumps(x, sort_keys=True, default=str))
    if isinstance(v, str):
        for r in (str(root), root.as_posix(), str(root).replace("\\", "\\\\"), root.name):
            v = v.replace(r, "CASE")
        v = re.sub(r"(?i)[a-z]:[\\/][^\s\"'|<>]*?(?:temp|tmp|dtx-iso-)[^\s\"'|<>]*", "TMP", v)
        v = re.sub(r"[0-9a-fA-F-]{1,24}(?=[\\/]+original[\\/])", "CASE", v)          # a cut one
        return re.sub(r"\b\d+(?:\.\d+)? ?(?:ms|s|MB)\b", "N", re.sub(r"0x[0-9a-fA-F]{9,}", "0xN", v))
    return v


def _same(module: str, v: Any) -> Any:
    """Without what differs between two normal runs: box-ps writes its records in any order, and the folders of the run itself."""
    if isinstance(v, dict):
        if module == "pdftools" and "output" in v and "peepdf" in str(v.get("command")):
            v = {k: x for k, x in v.items() if k != "output"}
        if module == "summary":
            v = {k: x for k, x in v.items() if k not in ("counts", "iocs", "slowest_tool", "note")}
        elif module == "vipermonkey":
            v = {k: x for k, x in v.items() if not k.startswith("stderr")}
        elif module == "iocs":
            v = {k: x for k, x in v.items() if k != "counts"}
        return {k: _same(module, x) for k, x in v.items()}
    if isinstance(v, list):
        v = [x for x in v if not (isinstance(x, dict) and "BehaviorProps" in str(x.get("context")))]
        if len(v) == 2 and set(map(str, v)) == {"network", "file_system"}:
            return ["file_system", "network"]
        v = [x for x in v if not (isinstance(x, dict) and (
            (x.get("type") == "filepath" and re.search("TMP|CASE", str(x.get("value"))))
            or x.get("text") in ("network", "file_system") or "BehaviorId" in str(x.get("context")) or x.get("type") == "hash_like"
            or "TIMEOUT /?" in str(x.get("value"))                             # how ViperMonkey complains, whole or cut
            or str(x.get("location")).endswith(("tool/stderr", "mraptor/output"))))]
        return [_same(module, x) for x in v]
    if isinstance(v, str) and "BehaviorId" in v:
        return "".join(sorted(v))
    return v


def _analyse(name: str, data: bytes, how: str, cases: Path) -> tuple[Path, dict[str, Any], float, str]:
    from docutracex import analyze
    from docutracex.cases import create_case
    os.environ["DOCUTRACEX_ISOLATION"] = how
    root = cases / create_case(io.BytesIO(data), Path(name).name, cases_dir=cases)["analysis_id"]
    t0, err = time.monotonic(), ""
    try:
        analyze.run_analysis(root)
    except Exception as exc:  # noqa: BLE001
        err = f"{type(exc).__name__}: {str(exc)[-600:]}"
    secs = time.monotonic() - t0
    out: dict[str, Any] = {"error": err}
    for f in sorted((root / "results").glob("*.json")):
        with open(f, encoding="utf-8") as fh:
            out[f.stem] = _same(f.stem, _clean(json.load(fh), root))
    out["files"] = sorted(p.relative_to(root).as_posix().replace(root.name, "CASE") for p in (root / "extracted").rglob("*") if p.is_file())
    man = json.loads((root / "case.json").read_text(encoding="utf-8"))
    out["_isolated"] = (man.get("analysis") or {}).get("isolation")
    return root, out, secs, err


def _failed(r: Path) -> list[str]:
    """What the tools that failed say."""
    out: list[str] = []

    def walk(v: Any, at: str) -> None:
        if isinstance(v, dict):
            if v.get("status") == "error":
                out.append(f"{at}: {str(v.get('detail') or v.get('error'))[-600:]}")
            for k, x in v.items():
                walk(x, f"{at}.{k}")
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, f"{at}[{i}]")
    for f in sorted((r / "results").glob("**/*.json")):
        with contextlib.suppress(OSError, ValueError):
            walk(json.loads(f.read_text(encoding="utf-8")), f.stem)
    return out


def _slow(a: Path, b: Path) -> list[str]:
    """The steps that took at least 3 s more in the container."""
    def took(r: Path) -> dict[str, float]:
        try:
            steps = json.loads((r / "results" / "summary.json").read_text(encoding="utf-8")).get("steps") or []
        except (OSError, ValueError):
            return {}
        return {str(x.get("step") or x.get("name")): next((float(v) for k, v in x.items() if k in ("duration_s", "seconds", "own_s") and v), 0.0)
                for x in steps if isinstance(x, dict)}
    x, y = took(a), took(b)
    return [f"slower: {k}: {x.get(k, 0):.1f} s, isolated {v:.1f} s" for k, v in y.items() if v - x.get(k, 0) >= 3]


def _diff(a: Any, b: Any, at: str = "") -> list[str]:
    if a == b:
        return []
    if isinstance(a, dict) and isinstance(b, dict):
        return [d for k in sorted(set(a) | set(b)) for d in _diff(a.get(k), b.get(k), f"{at}.{k}" if at else str(k))]
    if isinstance(a, list) and isinstance(b, list):
        if len(a) == len(b) and all(isinstance(x, dict) for x in a + b) and len(a) < 60:
            return [d for i, (x, y) in enumerate(zip(a, b)) for d in _diff(x, y, f"{at}[{i}]")]
        ja, jb = ({json.dumps(x, sort_keys=True, default=str) for x in v} for v in (a, b))
        return [f"{at}: only normal: {x[:240]}" for x in sorted(ja - jb)[:5]] + [f"{at}: only isolated: {x[:240]}" for x in sorted(jb - ja)[:5]]
    if "Traceback" in str(b):
        return [f"{at}: normal {str(a)[:200]!r} · isolated … {str(b)[-700:]!r}"]
    return [f"{at}: normal {str(a)[:200]!r} · isolated {str(b)[:200]!r}"]


def fixed(folder: Path) -> list[Path]:
    """Windows programs without relocations: always at one address, which a container does not accept."""
    out = []
    for p in sorted(folder.rglob("*.exe")):
        with open(p, "rb") as fh:
            d = fh.read(4096)
        e = int.from_bytes(d[60:64], "little")
        if d[:2] == b"MZ" and d[e:e + 4] == b"PE\0\0":
            at = e + 24 + (112 if d[e + 24:e + 26] == b"\x0b\x02" else 96) + 40
            net = any(d[at + 72:at + 76])                   # .NET: its loader puts it where it wants
            if not any(d[at + 4:at + 8]) and not net:
                out.append(p)
    return out


def _data(v: Any, root: Path) -> Any:
    """A result with every file and block of bytes told by its size and checksum."""
    import zlib
    if isinstance(v, Path):
        return ["file", _data(v.read_bytes(), root) if v.is_file() else v.name]
    if isinstance(v, (bytes, bytearray)):
        return ["bytes", len(v), zlib.crc32(v)]
    if isinstance(v, dict):
        return {str(k): _data(x, root) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_data(x, root) for x in v]
    return _clean(v, root) if isinstance(v, str) else v


def _page_checks(name: str, data: bytes, root: Path, f: Path) -> list[tuple[str, Any]]:
    """What the page asks for about this file: (name, function without arguments)."""
    from docutracex import cases, hexview, unwrap
    from docutracex.dynamic import msirun, runs, setnames
    short, n = Path(name).name, len(data)
    out: list[tuple[str, Any]] = [
        ("identify", lambda: cases._identify(f, f.suffix.lower(), root)),
        ("hex structures", lambda: hexview.structures(f)),
        ("hex decode", lambda: hexview.decode_preview(f, 0, min(n, 65536), "xor 0x41|reverse")),
        ("sample bag", lambda: unwrap.sample_bag(f))]
    if data[:4] in (b"PK\3\4", b"Rar!", b"7z\xbc\xaf"):
        def opened() -> Any:
            import shutil
            work = Path(tempfile.mkdtemp(prefix="dtx-unwrap-", dir=root.parent))
            try:
                shutil.copyfile(f, work / short)
                got, report = unwrap.samples(work / short, "", work / "x")
                return _data([got, report], work)
            finally:
                shutil.rmtree(work, ignore_errors=True)
        out.append(("unwrap", opened))
    if runs.is_container(data, short):
        out.append(("dynamic: container", lambda: runs.open_container(data, short)))
    if short.lower().endswith(".chm"):
        out.append(("dynamic: help pages", lambda: runs.chm_pages(data, short)))
    if data[:2] == b"MZ":
        out += [("dynamic: PyInstaller", lambda: runs.pyinstaller_parts(data, short)),
                ("dynamic: frozen", lambda: runs._frozen(data, short, [])),
                ("dynamic: names", lambda: setnames.fix(data, [("0a1b2c3d_x.bin", data)]))]
    if f.suffix.lower() in (".doc", ".docm", ".xls", ".xlsm", ".xlsb", ".ppt", ".pptm"):
        out += [("dynamic: macros", lambda: runs.vba_project(data, short)), ("dynamic: XLM", lambda: runs.has_xlm(data))]
    if msirun.is_msi(data, short):
        out.append(("dynamic: MSI", lambda: msirun.plan(data, short)))
    if name.startswith("registry/"):
        from docutracex import analyze
        from docutracex.registry import remote, store
        os.environ["DOCUTRACEX_ISOLATION"] = "off"
        analyze.run_analysis(root)
        if (db := store.db_path(root)).is_file():
            out += [("registry: sources", lambda: remote.call("query", path=db, sql="SELECT * FROM sources ORDER BY id")),
                    ("registry: key", lambda: remote.call("children", path=db, src=1, key="")),
                    ("registry: search", lambda: remote.call("search", path=db, q="Run", where="any", src=0, regex=False, limit=50, offset=0)),
                    ("registry: bad query", lambda: remote.call("user_query", path=db, sql="SELECT nothing FROM nowhere", limit=5))]
    return out


def _code_checks(name: str, root: Path, f: Path) -> list[tuple[str, Any]]:
    """What is decompiled when it is asked for: two functions, the graph of one, and the .NET methods that matter."""
    from docutracex import analyze
    from docutracex.codeanalysis import case as code
    from docutracex.dotnet import decompile as dotnet
    os.environ["DOCUTRACEX_ISOLATION"] = "off"
    analyze.run_analysis(root)
    out: list[tuple[str, Any]] = []
    for r in sorted((root / "code").glob("*.json")):
        m = re.fullmatch(r"([0-9a-f]{64})\.(go|native)\.json", r.name)
        at = code.locate(root, f, [], m[1]) if m else None
        fns = [x["addr"] for x in (code.load(root, m[1], m[2]) or {}).get("functions") or [] if x.get("user")][:2] if m and at else []
        if fns:
            out += [(f"code: decompile one ({m[2]})", lambda at=at, m=m, a=fns[0]: code._decompile(root, at, m[2], [a], one=True)),
                    (f"code: decompile several ({m[2]})", lambda at=at, m=m, a=fns: code._decompile(root, at, m[2], a)),
                    (f"code: graph ({m[2]})", lambda at=at, m=m, a=fns[0]: code._cfg(root, at, m[2], a))]
    with contextlib.suppress(OSError, ValueError):
        for obj in json.loads((root / "results" / "dotnet.json").read_text(encoding="utf-8")).get("objects") or []:
            want = dotnet.priority_methods(obj)[:3]
            if want and hashlib.sha256(f.read_bytes()).hexdigest() == obj["sha256"]:
                def net(obj: Any = obj, want: list[str] = want) -> Any:
                    import shutil
                    shutil.rmtree(root / "dotnet_decompiled", ignore_errors=True)                 # each from nothing
                    return dotnet.decompile(root, f, obj, want)
                out.append((".NET: decompile", net))
    return out


def page(files: list[tuple[str, bytes]], work: Path) -> int:
    """What the web service reads by itself, in its own process and in a container."""
    import shutil

    from docutracex.cases import create_case
    bad = total = 0
    took: dict[str, list[float]] = {}
    for name, data in files:
        os.environ["DOCUTRACEX_ISOLATION"] = "off"
        man = create_case(io.BytesIO(data), Path(name).name, cases_dir=work)
        root = work / man["analysis_id"]
        stored = root / man["original"]["stored_path"]
        checks = _page_checks(name, data, root, stored)
        if _CODE.search(name):
            checks += _code_checks(name, root, stored)
        for what, f in checks:
            got = []
            for how in ("off", "required"):
                os.environ["DOCUTRACEX_ISOLATION"] = how
                t0 = time.monotonic()
                try:
                    res = _data(f(), root)
                except Exception as exc:  # noqa: BLE001 - the same error is the same result
                    res = f"{type(exc).__name__}: {_clean(str(exc), root)}".removeprefix("ValueError: ")
                took.setdefault(f"{what} {how}", []).append(time.monotonic() - t0)
                got.append(json.loads(json.dumps(res, default=str)))
            total += 1
            if what.startswith(("code", ".NET")):                     # the same, but is it code?
                say = json.dumps(got[1])
                print(f"{what}: {name}: {say.count(chr(34) + 'status' + chr(34) + ': ' + chr(34) + 'ok')} ok, {len(say)} characters", flush=True)
            if diffs := _diff(*got, what):
                bad += 1
                print(f"DIFF {name}", *[f"     {x}" for x in diffs[:20]], sep="\n", flush=True)
        shutil.rmtree(root, onerror=lambda g, p, _e: (os.chmod(p, 0o600), g(p)))
    for what in sorted({k.rpartition(" ")[0] for k in took}):
        a, b = (took[f"{what} {how}"] for how in ("off", "required"))
        print(f"{what}: {len(a)} times · {sum(a) / len(a):.2f} s normal, {sum(b) / len(b):.2f} s isolated (at most {max(b):.1f} s)")
    print(f"{total} things the page asks for, {bad} with differences")
    return 1 if bad else 0


def _emulation(work: Path) -> int:
    """The sample with a cipher of its own: decrypted in the container, and not touched without it."""
    from docutracex import appsettings
    data = next(d for n, d in _files(ROOT / "samples" / "samples.zip") if n.endswith("sample_emulated_decryption.exe"))
    bad, old = 0, appsettings.emulate_decryption()
    appsettings.set_emulate_decryption(True)
    try:
        for how in ("required", "off"):
            _root, out, secs, err = _analyse("factura.exe", data, how, work)
            text = json.dumps(out, default=str)
            opened = "decrypted-program-1.exe" in text and "factura-2026-0201.bin" in text
            refused = "only runs inside the isolated container" in text
            ok = not err and (opened and not refused if how == "required" else refused and not opened)
            bad += not ok
            print(f"{'OK  ' if ok else 'FAIL'} isolation {how}: decrypted {opened}, refused {refused}, {secs:.0f} s {err}", flush=True)
            if not ok:
                print(re.findall(r'"emulation": \{[^{}]{0,600}', text)[:2])
    finally:
        appsettings.set_emulate_decryption(old)
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("source", nargs="?", type=Path, default=ROOT / "samples" / "samples.zip")
    ap.add_argument("--limit", type=int, default=0, help="at most N files of each folder")
    ap.add_argument("--match", default="", help="only names that contain this")
    ap.add_argument("--shard", default="1/1", help="only one part of them: 2/4 is the second of four")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--page", action="store_true", help="what the web service reads by itself, instead of the analysis")
    ap.add_argument("--emulation", action="store_true", help="decryption routines: emulated in the container, never out of it")
    a = ap.parse_args()
    from docutracex import isolation
    from docutracex.config import settings
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")          # a Windows console may not have what a sample says
    work = Path(tempfile.mkdtemp(prefix="dtx-compare-")).resolve()
    settings.cases_dir = work
    os.environ["DOCUTRACEX_CODE_CACHE"] = "0"
    st = isolation.check()
    print("container:", json.dumps({k: st.get(k) for k in ("ok", "why", "seen")}), flush=True)
    if not st.get("ok"):
        return 1
    print("programs of tools/ that cannot start in a container:", *(p.relative_to(settings.tools_dir) for p in fixed(settings.tools_dir)), flush=True)
    if a.emulation:
        return _emulation(work)
    if a.page:
        few = [x for x in _files(a.source) if a.match in x[0]]
        folders = [os.path.dirname(x[0]) for x in few]
        return page([x for i, x in enumerate(few) if not a.limit or _CODE.search(x[0]) or folders[:i].count(folders[i]) < a.limit], work)
    seen: dict[str, int] = {}
    lines, bad, times, n = [], 0, [0.0, 0.0], 0
    part, parts = map(int, a.shard.split("/"))
    for name, data in _files(a.source):
        d = os.path.dirname(name)
        seen[d] = seen.get(d, 0) + 1
        if a.match not in name or (a.limit and seen[d] > a.limit):
            continue
        n += 1
        if n % parts != part % parts:
            continue
        import shutil
        shutil.rmtree(work / ".tools_cache", ignore_errors=True)                # the second one works as much as the first
        r1, normal, t1, _ = _analyse(name, data, "off", work)
        shutil.rmtree(work / ".tools_cache", ignore_errors=True)
        for x in (".ml_index", ".c2_index.jsonl"):                              # nor sees the first as another case
            shutil.rmtree(work / x, ignore_errors=True)
            (work / x).unlink(missing_ok=True) if (work / x).is_file() else None
        r2, isolated, t2, _ = _analyse(name, data, "required", work)
        times[0] += t1
        times[1] += t2
        used = (isolated.pop("_isolated") or {}).get("used")
        normal.pop("_isolated", None)
        diffs = ([] if used else [f"NOT ISOLATED: {isolated.get('error')}"]) + _diff(normal, isolated)
        # what matters: findings, files, the steps' state. The rest is the wording of a tool, or the order of what is counted the same
        real = [x for x in diffs if x.startswith(("NOT ISOLATED", "findings.counts", "files", "summary", "error"))]
        bad += bool(real)
        line = f"{'OK  ' if not diffs else 'DIFF' if real else 'text'} {name}  ({t1:.1f} s, isolated {t2:.1f} s)"
        slow = _slow(r1, r2) or ([f"slower: {t2 - t1:.0f} s, in no step"] if t2 - t1 > 5 else [])
        failed = [f"failed, isolated: {x}" for x in _failed(r2) if x not in _failed(r1)] if real else []
        print(line, *[f"     {x}" for x in slow + failed + diffs[:40]], sep="\n", flush=True)
        lines += [f"- {line}", *[f"  - `{x}`" for x in diffs]]
        for r in (r1, r2):
            shutil.rmtree(r, ignore_errors=True)
    head = f"{len(lines) and sum(1 for x in lines if x.startswith('- '))} files, {bad} with differences · {times[0]:.0f} s normal, {times[1]:.0f} s isolated"
    print(head)
    if a.out:
        a.out.write_text("# Isolated analysis against the normal one\n\n" + head + "\n\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
