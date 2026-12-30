"""Tries the drafts of :mod:`docutracex.ruledraft` on the portable Python: converts each Sigma rule to CrowdStrike, compiles each YARA
rule and looks for it in the file it comes from and in the clean files of the app's own folder.

``python -m docutracex.rulecheck <file.json>``: one line of JSON. The only file of the case it opens is the one of each YARA draft."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

MAX_CLEAN, CLEAN_SECONDS, MAX_CLEAN_BYTES = 400, 12.0, 8 * 1024 * 1024
_NOT_CLEAN = {"samples", "cases", "yara", ".git", "tests", "scripts", "config"}


def run(drafts: list[dict[str, Any]], case_root: Path) -> dict[str, Any]:
    """The results, in the order of the drafts: ``{results}`` or ``{problem}``."""
    import subprocess
    import tempfile

    from . import isolation, native
    from .config import settings, tmo
    py = settings.portable_python() or Path(sys.executable)
    folder = case_root / "results"
    fd, name = tempfile.mkstemp(suffix=".json", prefix="ruledraft_", dir=folder if folder.is_dir() else None)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump([{k: d.get(k) for k in ("kind", "rule", "file", "ext")} for d in drafts], fh)
    cmd = [str(py), "-m", "docutracex.rulecheck", name]
    try:
        if isolation.usable():
            r = isolation.bounded(cmd, case_root, tmo(60))
            out, err = r.get("out") or "", r.get("error") or r.get("err") or ""
        else:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=tmo(60), env=native.subprocess_env(),
                               cwd=str(Path(__file__).resolve().parent.parent), check=False)
            out, err = p.stdout, p.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        out, err = "", str(exc)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(name)
    line = next((x for x in reversed(out.splitlines()) if x.startswith('{"results"')), "")
    return json.loads(line) if line else {"problem": f"The drafts could not be tried: {err.strip()[-200:] or 'no answer'}"}


# --- on the portable -------------------------------------------------------------------------------

def _convert(rules: list[str]) -> list[dict[str, Any]]:
    try:
        from sigma.backends.crowdstrike import LogScaleBackend
        from sigma.collection import SigmaCollection
        from sigma.pipelines.crowdstrike import crowdstrike_falcon_pipeline
    except ImportError:
        return [{"cql_error": "The converter is not installed: run the installer again."} for _ in rules]
    out: list[dict[str, Any]] = []
    for text in rules:
        try:
            got = LogScaleBackend(crowdstrike_falcon_pipeline()).convert(SigmaCollection.from_yaml(text))
            query = got if isinstance(got, str) else "\n".join(map(str, got))
            out.append({"cql": query} if query.strip() else {"cql_error": "The converter gave nothing back."})
        except Exception as exc:  # noqa: BLE001  (the converter has its own errors, many)
            out.append({"cql_error": f"It does not convert: {str(exc)[:200]}"})
    return out


def _clean_files(ext: set[str]) -> list[Path]:
    """Programs, pages and scripts that come with the app and its tools."""
    root = Path(__file__).resolve().parent.parent
    out: list[Path] = []
    for folder in (Path(sys.prefix), root / "tools", root / "docutracex" / "web"):
        for base, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if d.lower() not in _NOT_CLEAN]
            for f in files:
                p = Path(base) / f
                with contextlib.suppress(OSError):
                    if p.suffix.lower() in ext and 0 < p.stat().st_size <= MAX_CLEAN_BYTES:
                        out.append(p)
    step = max(1, len(out) // MAX_CLEAN)                                # spread over all of them, not the first ones
    return out[::step][:MAX_CLEAN]


def _try_yara(drafts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    try:
        import yara
    except ImportError:
        return [{"error": "YARA is not installed: run the installer again."} for _ in drafts]
    found: dict[tuple[str, ...], list[Path]] = {}
    end = time.monotonic() + CLEAN_SECONDS
    out: list[dict[str, Any]] = []
    for d in drafts:
        try:
            rule = yara.compile(source=d["rule"])
            r: dict[str, Any] = {"matches": bool(rule.match(d["file"], timeout=20))}
        except yara.Error as exc:
            out.append({"error": f"It does not compile: {str(exc)[:200]}"})
            continue
        key = tuple(d.get("ext") or ())
        if key not in found:
            found[key] = _clean_files(set(key))
        files = found[key]
        tried, hits = 0, []
        for p in files:
            if time.monotonic() > end:
                break
            with contextlib.suppress(yara.Error, OSError):
                tried += 1
                if rule.match(str(p), timeout=5):
                    hits.append(p.name)
        out.append({**r, "clean": tried, "clean_hits": len(hits), "clean_names": hits[:3]})
    return out


def _main(argv: list[str]) -> int:
    drafts = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    sigma, yar = [d for d in drafts if d["kind"] == "sigma"], [d for d in drafts if d["kind"] == "yara"]
    a, b = iter(_convert([d["rule"] for d in sigma]) if sigma else []), iter(_try_yara(yar) if yar else [])
    print(json.dumps({"results": [next(a if d["kind"] == "sigma" else b) for d in drafts]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
