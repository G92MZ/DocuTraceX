"""Analyse ordinary files and say which rules of high severity they set off: the false-positive check of every pull request.

    python scripts/benign_check.py                 # download (once), analyse and compare with tests/benign/expected.json
    python scripts/benign_check.py --only ps1,ooxml
    python scripts/benign_check.py --update        # accept the present result as the expected one

The files are public ones (test files of open-source projects, npm and PyPI packages, old public mailing-list messages): the
repository only has their address and SHA-256, in tests/benign/sources.json. It is the static analysis of the app without the JavaScript
sandbox: no code of these files runs.

It fails when an ordinary file sets off a finding of high severity that it did not set off before. If the finding is right (some of
these files do have what the rule looks for), run it with --update and explain it in the pull request; if not, the rule is too wide."""

from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests" / "benign"
MAX_FILE = 80 * 1024 * 1024
FILE_TIMEOUT = 240


# --- the files ------------------------------------------------------------------------
def _get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"only https: {url}")
    for n in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310  (https only, and the hash is checked)
                data = r.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                raise ValueError(f"too big: {url}")
            return data
        except OSError:
            if n == 3:
                raise
            time.sleep(2 ** n)
    raise AssertionError


def _checked(data: bytes, sha256: str, what: str) -> bytes:
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise ValueError(f"{what}: SHA-256 is {got}, not {sha256}")
    return data


def _members(data: bytes, names: set[str]) -> dict[str, bytes]:
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return {n: z.read(n) for n in names}
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
        for m in t:
            if m.name in names and m.isfile() and (f := t.extractfile(m)):
                out[m.name] = f.read()
    return out


def download(sources: dict[str, Any], folder: Path, only: set[str]) -> dict[str, Path]:
    """{id: path on disk}. Each file is kept under its SHA-256, so only what is missing is downloaded."""
    folder.mkdir(parents=True, exist_ok=True)
    have: dict[str, Path] = {}
    jobs: list[tuple[str, list[tuple[str, str, str]]]] = []             # url, [(id, member, sha256)]
    for s in sources["sources"]:
        want = [(f"{s['name']}/{path}", path, sha) for kind, files in s["files"].items() if not only or kind in only for path, sha in files.items()]
        for fid, _path, sha in want:
            have[fid] = folder / sha
        missing = [w for w in want if not (folder / w[2]).is_file()]
        if s.get("archive"):
            if missing:
                jobs.append((s["archive"], missing))
        else:
            jobs += [(s["base"] + urllib.parse.quote(path), [(fid, "", sha)]) for fid, path, sha in missing]
    by_url = {s["archive"]: s["sha256"] for s in sources["sources"] if s.get("archive")}

    def one(job: tuple[str, list[tuple[str, str, str]]]) -> None:
        url, want = job
        data = _get(url)
        got = _members(_checked(data, by_url[url], url), {w[1] for w in want}) if want[0][1] else {"": data}
        for fid, member, sha in want:
            tmp = folder / f"{sha}.{threading.get_ident()}.part"        # two addresses can bring the same file at once
            tmp.write_bytes(_checked(got[member], sha, fid))
            tmp.replace(folder / sha)
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(one, jobs))
    return have


# --- the analysis ---------------------------------------------------------------------
def names(sources: dict[str, Any]) -> dict[str, str]:
    """{id: file name to analyse it with}. ``suffix`` gives a kind the extension it lacks (messages kept as .txt)."""
    return {f"{s['name']}/{p}": p.rsplit("/", 1)[-1] + (s.get("suffix") or {}).get(kind, "") for s in sources["sources"] for kind, fs in s["files"].items() for p in fs}


def analyse(name: str, path: str) -> dict[str, Any]:
    """{"high": [rules], "medium": [rules], "seconds", "why": {rule: detail}} of one file."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import logging
    logging.disable(logging.CRITICAL)
    from docutracex import analyze, cases
    from docutracex.parsers import javascript
    from docutracex.storage import CasePaths, read_json
    javascript.sandbox = lambda code: {"available": False, "error": "not used by this check"}
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        m = cases.create_case(io.BytesIO(Path(path).read_bytes()), name, cases_dir=Path(d))
        analyze.analyze_case(Path(d) / m["analysis_id"])
        found = (read_json(CasePaths(m["analysis_id"], cases_dir=Path(d)).subresult("findings")) or {}).get("findings") or []
    out: dict[str, Any] = {"high": [], "medium": [], "why": {}, "seconds": round(time.monotonic() - t0, 1)}
    for f in found:
        rule = f"{f.get('source')}:{f.get('rule')}"
        if f.get("severity") in ("high", "medium"):
            out["why"].setdefault(rule, str(f.get("detail") or "")[:200])
            if rule not in out[f["severity"]]:
                out[f["severity"]].append(rule)
    return {**out, "high": sorted(out["high"]), "medium": sorted(out["medium"])}


def analyse_all(files: dict[str, Path], called: dict[str, str], workers: int) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    with cf.ProcessPoolExecutor(workers, max_tasks_per_child=25) as ex:
        jobs = {fid: ex.submit(analyse, called[fid], str(p)) for fid, p in files.items()}
        for n, (fid, j) in enumerate(jobs.items(), 1):
            try:
                out[fid] = j.result(timeout=FILE_TIMEOUT)
            except Exception as exc:  # noqa: BLE001  (a file that fails is reported, the rest goes on)
                out[fid] = {"high": [], "medium": [], "why": {}, "seconds": 0, "error": f"{type(exc).__name__}: {exc}"[:200]}
            if n % 25 == 0:
                print(f"  {n} of {len(jobs)}", flush=True)
    return out


# --- the comparison -------------------------------------------------------------------
def compare(expected: dict[str, list[str]], got: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """What is new and what went away, file by file. Only ``new`` and ``errors`` make the check fail."""
    new = [(fid, r, g["why"].get(r, "")) for fid, g in sorted(got.items()) for r in g["high"] if r not in expected.get(fid, [])]
    gone = [(fid, r) for fid, rules in sorted(expected.items()) if fid in got and not got[fid].get("error") for r in rules if r not in got[fid]["high"]]
    return {"new": new, "gone": gone, "errors": [(fid, g["error"]) for fid, g in sorted(got.items()) if g.get("error")]}


def report(diff: dict[str, Any], got: dict[str, dict[str, Any]]) -> str:
    """The result in Markdown, for the console and for the summary of the check."""
    high = sum(1 for g in got.values() if g["high"])
    medium = collections.Counter(r for g in got.values() for r in g["medium"])
    lines = ["## Ordinary files", "", f"{len(got)} files analysed, {high} with a finding of high severity ({100 * high / max(1, len(got)):.1f} %).", ""]
    if diff["new"]:
        lines += [f"### New findings of high severity: {len(diff['new'])}", "", "| File | Rule | What it says |", "|---|---|---|",
                  *[f"| `{f}` | `{r}` | {w.replace('|', '/').replace(chr(10), ' ')} |" for f, r, w in diff["new"][:100]], ""]
    if diff["errors"]:
        lines += ["### Files that could not be analysed", "", *[f"- `{f}`: {e}" for f, e in diff["errors"]], ""]
    if diff["gone"]:
        lines += [f"### No longer set off: {len(diff['gone'])} (accept them with `--update`)", "", *[f"- `{f}`: `{r}`" for f, r in diff["gone"][:100]], ""]
    lines += ["<details><summary>Findings of medium severity, by rule</summary>", "", *[f"- `{r}`: {n}" for r, n in medium.most_common()], "", "</details>", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    ap.add_argument("--only", default="", help="kinds of file, separated by commas")
    ap.add_argument("--files", type=Path, default=Path(tempfile.gettempdir()) / "docutracex-benign", help="folder where the files are kept")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--update", action="store_true", help="write the result as the expected one")
    a = ap.parse_args(argv)
    sources = json.loads((HERE / "sources.json").read_text("utf-8"))
    files = download(sources, a.files, {x for x in a.only.split(",") if x})
    print(f"{len(files)} files")
    got = analyse_all(files, names(sources), a.workers)
    path = HERE / "expected.json"
    expected = json.loads(path.read_text("utf-8")) if path.is_file() else {}
    diff = compare(expected, got)
    text = report(diff, got)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(text)
    if a.update:
        expected = {k: v for k, v in {**expected, **{f: g["high"] for f, g in got.items()}}.items() if v}
        path.write_text(json.dumps(dict(sorted(expected.items())), indent=1, ensure_ascii=False) + "\n", "utf-8", newline="\n")
        return 0
    return 1 if diff["new"] or diff["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
