#!/usr/bin/env python3
"""Newer versions of the tools DocuTraceX pins, that are not its own code and Dependabot does not see: the ones the
installer downloads (setup_portable_python.py) and the ones of the Dynamic image (prepare_dtx.sh). Only looks: a
pin is changed by hand, with its hash and its tests.

    python scripts/tool_updates.py               # the list, as Markdown
    python scripts/tool_updates.py --issue       # open, update or close the issue with it (GitHub, weekly)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import setup_portable_python as sp  # noqa: E402
import tool_notes  # noqa: E402

TITLE = "Tool updates available"
SH = HERE.parent / "docutracex" / "dynamic" / "prepare_dtx.sh"


def image_pins(text: str) -> dict[str, str]:
    return dict(re.findall(r"^([A-Z0-9_]+)=([\w.]+)\s*$", text, re.M))


def watched() -> list[dict]:
    """{name, pin, where, source, tag (versions looked at; group 1 = the version), note}. ``source``: a GitHub
    repository (its tags), pypi:, npm: or nuget:."""
    d = image_pins(SH.read_text(encoding="utf-8"))
    app, img, both = "app", "Dynamic image", "app and Dynamic image"
    v = r"^v?(\d+(?:\.\d+)+)$"
    rows = [
        ("Node.js", sp.NODE_VERSION, app, "nodejs/node", r"^v(22\.\d+\.\d+)$", "LTS branch 22"),
        ("PowerShell", sp.PWSH_VERSION, both, "PowerShell/PowerShell", r"^v(7\.4\.\d+)$", "LTS branch 7.4"),
        ("7-Zip", sp.SEVENZIP_VERSION, app, "ip7z/7zip", v, "opens the samples: soon"),
        ("CFR", sp.CFR_VERSION, app, "leibnitz27/cfr", v, ""),
        ("Java runtime (Temurin 21)", sp.JRE_TAG.removeprefix("jdk-"), app, "adoptium/temurin21-binaries",
         r"^jdk-(21(?:\.\d+)*\+\d+)$", "LTS branch 21"),
        ("GoReSym", sp.GORESYM_VERSION, app, "mandiant/GoReSym", v, ""),
        ("Rizin + rz-ghidra (Cutter)", sp.CUTTER_VERSION, app, "rizinorg/cutter", v, "check the Code tab"),
        ("Kuna", sp.KUNA_VERSION, app, "Noelo-Lab/kuna", v, "Diagnostics offers the newest by itself"),
        ("ILSpy CLI", sp.ILSPY_VERSION, app, "nuget:ilspycmd", v, "a new major may need another .NET runtime"),
        ("de4dot-cex", sp.DE4DOT_TAG, app, sp.DE4DOT_REPO, v, ""),
        ("PyPy 2.7", sp.PYPY_VERSION, app, "pypy/pypy", r"^release-pypy2\.7-v(\d+\.\d+\.\d+)$", "ViperMonkey"),
        ("box-js", sp.BOXJS_VERSION, both, "npm:box-js", v, ""),
        ("FLOSS", sp.FLOSS_LIB.split("==")[1], app, "pypi:flare-floss", v, ""),
        ("capa", sp.CAPA_LIB.split("==")[1], app, "pypi:flare-capa", v, "with its rules, of the same version"),
        ("speakeasy", d["SPEAKEASY"], img, "pypi:speakeasy-emulator", v, "check the Dynamic samples"),
        ("Qiling", d["QILING"], img, "pypi:qiling", v, "check the Dynamic samples"),
        ("STPyV8", d["STPYV8"], img, "pypi:stpyv8", v, ""),
        ("lupa", d["LUPA"], img, "pypi:lupa", v, ""),
    ]
    return [dict(zip(("name", "pin", "where", "source", "tag", "note"), r)) for r in rows]


def key(version: str) -> tuple[tuple[int, ...], ...]:
    """9.1.0 and 9.1 are the same version; 21.0.12+8 (a build number after the +) is newer than 21+35."""
    out = []
    for part in version.split("+"):
        n = [int(x) for x in re.findall(r"\d+", part)]
        while n and n[-1] == 0:
            n.pop()
        out.append(tuple(n))
    return tuple(out)


def _json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "DocuTraceX-tool-updates"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.loads(r.read())


def versions(source: str) -> list[str]:
    kind, _, name = source.rpartition(":")
    if kind == "pypi":
        files = _json(f"https://pypi.org/pypi/{name}/json")["releases"]
        return [v for v, fs in files.items() if any(not f.get("yanked") for f in fs)]
    if kind == "npm":
        return [_json(f"https://registry.npmjs.org/{name}/latest")["version"]]
    if kind == "nuget":
        return _json(f"https://api.nuget.org/v3-flatcontainer/{name}/index.json")["versions"]
    r = subprocess.run(["git", "ls-remote", "--tags", "--refs", f"https://github.com/{name}"],
                       capture_output=True, text=True, timeout=120, check=True)
    return [line.rsplit("refs/tags/", 1)[1] for line in r.stdout.splitlines() if "refs/tags/" in line]


def newest(names: list[str], tag: str) -> str:
    found = [m.group(1) for n in names if (m := re.match(tag, n))]
    return max(found, key=key, default="")


def look(rows: list[dict], get=versions) -> tuple[list[dict], list[str]]:
    """(the ones with a newer version, the ones that could not be looked up)."""
    out, failed = [], []
    for r in rows:
        try:
            last = newest(get(r["source"]), r["tag"])
        except Exception as exc:  # noqa: BLE001
            failed.append(f"{r['name']} ({type(exc).__name__})")
            continue
        if not last:
            failed.append(f"{r['name']} (no version found)")
        elif key(last) > key(r["pin"]):
            out.append({**r, "last": last})
    return out, failed


def link(source: str, last: str) -> str:
    kind, _, name = source.rpartition(":")
    return {"pypi": f"https://pypi.org/project/{name}/{last}/", "npm": f"https://www.npmjs.com/package/{name}",
            "nuget": f"https://www.nuget.org/packages/{name}/{last}"}.get(kind, f"https://github.com/{name}/releases")


def markdown(news: list[dict], failed: list[str], total: int) -> str:
    lines = [f"{len(news)} of the {total} tools with a pinned version have a newer one.", ""]
    if news:
        lines += ["| Tool | In use | Newest | What changes | Used by | To keep in mind |", "|---|---|---|---|---|---|"]
        lines += [f"| {n['name']} | {n['pin'].removeprefix('v')} | [{n['last']}]({link(n['source'], n['last'])}) "
                  f"| {n.get('changes', '')} | {n['where']} | {n['note']} |" for n in news]
        lines += ["", "To update one: change its version and its SHA-256 in `scripts/setup_portable_python.py` (and in "
                      "`docutracex/dynamic/prepare_dtx.sh` if the Dynamic image has it) and open a pull request. The "
                      "`tools` check installs it, and copies already installed are replaced on the next start. For Node.js, "
                      "PowerShell and 7-Zip the pull request opens by itself when the release is a week old."]
    if failed:
        lines += ["", "Could not be looked up this time: " + ", ".join(failed) + "."]
    return "\n".join(lines) + "\n"


def _gh(*args: str, body: str | None = None) -> str:
    r = subprocess.run(["gh", *args, *(["--body-file", "-"] if body is not None else [])], input=body,
                       capture_output=True, text=True, encoding="utf-8", timeout=120)
    if r.returncode:
        raise SystemExit(f"gh {args[0]} {args[1]}: {r.stderr.strip()}")
    return r.stdout.strip()


def issue(news: list[dict], failed: list[str], text: str, gh=_gh) -> str:
    """One open issue at most: opened with the first news, a comment when the list changes, closed when it is empty."""
    mark = hashlib.sha256("\n".join(sorted(f"{n['name']} {n['last']}" for n in news)).encode()).hexdigest()[:16]
    # only the one this task opened: anybody can open an issue with the same title
    mine = [i for i in json.loads(gh("issue", "list", "--state", "open", "--search", f'in:title "{TITLE}"', "--json",
                                     "number,title,body,author", "--limit", "50") or "[]")
            if i["title"] == TITLE and "<!-- tool-updates " in (i.get("body") or "") and (i.get("author") or {}).get("is_bot")]
    number = str(mine[0]["number"]) if mine else ""
    if not news:
        if number and not failed:
            gh("issue", "close", number, "--comment", "Every pinned tool is at its newest version.")
            return "closed"
        return "nothing new"
    body = f"{text}\n<!-- tool-updates {mark} -->\n"
    if not number:
        gh("issue", "create", "--title", TITLE, body=body)
        return "opened"
    if failed or mine[0]["body"].replace("\r", "").strip() == body.strip():
        return "no change"                       # with something not looked up, the list may be short: wait
    gh("issue", "edit", number, body=body)
    if f"<!-- tool-updates {mark} -->" in mine[0]["body"]:
        return "text updated"                    # the same versions: nobody is told again
    gh("issue", "comment", number, body="The list has changed:\n\n" + text)
    return "updated"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--issue", action="store_true", help="open, update or close the GitHub issue (needs gh and a token)")
    args = ap.parse_args()
    rows = watched()
    news, failed = look(rows)
    for n in news:
        n["changes"] = tool_notes.cell(n, key)
    text = markdown(news, failed, len(rows))
    print(text)
    if args.issue:
        print("Issue:", issue(news, failed, text))
    return 1 if len(failed) > len(rows) // 2 else 0


if __name__ == "__main__":
    sys.exit(main())
