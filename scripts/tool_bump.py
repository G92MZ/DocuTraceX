#!/usr/bin/env python3
"""The pull request that changes a pin, for the tools where that is mechanical: Node.js, PowerShell and 7-Zip, each
within its own branch. The version, its hashes as the project publishes them, VERSION and the changelog. Nobody but
the owner merges it.

    python scripts/tool_bump.py             # change the files here, and say what changed
    python scripts/tool_bump.py --publish   # and open or renew the pull request (GitHub, weekly)

A release has to be some days old: a bad or tampered one is usually withdrawn in the first ones.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tool_updates as tu

ROOT = HERE.parent
MIN_DAYS = 7
BRANCH = "tools/auto-update"
PINS = ("scripts/setup_portable_python.py", "docutracex/dynamic/prepare_dtx.sh", "docutracex/dynamic/hardening.py")
NAMES = ("Node.js", "PowerShell", "7-Zip")
CHECKS = ("security.yml", "tools.yml", "false-positives.yml")
_SHA = re.compile(r"[0-9a-f]{64}")


def fetch(url: str) -> bytes:
    head = {"User-Agent": "DocuTraceX-tool-bump"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        head["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=head), timeout=120) as r:
        return r.read()


def hash_list(data: bytes) -> dict[str, str]:
    """{file: sha256} of a ``sha256sum`` list, UTF-8 or UTF-16 (PowerShell's)."""
    text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8-sig")
    out = {}
    for line in text.splitlines():
        h, _, name = line.strip().partition(" ")
        if _SHA.fullmatch(h.lower()) and name.strip():
            out[name.strip().lstrip("*").removeprefix("./")] = h.lower()
    return out


def _release(repo: str, tag: str, get) -> dict:
    return json.loads(get(f"https://api.github.com/repos/{repo}/releases/tags/{tag}"))


def published(name: str, version: str, get=fetch) -> tuple[str, dict[str, str]]:
    """(the day it came out, {file: sha256}) of a release."""
    if name == "Node.js":
        day = next(r["date"] for r in json.loads(get("https://nodejs.org/dist/index.json")) if r["version"] == f"v{version}")
        return day, hash_list(get(f"https://nodejs.org/dist/v{version}/SHASUMS256.txt"))
    if name == "PowerShell":
        rel = _release("PowerShell/PowerShell", f"v{version}", get)
        return rel["published_at"][:10], hash_list(get(
            f"https://github.com/PowerShell/PowerShell/releases/download/v{version}/hashes.sha256"))
    msi = f"7z{version.replace('.', '')}-x64.msi"                       # 7-Zip publishes no list: GitHub's own digest
    rel = _release("ip7z/7zip", version, get)
    digest = next(a["digest"] for a in rel["assets"] if a["name"] == msi).removeprefix("sha256:")
    got = hashlib.sha256(get(f"https://github.com/ip7z/7zip/releases/download/{version}/{msi}")).hexdigest()
    if got != digest:
        raise ValueError(f"{msi}: its hash is not the one GitHub gives")
    return rel["published_at"][:10], {msi: got}


def _put(text: str, old: str, new: str, times: int = 1) -> str:
    if text.count(old) != times:
        raise ValueError(f"{old[:60]!r} is {text.count(old)} times in the file, not {times}")
    return text.replace(old, new)


def change(name: str, old: str, new: str, hashes: dict[str, str], setup: str, image: str, checks: str) -> tuple[str, str, str]:
    """The installer, the image script and the image checks with the new version. Raises when a hash is missing or a line is not as expected."""
    if name == "7-Zip":
        o, n = old.replace(".", ""), new.replace(".", "")
        was = re.search(r'^SEVENZIP_SHA256 = "([0-9a-f]{64})"', setup, re.MULTILINE).group(1)
        setup = _put(setup, f'SEVENZIP_VERSION = "{old}"', f'SEVENZIP_VERSION = "{new}"')
        setup = _put(setup, f"/download/{old}/7z{o}-x64.msi", f"/download/{new}/7z{n}-x64.msi")
        setup = setup.replace(f"7z{o}-extra.7z", f"7z{n}-extra.7z")
        return _put(setup, was, hashes[f"7z{n}-x64.msi"]), image, checks
    var, prefix = ("NODE_VERSION", f"node-v{old}-") if name == "Node.js" else ("PWSH_VERSION", f"powershell-{old}-")
    setup = _put(setup, f'{var} = "{old}"', f'{var} = "{new}"')
    rows = [m for m in re.finditer(r'"([^"\n]+)": "([0-9a-f]{64})"', setup) if m.group(1).lower().startswith(prefix)]
    if len(rows) != 6:
        raise ValueError(f"{name}: {len(rows)} hashes in the installer, not 6")
    for m in rows:
        file = m.group(1).replace(old, new)
        setup = _put(setup, m.group(0), f'"{file}": "{hashes[file]}"')
    if name == "PowerShell":
        image = _put(image, f"PWSH={old}\n", f"PWSH={new}\n")
        checks = _put(checks, f'("PowerShell", "{old}")', f'("PowerShell", "{new}")')
        for var, arch in (("X64", "x64"), ("ARM64", "arm64")):
            image = re.sub(rf"^PWSH_SHA256_{var}=[0-9a-f]{{64}}$",
                           f"PWSH_SHA256_{var}={hashes[f'powershell-{new}-linux-{arch}.tar.gz']}", image, flags=re.MULTILINE)
    return setup, image, checks


def next_version(version: str) -> str:
    a, b, c = version.strip().split(".")
    return f"{a}.{b}.{int(c) + 1}"


def changelog(text: str, version: str, day: str, done: list[dict], number: str) -> str:
    names = ", ".join(f"{d['name']} {d['last']}" for d in done)
    entry = (f"## {version} — {day} (#{number})\n\n**Tools updated: {names}**\n\n"
             + "".join(f"- {d['name']} {d['pin']} → {d['last']}, downloaded once on the next start.\n" for d in done) + "\n")
    at = re.search(r"^## \d", text, re.MULTILINE).start()
    return text[:at] + entry + text[at:]


def wanted(today: dt.date, look=tu.look, get=fetch) -> tuple[list[dict], list[str]]:
    """(what to change, with its hashes; why the rest waits)."""
    news, failed = look([r for r in tu.watched() if r["name"] in NAMES])
    out, wait = [], [f"not looked up: {f}" for f in failed]
    for n in news:
        try:
            day, hashes = published(n["name"], n["last"], get)
        except Exception as exc:  # noqa: BLE001
            wait.append(f"{n['name']} {n['last']}: {type(exc).__name__}: {exc}")
            continue
        age = (today - dt.date.fromisoformat(day)).days
        if age < MIN_DAYS:
            wait.append(f"{n['name']} {n['last']} came out {age} day(s) ago: it waits until it is {MIN_DAYS} days old")
        else:
            out.append({**n, "day": day, "hashes": hashes})
    return out, wait


def apply(done: list[dict], today: dt.date, root: Path = ROOT, number: str = "PR") -> str:
    """Change the files; the new version of DocuTraceX."""
    files = [root / f for f in PINS]
    texts = [f.read_text(encoding="utf-8") for f in files]
    for d in done:
        texts = list(change(d["name"], d["pin"], d["last"], d["hashes"], *texts))
    version = next_version((root / "VERSION").read_text(encoding="utf-8"))
    log = changelog((root / "CHANGELOG.md").read_text(encoding="utf-8"), version, today.isoformat(), done, number)
    for f, text in (*zip(files, texts, strict=True), (root / "CHANGELOG.md", log), (root / "VERSION", version)):
        f.write_text(text, encoding="utf-8", newline="\n")
    return version


def body(done: list[dict]) -> str:
    rows = "\n".join(f"| {d['name']} | {d['pin']} | {d['last']} | {d['day']} |" for d in done)
    return ("Opened by the weekly `tool-updates` task.\n\n| Tool | In use | New | Released |\n|---|---|---|---|\n" + rows
            + "\n\nThe hashes are the ones each project publishes (7-Zip: GitHub's digest of the file, compared with the "
              "file). `tools` installs them for real on Windows and Linux, and `security` runs the test suite: look at "
              "both before merging. Installed copies are replaced on the next start.\n")


def run(*cmd: str, text: str | None = None) -> str:
    r = subprocess.run(cmd, input=text, capture_output=True, text=True, encoding="utf-8", timeout=180, cwd=ROOT, check=False)
    if r.returncode:
        raise SystemExit(f"{' '.join(cmd[:3])}: {(r.stderr or r.stdout).strip()}")
    return r.stdout.strip()


def publish(done: list[dict], today: dt.date) -> str:
    """One pull request at most, always on top of main. The checks are started by hand: what GitHub's own token
    pushes does not start them."""
    title = "Tools updated: " + ", ".join(f"{d['name']} {d['last']}" for d in done)
    found = json.loads(run("gh", "pr", "list", "--head", BRANCH, "--base", "main", "--state", "open",
                           "--json", "number,title,mergeable,isCrossRepository") or "[]")
    mine = next((p for p in found if not p["isCrossRepository"]), None)
    if mine and mine["title"] == title and mine["mergeable"] != "CONFLICTING":
        return f"#{mine['number']} is already open with these versions"
    run("git", "checkout", "-B", BRANCH)
    number = str(mine["number"]) if mine else ""
    apply(done, today, number=number or "PR")
    files = (*PINS, "CHANGELOG.md", "VERSION")
    who = ("-c", "user.name=github-actions[bot]", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com")
    run("git", "add", *files)
    run("git", *who, "commit", "-m", title)
    run("git", "push", "--force", "origin", BRANCH)
    if mine:
        run("gh", "pr", "edit", number, "--title", title, "--body-file", "-", text=body(done))
    else:
        try:
            url = run("gh", "pr", "create", "--head", BRANCH, "--base", "main", "--title", title, "--body-file", "-", text=body(done))
        except SystemExit as exc:
            if "not permitted to create" in str(exc):
                raise SystemExit("::error::The pull request could not be opened. Turn on Settings → Actions → General → "
                                 "\"Allow GitHub Actions to create and approve pull requests\", and run this again.") from exc
            raise
        number = url.rsplit("/", 1)[-1]
        log = ROOT / "CHANGELOG.md"
        log.write_text(log.read_text(encoding="utf-8").replace("(#PR)", f"(#{number})", 1), encoding="utf-8", newline="\n")
        run("git", "add", "CHANGELOG.md")
        run("git", *who, "commit", "-m", "Changelog: PR number")
        run("git", "push", "origin", BRANCH)
    for w in CHECKS:
        run("gh", "workflow", "run", w, "--ref", BRANCH)
    return f"#{number} {'renewed' if mine else 'opened'}: {title}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--publish", action="store_true", help="open or renew the pull request (needs git, gh and a token)")
    args = ap.parse_args()
    today = dt.datetime.now(dt.UTC).date()
    done, wait = wanted(today)
    for w in wait:
        print("Waits:", w)
    if not done:
        print("Nothing to change.")
        return 0
    if args.publish:
        print(publish(done, today))
    else:
        print("DocuTraceX", apply(done, today), "·", ", ".join(f"{d['name']} {d['pin']} → {d['last']}" for d in done))
    return 0


if __name__ == "__main__":
    sys.exit(main())
