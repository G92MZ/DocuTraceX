"""What a newer version of a pinned tool brings, in a few lines, from the notes its project publishes. For the issue
of ``tool_updates.py``. The text is other people's: it goes in as plain text, without links, mentions or HTML."""

from __future__ import annotations

import json
import os
import re
import urllib.request

ITEMS, LONGEST = 3, 150
_VERSION = r"^v?(\d+(?:\.\d+)+)$"
# projects whose notes are not the releases of the repository the version is read from
REPO = {"ILSpy CLI": "icsharpcode/ILSpy", "box-js": "CapacitorSet/box-js", "FLOSS": "mandiant/flare-floss",
        "capa": "mandiant/capa", "speakeasy": "mandiant/speakeasy", "Qiling": "qilingframework/qiling",
        "STPyV8": "cloudflare/stpyv8"}
LUPA = "https://raw.githubusercontent.com/scoder/lupa/master/CHANGES.rst"
PYPY = "https://raw.githubusercontent.com/pypy/pypy/release-pypy2.7-v{v}/pypy/doc/release-v{v}.rst"
JAVA = "https://api.adoptium.net/v3/info/release_notes/jdk-{v}"
_NOISE = re.compile(r"first contribution|full changelog|^bump |^update dependency|sha-?256|^[0-9a-f]{40,}|^merge |"
                    r"\.(?:zip|msi|exe|tar\.\w+|deb|rpm|pkg|whl)$", re.IGNORECASE)
_SECURITY = re.compile(r"\bCVE-\d|security|vulnerab", re.IGNORECASE)

_PYPY_OURS = re.compile(r"2\.7|openssl|libexpat|^windows", re.IGNORECASE)      # its notes cover Python 3 and every system

_ILSPY_OURS = re.compile(r"ilspycmd|command.line|decompil|\bC#|\.NET\b|CVE-\d|crash", re.IGNORECASE)      # not its window


def fetch(url: str) -> str:
    head = {"User-Agent": "DocuTraceX-tool-updates"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        head["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=head), timeout=40) as r:
        return r.read(4_000_000).decode("utf-8", "replace")


def plain(text: str) -> str:
    """One line of plain text: nothing GitHub would turn into a link, a mention, a reference or a table cell."""
    t = re.sub(r"<!--.*?-->|<[^>\n]*>", " ", text, flags=re.DOTALL)
    t = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", t)
    t = re.sub(r"\[+([^\[\]]*)\]\([^)]*\)\]?", r"\1", t)
    t = re.sub(r"\s+by @\S+ in \S+|\bhttps?://\S+|\bwww\.\S+", " ", t)
    t = re.sub(r"^\s*(?:\(SEMVER-\w+\)\s*)?\[?[0-9a-f]{7,40}\]?\s*[-:]\s*", "", t.replace("`", "").replace("*", ""))
    t = re.sub(r"\(\s*:issue:'?[^\s,)]*(?:,\s*:issue:'?[^\s,)]*)*\)", " ", t)
    t = re.sub(r"\(?(?:\bGH|[\w.-]+/[\w.-]+)?#\d+\)?:?", " ", t)
    t = re.sub(r"[<>|\\\[\]]", " ", t).replace("@", "")
    t = re.sub(r"^\W*PR\s+(?=\S)", "", re.sub(r"\(\s*[,;]?\s*\)", " ", t))
    t = re.sub(r"\s+([.,;:])", r"\1", re.sub(r"\s+", " ", t)).strip(" -–:;,")
    return t if len(t) <= LONGEST else t[:LONGEST].rsplit(" ", 1)[0].rstrip(" ,;:.") + "…"


def bullets(text: str) -> list[str]:
    """The list items of some notes (Markdown or reST), with their continuation lines."""
    out: list[str] = []
    going = False
    for line in text.replace("\r", "").split("\n"):
        if m := re.match(r"\s{0,3}[-*+]\s+(\S.*)", line):
            out.append(m.group(1))
            going = True
        elif going and re.match(r"\s{2,}[^\s*+-]", line):
            out[-1] += " " + line.strip()
        else:
            going = False
    return out


def summary(texts: list[str], first: re.Pattern = _SECURITY) -> list[str]:
    """The first items, the ones that matter most (security, unless told) before the rest."""
    found: list[str] = []
    for text in texts:
        for b in bullets(text):
            p = plain(b)
            if len(p) > 12 and not _NOISE.search(p) and p not in found:
                found.append(p)
    return sorted(found, key=lambda p: not first.search(p))[:ITEMS]


def _sections(text: str) -> list[tuple[str, str]]:
    """(version, notes) of a changelog whose headings are ``2.9 (date)`` underlined."""
    parts = re.split(r"^(\d+(?:\.\d+)+)\b[^\n]*\n[-=~]{3,}\n", text, flags=re.MULTILINE)
    return list(zip(parts[1::2], parts[2::2], strict=True))


def notes(row: dict, key, get=fetch) -> tuple[list[str], int]:
    """(what changes, how many versions there are from the one in use to the newest; 0 = not known)."""
    name, last = row["name"], row["last"]
    if name.startswith("Java"):
        found = json.loads(get(JAVA.format(v=last.replace("+", "%2B")))).get("release_notes") or []
        items = [f"{n['title']} ({n.get('component') or 'other'})" for n in found
                 if n.get("title") and not re.match(r"bump |update version|\W*backport", n["title"], re.IGNORECASE)]
        first = sorted(items, key=lambda t: "security-libs" not in t)
        return ([f"{len(items)} fixes"] if items else []) + [plain(t) for t in first[:ITEMS - 1]], 0
    if name.startswith("PyPy"):
        log = re.split(r"^Changelog\n=+\n", get(PYPY.format(v=last)), flags=re.MULTILINE)[-1]
        return summary([re.split(r"^Python 3[^\n]*\n-+\n", log, flags=re.MULTILINE)[0]], _PYPY_OURS), 0
    if name == "lupa":
        every = _sections(get(LUPA))
    else:
        repo = REPO.get(name, row["source"])
        pattern = _VERSION if name in REPO else row["tag"]
        every = [(m.group(1), r.get("body") or "")
                 for r in json.loads(get(f"https://api.github.com/repos/{repo}/releases?per_page=100"))
                 if not r.get("draft") and not r.get("prerelease") and (m := re.match(pattern, r["tag_name"]))]
    new = sorted(((v, t) for v, t in every if key(row["pin"]) < key(v) <= key(last)), key=lambda x: key(x[0]), reverse=True)
    return summary([t for _, t in new], _ILSPY_OURS if name.startswith("ILSpy") else _SECURITY), len(new)


def cell(row: dict, key, get=fetch) -> str:
    """The table cell; the link of the version is always there for the rest."""
    try:
        items, count = notes(row, key, get)
    except Exception:  # noqa: BLE001  (the list of versions matters more than their notes)
        items, count = [], 0
    if not items:
        return "no summary: see its notes"
    return "<br>".join([f"• {i}" for i in items] + ([f"({count} versions since the one in use, the newest first)"] if count > 1 else []))
