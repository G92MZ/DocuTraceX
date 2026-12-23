"""Writes the tables of the script rules into ``docs/detection-rules.md`` from the code, so the document never falls behind.

    python scripts/rules_doc.py            rewrite the tables
    python scripts/rules_doc.py --check    exit 1 when they are out of date (the test suite does this too)
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DOC = ROOT / "docs" / "detection-rules.md"
BEGIN, END = "<!-- rules:begin (python scripts/rules_doc.py) -->", "<!-- rules:end -->"


def tables() -> str:
    from docutracex.parsers import command_rules as cr
    from docutracex.parsers import script_rules as sr
    names = {sr.JS: "JavaScript", sr.PS: "PowerShell", sr.VBS: "VBScript", sr.BAT: "Batch", sr.PY: "Python", sr.JAVA: "Java"}
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}

    def row(rid: str, sev: str, attack: str, tag: str, label: str) -> str:
        return f"| `{rid}` | {sev} | {attack or '—'} | {sr.TAGS.get(tag) or "—"} | {label.replace('|', chr(92) + '|')} |"

    def table(rows: list[tuple[str, str, str, str, str]]) -> list[str]:
        rows = sorted(rows, key=lambda r: (order[r[1]], r[0]))
        return ["| Rule | Severity | ATT&CK | Step | Behaviour |", "|---|---|---|---|---|", *(row(*r) for r in rows), ""]
    out = []
    for lang, name in names.items():
        rows = [(r[0], *r[2:6]) for r in sr._RULES if lang in r[1]] + [(c[0], *c[2:6]) for c in sr._COMBOS if lang in c[1]]
        out += [f"### {name} ({len(rows)})", "", *table(rows)]
    out += [f"### Windows commands ({len(cr.RULES)})", "",
            "Looked for in every script language that can start a command, in the scripts of other languages and in the strings of programs.",
            "", *table([r[:5] for r in cr.RULES])]
    out += [f"### Unix and macOS commands ({len(cr.UNIX_RULES)})", "", *table([r[:5] for r in cr.UNIX_RULES])]
    return "\n".join(out).rstrip() + "\n"


def render(text: str) -> str:
    head, rest = text.split(BEGIN, 1)
    _old, tail = rest.split(END, 1)
    return f"{head}{BEGIN}\n\n{tables()}\n{END}{tail}"


def main() -> int:
    old = DOC.read_text(encoding="utf-8")
    new = render(old)
    if "--check" in sys.argv[1:]:
        if new != old:
            print("docs/detection-rules.md is out of date: run python scripts/rules_doc.py")
        return int(new != old)
    DOC.write_text(new, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
