"""Writes the tables of the script rules into ``docs/detection-rules.md`` from the code, so the document never falls behind.

    python scripts/rules_doc.py            rewrite the tables
    python scripts/rules_doc.py --check    exit 1 when they are out of date (the test suite does this too)
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DOC = ROOT / "docs" / "detection-rules.md"
BEGIN, END = "<!-- rules:begin (python scripts/rules_doc.py) -->", "<!-- rules:end -->"
F_BEGIN, F_END = "<!-- files:begin (python scripts/rules_doc.py) -->", "<!-- files:end -->"
# the engines whose rules are written next to the code that finds them
FILES = [("PDF", ["pdf", "pdf_tools", "pdf_rules"]), ("Office documents", ["office", "office_rules", "ole_legacy", "vba_tools", "oletools_suite", "embedscan"]), ("RTF", ["rtf"]), ("OneNote", ["onenote"]),
         ("Shortcuts and the files that act like one", ["shortcut", "bait_files", "../invite"]), ("Installers (MSI)", ["msi"]),
         ("Windows programs", ["pe", "pe_rules"]), ("Structure of programs (PE, ELF, Mach-O) with LIEF", ["lief_info"]),
         ("Web pages", ["../htmlpage"]), ("Extensions, packages and repositories for developers", ["../devpkg", "../autostart"]), ("E-mail and the HTML it brings", ["mail", "mail_rules"]),
         (".NET programs", ["../dotnet/__init__"]), ("Go programs", ["../golang/__init__", "../golang/telltales"]), ("Network checks (only when you ask for one)", ["../netcheck/page", "../netcheck/domain", "../netcheck/ipinfo", "../netcheck/__init__"])]
_SEVERITIES = ("high", "medium", "low", "info")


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


def _words(node: ast.AST) -> str:
    """The text of a message, with … where the code puts a value."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ""
    if isinstance(node, ast.JoinedStr):
        return "".join(_words(v) if isinstance(v, ast.Constant) else "…" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _words(node.left) + _words(node.right)
    if isinstance(node, ast.IfExp):
        one, two = _words(node.body), _words(node.orelse)
        return f"{one} /{'' if two[:1] == ' ' else ' '}{two}" if one.strip() and two.strip() else one or two
    return "…"


def written_in(module: str) -> list[tuple[str, str, str, str]]:
    """(rule, severities, ATT&CK, message) of every finding a module writes: a call or a tuple that starts with the name of the
    rule and its severity."""
    out: dict[str, tuple[set[str], set[str], str]] = {}
    tree = ast.parse((ROOT / "docutracex" / "parsers" / f"{module}.py").read_text(encoding="utf-8"))
    given: dict[int, dict[str, set[str]]] = {}                  # line of a call: what each variable of its function can be worth
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef):
            can: dict[str, set[str]] = {}
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and len(n.targets) == 1:
                    pairs = zip(n.targets[0].elts, n.value.elts) if isinstance(n.targets[0], ast.Tuple) and isinstance(n.value, ast.Tuple) else [(n.targets[0], n.value)]
                    for t, v in pairs:
                        if isinstance(t, ast.Name):
                            can.setdefault(t.id, set()).update(c.value for c in ast.walk(v) if isinstance(c, ast.Constant) and c.value in _SEVERITIES)
            for line in range(fn.lineno, (fn.end_lineno or fn.lineno) + 1):
                given[line] = can
    # the ones written as a record: {"rule": …, "severity": …, "detail": …, "attack": …}
    for node in ast.walk(tree):
        rec = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)} if isinstance(node, ast.Dict) else {}
        if not {"rule", "severity", "detail"} <= set(rec):
            continue
        found = {n.value for n in ast.walk(rec["severity"]) if isinstance(n, ast.Constant) and n.value in _SEVERITIES}
        attack = {rec["attack"].value} if isinstance(rec.get("attack"), ast.Constant) and rec["attack"].value else set()
        for rid in {n.value for n in ast.walk(rec["rule"]) if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(r"[a-z][a-z0-9]*[_:][a-z0-9_]+", n.value)}:
            out[rid] = (found, attack, _words(rec["detail"]))
    for node in ast.walk(tree):
        args = node.args if isinstance(node, ast.Call) else node.elts if isinstance(node, ast.Tuple) else []
        if len(args) < 3 or not (isinstance(args[0], ast.Constant) and isinstance(args[0].value, str) and re.fullmatch(r"[a-z][a-z0-9]*(?:[_:][a-z0-9]+)+", args[0].value)):
            continue
        found = {n.value for n in ast.walk(args[1]) if isinstance(n, ast.Constant) and n.value in _SEVERITIES} if not isinstance(args[1], ast.Compare) else set()
        if not found and not isinstance(args[1], (ast.Name, ast.Subscript)):
            continue
        if isinstance(args[1], ast.Name):
            found = given.get(node.lineno, {}).get(args[1].id, set())
        rest = list(args[2:]) + [k.value for k in getattr(node, "keywords", [])]
        attack = {n.value for a in rest for n in ast.walk(a) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                  and re.fullmatch(r"T\d{4}(?:\.\d{3})?", n.value)}
        said = next((w for w in map(_words, rest) if len(w.strip(" …")) > 6 and not re.fullmatch(r"T\d{4}(?:\.\d{3})?", w)), "")
        if not said:
            continue
        old = out.get(args[0].value, (set(), set(), ""))
        out[args[0].value] = (old[0] | found, old[1] | attack, old[2] or said)
    return [(rid, " / ".join(s for s in _SEVERITIES if s in sev) or "varies", ", ".join(sorted(att)) or "—",
             re.sub(r"\s+", " ", said).strip()[:220]) for rid, (sev, att, said) in out.items()]


def file_tables() -> str:
    out = []
    for title, modules in FILES:
        rows = sorted({r[0]: r for m in modules for r in written_in(m)}.values(), key=lambda r: (_SEVERITIES.index(r[1].split(" / ")[0])
                                                                                            if r[1] != "varies" else 9, r[0]))
        out += [f"### {title} ({len(rows)})", "", "| Rule | Severity | ATT&CK | What it says |", "|---|---|---|---|",
                *("| `{}` | {} | {} | {} |".format(r[0], r[1], r[2], r[3].replace("|", chr(92) + "|")) for r in rows), ""]
    from docutracex.codeanalysis.capabilities import RULES
    caps = sorted(RULES, key=lambda r: (_SEVERITIES.index(r.get("with_string") or r["severity"]), r["id"]))
    out += [f"### What the code of a program can do (Go and native, {len(caps)})", "",
            "Each needs the call and something else beside it: a second call, a text or a decrypted value. A Go team library calling its own package (golang.org/x/sys/windows loading its DLLs) does not count; "  "a value decrypted by guessing a one-byte XOR counts only when it reads as text. Shown in the Binary tab.", "",
            "| Capability | Severity | ATT&CK | What it says |", "|---|---|---|---|",
            *(f"| `{r['id']}` | {r['severity']}{', ' + r['with_string'] + ' with a telling text' if r.get('with_string') else ''} | {r['attack']} | {r['name']}"
              f"{' (only with a text that shows it)' if r.get('need_string') else ''} |" for r in caps), ""]
    import yaml
    rows = yaml.safe_load((ROOT / "docutracex" / "rules" / "email" / "core.yml").read_text(encoding="utf-8"))["rules"]
    rows = sorted((r for r in rows if r.get("score", 0) >= 0), key=lambda r: (_SEVERITIES.index(r.get("severity", "info")), r["id"]))
    out += [f"### E-mail engine: `rules/email/core.yml` ({len(rows)})", "", "Their score adds to the verdict of the message.", "",
            "| Rule | Severity | Score | ATT&CK | What it says |", "|---|---|---|---|---|",
            *(f"| `{r['id']}` | {r.get('severity', 'info')} | {r.get('score', 0)} | {', '.join(r.get('attack') or []) or '—'} | "
              + str(r.get("title", "")).replace("|", chr(92) + "|") + " |" for r in rows), ""]
    return "\n".join(out).rstrip() + "\n"


def render(text: str) -> str:
    for begin, end, made in ((BEGIN, END, tables), (F_BEGIN, F_END, file_tables)):
        head, rest = text.split(begin, 1)
        _old, tail = rest.split(end, 1)
        text = f"{head}{begin}\n\n{made()}\n{end}{tail}"
    return text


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
