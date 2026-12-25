#!/usr/bin/env python3
"""The own VBA p-code reader over a folder of documents: what it writes back against the source each one carries.

    python scripts/pcode_check.py C:\\samples\\office

One line per document with something to say: a compiled code that its source does not show (VBA stomping, or a line
this reader gets wrong: the lines are printed) or lines it could not write back. Nothing is executed."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    logging.disable(logging.CRITICAL)
    from docutracex.parsers import vba_pcode
    docs = lines = odd = unread = 0
    for path in sorted(p for a in argv for p in ([Path(a)] if Path(a).is_file() else Path(a).rglob("*")) if p.is_file()):
        with path.open("rb") as f:
            if f.read(4) not in (b"\xd0\xcf\x11\xe0", b"PK\x03\x04"):
                continue
        mods = [m for m in vba_pcode.read(path)["modules"] if m["lines"]]
        docs += bool(mods)
        for m in mods:
            lines += m["lines"]
            unread += m["unread"]
            if vba_pcode.differs(m) or m["unread"]:
                odd += 1
                print(f"{path}: {m['name']}: {m['lines']} line(s), {len(m['only_pcode'])} not in the source"
                      f"{' (it has none)' if not m['source_lines'] else ''}, {m['unread']} not written back")
                for x in m["only_pcode"][:5]:
                    print(f"    {x.strip()[:160]}")
    print(f"{docs} document(s) with compiled code, {lines} line(s): {odd} module(s) with something above, {unread} line(s) not written back")
    return 1 if odd else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
