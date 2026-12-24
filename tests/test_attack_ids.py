"""ATT&CK numbers: none of the withdrawn ones in the rules, and the ones of other tools brought up to date."""

from __future__ import annotations

import re
from pathlib import Path

from docutracex import attack_ids

ROOT = Path(__file__).resolve().parents[1]


def test_no_rule_uses_a_withdrawn_number() -> None:
    old = []
    for p in sorted((ROOT / "docutracex").rglob("*")):
        if p.suffix in (".py", ".yml", ".js") and p.name != "attack_ids.py" and p.is_file():
            for m in re.finditer(r"\bT1\d{3}(?:\.\d{3})?\b", p.read_text(encoding="utf-8", errors="replace")):
                if m[0] in attack_ids.RENUMBERED:
                    old.append(f"{p.relative_to(ROOT)}: {m[0]} is now {attack_ids.current(m[0])}")
    assert old == []


def test_the_table_leads_to_numbers_in_use() -> None:
    assert attack_ids.current("T1562.001") == "T1685" and attack_ids.current("T1059.001") == "T1059.001"
    assert not set(attack_ids.RENUMBERED.values()) & set(attack_ids.RENUMBERED)
