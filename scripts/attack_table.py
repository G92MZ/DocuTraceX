"""Writes docutracex/attack_techniques.json (names and tactics of the ATT&CK techniques) from MITRE's own data.

    python scripts/attack_table.py enterprise-attack.json      # from github.com/mitre-attack/attack-stix-data

Only identifiers, names and tactics are kept. When the version changes, look at docutracex/attack_ids.py too: it has the numbers
that were withdrawn."""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "docutracex" / "attack_techniques.json"


def table(bundle: dict) -> dict:
    objs = [o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    tactics = {o["id"]: o for o in objs if o["type"] == "x-mitre-tactic"}
    order = next(o for o in objs if o["type"] == "x-mitre-matrix")["tactic_refs"]
    out = {"version": next(o["x_mitre_version"] for o in objs if o["type"] == "x-mitre-collection"),
           "tactics": [[tactics[t]["external_references"][0]["external_id"], tactics[t]["x_mitre_shortname"], tactics[t]["name"]] for t in order]}
    pos = {t[1]: n for n, t in enumerate(out["tactics"])}
    rows = {}
    for o in objs:
        if o["type"] == "attack-pattern":
            rows[o["external_references"][0]["external_id"]] = [o["name"], sorted(pos[k["phase_name"]] for k in o.get("kill_chain_phases") or []
                                                                                 if k["phase_name"] in pos)]
    out["techniques"] = dict(sorted(rows.items()))
    return out


def dump(t: dict) -> str:
    rows = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in t["techniques"].items())
    return f'{{"version": {json.dumps(t["version"])},\n "tactics": {json.dumps(t["tactics"])},\n "techniques": {{\n{rows}\n }}}}\n'


if __name__ == "__main__":
    OUT.write_text(dump(table(json.loads(Path(sys.argv[1]).read_text("utf-8")))), "utf-8", newline="\n")
