"""The ATT&CK techniques of a case, by tactic, each with the findings that support it, and as a layer for ATT&CK Navigator.

They come from the findings (many rules name the technique in the text) and from what capa recognised in the binaries. A finding
marked as a false positive does not count, and YARA hits count once the analyst has marked them, as everywhere else."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from . import attack_ids

_ID = re.compile(r"(?<![\w.])T1\d{3}(?:\.\d{3})?(?![\w]|\.\d)")
_SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}
_COLOR = {"high": "#e5534b", "medium": "#e0a03c", "low": "#7fa8c9", "info": "#b8c4d0"}
_SCORE = {"high": 100, "medium": 60, "low": 30, "info": 10}
_PROOFS = 25


@lru_cache(maxsize=1)
def table() -> dict[str, Any]:
    return json.loads(Path(__file__).with_name("attack_techniques.json").read_text("utf-8"))


def of(finding: dict[str, Any]) -> list[str]:
    """The techniques a finding names, with the numbers in use today."""
    a = finding.get("attack")
    text = " ".join(map(str, a)) if isinstance(a, (list, tuple)) else str(a or "")
    return list(dict.fromkeys(attack_ids.current(t) for t in _ID.findall(f"{text} {finding.get('detail') or ''}")))


def name(technique: str) -> str:
    t = table()["techniques"]
    own = (t.get(technique) or [""])[0]
    parent = (t.get(technique.split(".")[0]) or [""])[0] if "." in technique else ""
    return f"{parent}: {own}" if parent and own else own


def _capa(obj: Any, where: str = "") -> Iterable[tuple[str, str, str]]:
    """(technique, capability, file) of every capa result inside ``obj``."""
    stack = [(obj, where)]
    while stack:
        o, at = stack.pop()
        if isinstance(o, dict):
            at = str(o.get("filename") or o.get("name") or at)
            c = o.get("capa")
            for cap in (c.get("capabilities") or []) if isinstance(c, dict) else []:
                for a in cap.get("attack") or [] if isinstance(cap, dict) else []:
                    if isinstance(a, dict) and a.get("id"):
                        yield attack_ids.current(str(a["id"])), str(cap.get("name") or ""), at
            stack += [(v, at) for v in o.values() if isinstance(v, (dict, list))]
        elif isinstance(o, list):
            stack += [(v, at) for v in o if isinstance(v, (dict, list))]


def build(findings: list[dict[str, Any]], modules: dict[str, Any] | None = None) -> dict[str, Any]:
    """``{version, techniques: [{id, name, severity, count, tactics, proofs}], tactics: [{id, name, techniques: [id…]}]}``."""
    data = table()
    got: dict[str, dict[str, Any]] = {}

    def add(t: str, proof: dict[str, Any]) -> None:
        if t not in data["techniques"]:
            return
        e = got.setdefault(t, {"id": t, "name": name(t), "severity": "info", "count": 0, "confirmed": False, "tactics": data["techniques"][t][1], "proofs": []})
        e["count"] += 1
        e["confirmed"] = e["confirmed"] or proof.get("mark") == "true_positive"
        if _SEV.get(proof["severity"], 3) < _SEV[e["severity"]]:
            e["severity"] = proof["severity"]
        if proof not in e["proofs"]:
            e["proofs"].append(proof)

    for f in findings:
        mark = (f.get("mark") or {}).get("state", "unreviewed")
        if mark == "false_positive" or f.get("silenced"):
            continue
        for t in of(f):
            add(t, {"severity": str(f.get("severity") or "info"), "source": str(f.get("source") or ""), "rule": str(f.get("rule") or ""),
                    "detail": str(f.get("detail") or "")[:300], "location": str(f.get("location") or "")[:200], "mark": mark})
    for t, cap, at in _capa(modules or {}):
        add(t, {"severity": "info", "source": "capa", "rule": "capability", "detail": cap[:300], "location": at[:200], "mark": "unreviewed"})
    for e in got.values():
        e["proofs"] = sorted(e["proofs"], key=lambda p: _SEV.get(p["severity"], 3))[:_PROOFS]
    rows = sorted(got.values(), key=lambda e: (_SEV[e["severity"]], -e["count"], e["id"]))
    return {"version": data["version"], "techniques": rows,
            "tactics": [{"id": tid, "name": label, "techniques": [e["id"] for e in rows if n in e["tactics"]]}
                        for n, (tid, _short, label) in enumerate(data["tactics"]) if any(n in e["tactics"] for e in rows)]}


def of_case(analysis_id: str) -> dict[str, Any]:
    from . import marks as marks_service
    from .storage import CasePaths, read_json
    paths = CasePaths(analysis_id)
    found = marks_service.apply(marks_service.case_findings(paths), marks_service.read_marks(paths))["findings"]
    ran = ((read_json(paths.manifest) or {}).get("analysis") or {}).get("modules_run") or []
    return build(found, {m: read_json(paths.subresult(m)) for m in ran if m not in ("findings", "iocs", "yara", "ml")})


def layer(view: dict[str, Any], title: str, analysis_id: str = "", sha256: str = "") -> dict[str, Any]:
    """The layer that ATT&CK Navigator opens (format 4.5)."""
    techniques = []
    parents = {e["id"].split(".")[0] for e in view["techniques"] if "." in e["id"]}
    for e in view["techniques"]:
        proofs = "\n".join(f"[{p['severity']}] {p['source']}: {p['detail']}" for p in e["proofs"][:8])
        techniques.append({"techniqueID": e["id"], "score": _SCORE[e["severity"]], "color": _COLOR[e["severity"]], "enabled": True, "comment": proofs[:2000],
                           "showSubtechniques": e["id"] in parents, "metadata": [{"name": "findings", "value": str(e["count"])}]})
    have = {e["id"] for e in view["techniques"]}
    techniques += [{"techniqueID": p, "enabled": True, "showSubtechniques": True} for p in sorted(parents - have)]
    meta = [{"name": k, "value": v} for k, v in (("case", analysis_id), ("sha256", sha256)) if v]
    return {"name": title[:120], "versions": {"attack": view["version"].split(".")[0], "navigator": "5.1.0", "layer": "4.5"}, "domain": "enterprise-attack",
            "description": "What DocuTraceX found in the file by static analysis. The colour is the highest severity of the findings.",
            "techniques": techniques, "metadata": meta, "hideDisabled": False, "sorting": 3,
            "gradient": {"colors": [_COLOR["info"], _COLOR["medium"], _COLOR["high"]], "minValue": 0, "maxValue": 100},
            "legendItems": [{"label": f"{s} finding" if s != "info" else "context or capa capability", "color": c} for s, c in _COLOR.items()]}


def layer_bytes(analysis_id: str, manifest: dict[str, Any]) -> tuple[bytes, str]:
    orig = manifest.get("original") or {}
    fn = str(orig.get("filename") or "case")
    doc = layer(of_case(analysis_id), f"DocuTraceX: {fn}", analysis_id, str((orig.get("hashes") or {}).get("sha256") or ""))
    stem = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in Path(fn).stem)[:60] or "case"
    return json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8"), f"attack_{stem}.json"
