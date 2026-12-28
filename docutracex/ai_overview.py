"""``get_case_overview``: what every analysis of a case found, in one bounded answer.

The AI tools give each part whole; a model that starts on a case needs the opposite: a little of everything, so
it knows what there is and where to look. This gathers the essentials of each part (the gravest findings grouped
by rule, the indicators that matter, the C2, the stages, what the scripts download, the dynamic runs…), what has
**not** been run, what failed, and the tool that gives each part whole.

The answer stays under ``MAX_OVERVIEW`` characters whatever the case: every list says how many it leaves out and
shrinks when the whole is too long. Nothing is judged here: severities, scores and verdicts are the analyses' own.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from typing import Any

from . import ai_tools
from .storage import CasePaths, read_json

MAX_OVERVIEW = 20000
_SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}
_TECHNIQUE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_VERDICT = {"malicious": 0, "suspicious": 1}


class Few(list):
    """A list of which the answer shows the first ``show``; the parent says how many are left out."""

    def __init__(self, items: Any, show: int) -> None:
        super().__init__(items)
        self.show = show


def _short(value: Any, n: int = 200) -> str:
    s = " ".join(str(value if value is not None else "").split())
    return s if len(s) <= n else s[:n] + "…"


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def _render(o: Any, scale: float) -> Any:
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            out[k] = _render(v, scale)
            if isinstance(v, Few) and len(v) > len(out[k]):
                out[f"{k}_not_shown"] = len(v) - len(out[k])
        return out
    if isinstance(o, Few):
        return [_render(x, scale) for x in o[:max(1, int(o.show * scale))]]
    if isinstance(o, list):
        return [_render(x, scale) for x in o]
    return o


# --- the parts ------------------------------------------------------------------------
def _case(cid: str, paths: CasePaths) -> dict[str, Any]:
    s = ai_tools.case_summary(cid)
    det = s.get("detected") or {}
    summary = read_json(paths.summary) or {}
    return _clean({"case_id": cid, "file": s.get("file"), "size_bytes": s.get("size_bytes"),
                   "sha256": (s.get("hashes") or {}).get("sha256"), "declared_extension": s.get("declared_extension"),
                   "detected": det.get("name") or det.get("mime"), "extension_matches": det.get("match"),
                   "state": s.get("state"), "analysed_utc": summary.get("updated_utc"),
                   "quick_look_only": bool(summary.get("quick")) or None})


def _case_verdict(cid: str, paths: CasePaths) -> dict[str, Any]:
    from . import verdict
    v = verdict.of_case(paths)
    return _clean({"level": v["level"], "why": v["why"], "summary": v["summary"], "families": [f["name"] for f in v["families"]],
                   "proofs": [f"[{p['severity']}] {_short(p['text'], 180)}" for p in v["proofs"]],
                   "does": [f"{s['title']}: {_short(s['items'][0]['text'], 160)}" for s in v["steps"]],
                   "could_not_be_read": [_short(x, 160) for x in v["unread"][:4]]})


def _findings(cid: str, paths: CasePaths) -> dict[str, Any]:
    from . import marks
    got = marks.apply(marks.case_findings(paths), marks.read_marks(paths))
    silenced = sum(1 for f in got["findings"] if f.get("silenced"))
    kept = [f for f in got["findings"] if f["mark"]["state"] != "false_positive" and not f.get("silenced")]
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    attack: Counter[str] = Counter()
    for f in kept:
        key = (str(f.get("severity")), str(f.get("source")), str(f.get("rule")))
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"severity": key[0], "source": key[1], "rule": key[2], "times": 0,
                               "detail": _short(f.get("detail"), 220), "evidence": _short(f.get("evidence"), 140),
                               "where": _short(f.get("location"), 110)}
        g["times"] += 1
        if f["mark"]["state"] == "true_positive":
            g["confirmed_by_analyst"] = True
        if f["mark"].get("comment"):
            g.setdefault("comment", _short(f["mark"]["comment"]))
        for t in set(_TECHNIQUE.findall(f"{f.get('attack') or ''} {f.get('detail') or ''}")):    # many rules only name it in the text
            attack[t] += 1
    ranked = sorted(groups.values(), key=lambda g: (_SEV.get(g["severity"], 9), not g.get("confirmed_by_analyst"), -g["times"]))
    marked = {k: v for k, v in got["counts"].items() if v and k not in ("total", "reviewed")}
    return _clean({"total": len(kept), "silenced_by_exceptions": silenced or None, "by_severity": dict(Counter(str(f.get("severity")) for f in kept)),
                   "marks": marked, "attack": dict(attack.most_common(25)),
                   "top": Few([_clean(g) for g in ranked if g["severity"] in ("high", "medium")], 24),
                   "minor_rules": Few([f"{g['source']}: {g['rule']} ×{g['times']}" for g in ranked
                                       if g["severity"] not in ("high", "medium")], 12)})


def _email(cid: str, paths: CasePaths) -> dict[str, Any]:
    m = read_json(paths.subresult("email"))
    if not m:
        return {}
    a = m.get("addresses") or {}
    return _clean({**{k: _short(a.get(k)) for k in ("from", "from_display", "reply_to", "return_path", "subject", "date")},
                   "to": Few([_short(x, 80) for x in a.get("to") or []], 5),
                   "authentication": m.get("authentication"), "hops": m.get("hop_count"),
                   "attachments": Few([_short(x.get("filename") or x.get("name"), 100) for x in m.get("attachments") or []
                                       if isinstance(x, dict)], 10),
                   "links": len(m.get("html_links") or []), "body": _short(m.get("body_sample"), 400)})


def _iocs(cid: str, paths: CasePaths) -> dict[str, Any]:
    from . import reputation
    from .dynamic.queue import with_dynamic_iocs
    items = (with_dynamic_iocs(paths, read_json(paths.subresult("iocs"))) or {}).get("iocs") or []
    said = {str(i.get("value", "")).lower(): i["verdict"] for i in reputation.state(paths.root).get("items") or []
            if i.get("verdict") in _VERDICT}

    def rank(i: dict[str, Any]) -> tuple:
        return (_VERDICT.get(said.get(str(i.get("value", "")).lower(), ""), 2), not i.get("seen_in_emulation"),
                -len({o.get("module") for o in i.get("occurrences") or []}), -(i.get("count") or 0))
    show = {"url": 12, "domain": 10, "ipv4": 8}
    kinds: dict[str, list[dict[str, Any]]] = {}
    for i in sorted(items, key=rank):
        kinds.setdefault(str(i.get("type")), []).append(_clean({
            "value": _short(i.get("value"), 200), "verdict": said.get(str(i.get("value", "")).lower()),
            "seen_in_emulation": bool(i.get("seen_in_emulation")) or None, "rmm": (i.get("rmm") or {}).get("product"),
            "from": sorted({str(o.get("module")) for o in i.get("occurrences") or []})[:4]}))
    return _clean({"total": len(items), "by_type": {k: len(v) for k, v in kinds.items()},
                   **{k: Few(v, show.get(k, 4)) for k, v in kinds.items()}})


def _downloads(cid: str, paths: CasePaths) -> dict[str, Any]:
    """What the scripts of the case fetch, from their static evaluation."""
    rows: dict[str, dict[str, Any]] = {}
    for p in sorted(paths.results_dir.glob("*.json")):
        if p.stem in ("nested", "findings", "iocs", "netcheck", "yara", "c2", "ml", "tasks", "marks"):
            continue
        doc = read_json(p)
        scripts = doc.get("scripts") if isinstance(doc, dict) else None
        for sc in scripts if isinstance(scripts, list) else []:
            res = sc.get("resolution") if isinstance(sc, dict) else None
            for d in (res or {}).get("downloads") or []:
                if d.get("url"):
                    rows.setdefault(str(d["url"]), _clean({
                        "url": _short(d["url"], 200), "script": p.stem, "method": d.get("method"),
                        "use": _short(d.get("use"), 80), "saved_to": _short(d.get("saved_to"), 120)}))
    return {"total": len(rows), "items": Few(rows.values(), 10)} if rows else {}


def _stages(cid: str, paths: CasePaths) -> dict[str, Any]:
    flat: list[dict[str, Any]] = []

    def walk(nodes: list[dict[str, Any]], chain: list[str]) -> None:
        for n in nodes or []:
            here = [*chain, str(n.get("filename") or "?")]
            found = n.get("findings") or []
            flat.append({"path": _short(" › ".join(here), 200), "depth": len(here), "kind": n.get("kind"),
                         "format": n.get("format"), "sha256": (n.get("sha256") or "")[:16],
                         "high": sum(1 for f in found if f.get("severity") == "high") or None, "findings": len(found) or None,
                         "obtained": _short(n.get("decrypted_from") or " → ".join(n.get("recipe") or [])
                                            or (n.get("stego") or {}).get("how"), 140)})
            walk(n.get("children") or [], here)
    walk((read_json(paths.subresult("nested")) or {}).get("tree") or [], [])
    if not flat:
        return {}
    ranked = sorted(flat, key=lambda n: (-(n["high"] or 0), not n["obtained"], n["depth"]))
    return {"total": len(flat), "by_kind": dict(Counter(str(n["kind"]) for n in flat).most_common(10)),
            "deepest": max(n["depth"] for n in flat), "top": Few([_clean(n) for n in ranked], 12)}


def _decrypted(cid: str, paths: CasePaths) -> dict[str, Any]:
    items = [x for x in ai_tools.get_decrypted(cid)["items"] if x.get("kind") != "stage"]     # stages: above
    taken: Counter[str] = Counter()
    rows, rest = [], []
    for x in items:                                       # some of each kind first
        taken[str(x.get("kind"))] += 1
        (rows if taken[str(x.get("kind"))] <= 5 else rest).append(
            _clean({"kind": x.get("kind"), "plain": _short(x.get("plain"), 160), "how": _short(x.get("how"), 90)}))
    return {"total": len(items), "by_kind": dict(taken), "items": Few(rows + rest, 12)} if items else {}


def _code(cid: str, paths: CasePaths) -> dict[str, Any]:
    names = ai_tools._labels(paths)
    rows = []
    for sha, mode, f in ai_tools._code_files(paths):
        full = read_json(f) or {}
        sm = full.get("summary") or {}
        top = sm.get("top") or []
        rows.append((max([t.get("score") or 0 for t in top] or [0]), _clean({
            "object": sha[:16], "label": _short(names.get(sha), 100), "engine": "Go" if mode == "go" else "native",
            "functions": len(full.get("functions") or []),
            "sensitive_functions": Few([_clean({"name": _short(t.get("name"), 80), "does": t.get("categories")}) for t in top
                                        if t.get("categories")], 5),
            "capabilities": Few([_short(c.get("name"), 80) for c in (full.get("capabilities") or {}).get("capabilities") or []], 8),
            "warnings": Few([_short(w, 160) for w in sm.get("warnings") or []], 2)})))
    for o in (read_json(paths.subresult("dotnet")) or {}).get("objects") or []:
        r = o.get("result") or {}
        if not r or r.get("error") or o.get("duplicate"):
            continue
        cil = r.get("cil") or {}
        ms = cil.get("interesting") or []
        rows.append((max([m.get("score") or 0 for m in ms] or [0]), _clean({
            "object": (o.get("sha256") or "")[:16], "label": _short(o.get("label"), 100), "engine": ".NET",
            "assembly": (r.get("assembly") or {}).get("name"), "obfuscators": [x.get("name") for x in r.get("obfuscators") or []],
            "sensitive_functions": Few([_clean({"name": _short(m.get("method"), 80), "does": m.get("categories")}) for m in ms], 5),
            "traits": Few([_short(t, 100) for t in r.get("traits") or []], 5)})))
    rows.sort(key=lambda x: -x[0])
    return {"total": len(rows), "objects": Few([r for _s, r in rows], 6)} if rows else {}


def _c2(cid: str, paths: CasePaths) -> dict[str, Any]:
    c2 = read_json(paths.subresult("c2")) or {}
    if not c2:
        return {}
    marks = ai_tools._marks(paths)
    cfgs = [_clean({"family": c.get("family"), "c2": Few([_short(x, 160) for x in c.get("c2") or []], 6),
                    "confidence": c.get("confidence"), "object": _short(c.get("object"), 120),
                    "mark": (marks.get(c.get("finding_id") or "") or {}).get("state")}) for c in c2.get("configs") or []]
    return {"objects_scanned": c2.get("objects_scanned"), "total": len(cfgs), **_clean({
        "configs": Few(cfgs, 8),
        "needs_dynamic_analysis": Few([_clean({"object": _short(d.get("object"), 120), "role": d.get("role"),
                                               "family": d.get("family")}) for d in c2.get("dynamic") or []], 5),
        "protected": Few([_clean({"object": _short(p.get("object"), 120), "by": [x.get("name") for x in p.get("protectors") or []]})
                          for p in c2.get("protected") or []], 5)})}


def _yara(cid: str, paths: CasePaths) -> dict[str, Any]:
    """Rules by name. The same rule loaded from several files matches once for each: ``objects`` are the different
    objects it is in, and ``rule_files`` says how many files have it, when it is more than one."""
    y = read_json(paths.subresult("yara")) or {}
    if not y:
        return {}
    marks = ai_tools._marks(paths)
    rules: dict[str, dict[str, Any]] = {}
    seen: dict[str, tuple[set[str], set[str]]] = {}               # rule → its objects, the files it was loaded from
    for sc in y.get("scanned") or []:
        for m in sc.get("matches") or []:
            meta = m.get("meta") or {}
            objects, loaded_from = seen.setdefault(str(m.get("rule")), (set(), set()))
            objects.add(str(sc.get("stored_path") or sc.get("file")))
            loaded_from.add(str(m.get("namespace") or ""))
            r = rules.setdefault(str(m.get("rule")), {"rule": m.get("rule"), "objects": 0, "first_object": _short(sc.get("file"), 100),
                                                      "description": _short(meta.get("description") or meta.get("desc"), 120)})
            r["objects"] = len(objects)
            if len(loaded_from) > 1:
                r["rule_files"] = len(loaded_from)
            state = (marks.get(m.get("finding_id") or "") or {}).get("state")
            if state:
                r["mark"] = state
    kept = [_clean(r) for r in rules.values() if r.get("mark") != "false_positive"]
    kept.sort(key=lambda r: (r.get("mark") != "true_positive", -r["objects"]))
    return _clean({"rules_loaded": y.get("rule_count"), "files_scanned": y.get("files_scanned"), "rules_hit": len(kept)}) | {
        "hits": Few(kept, 12)}


def _ml(cid: str, paths: CasePaths) -> dict[str, Any]:
    ml = read_json(paths.subresult("ml")) or {}
    if not ml:
        return {}
    items = sorted(ml.get("items") or [], key=lambda x: -(x.get("score") or 0))
    return {"total": len(items), "note": "scores are indicators, not verdicts", "items": Few([_clean({
        "object": _short(x.get("label"), 100), "model": x.get("model"), "score": x.get("score"), "verdict": x.get("verdict"),
        "unusual_for_model": (x.get("atypicality") or {}).get("atypical") or None}) for x in items], 6)}


def _reputation(cid: str, paths: CasePaths) -> dict[str, Any]:
    r = ai_tools.get_reputation(cid)
    if r.get("state") == "never":
        return {}
    bad = [_clean({"kind": i["kind"], "value": _short(i["value"], 160), "verdict": i["verdict"],
                   "said": [_short(t, 140) for t in i.get("said") or []]}) for i in r["items"] if i.get("verdict") in _VERDICT]
    return _clean({"looked_up_utc": r.get("looked_up_utc"), "state": r.get("state"), "counts": r.get("counts"),
                   "malicious_or_suspicious": Few(bad, 8)})


def _network(cid: str, paths: CasePaths) -> dict[str, Any]:
    checks = ai_tools.get_network_checks(cid)["checks"]
    rows = []
    for c in checks:
        said = [t for t in c.get("findings") or [] if t.startswith(("high", "medium"))]
        rows.append((len([t for t in said if t.startswith("high")]), len(said), _clean({
            "kind": c.get("kind"), "target": _short(c.get("target"), 160), "findings": Few([_short(t, 160) for t in said], 4)})))
    rows.sort(key=lambda x: (-x[0], -x[1]))
    return {"total": len(rows), "checks": Few([r for _h, _n, r in rows], 6)} if rows else {}


def _dynamic(cid: str, paths: CasePaths) -> dict[str, Any]:
    from .dynamic import queue
    runs = queue.listing(cid)
    traces = dict(queue.traces(paths))
    rows = []
    for r in reversed(runs):                              # newest first
        t = traces.get(r.get("run_id")) or {}
        s = r.get("summary") or {}
        rows.append(_clean({"run_id": r.get("run_id"), "file": _short(r.get("file"), 120), "state": r.get("state"),
                            "error": _short(r.get("error"), 200), "api_calls": s.get("calls"), "dumps": s.get("dumps"),
                            "iocs": s.get("iocs"), "highlights": Few([_short(h.get("text"), 180) for h in t.get("highlights") or []], 10)}))
    return {"total": len(rows), "runs": Few(rows, 3)} if rows else {}


def _registry(cid: str, paths: CasePaths) -> dict[str, Any]:
    r = read_json(paths.subresult("registry")) or {}
    if not r:
        return {}
    ctx = r.get("context") or {}
    return _clean({"machine": {k: _short(v, 100) for k, v in list((ctx.get("machine") or {}).items())[:8]},
                   "sources": Few([_clean({"label": _short(s.get("label"), 100), "type": s.get("hive_type") or s.get("kind"),
                                           "user": s.get("user"), "keys": s.get("keys"), "recovered": s.get("recovered"),
                                           "error": _short(s.get("error"), 120)}) for s in r.get("sources") or []], 8)})


def _rmm(cid: str, paths: CasePaths) -> dict[str, Any]:
    r = read_json(paths.subresult("rmm")) or {}
    names = Counter([str(m.get("product")) for m in r.get("mentions") or []]
                    + [str(c.get("family", "")).removeprefix("RMM: ") for c in r.get("configs") or []])
    return {"products": dict(names.most_common(8))} if names else {}


# name → (what builds it, the tool that gives it whole)
PARTS: dict[str, tuple[Callable[[str, CasePaths], dict[str, Any]], str]] = {
    "case": (_case, "case_summary"),
    "verdict": (_case_verdict, "get_findings"),
    "findings": (_findings, "get_findings(severity=, source=, contains=)"),
    "email": (_email, "get_module(module='email')"),
    "c2": (_c2, "get_c2, get_c2_raw"),
    "downloads": (_downloads, "get_module of the script's language"),
    "iocs": (_iocs, "get_iocs(type=, contains=)"),
    "stages": (_stages, "get_nested_tree; get_module(child=<sha256>)"),
    "decrypted": (_decrypted, "get_decrypted"),
    "code": (_code, "get_code_overview, list_functions, get_function"),
    "dynamic": (_dynamic, "get_dynamic(run_id=)"),
    "reputation": (_reputation, "get_reputation"),
    "network_checks": (_network, "get_network_checks"),
    "yara": (_yara, "get_yara"),
    "ml": (_ml, "get_ml"),
    "registry": (_registry, "query_registry"),
    "remote_access_tools": (_rmm, "get_module(module='rmm')"),
}


def _not_run(got: dict[str, Any], paths: CasePaths) -> list[str]:
    """What the analyst has to launch and has not: its absence here says nothing about the file."""
    out = [f"{name} ({tab})" for key, name, tab in (("c2", "C2 configurations", "C2 tab"), ("yara", "YARA", "YARA tab"),
                                                    ("ml", "Machine Learning", "ML tab"),
                                                    ("reputation", "reputation lookup", "Reputation tab"),
                                                    ("network_checks", "network checks", "Checks tab"),
                                                    ("dynamic", "dynamic analysis", "Dynamic tab")) if not got.get(key)]
    return [x for x in out if not (x.startswith("network checks") and not (got.get("iocs") or {}).get("total"))]


def _problems(paths: CasePaths) -> list[str]:
    s = read_json(paths.summary) or {}
    fine = ("ok", "skipped", "completed", "not_applicable", "clean", "none", "empty", "")
    return [_short(f"{st.get('step')}: {st.get('status')}" + (f" ({st['note']})" if st.get("note") else ""), 220)
            for st in s.get("steps") or [] if not str(st.get("status") or "").startswith(("ok_",))
            and str(st.get("status") or "") not in fine]


def build(cid: str) -> dict[str, Any]:
    paths = ai_tools._paths(cid)
    got: dict[str, Any] = {}
    failed: list[str] = []
    with ai_tools.no_limits():                            # read whole here; the answer is cut below
        for name, (fn, _tool) in PARTS.items():
            try:
                got[name] = fn(cid, paths)
            except Exception as exc:  # noqa: BLE001  (one odd result must not hide the rest)
                failed.append(f"{name}: could not be summarised ({_short(exc, 120)})")
    parts = {k: v for k, v in got.items() if v}
    missing = [x for x in _not_run(got, paths) if not any(f.startswith(x.split(" ")[0].lower()) for f in failed)]
    doc = {**parts, "not_run": missing, "problems": Few([*failed, *_problems(paths)], 8),
           "go_deeper": {k: PARTS[k][1] for k in parts if k != "case"}}
    doc = {k: v for k, v in doc.items() if v or k == "not_run"}
    out: dict[str, Any] = {}
    for scale in (1.0, 0.7, 0.5, 0.3, 0.15, 0.0):
        out = _render(doc, scale)
        if len(json.dumps(out, ensure_ascii=False, default=str)) <= MAX_OVERVIEW:
            break
    return out
