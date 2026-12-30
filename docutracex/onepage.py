"""A case on one page, to paste in a ticket: the file, the verdict, what happened, what could not be seen and the indicators it names.

The same content comes out as HTML (a page to print, and a fragment that keeps its format when pasted) and as Markdown. The indicators are
the ones the story names, each with the part it plays, and the ones the analyst marked: it is what was seen, not a list of what to block.
Addresses are written defanged unless asked otherwise."""

from __future__ import annotations

import html
import re
from typing import Any

from . import __version__, iocexport, story, verdict
from . import marks as marks_service
from .report import ioc_marks
from .storage import CasePaths, read_json

MAX_INDICATORS = 15
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>`\x02|]+")


def _defanger(paths: CasePaths, names: set[str]) -> Any:
    """Writes every address of the case defanged inside a text. File names stay as they are: ``visor.py`` is not a domain."""
    known = {str(i.get("value")): str(i.get("type")) for i in (read_json(paths.subresult("iocs")) or {}).get("iocs") or []
             if i.get("type") in ("domain", "ipv4", "ipv6", "email") and i.get("value") and str(i["value"]) not in names}
    addresses = sorted(known, key=len, reverse=True)[:3000]
    rx = re.compile(r"(?i)(?<![\w.@\[-])(?:" + "|".join(map(re.escape, addresses)) + r")(?![\w\]-]|\.\w)") if addresses else None
    lower = {k.lower(): v for k, v in known.items()}

    def safe(text: str) -> str:
        text = _URL.sub(lambda m: iocexport.defang("url", m[0]), text)
        return rx.sub(lambda m: iocexport.defang(lower[m[0].lower()], m[0]), text) if rx else text
    return safe


def _hashes(modules_nested: dict[str, Any]) -> dict[str, str]:
    return {str(n.get("filename")): str(n["sha256"]) for n in modules_nested.get("tree") or [] if n.get("filename") and n.get("sha256")}


def build(analysis_id: str, manifest: dict[str, Any], defang: bool = True) -> dict[str, Any]:
    """The content of the page: ``{title, level, label, why, facts, steps, missing, indicators, more, marked, foot}``. Values stay between marks."""
    paths = CasePaths(analysis_id)
    orig = manifest.get("original") or {}
    name = str(orig.get("filename") or "")
    v = verdict.of_case(paths)
    told = story.of_case(paths, name, v["level"])
    hashes = _hashes(read_json(paths.subresult("nested")) or {})
    safe = _defanger(paths, {name, *hashes}) if defang else (lambda text: text)

    email = (read_json(paths.subresult("email")) or {}).get("addresses") or {}
    to = [str(x) for x in email.get("to") or []]
    facts = [("File", story.q(name, 200)), ("SHA-256", story.q((orig.get("hashes") or {}).get("sha256"))), ("Subject", str(email.get("subject") or "")[:200]),
             ("To", ", ".join(story.q(x) for x in to[:3]) + (f" and {len(to) - 3} more" if len(to) > 3 else "")), ("Date", str(email.get("date") or "")[:60]),
             ("Analysed", f"{str(manifest.get('created_utc') or '')[:16].replace('T', ' ')} UTC")]

    steps = [{"text": s["text"], "deduced": bool(s.get("deduced")), "source": s.get("source", ""), "also": [a["text"] for a in s.get("also") or []][:4]} for s in told["steps"]]
    if not steps:                                                       # a program: the steps of the verdict, each with what says so
        steps = [{"text": f"{s['title']}: {'; '.join(str(i['text'])[:160] for i in s['items'][:2])}", "deduced": False, "source": "", "also": []} for s in v["steps"][:7]]

    findings = marks_service.apply(marks_service.case_findings(paths), marks_service.read_marks(paths))["findings"]
    by_value = ioc_marks([f for f in findings if f.get("source") == "manual"])
    rows = [r for r in told["named"] if (by_value.get(r["value"]) or {}).get("state") != "false_positive"]
    rows += [{"type": "file", "value": sha, "what": story.q(file, 200)} for file, sha in hashes.items() if any(story.q(file, 80) in t for s in told["steps"] for t in [s["text"], *[a["text"] for a in s.get("also") or []]])]
    for value, m in by_value.items():
        row = next((r for r in rows if r["value"] == value), None)
        if m.get("state") in ("true_positive", "suspicious"):
            said = "Confirmed by the analyst" if m["state"] == "true_positive" else "Suspicious for the analyst"
            if row:
                row["what"] = f"{row['what']} · {said.lower()}"
            else:
                rows.insert(0, {"type": "other", "value": value, "what": said})
    kinds = {str(i.get("value")): str(i.get("type")) for i in (read_json(paths.subresult("iocs")) or {}).get("iocs") or []}
    rows = [{**r, "type": kinds.get(r["value"], r["type"]) if r["type"] == "other" else r["type"], "value": safe(r["value"]) if r["type"] != "server" or not defang
             else iocexport.defang("domain", r["value"])} for r in rows]

    confirmed = [f for f in findings if f.get("source") != "manual" and (f.get("mark") or {}).get("state") == "true_positive"]
    marked = [f"{verdict.plain(str(f.get('detail') or ''))[:180]}" + (f" ({f['mark']['comment'][:200]})" if (f.get("mark") or {}).get("comment") else "") for f in confirmed[:5]]
    return {"title": name, "level": v["level"], "label": v["label"], "why": v["why"], "facts": [(k, safe(x)) for k, x in facts if x.strip(f" {story.MARK}")],
            "steps": [{**s, "text": safe(s["text"]), "also": [safe(a) for a in s["also"]]} for s in steps],
            "missing": [safe(m["text"]) for m in told["missing"]] or [safe(x) for x in v["unread"][:5]],
            "indicators": rows[:MAX_INDICATORS], "more": max(0, len(rows) - MAX_INDICATORS), "marked": [safe(m) for m in marked], "marked_more": max(0, len(confirmed) - 5),
            "foot": f"DocuTraceX {__version__} · case {analysis_id} · static analysis with fixed rules" + (f" · not launched: {', '.join(told['not_run'])}" if told["not_run"] else "")}


# --- how it is written ---------------------------------------------------------------------------

def _parts(text: str) -> list[tuple[bool, str]]:
    return [(n % 2 == 1, x) for n, x in enumerate(text.split(story.MARK)) if x]


def _md(text: str) -> str:
    def plain(s: str) -> str:
        return re.sub(r"([\\`*_\[\]<>|#~])", r"\\\1", re.sub(r"\s+", " ", s))
    return "".join(f"`{x.replace('`', chr(39))}`" if value else plain(x) for value, x in _parts(text))


def _html(text: str) -> str:
    return "".join(f"<code>{html.escape(x)}</code>" if value else html.escape(x) for value, x in _parts(text))


def markdown(d: dict[str, Any]) -> str:
    out = [f"## {_md(d['label'])}: {_md(story.q(d['title'], 200))}", "", _md(d["why"]), "", *[f"- **{k}:** {_md(x)}" for k, x in d["facts"]], ""]
    if d["steps"]:
        out += ["### What happened", ""]
        for n, s in enumerate(d["steps"], 1):
            out.append(f"{n}. {'**Deduced:** ' if s['deduced'] else ''}{_md(s['text'])}")
            out += [f"    - {_md(a)}" for a in s["also"]]
        out.append("")
    if d["missing"]:
        out += ["### What could not be seen", "", *[f"- {_md(m)}" for m in d["missing"]], ""]
    if d["indicators"]:
        cell = [f"| {_md(story.q(r['value'], 300)).replace('|', chr(92) + '|')} | {_md(r['what'])} |" for r in d["indicators"]]
        out += ["### Indicators named here", "", "| Indicator | What it is |", "| --- | --- |", *cell, ""]
        out += [f"And {d['more']} more in the case.", ""] if d["more"] else []
    if d["marked"]:
        out += ["### Confirmed by the analyst", "", *[f"- {_md(m)}" for m in d["marked"]], *([f"- and {d['marked_more']} more"] if d["marked_more"] else []), ""]
    return "\n".join([*out, f"_{_md(d['foot'])}_", ""])


def fragment(d: dict[str, Any]) -> str:
    """Plain tags, so that a ticket or a message keeps them when pasted."""
    e = html.escape
    out = [f"<h2>{e(d['label'])}: {e(d['title'])}</h2>", f"<p>{e(d['why'])}</p>", "<p>" + "<br>".join(f"<b>{e(k)}:</b> {_html(x)}" for k, x in d["facts"]) + "</p>"]
    if d["steps"]:
        out.append("<h3>What happened</h3><ol>" + "".join(
            f"<li>{'<b>Deduced:</b> ' if s['deduced'] else ''}{_html(s['text'])}" + (f"<ul>{''.join(f'<li>{_html(a)}</li>' for a in s['also'])}</ul>" if s["also"] else "") + "</li>"
            for s in d["steps"]) + "</ol>")
    if d["missing"]:
        out.append("<h3>What could not be seen</h3><ul>" + "".join(f"<li>{_html(m)}</li>" for m in d["missing"]) + "</ul>")
    if d["indicators"]:
        out.append('<h3>Indicators named here</h3><table border="1" cellpadding="4" style="border-collapse:collapse"><tr><th align="left">Indicator</th><th align="left">What it is</th></tr>'
                   + "".join(f"<tr><td><code>{e(r['value'][:300])}</code></td><td>{_html(r['what'])}</td></tr>" for r in d["indicators"]) + "</table>"
                   + (f"<p>And {d['more']} more in the case.</p>" if d["more"] else ""))
    if d["marked"]:
        out.append("<h3>Confirmed by the analyst</h3><ul>" + "".join(f"<li>{e(m)}</li>" for m in d["marked"]) + (f"<li>and {d['marked_more']} more</li>" if d["marked_more"] else "") + "</ul>")
    return "\n".join([*out, f"<p><small>{e(d['foot'])}</small></p>"])


_CSS = ("@page{size:A4;margin:12mm}body{font:13px/1.45 system-ui,'Segoe UI',sans-serif;color:#1b2430;background:#fff;max-width:800px;margin:18px auto;padding:0 18px;overflow-wrap:anywhere}"
        "h2{font-size:19px;margin:0 0 6px}h3{font-size:14px;margin:14px 0 4px}p{margin:6px 0}ol,ul{margin:4px 0;padding-left:22px}li{margin:2px 0}code{font:12px ui-monospace,Consolas,monospace}"
        "table{width:100%;font-size:12px}td,th{border:1px solid #c5ccd6;vertical-align:top}small{color:#5a6675}td:first-child{width:68%}@media print{body{font-size:12px;line-height:1.35;margin:0;padding:0;max-width:none}h3{margin-top:10px}code{font-size:11px}td,th{padding:2px 5px}}")


def page(d: dict[str, Any]) -> str:
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{html.escape(d['title'])}: one page</title><style>{_CSS}</style></head>"
            f"<body>{fragment(d)}</body></html>")
