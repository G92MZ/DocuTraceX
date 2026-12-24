"""Self-contained HTML report for a case.

Renders the consolidated findings (with their evidence and manual marks), IOCs,
the recursive child tree, document metadata and the case/identification header
into one standalone HTML page. It is printable (Ctrl+P → PDF) and carries no
external resources, so it can be archived or attached to a ticket as-is.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

# id: pzFQkCWMlr
from . import marks as marks_service
from .storage import CasePaths, read_json

_SEV_ORDER = ["high", "medium", "low", "info"]
_SEV_COLOR = {"high": "#e8795a", "medium": "#e0b65a", "low": "#9bb0c9", "info": "#5fd38b"}
_MARK_LABEL = {
    "true_positive": "True positive", "false_positive": "False positive",
    "suspicious": "Suspicious", "informational": "Informational", "unreviewed": "Unreviewed",
}


def _e(v: Any) -> str:
    return html.escape(str(v if v is not None else ""))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _row(cells: list[str]) -> str:
    return "<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>"


def _findings_section(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "<p class='muted'>No findings.</p>"
    rows = []
    for f in findings:
        sev = f.get("severity", "info")
        chip = f"<span class='chip' style='border-color:{_SEV_COLOR.get(sev, '#888')};color:{_SEV_COLOR.get(sev, '#888')}'>{_e(sev)}</span>"
        ev = f"<div class='evidence'>{_e(f.get('evidence'))}</div>" if f.get("evidence") else ""
        # k: gmzpt
        mark = (f.get("mark") or {}).get("state", "unreviewed")
        comment = (f.get("mark") or {}).get("comment", "")
        mcell = _MARK_LABEL.get(mark, mark) + (f"<div class='muted'>{_e(comment)}</div>" if comment else "")
        rows.append(_row([
            chip, _e(f.get("source")), f"<code>{_e(f.get('rule'))}</code>",
            _e(f.get("detail")) + ev, f"<code>{_e(f.get('location'))}</code>", mcell,
        ]))
    return ("<table><thead><tr><th>Severity</th><th>Source</th><th>Rule</th>"
            "<th>Detail / evidence</th><th>Location</th><th>Mark</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


# IOC marks that put an indicator in the report (False positive keeps it out).
IOC_REPORT_STATES = ("true_positive", "suspicious", "informational")


def ioc_marks(findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """{ioc value: mark} from the IOCs the analyst marked (IOCs tab → "＋ mark",
    stored as manual findings ``manual:ioc`` whose detail is "<Type>: <value>")."""
    out: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f.get("rule") != "manual:ioc" or ": " not in str(f.get("detail") or ""):
            continue
        out[str(f["detail"]).split(": ", 1)[1]] = f.get("mark") or {}
    return out


def _verdict_section(paths: CasePaths) -> str:
    """What the case adds up to, with its proofs and steps."""
    from . import verdict
    v = verdict.of_case(paths)
    color = {"malicious": "#e5534b", "suspicious": "#e0a03c", "inconclusive": "#9bb0c9", "none": "#6fae7c"}[v["level"]]
    proofs = "".join(f"<li><b>{_e(p['severity'])}</b> {_e(p['text'])} <span class='muted'>{_e(p['location'])}</span></li>" for p in v["proofs"])
    does = "".join(f"<li><b>{_e(s['title'])}</b><br>" + "<br>".join(_e(i["text"]) for i in s["items"][:3]) + "</li>" for s in v["steps"])
    unread = "".join(f"<li>{_e(x)}</li>" for x in v["unread"])
    return (f"<h2>Verdict: <span style='color:{color}'>{_e(v['label'])}</span></h2><p>{_e(v['summary'])} {_e(v['why'])}</p>"
            + (f"<p class='muted'>Why</p><ul>{proofs}</ul>" if proofs else "") + (f"<p class='muted'>What it does</p><ol>{does}</ol>" if does else "")
            + (f"<p class='muted'>What could not be read</p><ul>{unread}</ul>" if unread else "")
            + "<p class='muted'>Worked out by fixed rules from every finding that was not marked as a false positive, confirmed or not.</p>")


def _attack_section(findings: list[dict[str, Any]]) -> str:
    """The ATT&CK techniques of the confirmed findings, by tactic."""
    from . import attackview
    v = attackview.build(findings)
    if not v["techniques"]:
        return ""
    by = {t["id"]: t for t in v["techniques"]}
    rows = "".join(_row([_e(x["name"]) if n == 0 else "", f"<code>{_e(t)}</code> {_e(by[t]['name'])}", _e(by[t]["severity"]),
                         "<br>".join(_e(p["detail"]) for p in by[t]["proofs"][:3])])
                   for x in v["tactics"] for n, t in enumerate(x["techniques"]))
    return (f"<h2>ATT&amp;CK techniques of the confirmed findings ({len(by)})</h2><table><thead><tr><th>Tactic</th><th>Technique</th>"
            f"<th>Severity</th><th>From</th></tr></thead><tbody>{rows}</tbody></table>")


def _iocs_section(iocs: dict[str, Any] | None, marks: dict[str, dict[str, Any]] | None = None,
                  all_iocs: bool = False) -> str:
    """IOCs table. By default only the IOCs the analyst marked (True positive,
    Suspicious or Informational); ``all_iocs`` lists every extracted IOC."""
    marks = marks or {}
    items = (iocs or {}).get("iocs", [])
    if not all_iocs:
        items = [i for i in items
                 if (marks.get(str(i.get("value"))) or {}).get("state") in IOC_REPORT_STATES]
    if not items:
        return ("<p class='muted'>No IOCs.</p>" if all_iocs else
                "<p class='muted'>No IOCs marked. Mark them in the IOCs tab (＋ mark) to include them here.</p>")
    rows = []
    for i in items:
        where = ", ".join(sorted({f"{o.get('module')}/{o.get('location')}"
                                  for o in i.get("occurrences", [])}))
        mk = marks.get(str(i.get("value"))) or {}
        state = mk.get("state", "unreviewed")
        rows.append(_row([_e(i.get("type")), f"<code>{_e(i.get('value'))}</code>",
                          _e(i.get("count")), _e(where),
                          _e(_MARK_LABEL.get(state, state)) + (f"<div class='muted'>{_e(mk.get('comment'))}</div>"
                                                               if mk.get("comment") else "")]))
    return ("<table><thead><tr><th>Type</th><th>Value</th><th>Count</th><th>Provenance</th><th>Mark</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _c2_section(c2: dict[str, Any] | None, findings: list[dict[str, Any]]) -> str:
    """Implant configurations the analyst marked (True positive, Suspicious or
    Informational) — like the IOCs, unmarked ones stay out."""
    cfgs = (c2 or {}).get("configs") or []
    if not cfgs:
        return ""
    by_id = {f.get("id"): f for f in findings}
    keep = []
    for c in cfgs:
        mk = (by_id.get(c.get("finding_id")) or {}).get("mark") or {}
        if mk.get("state") in IOC_REPORT_STATES:
            keep.append((c, mk))
    head = (f"<h2>C2 / implant configurations — marked ({len(keep)} of {len(cfgs)})</h2>"
            "<p class='muted'>Configurations extracted statically (nothing was executed); only the ones you "
            "marked True positive, Suspicious or Informational in the C2 / Beacons tab.</p>")
    if not keep:
        return head + "<p class='muted'>None marked.</p>"
    rows = []
    for c, mk in keep:
        s = c.get("summary") or {}
        kv = "".join(f"<div><b>{_e(k)}:</b> <code>{_e(', '.join(map(str, v)) if isinstance(v, list) else v)}</code></div>"
                     for k, v in s.items())
        state = mk.get("state", "unreviewed")
        rows.append(_row([f"<b>{_e(c.get('family'))}</b><div class='muted'>{_e(c.get('kind'))}</div>",
                          f"<code>{_e(c.get('object'))}</code>", kv, _e(c.get("method")),
                          _e(_MARK_LABEL.get(state, state))
                          + (f"<div class='muted'>{_e(mk.get('comment'))}</div>" if mk.get("comment") else "")]))
    return (head + "<table><thead><tr><th>Family</th><th>Object</th><th>Configuration</th><th>Read with</th>"
            "<th>Mark</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _reputation_section(paths: CasePaths) -> str:
    """What VirusTotal / MalwareBazaar / AbuseIPDB said about the case's indicators (Reputation tab): the ones
    known as malicious or suspicious, with the date of the lookup; nothing when it was never looked up."""
    from . import reputation
    items = reputation.looked_up(paths.root)
    if not items:
        return ""
    hits = [i for i in items if i["verdict"] in ("malicious", "suspicious")]
    counts = {v: sum(1 for i in items if i["verdict"] == v) for v in ("malicious", "suspicious", "clean", "unknown")}
    head = (f"<h2>Reputation — known as malicious or suspicious ({len(hits)} of {len(items)} looked up)</h2>"
            f"<p class='muted'>Looked up (nothing uploaded) in {_e(reputation.coverage_text(reputation.state(paths.root)))} on "
            f"{_e(reputation.st_date(paths.root))}: {counts['malicious']} malicious, {counts['suspicious']} suspicious, "
            f"{counts['clean']} clean, {counts['unknown']} not known.</p>")
    if not hits:
        return head
    rows = []
    for i in hits:
        res = i.get("results") or {}
        said = "".join(f"<div>{_e(t)}</div>" for t in (reputation.describe(p, res.get(p)) for p in reputation.PROVIDERS) if t)
        links = " ".join(f"<a href='{_e(r['link'])}'>{_e(reputation.PROVIDERS[p]['name'])}</a>"
                         for p, r in res.items() if isinstance(r, dict) and r.get("link") and r.get("found"))
        rows.append(_row([_e(i["kind"]), f"<code>{_e(i['value'])}</code>", _e(i["verdict"]), said + links,
                          _e(i.get("where", ""))]))
    return (head + "<table><thead><tr><th>Type</th><th>Indicator</th><th>Verdict</th><th>What they say</th>"
            "<th>Where</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _footer(paths: CasePaths) -> str:
    from .dynamic import queue
    if queue.traces(paths):
        return ("DocuTraceX · static analysis, plus dynamic runs in an emulator inside a disposable WSL copy "
                "(section Dynamic analysis); nothing ran on the analysis machine itself.")
    from .storage import read_json
    iso = ((read_json(paths.manifest) or {}).get("analysis") or {}).get("isolation") or {}
    return "DocuTraceX · static analysis only — nothing in the sample was executed" \
        + (", and it was read inside an isolated container." if iso.get("used") else ".")


def _dynamic_section(paths: CasePaths, analysis_id: str) -> str:
    """Dynamic runs (WSL emulation): summary, highlights, files / registry / network, dumps, IOCs, every API call."""
    from .dynamic import queue
    traces = queue.traces(paths)
    if not traces:
        return ""
    runs = {r["run_id"]: r for r in queue.listing(analysis_id)}
    out = [f"<h2>Dynamic analysis — WSL emulation ({len(traces)} runs)</h2>",
           "<p class=\"muted\">The sample ran in a disposable, hash-verified copy of the hardened WSL image, as a non-root "
           "user, in speakeasy (PE / shellcode) or Qiling (ELF); every API was emulated and the copy was deleted.</p>"]

    def table(head: list[str], rows: list[list[Any]]) -> str:
        if not rows:
            return ""
        return ("<table><tr>" + "".join(f"<th>{_e(h)}</th>" for h in head) + "</tr>"
                + "".join(_row([_e(c) for c in r]) for r in rows) + "</table>")
    for rid, t in traces:
        r, s = runs.get(rid, {}), t.get("summary") or {}
        out.append(f"<h3>Run {_e(rid)} — {_e(r.get('file'))}</h3>")
        out.append(table(["State", "Tool", "Time (s)", "API calls", "Instructions", "Image SHA-256"],
                         [[r.get("state"), t.get("tool"), s.get("elapsed"), s.get("calls"), s.get("instructions"),
                           (r.get("image") or {}).get("sha256")]]))
        if r.get("error"):
            out.append(f"<p><b>Error:</b> {_e(r['error'])}</p>")
        out.append(table(["#", "Category", "Highlight"], [[h.get("i"), h.get("cat"), h.get("text")] for h in t.get("highlights") or []]))
        out.append(table(["Operation", "Path", "Value", "Data"], [[x.get("op"), x.get("path"), x.get("value_name"), x.get("data") or x.get("sample")]
                                                              for x in (t.get("files") or []) + (t.get("registry") or [])]))
        out.append(table(["Network", "Host", "Port", "Data"], [[n.get("op"), n.get("query") or n.get("server"), n.get("port"), n.get("data")]
                                                           for n in t.get("network") or []]))
        out.append(table(["Dump", "Source", "SHA-256", "YARA", "C2"],
                         [[d["name"], d["source"], d["sha256"], ", ".join(d.get("yara") or []),
                           "; ".join(f"{c.get('family')}: {', '.join(c.get('c2') or [])}" for c in d.get("c2") or [])] for d in t.get("dumps") or []]))
        out.append(table(["Process memory region", "Origin", "Perms", "Size", "SHA-256", "YARA", "C2"],
                         [[x.get("base"), x.get("origin"), x.get("perms"), x.get("size"), x.get("sha256"),
                           ", ".join(x.get("yara") or []),
                           "; ".join(f"{c.get('family')}: {', '.join(c.get('c2') or [])}" for c in x.get("c2") or [])]
                          for x in (t.get("memdump") or {}).get("regions") or []]))
        out.append(table(["IOC seen in emulation", "Value"], [[i.get("type"), i.get("value")] for i in t.get("iocs") or []]))
        calls = t.get("calls") or []
        out.append(f"<details><summary>API calls ({len(calls)})</summary>"
                   + table(["#", "Category", "API", "Arguments", "Return"],
                           [[c["i"], c["cat"], c["api"], ", ".join(map(str, c["args"])), c["ret"]] for c in calls]) + "</details>")
    return "\n".join(out)


def _nested_section(nested: dict[str, Any] | None, confirmed: set[tuple[str, str, str]]) -> str:
    """Only what the analyst confirmed: the nested objects that carry a finding
    marked True positive (and the path down to them), with just those findings."""
    tree = (nested or {}).get("tree", [])
    if not tree:
        return ""

    def keep(f: dict[str, Any]) -> bool:
        return (f.get("rule", ""), f.get("detail", ""), f.get("location", "")) in confirmed

    def count(nodes: list[dict[str, Any]]) -> int:
        return sum(1 + count(n.get("children") or []) for n in nodes or [])

    def node(n: dict[str, Any]) -> str:
        fnd = [f for f in n.get("findings", []) if keep(f)]
        children = "".join(node(c) for c in n.get("children", []))
        if not fnd and not children:
            return ""
        head = (f"<div class='nnode'><b>{_e(n.get('filename'))}</b> "
                f"<span class='chip'>{_e(n.get('kind'))}</span> "
                f"<span class='muted'>{len(fnd)} confirmed finding(s)</span>")
        if n.get("decrypted_from"):
            recipe = " → ".join(n.get("recipe") or [])
            head += (f"<div class='muted'>decoded/decrypted from {_e(n['decrypted_from'])}"
                     + (f"<br>recipe: <code>{_e(recipe)}</code>" if recipe else "") + "</div>")
        inner = "".join(
            f"<div class='nfind'><span class='chip' style='border-color:{_SEV_COLOR.get(f.get('severity'), '#888')};"
            f"color:{_SEV_COLOR.get(f.get('severity'), '#888')}'>{_e(f.get('severity'))}</span> "
            f"<code>{_e(f.get('tool'))}/{_e(f.get('rule'))}</code> {_e(f.get('detail'))}</div>"
            for f in fnd)
        return head + inner + (f"<div class='nchildren'>{children}</div>" if children else "") + "</div>"

    body = "".join(node(n) for n in tree)
    total = count(tree)
    note = (f"<p class='muted'>Only the nested objects with a finding you marked <b>True positive</b> "
            f"(and the path down to them). {total} nested object(s) were analysed in total.</p>")
    return ("<h2>Nested (recursive) analysis</h2>" + note
            + (body or "<p class='muted'>No nested finding marked True positive.</p>"))


def _metadata_section(modules: dict[str, Any]) -> str:
    md: dict[str, Any] = {}
    for key in ("word", "excel", "powerpoint"):
        m = modules.get(key)
        if m and m.get("metadata"):
            md = m["metadata"]
            break
    if not md and modules.get("pdf", {}).get("metadata"):
        md = modules["pdf"]["metadata"]
    if not md:
        return ""
    rows = "".join(_row([_e(k), _e(v)]) for k, v in md.items())
    return "<h2>Document metadata</h2><table><tbody>" + rows + "</tbody></table>"


def _ml_enriched(paths: CasePaths) -> dict[str, Any] | None:
    from .ml.family_info import enrich
    return enrich(read_json(paths.subresult("ml")))


def _ml_section(ml: dict[str, Any] | None, marks: dict[str, dict[str, Any]]) -> str:
    """Every object scored by the EMBER2024 models: score against the calibrated
    threshold, hints and the analyst's mark. An indicator, not a verdict — the
    results marked True positive are also in the findings above."""
    from .ml_csv import family_hints, tag_hints

    items = (ml or {}).get("items") or []
    if not items:
        return ""
    rows = []
    for it in items:
        mk = marks.get(it.get("finding_id") or "") or {}
        state = mk.get("state", "unreviewed") if it.get("finding_id") else ""
        if it.get("status") != "ok":
            rows.append(_row([_e(it.get("label")), _e(it.get("format") or it.get("file_type") or ""), "",
                              f"<span class='muted'>{_e(it.get('status'))}: {_e(it.get('detail'))}</span>", "", ""]))
            continue
        above = it.get("threshold") is not None and it["score"] >= it["threshold"]
        color = "#e8795a" if above else "#5fd38b"
        verdict = f"<span class='chip' style='border-color:{color};color:{color}'>{_e(it.get('verdict'))}</span>"
        thr = f" / {it['threshold']:.4f}" if it.get("threshold") is not None else ""
        hints = tag_hints(it) + [f"family: {h}" for h in family_hints(it, only_high=True)]
        why = ", ".join(f"{t.get('plain') or t['feature']} ({t['contribution']:+.2f})"
                        for t in (it.get("top_features") or [])[:3])
        rows.append(_row([
            _e(it.get("label")) + (f"<div class='muted'><code>{_e(it.get('sha256'))}</code></div>" if it.get("sha256") else ""),
            _e(it.get("model", "").replace("EMBER2024_", "")),
            f"<code style='white-space:nowrap'>{it['score']:.4f}{thr}</code>",
            verdict + (f"<div class='muted'>{_e((it.get('score_ref') or {}).get('reading'))}</div>"
                       if (it.get("score_ref") or {}).get("reading") else "")
            + (f"<div class='muted'>why: {_e(why)}</div>" if why else ""),
            (_e(", ".join(hints)) or "<span class='muted'>—</span>")
            + (f"<div class='muted'>⚠ {_e(it['family_note'])}</div>" if it.get("family_note") else ""),
            _e(_MARK_LABEL.get(state, state)) + (f"<div class='muted'>{_e(mk.get('comment'))}</div>" if mk.get("comment") else ""),
        ]))
    above_n = sum(1 for it in items if it.get("verdict") == "above threshold")
    return (f"<h2>Machine Learning — EMBER2024 ({above_n} of {len(items)} above threshold)</h2>"
            "<p class='muted'>Static classifier on every PE, .NET, PDF, ELF and APK object of the case. The score is "
            "compared with a threshold calibrated at a 1% false-positive rate; it is a complementary indicator, "
            "not a verdict. Results marked True positive also appear in the confirmed findings.</p>"
            "<table><thead><tr><th>Object</th><th>Model</th><th>Score / threshold</th><th>Verdict</th>"
            "<th>Hints (tags, family)</th><th>Mark</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def build_report_html(analysis_id: str, cases_dir=None, all_iocs: bool = False) -> str:
    paths = CasePaths(analysis_id, cases_dir=cases_dir)
    manifest = read_json(paths.manifest) or {}
    summary = read_json(paths.summary) or {}
    findings = marks_service.case_findings(paths)  # automatic + manual
    marked = marks_service.apply(findings, marks_service.read_marks(paths))
    findings = marked["findings"]
    from .dynamic.queue import with_dynamic_iocs
    iocs = with_dynamic_iocs(paths, read_json(paths.subresult("iocs")))

    from .analyze import _COLLECTABLE
    modules = {m: read_json(paths.subresult(m)) for m in _COLLECTABLE
               if read_json(paths.subresult(m)) is not None}

    orig = manifest.get("original", {})
    hashes = orig.get("hashes") or {}   # the manifest keeps them under original.hashes
    fmt = manifest.get("format", {})
    disc = fmt.get("discrepancy", {})
    det = fmt.get("detected", {})

    # The report shows only the analyst-confirmed (True positive) findings.
    tp_findings = [f for f in findings if (f.get("mark") or {}).get("state") == "true_positive"]
    tp_count = len(tp_findings)
    confirmed = {(f.get("rule", ""), f.get("detail", ""), f.get("location", "")) for f in tp_findings}
    sev_counts = {s: 0 for s in _SEV_ORDER}
    for f in tp_findings:
        sev_counts[f.get("severity", "info")] = sev_counts.get(f.get("severity", "info"), 0) + 1
    mk = marked["counts"]

    header_rows = "".join(_row([k, v]) for k, v in [
        ("Analysis ID", _e(analysis_id)),
        ("File", _e(orig.get("filename"))),
        ("Declared extension", _e(orig.get("declared_extension"))),
        ("Detected type", f"{_e(det.get('mime'))} <span class='muted'>{_e(det.get('name'))}</span>"),
        ("Type match", _e(disc.get("status"))),
        ("Size", _e(orig.get("size_bytes")) + " bytes"),
        ("MD5", f"<code>{_e(hashes.get('md5'))}</code>"),
        ("SHA-1", f"<code>{_e(hashes.get('sha1'))}</code>"),
        ("SHA-256", f"<code>{_e(hashes.get('sha256') or orig.get('sha256'))}</code>"),
        ("State", _e(manifest.get("state"))),
        ("Modules run", _e(", ".join(summary.get("modules_run", [])))),
    ])

    sev_chips = " ".join(
        f"<span class='chip' style='border-color:{_SEV_COLOR[s]};color:{_SEV_COLOR[s]}'>{sev_counts[s]} {s}</span>"
        for s in _SEV_ORDER if sev_counts[s])
    ioc_total = (iocs or {}).get("counts", {}).get("total", 0)
    imarks = ioc_marks(findings)
    ioc_marked = sum(1 for i in (iocs or {}).get("iocs", [])
                     if (imarks.get(str(i.get("value"))) or {}).get("state") in IOC_REPORT_STATES)
    ioc_title = (f"Indicators of compromise ({ioc_total})" if all_iocs else
                 f"Indicators of compromise — marked ({ioc_marked} of {ioc_total})")
    ioc_note = ("" if all_iocs else
                "<p class='muted'>Only the IOCs you marked True positive, Suspicious or Informational in the "
                f"IOCs tab. The other {ioc_total - ioc_marked} extracted IOC(s) are left out.</p>")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DocuTraceX report — {_e(orig.get('filename'))}</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ background:#0d1016; color:#e6edf3; font:14px/1.5 "Segoe UI",system-ui,sans-serif; margin:0; padding:32px; }}
  h1 {{ font-size:22px; margin:0 0 4px; }} h2 {{ font-size:17px; margin:28px 0 10px; border-bottom:1px solid #263040; padding-bottom:6px; }}
  .muted {{ color:#8a98ab; font-size:12px; }}
  table {{ width:100%; border-collapse:collapse; margin:8px 0; font-size:13px; }}
  th,td {{ text-align:left; padding:7px 10px; border-bottom:1px solid #1c2430; vertical-align:top; }}
  th {{ color:#8a98ab; font-weight:600; }}
  code {{ font-family:"Cascadia Code",Consolas,monospace; color:#b9c6d6; word-break:break-all; }}
  .chip {{ display:inline-block; border:1px solid #3a4658; border-radius:10px; padding:1px 9px; font-size:12px; color:#9bb0c9; }}
  .evidence {{ margin-top:5px; padding:5px 8px; background:#0b0e12; border:1px solid #1c2430; border-radius:6px; font-family:"Cascadia Code",Consolas,monospace; font-size:12px; white-space:pre-wrap; word-break:break-all; }}
  .summary-chips {{ display:flex; gap:8px; flex-wrap:wrap; margin:10px 0; }}
  .nnode {{ margin:8px 0; }} .nfind {{ margin:3px 0 3px 16px; font-size:12px; color:#b9c6d6; }}
  .nchildren {{ margin-left:16px; padding-left:10px; border-left:2px solid #263040; }}
  @media print {{ body {{ background:#fff; color:#000; }} .evidence,code {{ color:#111; }} }}
</style></head><body>
<h1>DocuTraceX — static forensic report</h1>
<div class="muted">Generated {_now()} · analysis {_e(analysis_id)}</div>
<div class="summary-chips">{sev_chips or "<span class='chip'>no confirmed findings</span>"}
  <span class="chip">{tp_count} confirmed (TP)</span>
  <span class="chip">{len(findings)} total reviewed</span>
  <span class="chip">{ioc_total if all_iocs else ioc_marked} IOCs</span></div>
<h2>Case</h2>
<table><tbody>{header_rows}</tbody></table>
{_verdict_section(paths)}
<h2>Confirmed findings — True positive ({tp_count} of {len(findings)})</h2>
<p class="muted">This report lists only the findings marked <b>True positive</b>, from any source (YARA included). The other {len(findings) - tp_count} finding(s) were reviewed and not confirmed.</p>
{_findings_section(tp_findings)}
{_attack_section(tp_findings)}
<h2>{ioc_title}</h2>
{ioc_note}
{_iocs_section(iocs, imarks, all_iocs)}
{_c2_section(modules.get('c2'), findings)}
{_reputation_section(paths)}
{_dynamic_section(paths, analysis_id)}
{_ml_section(_ml_enriched(paths), marks_service.read_marks(paths))}
{_nested_section(modules.get('nested'), confirmed)}
{_metadata_section(modules)}
<div class="muted" style="margin-top:32px">{_footer(paths)}</div>
</body></html>"""
