"""The indicators of a case, ready to take somewhere else: plain text, CSV or STIX 2.1.

What goes out is what the analyst chose: the rows shown in the IOCs tab, the ones they marked, or all of them. The marked ones and
all of them come with the hashes of the file and the servers of the C2 configurations. An indicator marked as a false positive
never goes out."""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
from pathlib import Path
from typing import Any

from . import csvsafe
from . import marks as marks_service
from .storage import CasePaths, read_json

FORMATS = {"txt": ("text/plain; charset=utf-8", ".txt"), "csv": ("text/csv; charset=utf-8", ".csv"), "stix": ("application/stix+json;version=2.1", ".stix.json")}
SCOPES = ("shown", "marked", "all")
COLUMNS = ["type", "value", "count", "source", "mark", "comment", "context"]
_GOOD = ("true_positive", "suspicious", "informational")
_NS = uuid.UUID("5a1d3b52-7f0e-4c0b-9a53-3f0f6c7a1b10")            # the same indicator of the same case keeps its id
_HASH = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}


class ExportError(ValueError):
    pass


def defang(kind: str, value: str) -> str:
    """Written so that nobody opens it by accident: ``hxxps://visor[.]example/a``."""
    if kind == "url":
        m = re.match(r"(?i)^([a-z][\w+.-]*)://([^/?#]*)(.*)$", value, re.S)
        if not m:
            return value
        scheme = re.sub(r"(?i)^h(?:tt)(p)", r"hxx\1", m[1]) if m[1].lower().startswith("http") else m[1]
        return f"{scheme}://{m[2].replace('.', '[.]')}{m[3]}"
    if kind in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    if kind == "ipv6":
        return value.replace(":", "[:]")
    if kind == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value


def _case_rows(paths: CasePaths, manifest: dict[str, Any], marks: dict[str, Any], only_marked: bool) -> list[dict[str, Any]]:
    """The hashes of the file and the servers of its C2 configurations."""
    orig = manifest.get("original") or {}
    name = str(orig.get("filename") or "")
    rows = [{"type": "hash_like", "value": h, "count": 1, "source": f"the analysed file ({k.upper()})", "mark": "", "comment": "", "context": name}
            for k, h in (orig.get("hashes") or {}).items() if k in ("md5", "sha1", "sha256") and h]
    for c in (read_json(paths.subresult("c2")) or {}).get("configs") or []:
        m = marks.get(c.get("finding_id") or "") or {}
        state = m.get("state", "")
        if state == "false_positive" or (only_marked and state not in _GOOD):
            continue
        s = c.get("summary") or {}
        for server in s.get("C2") or s.get("Hosts") or c.get("c2") or []:
            v = str(server).strip()
            rows.append({"type": _kind_of(v), "value": v, "count": 1, "source": f"C2 configuration ({c.get('family', '')})", "mark": state,
                         "comment": m.get("comment", ""), "context": str(c.get("object") or "")})
    return rows


def _kind_of(v: str) -> str:
    if "://" in v:
        return "url"
    host = re.sub(r":\d+$", "", v)
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return "ipv4"
    return "domain" if re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", host) else "other"


def rows(analysis_id: str, manifest: dict[str, Any], scope: str = "all", items: list[Any] | None = None, cases_dir: Path | None = None) -> list[dict[str, Any]]:
    """The rows to export. ``items``: the [type, value] pairs on the page, for ``shown``."""
    from .dynamic.queue import with_dynamic_iocs
    from .report import ioc_marks
    if scope not in SCOPES:
        raise ExportError(f"scope must be one of {', '.join(SCOPES)}")
    paths = CasePaths(analysis_id, cases_dir=cases_dir) if cases_dir else CasePaths(analysis_id)
    marks = marks_service.read_marks(paths)
    by_value = ioc_marks([{**f, "mark": marks.get(f.get("id") or "") or {}} for f in marks_service.read_manual(paths)])
    wanted = {(str(i[0]), str(i[1])) for i in items or [] if isinstance(i, (list, tuple)) and len(i) == 2}
    out = []
    for i in (with_dynamic_iocs(paths, read_json(paths.subresult("iocs"))) or {}).get("iocs") or []:
        kind, value = str(i.get("type") or ""), str(i.get("value") or "")
        m = by_value.get(value) or {}
        state = m.get("state", "")
        if state == "false_positive" or (scope == "marked" and state not in _GOOD) or (scope == "shown" and (kind, value) not in wanted):
            continue
        occ = i.get("occurrences") or []
        out.append({"type": kind, "value": value, "count": i.get("count") or len(occ), "mark": state, "comment": m.get("comment", ""),
                    "source": ", ".join(dict.fromkeys(f"{o.get('module')}/{o.get('location')}" for o in occ))[:500],
                    "context": re.sub(r"\s+", " ", str(next((o.get("context") for o in occ if o.get("context")), "")))[:300]})
    if scope != "shown":
        have = {(r["type"], r["value"].lower()) for r in out}
        out = [r for r in _case_rows(paths, manifest, marks, scope == "marked") if (r["type"], r["value"].lower()) not in have] + out
    return out


def _q(v: str) -> str:
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


def pattern(kind: str, value: str) -> str | None:
    """The STIX pattern of an indicator, or None for what the standard has no object for."""
    host, _, port = value.partition(":") if kind in ("ipv4", "domain") else (value, "", "")
    if kind in ("ipv4", "domain", "ipv6", "url", "email", "mac_address"):
        obj = {"ipv4": "ipv4-addr", "domain": "domain-name", "ipv6": "ipv6-addr", "url": "url", "email": "email-addr", "mac_address": "mac-addr"}[kind]
        return f"[{obj}:value = {_q(host if port.isdigit() else value)}]"
    if kind == "hash_like":
        name = _HASH.get(len(value))
        return f"[file:hashes.{_q(name) if '-' in name else name} = {_q(value.lower())}]" if name else None
    if kind == "filepath":
        base = re.split(r"[\\/]", value)[-1]
        return f"[file:name = {_q(base)}]" if base else None
    if kind == "registry_key":
        return f"[windows-registry-key:key = {_q(value)}]"
    if kind == "command":
        return f"[process:command_line = {_q(value)}]"
    if kind == "user_agent":
        return f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = {_q(value)}]"
    return None


def stix(items: list[dict[str, Any]], analysis_id: str, manifest: dict[str, Any]) -> dict[str, Any]:
    """A STIX 2.1 bundle. Only what the analyst marked as true positive is called malicious; the rest is what the file contains."""
    when = re.sub(r"(?:\.\d+)?(?:\+00:00|Z)?$", ".000Z", str(manifest.get("created_utc") or "1970-01-01T00:00:00Z"), count=1)
    orig = manifest.get("original") or {}
    who = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid5(_NS, 'docutracex')}", "created": "2026-01-01T00:00:00.000Z",
           "modified": "2026-01-01T00:00:00.000Z", "name": "DocuTraceX", "identity_class": "system"}
    objs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in items:
        p = pattern(r["type"], r["value"])
        if not p or p in seen:
            continue
        seen.add(p)
        sure = r["mark"] == "true_positive"
        ind = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(_NS, analysis_id + p)}", "created_by_ref": who["id"],
               "created": when, "modified": when, "name": f"{r['type']}: {r['value']}"[:250], "indicator_types": ["malicious-activity" if sure else "unknown"],
               "pattern": p, "pattern_type": "stix", "pattern_version": "2.1", "valid_from": when,
               "description": f"From {orig.get('filename', 'the case')} (SHA-256 {(orig.get('hashes') or {}).get('sha256', '')}): {r['source']}"[:900]}
        if r["comment"]:
            ind["description"] += f". {r['comment']}"
        objs.append(ind)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(_NS, analysis_id + ''.join(sorted(seen)))}", "objects": [who, *objs]}


def export(analysis_id: str, manifest: dict[str, Any], fmt: str = "csv", scope: str = "all", items: list[Any] | None = None,
           safe: bool = True, cases_dir: Path | None = None) -> tuple[bytes, str, int]:
    """(content, file name, how many). ``safe``: addresses written defanged (never in STIX, which is for machines)."""
    if fmt not in FORMATS:
        raise ExportError(f"format must be one of {', '.join(FORMATS)}")
    got = rows(analysis_id, manifest, scope, items, cases_dir)
    stem = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in Path(str((manifest.get("original") or {}).get("filename") or "case")).stem)[:60] or "case"
    name = f"iocs_{stem}{FORMATS[fmt][1]}"
    if fmt == "stix":
        b = stix(got, analysis_id, manifest)
        return json.dumps(b, ensure_ascii=False, indent=2).encode("utf-8"), name, len(b["objects"]) - 1
    if safe:
        got = [{**r, "value": defang(r["type"], r["value"])} for r in got]
    if fmt == "txt":
        return ("\n".join(dict.fromkeys(re.sub(r"[\r\n]+", " ", r["value"]) for r in got)) + ("\n" if got else "")).encode("utf-8"), name, len(got)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\r\n")
    w.writeheader()
    for r in got:
        w.writerow(csvsafe.fields(r))
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8"), name, len(got)
