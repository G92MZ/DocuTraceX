"""The analyst's own exceptions (Settings → Exceptions): findings that are known and need no attention here.

An exception names a rule (or several with ``*``) and when it does not matter: when the file is signed by somebody, when it is one
exact file, when it has a name, when the finding has a text, or always. What it matches is **not removed**: it stays in Findings,
in grey, with the exception that silenced it, and stops counting in the verdict, the ATT&CK techniques and the totals.

They are applied when the case is read, not when it is analysed: adding or removing one changes every case at once, and nothing is
lost. What the analyst marked in a case wins over an exception."""

from __future__ import annotations

import fnmatch
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any

from .storage import CasePaths, read_json

WHEN = ("always", "signer", "sha256", "file", "text")
MAX = 500
_MARKED = ("true_positive", "suspicious", "informational")


class ExceptionError(ValueError):
    pass


# --- the list (settings.json) ----------------------------------------------------------
def clean(e: dict[str, Any]) -> dict[str, Any]:
    """A valid exception, or ExceptionError."""
    rule = str(e.get("rule") or "").strip()[:200]
    source = str(e.get("source") or "").strip().lower()[:60]
    when = str(e.get("when") or "always")
    value = str(e.get("value") or "").strip()[:500]
    if when not in WHEN:
        raise ExceptionError(f"when must be one of {', '.join(WHEN)}")
    if not rule:
        raise ExceptionError("Say which rule (* for any)")
    if when != "always" and not value:
        raise ExceptionError("Say what the condition looks for")
    if when == "always" and not re.sub(r"[*?\[\]\s]", "", rule):
        raise ExceptionError("Every rule, always, would silence everything: give it a condition")
    if when == "sha256":
        value = value.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ExceptionError("A SHA-256 has 64 hexadecimal characters")
    if when in ("text", "file") and len(re.sub(r"[*?\s]", "", value)) < 3:
        raise ExceptionError("The text is too short: it would match almost anything")
    return {"id": str(e.get("id") or uuid.uuid4().hex[:12]), "rule": rule, "source": source, "when": when, "value": "" if when == "always" else value,
            "note": str(e.get("note") or "").strip()[:500], "enabled": e.get("enabled") is not False,
            "created_utc": str(e.get("created_utc") or datetime.now(timezone.utc).isoformat(timespec="seconds")), "by": str(e.get("by") or "")[:80]}


def listed() -> list[dict[str, Any]]:
    from . import appsettings
    out = []
    for e in appsettings.load().get("exceptions") or []:
        try:
            out.append(clean(e))
        except (ExceptionError, AttributeError):
            continue                                                    # edited by hand and wrong: ignored, never half applied
    return out


def _store(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from . import appsettings
    data = appsettings.load()
    data["exceptions"] = items
    appsettings.save(data)
    return items


def add(e: dict[str, Any], by: str = "") -> dict[str, Any]:
    items = listed()
    new = clean({**{k: e.get(k) for k in ("rule", "source", "when", "value", "note")}, "by": by})
    same = next((x for x in items if all(x[k] == new[k] for k in ("rule", "source", "when", "value"))), None)
    if same:
        same.update(enabled=True, note=new["note"] or same["note"])
        _store(items)
        return same
    if len(items) >= MAX:
        raise ExceptionError(f"There are already {MAX} exceptions")
    _store([*items, new])
    return new


def change(eid: str, e: dict[str, Any]) -> dict[str, Any]:
    items = listed()
    old = next((x for x in items if x["id"] == eid), None)
    if old is None:
        raise KeyError(eid)
    new = clean({**old, **{k: e[k] for k in ("rule", "source", "when", "value", "note", "enabled") if k in e}})
    _store([new if x["id"] == eid else x for x in items])
    return new


def remove(eid: str) -> None:
    items = listed()
    if not any(x["id"] == eid for x in items):
        raise KeyError(eid)
    _store([x for x in items if x["id"] != eid])


_REFRESH = threading.Lock()


def refresh_cases() -> int:
    """Works out again the verdict that the list of cases shows. Returns how many changed."""
    from .cases import list_cases
    from .tasks import manager
    from .verdict import remember
    changed = 0
    with _REFRESH:
        busy = {t.get("analysis_id") for t in manager.list() if t.get("state") in ("running", "queued", "cancelling")}
        for c in list_cases():
            if c.get("analysis_id") in busy:
                continue                                                 # its analysis works it out when it ends
            try:
                changed += remember(CasePaths(c["analysis_id"]))["level"] != c.get("verdict")
            except Exception:  # noqa: BLE001  (a case being deleted or written: its next reading puts it right)
                continue
    return changed


def refresh_soon() -> None:
    threading.Thread(target=refresh_cases, name="exceptions-refresh", daemon=True).start()


def said(e: dict[str, Any]) -> str:
    """The exception in words."""
    rule = f"{e['source']}: {e['rule']}" if e["source"] else e["rule"]
    how = {"always": "always", "signer": f"when signed by {e['value']}", "sha256": f"in the file {e['value'][:12]}…", "file": f"in files called {e['value']}",
           "text": f"when it says {e['value']}"}[e["when"]]
    return f"{rule}, {how}" + (f" ({e['note']})" if e["note"] else "")


# --- the objects of a case ---------------------------------------------------------------
def publishers(signature: Any) -> list[str]:
    """CN and O of the signer, only of a signature that Windows found valid."""
    if not isinstance(signature, dict) or signature.get("status") != "valid":
        return []
    subject = str((signature.get("signer") or {}).get("subject") or "")
    got = re.findall(r'(?:^|,)\s*(CN|O)\s*=\s*("(?:[^"]|"")*"|[^,]*)', subject)
    return list(dict.fromkeys(v.strip().strip('"').replace('""', '"').strip() for _k, v in got if v.strip(' "')))


def _signature_of(modules: dict[str, Any], sha256: str = "") -> list[str]:
    """The publisher of the module results of one file."""
    for m in ("pe", "msi", "lief"):
        r = modules.get(m)
        for it in (r.get("items") or [r]) if isinstance(r, dict) else []:
            if not isinstance(it, dict) or (sha256 and it.get("sha256") not in (None, "", sha256)):
                continue
            for sig in (it.get("authenticode"), it.get("signature"), (it.get("lief") or {}).get("authenticode") if isinstance(it.get("lief"), dict) else None):
                got = publishers(sig)
                if got:
                    return got
    return []


class Objects:
    """The files of a case by the place a finding names: name, SHA-256 (with those of what contains it) and publisher."""

    def __init__(self, paths: CasePaths) -> None:
        self.paths = paths
        orig = (read_json(paths.manifest) or {}).get("original") or {}
        sha = str((orig.get("hashes") or {}).get("sha256") or "")
        self.main: dict[str, Any] = {"name": str(orig.get("filename") or ""), "sha256": sha, "inside": [sha], "view": None}
        self.by_place: dict[str, list[dict[str, Any]]] = {}
        stack = [(n, "", [sha]) for n in (read_json(paths.subresult("nested")) or {}).get("tree") or []]
        while stack:
            n, chain, above = stack.pop()
            here = f"{chain} › {n.get('filename')}" if chain else str(n.get("filename") or "")
            inside = [*above, str(n.get("sha256") or "")]
            o = {"name": str(n.get("filename") or ""), "sha256": str(n.get("sha256") or ""), "inside": inside, "view": n.get("view_id")}
            for place in {f"nested:{here}", f"nested:{n.get('filename')}", str(n.get("stored_path") or "")} - {""}:
                self.by_place.setdefault(place, []).append(o)
            stack += [(c, here, inside) for c in n.get("children") or []]

    def of(self, location: str) -> list[dict[str, Any]]:
        """The files a location can be: one, or several with the same name; the file of the case when it names none."""
        loc = re.sub(r"^(?:yara|ml):", "", str(location or ""))
        if loc in self.by_place:
            return self.by_place[loc]
        if loc.startswith("nested:"):
            parts = loc.split(" › ")                                     # a location may add a part of the file after its name
            for i in range(len(parts) - 1, 0, -1):
                got = self.by_place.get(" › ".join(parts[:i]))
                if got:
                    return got
            return []
        return [] if loc.startswith("extracted/") else [self.main]

    def signers(self, o: dict[str, Any]) -> list[str]:
        if "signers" not in o:
            if o is self.main:
                mods = {m: read_json(self.paths.subresult(m)) or {} for m in ("pe", "msi", "lief")}
            else:
                view = {}
                if o.get("view"):
                    from . import nested
                    view = read_json(nested.view_path(self.paths, o["view"])) or {}
                mods = view.get("modules") or {}
            o["signers"] = _signature_of(mods, o["sha256"])
        return o["signers"]


# --- what they silence ---------------------------------------------------------------------
def _rule_matches(e: dict[str, Any], f: dict[str, Any]) -> bool:
    return (not e["source"] or e["source"] == str(f.get("source") or "").lower()) and fnmatch.fnmatchcase(str(f.get("rule") or "").lower(), e["rule"].lower())


def _applies(e: dict[str, Any], f: dict[str, Any], objs: list[dict[str, Any]], signers: Any) -> bool:
    if e["when"] == "always":
        return True
    if e["when"] == "text":
        want = e["value"].lower()
        text = f"{f.get('detail') or ''}\n{f.get('evidence') or ''}".lower()
        return fnmatch.fnmatchcase(text, f"*{want}*") if "*" in want else want in text
    if not objs:
        return False                                                     # which file it is, is not known: it is not silenced
    if e["when"] == "sha256":
        return all(e["value"] in o["inside"] for o in objs)
    if e["when"] == "file":
        return all(fnmatch.fnmatchcase(PurePosixPath(o["name"].replace("\\", "/")).name.lower(), e["value"].lower()) for o in objs)
    return all(e["value"].casefold() in (s.casefold() for s in signers(o)) for o in objs)


def apply(paths: CasePaths, findings: list[dict[str, Any]], marks: dict[str, Any] | None = None, place: str | None = None) -> list[dict[str, Any]]:
    """The findings, each silenced one with ``silenced: {id, why}``. ``place``: the nested file they all belong to."""
    active = [e for e in listed() if e["enabled"]]
    if not active:
        return findings
    marks = marks or {}
    objects: Objects | None = None
    out = []
    for f in findings:
        hit = None
        if (marks.get(f.get("id") or "") or {}).get("state") not in _MARKED and f.get("source") != "manual":
            for e in active:
                if not _rule_matches(e, f):
                    continue
                if objects is None and e["when"] in ("sha256", "file", "signer"):
                    objects = Objects(paths)
                objs = objects.of(place if place is not None else str(f.get("location") or "")) if objects else []
                if _applies(e, f, objs, objects.signers if objects else None):
                    hit = e
                    break
        out.append({**f, "silenced": {"id": hit["id"], "why": said(hit)}} if hit else f)
    return out


def options(paths: CasePaths, finding: dict[str, Any], place: str | None = None) -> dict[str, Any]:
    """What an exception for this finding can be tied to."""
    objects = Objects(paths)
    objs = objects.of(place if place is not None else str(finding.get("location") or ""))
    one = objs[0] if objs and len({o["sha256"] for o in objs}) == 1 else None
    return {"rule": finding.get("rule"), "source": finding.get("source"), "file": one["name"] if one else "", "sha256": one["sha256"] if one else "",
            "signers": objects.signers(one) if one else []}
