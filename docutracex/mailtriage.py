"""An email case in one small answer, for a script or an agent: the verdict, why, the indicators, and whether it can be
closed without anybody looking at it.

``can_close`` is true only when nothing at all is left open; ``why_not`` says what is. It is a floor, not a score: every
condition has to hold, and what is not known counts as open. It never says "delete" or "block": that is somebody else's call.
"""

from __future__ import annotations

import re
from typing import Any

MAX_IOCS = 200
_FORWARD = re.compile(r"(?i)^\s*(?:fw|fwd|rv|tr|wg|i|enc|doorst|reenv)\s*:")
_RECIPIENT = re.compile(r"/(?:To|Cc|Bcc|Delivered-To|X-Original-To)(?: domain)?$|recipients/", re.I)
_SENDER = re.compile(r"/(?:From|Sender|Return-Path)(?: domain)?$|facts/sender/(?:address|domain)$", re.I)
_REPLY = re.compile(r"/Reply-To(?: domain)?$|facts/reply_to/(?:address|domain)$", re.I)
_LINK = re.compile(r"^body|facts/links/", re.I)


def carried(email: dict[str, Any]) -> list[str]:
    """Reasons why the verdict of the message is not the verdict of what it brings: the usual way of reporting a phishing is to
    forward it, and then the outside is a good message from a colleague."""
    messages = ((email.get("chain") or {}).get("messages")) or []
    out = []
    if n := sum(m.get("kind") == "attached" for m in messages):
        out.append(f"it carries {n} other message{'s' if n > 1 else ''} attached: the verdict is of the one outside")
    if _FORWARD.match(str((email.get("addresses") or {}).get("subject") or "")) and any(m.get("kind") == "quoted" for m in messages):
        out.append("it forwards another message: the verdict is of who forwards it, not of who wrote it")
    return out


def _role(places: list[str]) -> str:
    """The part the indicator plays: the most telling of the places where it was seen."""
    for name, rx in (("reply_to", _REPLY), ("sender", _SENDER), ("link", _LINK)):
        if any(rx.search(p) for p in places):
            return name
    return "recipient" if places and all(_RECIPIENT.search(p) for p in places) else "other"


def _host(kind: str, value: str) -> str:
    if kind == "email":
        return value.rpartition("@")[2].lower()
    if kind == "url":
        return re.split(r"[/:?#]", value.split("://", 1)[-1].rpartition("@")[2], maxsplit=1)[0].lower() if "://" in value else ""
    return value.lower() if kind == "domain" else ""


def _indicators(iocs: dict[str, Any], email: dict[str, Any]) -> tuple[list[dict[str, Any]], int, int]:
    from . import brandlist, mailintel
    from .appsettings import email_settings
    from .mailengine import _registrable
    ours = {_registrable(d) for d in email_settings()["own_domains"]}
    addrs = email.get("addresses") or {}
    ours |= {_registrable(str(a).rpartition("@")[2].lower()) for k in ("to", "cc", "delivered_to") for a in addrs.get(k) or []}
    ours = {d for d in ours if d and not mailintel.is_freemail(d)}
    out, left = [], 0
    for i in (iocs or {}).get("iocs") or []:
        kind, value = str(i.get("type") or ""), str(i.get("value") or "")
        role = _role([str(o.get("location") or "") for o in i.get("occurrences") or []])
        host = _host(kind, value)
        if role == "recipient" or host and _registrable(host) in ours:
            left += 1
            continue
        out.append({"type": kind, "value": value, "role": role,
                    "well_known": bool(host) and (mailintel.is_freemail(host) or brandlist.known_domain(host))})
    order = {"link": 0, "reply_to": 1, "sender": 2, "other": 3}
    out.sort(key=lambda x: (x["well_known"], order[x["role"]], x["type"], x["value"]))
    return out[:MAX_IOCS], max(0, len(out) - MAX_IOCS), left


def build(paths: Any) -> dict[str, Any]:
    """The answer for a case. ``is_email`` false: it is something else, and only the case verdict says anything."""
    from . import marks as marks_service
    from . import reputation, verdict
    from .dynamic.queue import with_dynamic_iocs
    from .storage import read_json
    manifest, summary = read_json(paths.manifest) or {}, read_json(paths.summary) or {}
    email, rules = read_json(paths.subresult("email")) or {}, read_json(paths.subresult("mailrules")) or {}
    engine, mail = rules.get("engine") or {}, rules.get("verdict") or {}
    facts = engine.get("facts") or {}
    done = manifest.get("state") == "completed"
    is_email = bool(email.get("addresses"))
    case = verdict.of_case(paths)
    bad = [i for i in reputation.state(paths.root).get("items") or [] if i.get("verdict") in ("malicious", "suspicious")]
    marks = marks_service.read_marks(paths)
    marked = sum((m or {}).get("state") in ("true_positive", "suspicious") for m in marks.values())
    pending = sum(1 for f in marks_service.case_findings(paths, include_unreviewed_yara=True) if marks_service.is_triage_only(f) and not f.get("silenced")
                  and (marks.get(f.get("id", "")) or {}).get("state", marks_service.DEFAULT_STATE) == marks_service.DEFAULT_STATE)
    failed = [str(s.get("step") or "").split(":")[0] for s in summary.get("steps") or [] if s.get("status") == "error"]

    why_not = []
    if not done:
        why_not.append(f"the analysis has not finished ({manifest.get('state') or 'unknown'})")
    if not is_email:
        why_not.append("it is not an email")
    elif not mail or "doubts" not in engine:
        why_not.append("the email rules did not run, or an older version analysed it: analyse it again")
    elif mail.get("verdict") != "clean":
        why_not.append(f"the message is {mail.get('verdict')}")
    if case["level"] != "none":
        why_not.append(f"the case is {case['level']}")
    why_not += carried(email)
    if failed:
        why_not.append(f"part of the analysis failed ({', '.join(failed[:4])})")
    if bad:
        why_not.append(f"{len(bad)} indicator{'s' if len(bad) > 1 else ''} with a bad reputation")
    if pending:
        why_not.append(f"{pending} YARA hit{'s' if pending > 1 else ''} that nobody has reviewed")
    if marked:
        why_not.append(f"an analyst marked {marked} finding{'s' if marked > 1 else ''} as real or suspicious")

    iocs, more, left = _indicators(with_dynamic_iocs(paths, read_json(paths.subresult("iocs"))) or {}, email)
    addrs, sender, auth = email.get("addresses") or {}, facts.get("sender") or {}, facts.get("auth") or {}
    brief = lambda xs: [{"id": s.get("id"), "score": s.get("score"), "why": s.get("why")} for s in xs or []]  # noqa: E731
    return {
        "case_id": manifest.get("analysis_id"), "file": (manifest.get("original") or {}).get("filename"),
        "sha256": summary.get("sha256"), "finished": done, "is_email": is_email,
        "can_close": not why_not, "why_not": why_not,
        "verdict": mail.get("verdict"), "score": mail.get("score"), "doubts": mail.get("doubts") or [],
        "raised": brief(mail.get("raised")), "lowered": brief(mail.get("lowered")),
        "case_verdict": case["level"], "case_why": case["why"], "case_unread": case["unread"],
        "message": {"subject": addrs.get("subject"), "from": addrs.get("from"), "from_name": addrs.get("from_display"),
                    "reply_to": addrs.get("reply_to"), "to": addrs.get("to") or [], "date": addrs.get("date"),
                    "message_id": addrs.get("message_id"), "spf": auth.get("spf"), "dkim": auth.get("dkim"), "dmarc": auth.get("dmarc"),
                    "trusted_sender": sender.get("trusted") or None} if is_email else None,
        "iocs": iocs, "iocs_not_shown": more, "iocs_own_left_out": left,
        "attachments": [{"name": a.get("filename"), "sha256": a.get("sha256"), "size_bytes": a.get("size_bytes"), "type": a.get("detected_mime")}
                        for a in email.get("attachments") or []],
        "bad_reputation": [{"kind": i.get("kind"), "value": i.get("value"), "verdict": i.get("verdict")} for i in bad[:50]],
    }
