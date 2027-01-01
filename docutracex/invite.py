"""Calendar invitations (``.ics``, ``.vcs``): what they show and what they hide.

An invitation goes into the calendar by itself and few filters look inside. The bait is in its description, in the HTML version of it
that Outlook shows (``X-ALT-DESC``), or in a picture with a QR code. The lines are cut every 75 characters, so a link is not whole in the
file; and some are broken on purpose, with rubbish before the start, so that a strict reader gives up while the calendar still opens them.

This one reads line by line and never gives up. Nothing is opened: the HTML, the pictures and the attached files are handed on, to be
analysed as what they are."""

from __future__ import annotations

import base64
import binascii
import re
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .parsers.pdf_rules import MACRO_EXT, PROGRAM_EXT

EXTS = (".ics", ".vcs", ".ical", ".ifb")
MAX_READ = 24 * 1024 * 1024
MAX_LINES = 400_000
MAX_PARTS = 20
MAX_LINKS = 60

_START = re.compile(rb"(?im)^[ \t]{0,8}BEGIN:VCALENDAR\b")
# where meetings are held, and what the invitation services add to every one
_MEETING = re.compile(r"(?i)^(?:[\w-]+\.)*(?:teams\.microsoft\.com|teams\.live\.com|zoom\.us|zoom\.com|meet\.google\.com|webex\.com|gotomeeting\.com|goto\.com|meet\.jit\.si|whereby\.com|"
                      r"chime\.aws|bluejeans\.com|dialin\.teams\.microsoft\.com|calendar\.google\.com|support\.google\.com|outlook\.office(?:365)?\.com|outlook\.live\.com|schemas\.microsoft\.com|w3\.org)$")
_MEETING_SHORT = re.compile(r"(?i)^https?://aka\.ms/(?:JoinTeamsMeeting|JoinTeams)")
_LINK = re.compile(r"(?i)\bhttps?://[^\s<>\"'\\\]]{3,4000}")
_PICTURE = re.compile(r"(?:iVBORw0KGgo|/9j/[A-Za-z0-9+/]|R0lGOD[lh]h?|UklGR)[A-Za-z0-9+/]{200,}={0,2}")
_ASKS = re.compile(r"(?i)\b(?:scan|escanea|sign[ -]?in|log[ -]?in|inicia(?:r)?\s+sesi[oó]n|verif(?:y|ica)|password|contrase[nñ]a|expire[sd]?|caduca|voicemail|payroll|n[oó]mina)\b")


def is_calendar(head: bytes) -> bool:
    """By its content, also with rubbish before the start. An e-mail or a page that carries one is not one."""
    m = _START.search(head[:65536])
    return bool(m) and not re.match(rb"(?is)\s{0,200}(?:<|\{|%PDF|(?:received|from|to|return-path|mime-version|delivered-to|message-id|dkim-signature):)", head[:400])


def _plain(value: str) -> str:
    return re.sub(r"\\([nN,;\\])", lambda m: "\n" if m[1] in "nN" else m[1], value)


def _split(line: str) -> tuple[str, str, str] | None:
    """(name, parameters, value): the colon that counts is the first one outside quotes."""
    quoted = False
    for i, c in enumerate(line[:4000]):
        if c == '"':
            quoted = not quoted
        elif c == ":" and not quoted:
            head = line[:i]
            m = re.match(r"[A-Za-z][\w-]{0,60}", head)
            return (m[0].upper(), head[m.end():], line[i + 1:]) if m else None
    return None


def lines(text: str) -> list[str]:
    """The lines put together: a long one goes on in the next, which starts with a space; Base64 also goes on without it."""
    out: list[list[str]] = []
    in_data = False
    for raw in re.split(r"\r\n|\n|\r", text)[:MAX_LINES]:
        if raw[:1] in (" ", "\t") and out:
            out[-1].append(raw[1:])
            continue
        if in_data and len(raw) >= 4 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", raw):
            out[-1].append(raw)
            continue
        out.append([raw])
        in_data = bool(re.search(r"(?i)base64", raw[:2000]))
    return ["".join(x) for x in out]


def _data(value: str) -> bytes:
    text = re.sub(r"[^A-Za-z0-9+/]", "", value.split("=", 1)[0] if value.count("=") <= 2 else value)
    try:
        return base64.b64decode(text[:len(text) // 4 * 4] + (text[len(text) // 4 * 4:] + "==")[:4] if len(text) % 4 > 1 else text[:len(text) // 4 * 4])
    except (binascii.Error, ValueError):
        return b""


def _ext(data: bytes, said: str) -> str:
    for magic, ext in ((b"\x89PNG", ".png"), (b"\xff\xd8\xff", ".jpg"), (b"GIF8", ".gif"), (b"RIFF", ".webp"), (b"BM", ".bmp"), (b"%PDF", ".pdf"), (b"PK\x03\x04", ".zip"), (b"MZ", ".exe")):
        if data.startswith(magic):
            return ext
    return ".html" if "html" in said.lower() or re.match(rb"(?i)\s*<(?:!doctype|html)", data[:200]) else ".bin"


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def own_links(found: list[str]) -> list[str]:
    """The links that are not the meeting itself."""
    return [u for u in found if not _MEETING.match(_host(u)) and not _MEETING_SHORT.match(u)]


def read(data: bytes) -> dict[str, Any]:
    """``fields`` (what a person sees), ``links``, ``text``, ``parts`` [(name, bytes)], ``rubbish`` lines, ``runs``."""
    data = data[:MAX_READ]
    text = data.decode("utf-16", "replace") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8-sig", "replace")
    out: dict[str, Any] = {"fields": [], "links": [], "text": "", "parts": [], "rubbish": 0, "runs": "", "guests": 0}
    started = False
    seen: list[str] = []
    links: list[str] = []
    taken: set[bytes] = set()

    def part(name: str, raw: bytes) -> None:
        if raw and raw not in taken and len(out["parts"]) < MAX_PARTS:
            taken.add(raw)
            out["parts"].append((name, raw))

    block = ""
    for line in lines(text):
        if not line.strip():
            continue
        got = _split(line)
        if not started:
            if got and got[0] == "BEGIN" and got[2].strip().upper() == "VCALENDAR":
                started = True
            else:
                out["rubbish"] += 1
        if got is None:
            out["rubbish"] += started
            for m in list(_PICTURE.finditer(line))[:5]:
                raw = _data(m[0])
                part(f"picture_{len(out['parts']) + 1}{_ext(raw, '')}", raw)
            links += _LINK.findall(line[:20000])
            continue
        name, params, value = got
        if name in ("BEGIN", "END"):
            block = value.strip().upper() if name == "BEGIN" else ""
            continue
        low = params.lower()
        if name == "ATTACH" and ("base64" in low or "binary" in low):
            raw = _data(value)
            said = re.search(r"(?i)filename\s*=\s*\"?([^\";:]{1,120})", params)
            fname = Path(said[1].replace("\\", "/")).name if said else f"attached_{len(out['parts']) + 1}{_ext(raw, params)}"
            part(fname, raw)
            continue
        shown = _plain(value)
        if name == "ATTACH":
            if block == "VALARM" and (re.match(r"(?i)\s*(?:\\\\|file:/{2}[^/])", shown) or re.search(rf"(?i)\.(?:{'|'.join((*PROGRAM_EXT, *MACRO_EXT))})[\"'\s]*$", shown[:4000])):
                out["runs"] = shown[:500]
            if block == "VALARM":                             # its sound
                continue
            links += _LINK.findall(shown[:20000]) or ([shown.strip()[:2000]] if re.match(r"(?i)\s*(?:file:|\\\\|[a-z][\w+.-]{2,20}:)", shown) and not re.match(r"(?i)\s*cid:", shown) else [])
            continue
        if name in ("X-ALT-DESC", "STYLED-DESCRIPTION") or "text/html" in low or name == "DESCRIPTION" and re.search(r"(?i)<(?:a|img|table|html)\b", shown):
            html = shown if re.search(r"(?i)<(?:html|body|!doctype)", shown[:2000]) else f"<html><body>{shown}</body></html>"
            if re.search(r"(?i)<(?:a|img|form|script|iframe|table)\b", shown):
                part("description.html", html.encode("utf-8"))
            links += [unescape(u) for u in _LINK.findall(shown[:400_000])]
            seen.append(unescape(re.sub(r"<[^<>]{0,4000}>", " ", re.sub(r"(?i)data:[^\"')\s]{0,8000000}", "", shown))))
            continue
        for m in list(_PICTURE.finditer(value))[:5]:
            raw = _data(m[0])
            part(f"picture_{len(out['parts']) + 1}{_ext(raw, '')}", raw)
        if name == "ATTENDEE":
            out["guests"] += 1
        if name in ("SUMMARY", "DESCRIPTION", "LOCATION", "COMMENT"):
            seen.append(shown)
        links += _LINK.findall(shown[:400_000])
        if name in ("SUMMARY", "ORGANIZER", "LOCATION", "DTSTART", "DTEND", "METHOD", "RRULE", "DESCRIPTION", "URL", "PRODID") and shown.strip():
            label = {"SUMMARY": "Title", "ORGANIZER": "Organiser", "LOCATION": "Place", "DTSTART": "Starts", "DTEND": "Ends", "METHOD": "Kind", "RRULE": "Repeats", "DESCRIPTION": "Description",
                     "URL": "Link", "PRODID": "Made with"}[name]
            who = re.search(r"(?i)CN=\"?([^\";:]{1,120})", params) if name == "ORGANIZER" else None
            said_text = (f"{who[1]} " if who else "") + re.sub(r"(?i)^mailto:", "", shown.strip())
            if len(out["fields"]) < 60 and [label, said_text[:1500]] not in out["fields"]:
                out["fields"].append([label, said_text[:1500]])
    if not started:                                          # a loose event, not a calendar with something before it
        out["rubbish"] = 0
    out["links"] = list(dict.fromkeys(u.rstrip(".,;)>") for u in links))[:MAX_LINKS]
    out["text"] = "\n".join(seen)[:400_000]
    if out["guests"]:
        out["fields"].append(["Guests", str(out["guests"])])
    return out


def analyze(path: Path, rel: str) -> dict[str, Any]:
    """The invitation as an item of the Shortcut engine; ``_parts`` are the files it carries, for whoever calls."""
    from .parsers import mail_rules
    from .parsers.pdf_rules import link_kind
    from .parsers.shortcut import _finding
    loc = f"file:{rel}"
    item: dict[str, Any] = {"kind": "bait", "label": "Calendar invitation", "file": rel, "fields": [], "findings": []}
    try:
        with path.open("rb") as fh:
            got = read(fh.read(MAX_READ))
    except OSError as exc:
        item["error"] = str(exc)
        return item
    own = own_links(got["links"])
    item["fields"] = got["fields"] + ([["Links", "\n".join(got["links"][:20])]] if got["links"] else []) + ([["Carries", ", ".join(n for n, _ in got["parts"])]] if got["parts"] else [])
    item["_parts"] = got["parts"]
    f = item["findings"]
    if own:
        worst = next((k for k in map(link_kind, own) if k and k[1] == "high"), None) or next((k for k in map(link_kind, own) if k and k[1] == "medium"), None)
        asks = next((a for u in own[:20] for at in [got["text"].find(u[:200])] if at >= 0 for a in [_ASKS.search(got["text"][max(0, at - 200):at + len(u) + 100].replace(u, " "))] if a), None)
        sev = worst[1] if worst else "medium" if asks else "low"
        f.append(_finding("calendar_link", sev, "the invitation has a link that is not the meeting" + (f": {worst[2]}" if worst else f", and its text asks for something else ({asks[0]!r})" if asks else ""),
                          loc, "\n".join(own[:10]), "T1566.002"))
    if got["rubbish"] >= 3:
        f.append(_finding("calendar_malformed", "medium", f"{got['rubbish']} lines that are not of a calendar, before or among the real ones: a strict reader gives up and the calendar still opens it", loc, "", "T1027"))
    programs = [n for n, d in got["parts"] if d[:2] == b"MZ" or n.rsplit(".", 1)[-1].lower() in (*PROGRAM_EXT, *MACRO_EXT)]
    if programs:
        f.append(_finding("calendar_program", "high", f"the invitation carries a program, a script or a document with macros: {', '.join(programs[:5])}", loc, "", "T1566.001"))
    if got["runs"]:
        f.append(_finding("calendar_alarm_program", "high", "its reminder opens a program or a file", loc, got["runs"], "T1204.002"))
    access: dict[str, Any] = {"findings": []}
    mail_rules._account_access(got["links"], got["text"], access)
    for x in access["findings"]:
        f.append({**x, "tool": "shortcut", "location": loc})
    return item


def carry(item: dict[str, Any], folder: Path) -> list[tuple[str, str]]:
    """Writes the files the invitation carries, for their own analysis. (file, name)."""
    out = []
    for n, (name, data) in enumerate(item.pop("_parts", None) or []):
        safe = re.sub(r"[^\w.-]+", "_", name)[-80:] or "part"
        try:
            folder.mkdir(parents=True, exist_ok=True)
            dest = folder / f"{n}_{safe}"
            dest.write_bytes(data)
        except OSError:
            continue
        out.append((str(dest), name))
    return out
