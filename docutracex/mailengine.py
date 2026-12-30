"""Declarative email rules + a verdict per message.

Rules live in YAML (``docutracex/rules/email/*.yml``, plus the analyst's own in
``config/rules/email/*.yml``): a condition over the message's *facts* (below),
a severity, a score and ATT&CK ids. Two stages:

* ``email`` — on the message itself (headers, bodies, links decoded from the
  gateways, attachments' names / bytes), right after the email modules;
* ``case`` — after the whole case ran, so a rule can use what the attachments'
  and links' analysis found (nested children, C2 configurations…).

The **verdict** adds the scores of the rules that matched and of the findings
the built-in checks raised (``weights``), minus the legitimacy signals
(negative scores: an authenticated newsletter from a known ESP is not
"suspicious"), and maps it to clean / suspicious / phishing / malicious —
listing which signals weighed and how much. A message with nothing against it
is *clean* only when somebody vouches for the sender and it asks for nothing
that has to be checked; otherwise it is *inconclusive*, and says why.

Facts (dotted paths): sender.{address, domain, display, freemail, disposable,
tld_abused, reputation, exec_title, brand_in_display, brand_link_elsewhere,
brand_in_subject, throwaway_host, no_domain, same_org, known (a company of the lists, verified), carries_notes, trusted (the entry
of the analyst's own list it is under, when it is authenticated), trusted_unverified (the same, when it is not), it_desk, recipient_org, own_domain, own_lookalike,
external_with_own_configured}, reply_to.{address, domain, differs, freemail,
disposable, reputation, own_lookalike}, auth.{spf, dkim, dmarc, dmarc_fail,
dmarc_policy, dkim_domain, dkim_aligned_pass, arc_pass, arc_summary,
untrusted_pass}, esp.{known, name, list_unsubscribe}, thread.{subject,
reply_prefix, has_in_reply_to, has_references}, recipients.{to_count,
undisclosed, in_subject}, text.{length}, body.{phones, ibans, password_hint,
mailto_freemail}, links.{count, domains, abused_tld, reputation, hosting, forms, foreign,
download, ip, redirects, own_lookalike}, attachments.{count, names, encrypted,
archives, svg_script, ics_links, images}, invisible.{subject, display},
content.{image_only}."""

from __future__ import annotations

import fnmatch
import re
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .logging_config import get_logger

log = get_logger(__name__)

RULES_DIR = Path(__file__).parent / "rules" / "email"
SEVERITIES = ("info", "low", "medium", "high")
WEAK_SIGNALS = 8          # points raised, whatever was lowered, from which a message is not called clean
_INVISIBLE = re.compile("[\u034f\u115f\u3164\ufe00-\ufe0e\U000e0100-\U000e01ef​‌‍‎‏‪-‮⁦-⁩﻿­]")
_PHONE = re.compile(r"(?<![\w/.$€£-])(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{2,4}(?:[\s.-]\d{2,4}){1,4}(?![\w/-]|\.\w)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_PASSWORD = re.compile(r"(?i)\b(?:contrase[nñ]a|password|passwort|kennwort|mot de passe|clave|pwd|pass|code)\b"
                       r"\s*(?:del? (?:archivo|fichero|documento|zip)\s*)?[:=]?\s*[\"'«]?([^\s\"'»<>]{3,40})")
_MAILTO = re.compile(r"(?i)(?:mailto:)?([\w.+-]{1,64}@([\w-]+(?:\.[\w-]+)+))")
_EXEC = re.compile(r"(?i)\b(ceo|cfo|coo|cto|director[a]? (general|financier[oa]|ejecutiv[oa])|presidente?|chairman|chief "
                   r"\w+ officer|managing director|consejer[oa] delegad[oa]|gerente|founder|fundador[a]?|owner)\b")
_REPLY = re.compile(r"(?i)^\s*(re|fw|fwd|rv|aw|wg|tr|sv|vs|r)\s*(\[\d+\])?\s*:")
_DOWNLOAD_EXT = (".exe", ".scr", ".msi", ".js", ".jse", ".vbs", ".vbe", ".hta", ".ps1", ".bat", ".cmd", ".lnk", ".iso",
                 ".img", ".vhd", ".vhdx", ".zip", ".rar", ".7z", ".cab", ".jar", ".apk", ".dll", ".one", ".wsf", ".xll",
                 ".appx", ".msix", ".appinstaller", ".svg")
_REDIRECT_PARAMS = ("url", "u", "redirect", "redirect_uri", "redir", "dest", "destination", "next", "target", "goto",
                    "returnurl", "return", "continue", "link", "r", "q")
_ARCHIVE_EXT = (".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".iso", ".img", ".pdf", ".docx", ".xlsx", ".doc", ".xls")


# --- rules ----------------------------------------------------------------------------
@lru_cache(maxsize=4)
def _load_rules(extra_dir: str | None) -> dict[str, Any]:
    import yaml
    merged: dict[str, Any] = {"verdict": {}, "weights": {"default": {}, "rules": {}}, "lexicons": {}, "rules": []}
    dirs = [RULES_DIR] + ([Path(extra_dir)] if extra_dir else [])
    for d in dirs:
        for f in sorted(d.glob("*.yml")) if d.is_dir() else []:
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            except Exception as exc:  # noqa: BLE001  (a broken user file never breaks the analysis)
                log.warning("email rules: %s unreadable: %s", f, exc)
                continue
            merged["verdict"].update(data.get("verdict") or {})
            w = data.get("weights") or {}
            merged["weights"]["default"].update(w.get("default") or {})
            merged["weights"]["rules"].update(w.get("rules") or {})
            merged["lexicons"].update(data.get("lexicons") or {})
            for r in data.get("rules") or []:
                if isinstance(r, dict) and r.get("id") and r.get("when"):
                    r = dict(r, source=f.name)
                    merged["rules"] = [x for x in merged["rules"] if x["id"] != r["id"]] + [r]   # user file overrides
    merged["_lex"] = {k: re.compile(v, re.I) for k, v in merged["lexicons"].items()}
    return merged


def rules() -> dict[str, Any]:
    try:
        from .appsettings import config_dir
        extra = str(config_dir() / "rules" / "email")
    except Exception:  # noqa: BLE001
        extra = None
    return _load_rules(extra)


# --- facts ----------------------------------------------------------------------------
# --- typical phishing-kit URLs -------------------------------------------------
# Stems kits glue into their paths (".../servesyncerrorcertwerts/he-opas.html").
_LURE_STEMS = ("secure", "verif", "account", "login", "logon", "signin", "webmail", "mailserv", "mailbox",
               "office", "o365", "owa", "outlook", "sharepoint", "onedrive", "docusign", "adobe", "wetransfer",
               "dropbox", "update", "auth", "valid", "confirm", "cert", "sync", "error", "unlock", "suspend",
               "recover", "passw", "wallet", "billing", "invoice", "payment", "factura", "banco", "support",
               "alert", "notice", "secur", "portal", "server", "upgrade", "quota", "storage", "expire", "renew")
# Merge tags a campaign tool failed to fill in ([[-Email-], {{email}}, %EMAIL%, *|EMAIL|*, ##email##).
_PLACEHOLDER = re.compile(r"(?i)\[\[-?\s*(?:e-?mail|user|name|domain)\b|\{\{\s*(?:e-?mail|user|name|domain)\w*\s*\}\}|"
                          r"%(?:e-?mail|user|name|domain)%|\*\|(?:e-?mail|user|fname|name)\|\*|##(?:e-?mail|user)##|"
                          r"\$\{?(?:e-?mail|recipient)\}?\b|\[(?:e-?mail|recipient)\]")
_EMAIL_IN = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_EMAIL_PARAMS = {"email", "e", "mail", "em", "user", "username", "login", "u", "id", "uid", "usr", "acct", "account",
                 "address", "recipient", "rcpt", "to", "target", "victim", "userid", "loginid"}
_LEGIT_PERSONAL = re.compile(r"(?i)unsub|opt-?out|preferen|manage|subscri|newsletter|confirm-?subscription|"
                             r"/baja|darse-de-baja|abmelden|desinscri")


# URL shorteners (the destination is hidden until the click).
SHORTENERS = frozenset("""
bit.ly bitly.com tinyurl.com t.co goo.gl rebrand.ly is.gd buff.ly cutt.ly rb.gy soo.gd s2r.co clicky.me short.io
shorte.st adf.ly bc.vc ouo.io u.to t2m.io tiny.cc chilp.it clck.ru v.gd yourls.org x.co po.st qr.ae bl.ink
hyperurl.co urlz.fr clk.sh shorturl.at 1url.com smarturl.it lstu.fr sh.st gg.gg ur1.ca s.id link.zip
t.ly tiny.one shrtco.de ow.ly lnkd.in rotf.lol 2no.co qrco.de trib.al dub.sh
""".split())


def shortener(host: str) -> bool:
    h = (host or "").lower()
    return h in SHORTENERS or (h.startswith("www.") and h[4:] in SHORTENERS)


def _recipient_forms(addr: str) -> set[str]:
    import base64
    from urllib.parse import quote
    forms = {addr, quote(addr, safe=""), quote(addr, safe="@")}
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        forms.add(enc(addr.encode()).decode().rstrip("="))
    return {f.lower() for f in forms if f}


def _phish_url_patterns(links: list[str], recipients: list[str], sdom: str) -> dict[str, list[str]]:
    """Facts on the links' shape: recipient pre-filled in the URL, kit-style
    paths, unfilled campaign merge tags, user-info and punycode tricks."""
    from . import mailintel, urlwrap
    forms = {f for r in recipients for f in _recipient_forms(r)}
    rcpt, kitp, holes, userinfo, puny, deep = [], [], [], [], [], []
    for u in links:
        try:
            p = urlparse(u)
            host = (p.hostname or "").lower()
        except ValueError:
            continue
        low = unquote(u).lower()
        if _PLACEHOLDER.search(unquote(u)):
            holes.append(u)
        if p.username or ("@" in (p.netloc or "") and not p.netloc.startswith("@")):
            userinfo.append(u)
        if any(lbl.startswith("xn--") for lbl in host.split(".")):
            puny.append(u)
        # login.microsoftonline.com.secure-check.verify.example.top: a trusted name buried in a long chain
        sub = host[: -len(_registrable(host))].rstrip(".") if _registrable(host) else ""
        if ((sub.count(".") >= 3 or re.search(r"(?:^|\.)[a-z0-9-]{2,}\.(?:com|net|org|gov|edu|co|es)(?:\.|$)", sub))
                and not mailintel.tracker(host) and not urlwrap.is_gateway_host(host)
                and not re.fullmatch(r"[\d.]+", host)):
            deep.append(u)
        legit = (mailintel.tracker(host) or urlwrap.is_gateway_host(host)
                 or (sdom and _registrable(host) == _registrable(sdom))
                 or _LEGIT_PERSONAL.search(p.path + "?" + p.query))
        if not legit:
            tail = (p.path + "?" + p.query + "#" + p.fragment).lower()
            params = parse_qs(p.query) | parse_qs(p.fragment)
            if (any(f in tail or f in low for f in forms)
                    or any(k.lower() in _EMAIL_PARAMS and any(_EMAIL_IN.fullmatch(unquote(v).strip()) for v in vs)
                           for k, vs in params.items())
                    or _EMAIL_IN.fullmatch(unquote(p.fragment).strip("/!#= "))):
                rcpt.append(u)
            segs = [x for x in unquote(p.path).lower().split("/") if x]
            stems = {st for x in segs for st in _LURE_STEMS if st in x}
            long_glued = any(len(x) >= 25 and re.fullmatch(r"[a-z0-9-]+", x)
                             and sum(st in x for st in _LURE_STEMS) >= 2 for x in segs)
            wp = re.search(r"/wp-(?:content|includes|admin)/", p.path.lower()) and (
                re.search(r"\.(?:html?|php)$", p.path.lower()) and stems)
            if long_glued or len(stems) >= 3 or wp:
                kitp.append(u)
    return {"recipient_in_url": rcpt[:10], "kit_path": kitp[:10], "placeholder": holes[:10],
            "userinfo": userinfo[:10], "punycode": puny[:10], "deep_subdomain": deep[:10]}


# --- Microsoft 365 headers and tenant ----------------------------------------

def ms_facts(ms: dict[str, Any]) -> dict[str, Any]:
    from .msheaders import CAT_MALICIOUS, CAT_PHISH, SFV_BYPASS
    rep = ms.get("antispam") or {}
    cat, sfv, sfty = rep.get("CAT", "").upper(), rep.get("SFV", "").upper(), rep.get("SFTY", "")
    ca = ms.get("compauth") or {}

    def num(v: Any) -> int:
        try:
            return int(str(v).strip())
        except ValueError:
            return -1
    anon = any(str(ms.get(k, "")).lower() == "anonymous" for k in ("org_auth_as",)) or any(
        b.get("role") == "receiver" and b.get("from_entity", "").lower() == "internet" for b in ms.get("tenant_blocks") or [])
    return {
        "present": bool(ms.get("present")), "cat": cat, "cat_meaning": rep.get("CAT_meaning", ""),
        "cat_phish": cat if cat in CAT_PHISH else "", "cat_malicious": cat if cat in CAT_MALICIOUS else "",
        "sfv": sfv, "sfv_meaning": rep.get("SFV_meaning", ""),
        "sfv_spam": sfv if sfv in ("SPM", "SKB", "SKS") else "",
        "bypass": (sfv if sfv in SFV_BYPASS else "") or ("IPV:CAL" if rep.get("IPV", "").upper() == "CAL" else ""),
        "sfty": sfty, "impersonation": rep.get("SFTY_meaning", "") if sfty in ("9.19", "9.20") else "",
        "first_contact": sfty == "9.25",
        "compauth": ca.get("result", ""), "compauth_reason": ca.get("reason", ""),
        "compauth_text": ca.get("reason_text", ""),
        "bcl": num(ms.get("bcl", "")), "scl": num(rep.get("SCL", "") or ms.get("org_scl", "")),
        "ctry": rep.get("CTRY", ""), "cip": rep.get("CIP", ""), "anonymous": anon,
    }


def ms_extra_facts(ms: dict[str, Any], sender_domain: str, date_hdr: str, subject: str,
                   tenant: dict[str, Any]) -> dict[str, Any]:
    """X-OriginatorOrg vs From, arrival time vs Date, Thread-Index, country allow list."""
    from datetime import datetime
    from email.utils import parsedate_to_datetime
    out: dict[str, Any] = {"originator_mismatch": "", "date_skew": "", "thread_index_after_date": "",
                           "thread_index_new_for_reply": False, "country_not_allowed": ""}
    org = (ms.get("originator_org") or "").lower().strip()
    if org and sender_domain and _registrable(org) != _registrable(sender_domain):
        related = {_registrable(d) for t in tenant.get("tenants") or [] for d in (t.get("data") or {}).get("related_domains") or []}
        if _registrable(sender_domain) not in related:
            out["originator_mismatch"] = f"X-OriginatorOrg {org} vs From domain {sender_domain}"
    from datetime import timezone
    try:
        sent = parsedate_to_datetime(date_hdr) if date_hdr else None
    except (TypeError, ValueError, IndexError):
        sent = None
    if sent is not None and sent.tzinfo is None:      # "-0000" = zone unknown: read it as UTC
        sent = sent.replace(tzinfo=timezone.utc)
    arr = ms.get("original_arrival_iso") or ""
    if sent and sent.tzinfo and arr:
        delta = (sent - datetime.fromisoformat(arr)).total_seconds()
        if delta > 3600:
            out["date_skew"] = f"Date is {delta / 3600:.1f} h after Exchange received it (future-dated)"
        elif delta < -7 * 86400:
            out["date_skew"] = f"Date is {-delta / 86400:.0f} days before Exchange received it (back-dated)"
    ti = ms.get("thread_index") or {}
    if ti.get("start") and sent and sent.tzinfo and datetime.fromisoformat(ti["start"]) > sent.replace(microsecond=0) \
            and (datetime.fromisoformat(ti["start"]) - sent).total_seconds() > 300:
        out["thread_index_after_date"] = f"conversation started {ti['start'][:19]}Z, after the message's Date {date_hdr}"
    if ti and _REPLY.match(subject or "") and ti.get("replies") == 0:
        out["thread_index_new_for_reply"] = True
    try:
        from .appsettings import load
        allowed = [c.upper() for c in (load().get("allowed_countries") or []) if c]
    except Exception:  # noqa: BLE001
        allowed = []
    ctry = ((ms.get("antispam") or {}).get("CTRY") or "").upper()
    if allowed and ctry and ctry not in allowed:
        out["country_not_allowed"] = f"connecting IP in {ctry}; allowed: {', '.join(allowed)}"
    out["thread_replies"] = ti.get("replies", -1) if ti else -1
    return out


def _shares_name(label: str, names: list[str], n: int = 5) -> bool:
    """``label`` shares a run of ``n`` letters with one of ``names`` (or equals a short one)."""
    for w in names:
        if label == w or (len(w) < n and w and w in label):
            return True
        if any(w[i:i + n] in label for i in range(len(w) - n + 1)):
            return True
    return False


def _lookalike_of(host: str, own: list[str], brands: list[str]) -> str:
    """Why ``host`` looks like one of your domains or brands (domainsim), or ""."""
    from . import domainsim, similarity
    from .parsers.mail_rules import BRANDS
    th = similarity.thresholds()
    refs = [(d, "own", ()) for d in own] + [(b, "brand", ()) for b in brands] + \
           [(b, "brand", tuple(v)) for b, v in BRANDS.items()]
    for ref, kind, legit in refs:
        if (m := domainsim.compare(host, ref, kind, th, legit)):
            return f"{host} looks like {ref} ({m['algorithm']}, distance {m['distance']})"
    return ""


def tenant_facts(t: dict[str, Any], sender_domain: str, own: list[str] | None = None,
                 brands: list[str] | None = None) -> dict[str, Any]:
    """The sender's Microsoft 365 tenant as AZMap knows it, read against the sender.

    - ``sender_domain_unrelated``: the From domain is not a current domain of the
      tenant that sent the message (spoofed From, or someone else's tenant).
    - ``sender_lookalike``: the From domain imitates one of your domains / brands —
      whether the tenant verified it (Managed) or not: verifying a domain only
      proves the attacker controls it.
    - ``tenant_lookalikes``: other domains of that tenant (current or removed)
      that imitate yours.
    - ``domain_sprawl``: the tenant holds many domains unrelated to its own name,
      and / or has removed several (rotation of throw-away domains)."""
    tenants = t.get("tenants") or []
    sender_t = next((x for x in tenants if x.get("role") == "sender"), None)
    out = {"looked_up": bool(tenants), "brand": "", "name": "", "related": [], "sender_domain_unrelated": "",
           "id": "", "sender_lookalike": "", "tenant_lookalikes": [], "domain_sprawl": "", "former": [],
           "sender_domain_tenant": "", "sender_domain_type": ""}
    if not sender_t:
        return out
    data = (sender_t.get("data") or {}) if sender_t.get("status") == "ok" else {}
    rel = data.get("related_domains") or []
    former = data.get("former_domains") or []
    out.update(id=sender_t.get("tenant_id", ""), brand=data.get("brand_name", ""), name=data.get("tenant_name", ""),
               related=rel[:50], former=former[:50])
    who = out["brand"] or out["name"] or out["id"]
    if sender_t.get("own_tenant"):
        return out
    reg = _registrable(sender_domain) if sender_domain else ""
    # Microsoft's own answer for the sender's domain (which tenant it is registered
    # to *now*) decides first; AZMap's domain list is the fallback.
    ms = next((d for d in t.get("domains") or [] if d.get("domain") == reg), {})
    out["sender_domain_tenant"] = ms.get("tenant_id", "")
    out["sender_domain_type"] = ms.get("namespace", "") if ms.get("namespace") not in ("Unknown",) else ""
    if reg and ms.get("status") == "ok" and ms.get("tenant_id") and out["id"]:
        if ms["tenant_id"] != out["id"].lower():
            out["sender_domain_unrelated"] = (f"{sender_domain} is registered to another Microsoft 365 tenant "
                                              f"({ms['tenant_id']}) than the one that sent the message ({who}) — "
                                              "per Microsoft")
    elif reg and ms.get("status") == "not_in_entra" and out["id"]:
        out["sender_domain_unrelated"] = (f"{sender_domain} is not registered to any Microsoft 365 tenant, yet the "
                                          f"message was sent from tenant {who} — per Microsoft")
    elif rel and reg and reg not in {_registrable(d) for d in rel}:
        out["sender_domain_unrelated"] = (
            f"{sender_domain} was removed from tenant {who} (now {len(rel)} domain(s))"
            if reg in {_registrable(d) for d in former} else
            f"{sender_domain} not among the {len(rel)} domain(s) of tenant {who}")
    own, brands = own or [], brands or []
    entries = data.get("domains") or [{"domain": d, "type": "", "current": True} for d in rel] + \
        [{"domain": d, "type": "", "current": False} for d in former]
    if reg:
        why = _lookalike_of(reg, own, brands)
        if why:
            e = next((x for x in entries if _registrable(x["domain"]) == reg), None)
            typ = out["sender_domain_type"] or (e or {}).get("type") or ""
            mine = (out["sender_domain_tenant"] and out["sender_domain_tenant"] == out["id"].lower()) or (e and e["current"])
            state = (f"{typ + ' ' if typ else ''}domain of" if mine else
                     f"removed{', ' + typ if typ else ''} domain of" if e else "sent from")
            out["sender_lookalike"] = f"{why} — {state} tenant {who}"
    for e in entries:
        d = _registrable(e["domain"])
        if d != reg and not e.get("microsoft") and not d.endswith("onmicrosoft.com") and (why := _lookalike_of(d, own, brands)):
            out["tenant_lookalikes"].append(f"{why} ({'current' if e['current'] else 'removed'})")
    names = [w for w in re.split(r"[^a-z0-9]+", f"{out['name']} {out['brand']}".lower()) if len(w) >= 3]
    cur = [_registrable(e["domain"]) for e in entries if e["current"] and not e.get("microsoft")
           and not e["domain"].endswith("onmicrosoft.com")]
    unrelated = [d for d in dict.fromkeys(cur) if not _shares_name(d.split(".")[0], names)]
    gone = [e["domain"] for e in entries if not e["current"]]
    if len(gone) >= 3 or len(unrelated) + len(gone) >= 6:
        out["domain_sprawl"] = (f"tenant {who}: {len(unrelated)} current domain(s) unrelated to its name "
                                f"({', '.join(unrelated[:8])})"
                                + (f" and {len(gone)} removed ({', '.join(gone[:8])})" if gone else ""))
    return out


# --- thread identifiers: Message-ID / In-Reply-To / References ---------------

def thread_facts(chain: dict[str, Any]) -> dict[str, Any]:
    """Anomalies in the message's thread identifiers, read against Chain.
    A reference to a message that is not here is *incomplete*, not suspicious;
    what is suspicious is identifiers that contradict each other or a thread
    that someone joins from outside."""
    msgs = [m for m in chain.get("messages") or [] if m.get("related", True)]
    root = next((m for m in msgs if m.get("kind") == "root"), None)
    if not root:
        return {"missing_refs": [], "orphan": False, "self_reference": "", "irt_not_in_refs": "",
                "irt_not_last": "", "duplicate_refs": [], "chronology": [], "newcomer_sender": "", "injected_sender": "", "ids": {}}
    mid, irt, refs = root.get("message_id") or "", root.get("in_reply_to") or [], root.get("references") or []
    earlier = [m for m in msgs if m is not root and m.get("index", 0) < root.get("index", 0)]
    chrono = []
    from .mailchain import in_zone, later        # noqa: PLC0415
    zone = chain.get("zone") or {}
    note = f" (times in {zone['offset']}, from the {zone['source']})" if zone else ""
    for a, b in zip(msgs, msgs[1:]):
        if a.get("date") and b.get("date") and later(a["date"], b["date"], zone):
            chrono.append(f"message {b['index']} ({in_zone(b['date'], zone)[:16]}) is older than message "
                          f"{a['index']} ({in_zone(a['date'], zone)[:16]}) it follows{note}")
    newcomer = ""
    if earlier and (refs or irt):
        seen = {(p.get("address") or "").lower() for m in earlier for r in ("from", "sender", "to", "cc", "bcc", "reply_to")
                for p in m.get(r) or [] if p.get("address")}
        sender = next(((p.get("address") or "").lower() for p in root.get("from") or [] if p.get("address")), "")
        if sender and seen and sender not in seen:
            newcomer = sender
    # injected then took over: first seen as a participant added after the start
    # of the thread, from a domain the first message did not involve, now sender
    injected = ""
    if earlier:
        sender = next(((p.get("address") or "").lower() for p in root.get("from") or [] if p.get("address")), "")
        first = msgs[0]
        base_doms = {(p.get("address") or "").rsplit("@", 1)[-1].lower() for r in ("from", "sender", "to", "cc", "bcc")
                     for p in first.get(r) or [] if "@" in (p.get("address") or "")}
        seen_in = [m["index"] for m in earlier
                   if sender in {(p.get("address") or "").lower() for r in ("to", "cc", "bcc") for p in m.get(r) or []}]
        if sender and first is not root and seen_in and min(seen_in) > first.get("index", 1) \
                and sender.rsplit("@", 1)[-1] not in base_doms:
            injected = f"{sender} (added in message {min(seen_in)}, writes in message {root.get('index')})"
    dups = sorted({r for r in refs if refs.count(r) > 1})
    missing = chain.get("missing_references") or []
    return {
        "missing_refs": missing,
        "orphan": bool(irt) and irt[0] in missing and not earlier,
        "self_reference": mid if mid and (mid in refs or mid in irt) else "",
        "irt_not_in_refs": irt[0] if irt and refs and irt[0] not in refs else "",
        "irt_not_last": irt[0] if irt and refs and irt[0] in refs and refs[-1] != irt[0] else "",
        "duplicate_refs": dups,
        "chronology": chrono,
        "newcomer_sender": newcomer,
        "injected_sender": injected,
        "ids": {"message_id": mid, "in_reply_to": irt, "references": refs},
    }


def _dom(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">").strip() if addr and "@" in addr else ""


def _registrable(host: str) -> str:
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gob", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def own_lookalike(host: str, own: list[str]) -> str:
    """``host`` imitates one of the organisation's domains (not one of them)."""
    if not host or not own:
        return ""
    h = host.lower().strip(".")
    for d in own:
        if h == d or h.endswith("." + d):
            return ""
    from . import trusted
    view, platform = trusted.matcher().view(h)
    if view is None:                              # a generic legitimate service (Settings)
        return ""
    h = view                                      # on a platform only the tenant part is judged
    reg = _registrable(h)
    from . import similarity
    th = similarity.thresholds()
    for d in own:
        label, dl = reg.split(".")[0], d.split(".")[0]
        if platform and label == dl:
            continue                              # contoso.sharepoint.com for contoso.com: its own tenant
        dist = similarity.lookalike_distance(label, dl, th)
        if dist:
            return f"{host} ≈ {d} ({dist} edit{'s' if dist > 1 else ''})"
        if len(dl) >= th["min_len"] and reg != d and (label == dl or dl in h.replace("-", "")):
            return f"{host} ≈ {d}"
    return ""


def _brand_in_display(display: str, domain: str, brands: list[str]) -> str:
    """The brand or public body the sender's name says it is, when it does not write from its domain."""
    from . import brandlist
    reg = _registrable(domain)
    disp = brandlist.plain(display)
    own = re.sub(r"[^a-z0-9]", "", reg.split(".")[0])
    if not disp or "." in domain and len(own) >= 5 and own in disp.replace(" ", ""):      # it says who it is: "Visor News for Apple" <a@visor.example>
        return ""
    for b in brands:                                                    # the ones of Settings: anywhere in the name
        if len(b) >= 4 and re.search(rf"(?<![a-z]){re.escape(brandlist.plain(b))}(?![a-z])", disp):
            return "" if b.lower() in reg else b
    hit = brandlist.named(display)
    return hit[0] if hit and not brandlist.belongs(domain, *hit) else ""


def _brand_in_subject(subject: str, sender: str, hosts: list[str]) -> str:
    """A brand the subject speaks for ("Poste Italiane: your parcel…") when neither the sender nor any link is the brand's."""
    from . import brandlist
    head = re.split(r"\s*[:|\u2013\u2014-]\s+", subject, maxsplit=1)
    if len(head) < 2 or not hosts:
        return ""
    hit = brandlist.named(head[0])
    if not hit or any(brandlist.belongs(h, *hit) for h in [sender, *hosts]):
        return ""
    return hit[0]


_IT_DESK = re.compile(r"\b(it|ti|its|help ?desk|service desk|soporte( tecnico| ti| it)?|informatica|administrador|admin|administrator|webmaster|postmaster|mail ?(admin\w*|delivery|server|system|team|box|support|"
                      r"daemon|service)|email (admin\w*|support|team|service)|webmail|security( team| alert| center| department)?|seguridad|account (team|support|notice|security)|support team|technical support|"
                      r"cloud( storage| support| team| service| infrastructure team)?|storage|system administrator|pbx|voice ?mail|voip|billing alert|payment (failed|declined)|notification center|recursos humanos|rrhh|human resources|hr( department| team)?|personalabteilung|ressources humaines|risorse umane)\b")
# what the templates of ordinary mailings link to besides their own site: fonts, images, social networks, app shops
_COMMON_LINKS = {"googleapis.com", "gstatic.com", "w3.org", "facebook.com", "instagram.com", "linkedin.com", "twitter.com", "x.com", "youtube.com", "youtu.be", "pinterest.com", "tiktok.com",
                 "whatsapp.com", "apple.com", "google.com", "microsoft.com", "cloudfront.net", "typekit.net", "vimeo.com", "spotify.com", "threads.net", "bsky.app", "mcusercontent.com"}
_FORM_SERVICES = {"forms.gle", "forms.office.com", "forms.microsoft.com", "typeform.com", "jotform.com", "formstack.com", "wufoo.com", "cognitoforms.com", "sites.google.com", "canva.com", "notion.site",
                  "gamma.app", "padlet.com", "123formbuilder.com", "zohopublic.com", "airtable.com", "forms.zohopublic.com", "tally.so", "surveymonkey.com"}


def _recipient_org(display: str, domain: str, rcpt_domains: set[str]) -> str:
    """The recipient's company (its domain, or the name of it) inside the name of a sender that is not of it."""
    from . import brandlist, mailintel
    disp = brandlist.plain(display)
    for d in rcpt_domains:
        label = brandlist.plain(d.split(".")[0])
        if mailintel.is_freemail(d) or label in brandlist.plain(domain):
            continue
        if brandlist.plain(d) in disp or len(label) >= 5 and label in disp.split() and disp != label:
            return d
    return ""


def _folded(text: str) -> str:
    """``text`` with styled letters as plain ones and without accents, invisible or combining marks (the punctuation stays)."""
    import unicodedata
    s = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", text))
    return "".join(c for c in s if unicodedata.category(c) not in ("Mn", "Me", "Cf"))


# services that send, from their own domain, a text written by whoever uses them (an invoice, a document to sign, an invitation)
_NOTE_SERVICES = {"paypal.com", "docusign.net", "docusign.com", "intuit.com", "quickbooks.com", "squareup.com", "stripe.com", "xero.com", "zoom.us", "dropbox.com", "dropboxsign.com", "hellosign.com",
                  "adobesign.com", "adobe.com", "google.com", "microsoft.com", "venmo.com", "wise.com", "eventbrite.com", "canva.com", "honeybook.com", "freshbooks.com"}

# hosting where anyone gets a name in a minute, used as the domain of the sender (no company writes from it)
_THROWAWAY_SENDERS = ("onmicrosoft.com", "firebaseapp.com", "web.app", "workers.dev", "pages.dev", "github.io", "netlify.app", "vercel.app", "azurewebsites.net",
                      "herokuapp.com", "appspot.com", "blogspot.com", "glitch.me", "onrender.com")


def _auth(email: dict[str, Any], mailrules: dict[str, Any]) -> dict[str, Any]:
    headers = [(h.get("name", ""), h.get("value", "")) for h in email.get("headers") or []]
    ars = [v for n, v in headers if n.lower() == "authentication-results"]
    top = ars[0].lower() if ars else ""
    a: dict[str, Any] = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", top)
        a[mech] = m.group(1) if m else (email.get("authentication") or {}).get(mech, "")
    pm = re.search(r"dmarc=\w+[^;]*\bp=(\w+)", top)
    a["dmarc_policy"] = pm.group(1).lower() if pm else ""
    a["dmarc_fail"] = a["dmarc"] == "fail"
    untrusted = []
    for v in ars[1:]:
        if re.search(r"\b(dmarc|dkim|spf)=pass\b", v.lower()) and not re.search(r"\b(dmarc|spf)=pass\b", top):
            untrusted.append(v[:160])
    a["untrusted_pass"] = untrusted
    arc = [v for n, v in headers if n.lower() == "arc-authentication-results"]
    a["arc_pass"] = any(re.search(r"\bi=1\b", v) and re.search(r"\b(dmarc|dkim)=pass\b", v.lower()) for v in arc)
    a["arc_summary"] = arc[0][:200] if arc else ""
    from_dom = _dom((email.get("addresses") or {}).get("from") or "")
    dk = [d for d in mailrules.get("dkim") or [] if d.get("body_hash_ok")]
    aligned = [d for d in dk if d.get("domain") and from_dom and
               (_registrable(d["domain"].lower()) == _registrable(from_dom))]
    a["dkim_domain"] = (aligned or dk or [{}])[0].get("domain", "")
    a["dkim_aligned_pass"] = bool(aligned) and a["dkim"] in ("pass", "")
    return a


def _esp(email: dict[str, Any]) -> dict[str, Any]:
    from . import mailintel
    names = {h.get("name", "").lower(): h.get("value", "") for h in email.get("headers") or []}
    esp = next((v for k, v in mailintel.ESP_HEADERS.items() if k in names), "")
    if not esp and "feedback-id" in names:
        esp = "ESP (Feedback-ID)"
    unsub = "list-unsubscribe" in names
    return {"known": bool(esp) or (unsub and "list-id" in names), "name": esp or ("mailing list" if unsub else ""),
            "list_unsubscribe": unsub,
            "mailing_list": bool({"list-id", "list-post", "x-beenthere", "x-mailman-version"} & set(names))
            or names.get("precedence", "").strip().lower() == "list"}


def _attachments(email: dict[str, Any], case_root: Path | None) -> dict[str, Any]:
    names = [a.get("filename") or "" for a in email.get("attachments") or []]
    enc, svg, ics, archives, images = [], [], [], [], 0
    for a in email.get("attachments") or []:
        name = (a.get("filename") or "").lower()
        data = b""
        if case_root and a.get("stored_path"):
            try:
                data = (case_root / a["stored_path"]).read_bytes()[:8 * 1024 * 1024]
            except OSError:
                data = b""
        if name.endswith(_ARCHIVE_EXT):
            archives.append(a.get("filename"))
        if name.endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")):
            images += 1
        if data:
            if data[:4] == b"PK\x03\x04":
                try:
                    with zipfile.ZipFile(__import__("io").BytesIO(data)) as z:
                        if any(i.flag_bits & 0x1 for i in z.infolist()):
                            enc.append(a.get("filename"))
                except (zipfile.BadZipFile, OSError, ValueError):
                    pass
            elif data[:6] == b"7z\xbc\xaf\x27\x1c" and b"\x06\xf1\x07\x01" in data[:4096]:
                enc.append(a.get("filename"))          # 7z with an AES coder
            elif data[:4] == b"Rar!":
                enc.append(a.get("filename")) if b"\x04\x00" in data[:64] else None
            elif data[:5] == b"%PDF-" and b"/Encrypt" in data:
                enc.append(a.get("filename"))
            if name.endswith(".svg") or data.lstrip()[:5] in (b"<svg ", b"<?xml") and b"<svg" in data[:2048]:
                low = data[:2_000_000].lower()
                hits = [m for m in (b"<script", b"foreignobject", b"onload=", b"onclick=", b"javascript:", b"atob(",
                                    b"window.location", b"document.write", b"<iframe", b"<embed") if m in low]
                if hits:
                    svg.append(f"{a.get('filename')}: {', '.join(h.decode() for h in hits[:5])}")
            if name.endswith(".ics") or data[:15] == b"BEGIN:VCALENDAR":
                urls = re.findall(rb"https?://[^\s\"'<>\\]+", data[:2_000_000])
                if urls:
                    ics.append(f"{a.get('filename')}: {urls[0].decode('latin-1')[:120]}")
    return {"count": len(names), "names": names, "encrypted": enc, "svg_script": svg, "ics_links": ics,
            "archives": archives, "images": images}


def _real_images(html: str) -> int:
    """<img> tags that are pictures, not 1x1 tracking pixels."""
    n = 0
    for tag in re.findall(r"(?is)<img\b[^>]*>", html or ""):
        if re.search(r"(?i)\b(width|height)\s*=\s*[\"']?[01](px)?[\"'\s>/]", tag):
            continue
        n += 1
    return n


def facts(email: dict[str, Any], mailrules: dict[str, Any], case_root: Path | None = None) -> dict[str, Any]:
    from . import brandlist, mailintel, mailtrust, urlwrap
    from .appsettings import email_settings
    cfg = email_settings()
    own = cfg["own_domains"]
    addrs = email.get("addresses") or {}
    sender, reply = (addrs.get("from") or "").lower(), (addrs.get("reply_to") or "").lower()
    sdom, rdom = _dom(sender), _dom(reply)
    display = addrs.get("from_display") or ""
    subject = addrs.get("subject") or ""
    body = (email.get("body_sample") or "") + "\n" + (email.get("html_text_sample") or "")
    html = email.get("html_source_sample") or ""
    links = []
    for u in list(email.get("html_links") or []) + re.findall(r"https?://[^\s<>\"')\]]+", body):
        if urlwrap.is_opaque_infrastructure(u):     # a report-phish button, an opaque gateway token
            continue
        dest = urlwrap.original(u)[0]
        if dest not in links:
            links.append(dest)
    hosts = []
    for u in links:
        try:
            h = (urlparse(u).hostname or "").lower()
        except ValueError:
            h = ""
        if h and h not in hosts:
            hosts.append(h)
    import ipaddress

    def is_ip(h: str) -> bool:
        try:
            ipaddress.ip_address(h)
            return True
        except ValueError:
            return False
    reputation = [f"{h} ({', '.join(r)})" for h in hosts for r in [mailintel.bad_reputation(h)] if r]
    redirects = []
    for u in links:
        try:
            p = urlparse(u)
        except ValueError:
            continue
        if mailintel.tracker(p.hostname or "") or urlwrap.is_gateway_host(p.hostname or ""):
            continue
        for k, vs in parse_qs(p.query).items():
            if k.lower() in _REDIRECT_PARAMS and any(re.match(r"(?i)^(https?:)?//[\w.-]+\.", v) for v in vs):
                tgt = next(v for v in vs if re.match(r"(?i)^(https?:)?//", v))
                th = (urlparse(tgt if tgt.startswith("http") else "http:" + tgt).hostname or "").lower()
                if th and _registrable(th) != _registrable(p.hostname or ""):
                    redirects.append(f"{p.hostname} → {th}")
                    break
    recipients = [a.lower() for a in (addrs.get("to") or []) + (addrs.get("cc") or []) if "@" in a]
    kit = _phish_url_patterns(links, recipients, sdom)
    mailtos = sorted({m.group(1).lower() for m in _MAILTO.finditer(html + "\n" + body)})
    text_all = f"{subject}\n{body}"
    if (flat := _folded(text_all)) != text_all:           # the lexicons read it as written and as it looks, without accents
        text_all += "\n" + flat
    auth = _auth(email, mailrules)
    listed = mailtrust.match(sender, cfg.get("trusted_senders") or [])
    rcpt_domains = {_registrable(_dom(a)) for a in recipients} - {""}
    same_org = _registrable(sdom) in rcpt_domains and not mailintel.is_freemail(sdom) and not auth["dmarc_fail"] and auth["spf"] not in ("fail", "softfail")
    pw = _PASSWORD.search(body)
    phones = []
    for m in _PHONE.finditer(body):
        digits = re.sub(r"\D", "", m.group(0))
        if 9 <= len(digits) <= 15 and not re.fullmatch(r"(19|20)\d{6}", digits) and m.group(0) not in phones:
            phones.append(m.group(0).strip())
    to = [a.lower() for a in addrs.get("to") or []]
    to_raw = next((h.get("value", "") for h in email.get("headers") or [] if h.get("name", "").lower() == "to"), "")
    att = _attachments(email, case_root)
    text_len = len(re.sub(r"\s+", " ", body).strip())
    brand = _brand_in_display(display, sdom, cfg["brands"])
    brand_known = brandlist.named(display) if brand and brandlist.sure(brand) else None
    f: dict[str, Any] = {
        "sender": {"address": sender, "domain": sdom, "display": display,
                   "freemail": mailintel.is_freemail(sdom), "disposable": mailintel.is_disposable(sdom),
                   "tld_abused": mailintel.tld_abused(sdom), "reputation": mailintel.bad_reputation(sdom),
                   "exec_title": bool(_EXEC.search(display)),
                   "brand_in_display": brand,
                   "brand_link_elsewhere": next((h for h in hosts if brand_known and not mailintel.tracker(h) and not brandlist.belongs(h, *brand_known)), ""),
                   "brand_in_subject": "" if brand else _brand_in_subject(subject, sdom, hosts),
                   # free webmail is a well-known company, but anybody writes from it
                   "same_org": same_org, "known": (auth["dmarc"] == "pass" or auth["dkim_aligned_pass"]) and not mailintel.is_freemail(sdom) and brandlist.known_domain(sdom),
                   "it_desk": bool(not brand and _IT_DESK.search(brandlist.plain(display))),
                   "recipient_org": "" if same_org else _recipient_org(display, sdom, rcpt_domains),
                   "trusted": listed if mailtrust.verified(auth) else "", "trusted_unverified": "" if mailtrust.verified(auth) else listed,
                   "carries_notes": _registrable(sdom) in _NOTE_SERVICES and auth["dmarc"] == "pass",
                   "throwaway_host": next((p for p in _THROWAWAY_SENDERS if sdom.endswith("." + p)), ""),
                   "no_domain": bool(display or sender) and not re.fullmatch(r"(?:[\w-]+\.)+[^\W\d_][\w-]+", sdom),
                   "own_domain": bool(own) and any(sdom == d or sdom.endswith("." + d) for d in own),
                   "own_lookalike": own_lookalike(sdom, own),
                   "external_with_own_configured": bool(own) and not any(sdom == d or sdom.endswith("." + d) for d in own)},
        "reply_to": {"address": reply, "domain": rdom, "differs": bool(rdom) and rdom != sdom,
                     "freemail": mailintel.is_freemail(rdom), "disposable": mailintel.is_disposable(rdom),
                     "reputation": mailintel.bad_reputation(rdom), "own_lookalike": own_lookalike(rdom, own)},
        "auth": auth,
        "esp": _esp(email),
        "ms": {**ms_facts(email.get("microsoft") or {}),
               **ms_extra_facts(email.get("microsoft") or {}, sdom, addrs.get("date") or "", subject,
                                (mailrules or {}).get("tenant") or {})},
        "tenant": tenant_facts((mailrules or {}).get("tenant") or {}, sdom, own, cfg["brands"]),
        "thread": {"subject": subject, "reply_prefix": bool(_REPLY.match(subject)),
                   "has_in_reply_to": any(h.get("name", "").lower() == "in-reply-to" for h in email.get("headers") or []),
                   "has_references": any(h.get("name", "").lower() == "references" for h in email.get("headers") or []),
                   **thread_facts(email.get("chain") or {})},
        "recipients": {"to_count": len(to),
                       "undisclosed": not to or "undisclosed" in to_raw.lower(),
                       "in_subject": any(a and (a in subject.lower() or (len(a.split("@")[0]) >= 5 and
                                                                           a.split("@")[0] in subject.lower()))
                                         for a in to)},
        "text": {"length": text_len, "all": text_all},
        "body": {"phones": phones[:5], "ibans": sorted({i.replace(" ", "") for i in _IBAN.findall(body)})[:5],
                 "password_hint": pw.group(1) if pw else "",
                 "mailto_freemail": [m for m in mailtos if mailintel.is_freemail(_dom(m)) and m != sender][:10]},
        "links": {"count": len(links), "domains": hosts[:50],
                  "abused_tld": [h for h in hosts if mailintel.tld_abused(h)][:10],
                  "reputation": reputation[:10],
                  "hosting": [f"{h} ({mailintel.hosting_service(h)})" for h in hosts
                              if mailintel.hosting_service(h) and _registrable(h) != _registrable(sdom)][:10],
                  "foreign": [h for h in hosts if _registrable(h) != _registrable(sdom) and not mailintel.tracker(h) and not urlwrap.is_gateway_host(h)
                              and _registrable(h) not in _COMMON_LINKS][:5],
                  "forms": [h for h in hosts if h in _FORM_SERVICES or _registrable(h) in _FORM_SERVICES][:5],
                  "download": [u for u in links if urlparse(u).path.lower().endswith(_DOWNLOAD_EXT)][:10],
                  "ip": [h for h in hosts if is_ip(h)][:10], "redirects": redirects[:10],
                  "shortener": [h for h in hosts if shortener(h)][:10],
                  "ftp": sorted(set(re.findall(r"(?i)\bftps?://[^\s<>\"')\]]{3,200}", html + "\n" + body)))[:10],
                  "own_lookalike": next((x for x in (own_lookalike(h, own) for h in hosts) if x), ""),
                  **kit},
        "attachments": att,
        "invisible": {"subject": "subject" if _INVISIBLE.search(subject) else "",
                      "display": "sender name" if _INVISIBLE.search(display) else ""},
        "content": {"image_only": text_len < 120 and (att["images"] > 0 or _real_images(html) > 0)
                    and (len(links) > 0 or bool(mailrules.get("qr")))},
    }
    return f


# --- evaluation -------------------------------------------------------------------------
def _get(f: dict[str, Any], path: str) -> Any:
    cur: Any = f
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _sev_ge(a: str, b: str) -> bool:
    return SEVERITIES.index(a) >= SEVERITIES.index(b) if a in SEVERITIES and b in SEVERITIES else False


def evaluate(cond: Any, f: dict[str, Any], ctx: dict[str, Any]) -> bool:
    if not isinstance(cond, dict):
        return False
    if "all" in cond:
        return all(evaluate(c, f, ctx) for c in cond["all"])
    if "any" in cond:
        return any(evaluate(c, f, ctx) for c in cond["any"])
    if "not" in cond:
        return not evaluate(cond["not"], f, ctx)
    if "fact" in cond:
        v = _get(f, cond["fact"])
        if "eq" in cond:
            return v == cond["eq"]
        if "ne" in cond:
            return v != cond["ne"]
        if "in" in cond:
            return v in cond["in"]
        if "gte" in cond:
            return isinstance(v, (int, float)) and v >= cond["gte"]
        if "lte" in cond:
            return isinstance(v, (int, float)) and v <= cond["lte"]
        return bool(v)
    if "text" in cond:
        rx = ctx["lex"].get(cond["text"])
        return bool(rx and rx.search(_get(f, "text.all") or ""))
    if "finding" in cond:
        return any(fnmatch.fnmatch(r, cond["finding"]) for r in ctx.get("rules_fired") or ())
    if "case_finding" in cond:
        hits = [x for x in ctx.get("case_findings") or []
                if fnmatch.fnmatch(x["rule"], cond["case_finding"])
                and _sev_ge(x.get("severity", "info"), cond.get("min_severity", "info"))
                and (not cond.get("nested_only") or x.get("nested"))]
        if hits:
            ctx.setdefault("case_matched", []).extend(f"{x['rule']} @ {x.get('location', '')}" for x in hits[:5])
        return bool(hits)
    return False


def _render(tpl: str, f: dict[str, Any], ctx: dict[str, Any]) -> str:
    def rep(m: re.Match) -> str:
        if m.group(1) == "case.matched":
            return ", ".join(ctx.get("case_matched") or [])[:500]
        v = _get(f, m.group(1))
        if isinstance(v, list):
            return ", ".join(map(str, v))[:500]
        return "" if v in (None, False) else str(v)[:300]
    return re.sub(r"\{([\w.]+)\}", rep, tpl or "").strip()


def run(f: dict[str, Any], stage: str, ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """Rules of ``stage`` that match: [{id, title, severity, score, attack, evidence}]."""
    rs = rules()
    ctx = dict(ctx, lex=rs["_lex"])
    out = []
    for r in rs["rules"]:
        if (r.get("stage") or "email") != stage:
            continue
        ctx.pop("case_matched", None)
        try:
            ok = evaluate(r["when"], f, ctx)
        except Exception as exc:  # noqa: BLE001
            log.warning("email rule %s failed: %s", r["id"], exc)
            ok = False
        if ok:
            out.append({"id": r["id"], "title": r.get("title", r["id"]), "severity": r.get("severity", "info"),
                        "score": int(r.get("score", 0)), "attack": list(r.get("attack") or []),
                        "evidence": _render(r.get("evidence", ""), f, ctx), "source": r.get("source", "")})
    return out


def weight(rule: str, severity: str) -> int:
    w = rules()["weights"]
    if rule in w["rules"]:
        return int(w["rules"][rule])
    return int(w["default"].get(severity, 0))


def doubts(f: dict[str, Any], legit_bulk: bool) -> list[str]:
    """Why a message with nothing against it cannot be called clean: nobody vouches for who sends it, or it asks for something that
    has to be checked with whoever is said to ask for it. Not signals: they add nothing to the score."""
    lex = rules()["_lex"]

    def asks(name: str) -> bool:
        rx = lex.get(name)
        return bool(rx and rx.search(_get(f, "text.all") or ""))
    out = []
    s, auth, links = f["sender"], f["auth"], f["links"]
    vouched = auth["dmarc"] == "pass" or auth["dkim_aligned_pass"]
    inside = s["same_org"] or s["own_domain"] and not auth["dmarc_fail"] and auth["spf"] not in ("fail", "softfail")
    if inside:
        if not vouched and auth["spf"] != "pass":
            out.append("it uses a domain of the recipient's, and no server says that it was verified (SPF, DKIM, DMARC)")
        return out
    trusted = s.get("trusted") or ""
    if s.get("trusted_unverified"):
        out.append(f"it says it comes from {s['trusted_unverified']}, which is in your list of trusted senders, but no server verified it (DMARC, DKIM)")
    elif not vouched:
        out.append("nobody vouches for the sender: DMARC did not pass and no aligned DKIM signature was verified")
    if (s["freemail"] or s["disposable"]) and "@" not in trusted:
        out.append("it comes from a free webmail address, which anybody can open")
    known = s["known"] or bool(trusted)
    money, data = asks("asks_money"), asks("asks_data")
    if money and not known:
        out.append("it is about money (a payment, an account, an invoice), from outside")
    if known and money and f["body"]["phones"] and (not trusted or s.get("carries_notes")):
        out.append("it is about money and gives a phone number to call: services of well-known companies are used to send these")
    if trusted and asks("even_if_trusted"):
        out.append("you trust the sender, but it is about a bank account, a salary, gift cards or coins, or asks to keep it quiet: check it by another way")
    if trusted and links["foreign"]:
        out.append(f"you trust the sender, but it has links to another site ({links['foreign'][0]}): the account of a supplier can be stolen")
    if data and not known or trusted and data and not links["count"]:
        out.append("it asks to sign in, to confirm or to give data, from outside")
    if links["count"] and not known and not (legit_bulk and f["esp"]["list_unsubscribe"]):
        out.append("it has links, from a sender that is not known")
    elif links["foreign"] and not known:
        out.append(f"it is a mailing whose links go to another site ({links['foreign'][0]})")
    if asks("asks_reply") and not known and not legit_bulk and f["text"]["length"] <= 1500 and not links["count"]:
        out.append("it asks for an answer: many frauds start with nothing else")
    if f["attachments"]["encrypted"]:
        out.append("an attachment is encrypted and could not be read")
    return out


def verdict(signals: list[dict[str, Any]], open_points: list[str] | None = None) -> dict[str, Any]:
    """signals = [{id, score, why, kind}] → {score, verdict, raised, lowered, doubts}. With a low score, ``open_points`` (:func:`doubts`)
    make it *inconclusive*: nothing was found, which is not the same as *clean*."""
    th = rules()["verdict"]
    score = sum(s["score"] for s in signals)
    v = "malicious"
    for name in ("clean", "suspicious", "phishing"):
        if score < int(th.get(name, 0)):
            v = name
            break
    needs = set(th.get("malicious_requires") or [])
    if v == "malicious" and needs and not any(s["id"] in needs and s["score"] > 0 for s in signals):
        v = "phishing"                  # a lot of phishing signals, but no payload / known-bad infrastructure
    raised = sorted((s for s in signals if s["score"] > 0), key=lambda s: -s["score"])
    points = list(open_points or [])
    if v == "clean" and sum(s["score"] for s in raised) >= WEAK_SIGNALS:
        points.append(f"{len(raised)} weak signal{'s' if len(raised) > 1 else ''} against it")
    if v == "clean" and points:
        v = "inconclusive"
    lowered = sorted((s for s in signals if s["score"] < 0), key=lambda s: s["score"])
    return {"score": score, "verdict": v, "raised": raised, "lowered": lowered,
            "doubts": points if v == "inconclusive" else [],
            "thresholds": {k: th.get(k) for k in ("clean", "suspicious", "phishing")},
            "malicious_requires": sorted(needs)}
