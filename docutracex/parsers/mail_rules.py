"""DocuTraceX's own email rules, on top of the email parser.

- Gateway-rewritten links (Proofpoint, Safe Links, Barracuda, Mimecast...)
  decoded back to the original destination.
- Phishing in the HTML body: credential forms, forms posting elsewhere, meta
  refresh redirects, scripts, javascript: links, data: payloads, HTML smuggling
  (Blob + download), tracking pixels, zero-size/hidden text.
- Offline DKIM: the body hash (bh=) recomputed with dkimpy's canonicalization
  (detects a body modified after signing), signed-header coverage and the
  alignment of the signing domain with From. No DNS: the signature itself
  cannot be verified offline, the body hash can.
- Look-alike domains: punycode/IDN, mixed-script homoglyphs
  (confusable_homoglyphs) and near-misses of well-known brands
  (``rnicrosoft``, ``paypa1``, ``micros0ft-login``...).
- Received chain coherence: time going backwards, long delays, broken chain,
  Date header far from the first hop, private IPs after public hops.
- Sender fingerprint: mass-mailer/scripting clients, Message-ID domain vs From.
- QR codes in image attachments/inline images; emldump of each MIME part.
"""

from __future__ import annotations

import ipaddress
import json
import html as _htmlmod
import re
import sys
from datetime import datetime
from email import message_from_bytes
from email.policy import compat32
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .. import lure, quiet, toolrun, urlwrap
from ..logging_config import get_logger
from .didier import didier_dir
from . import mail as _mail_mod
from ..config import tmo

log = get_logger(__name__)

BRANDS: dict[str, tuple[str, ...]] = {
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"),
    "office365": ("office.com", "office365.com"), "outlook": ("outlook.com",),
    "onedrive": ("onedrive.live.com", "live.com"), "sharepoint": ("sharepoint.com",),
    "paypal": ("paypal.com",), "apple": ("apple.com", "icloud.com"), "icloud": ("icloud.com",),
    "amazon": ("amazon.com", "amazon.es", "amazon.de", "amazon.co.uk"), "google": ("google.com", "gmail.com"),
    "gmail": ("gmail.com",), "docusign": ("docusign.com", "docusign.net"), "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",), "dhl": ("dhl.com", "dhl.es", "dhl.de"), "fedex": ("fedex.com",),
    "ups": ("ups.com",), "linkedin": ("linkedin.com",), "netflix": ("netflix.com",),
    "wetransfer": ("wetransfer.com",), "facebook": ("facebook.com",), "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",), "santander": ("santander.com", "bancosantander.es"),
    "bbva": ("bbva.com", "bbva.es"), "caixabank": ("caixabank.com", "caixabank.es"),
    "bankinter": ("bankinter.com",), "sabadell": ("bancsabadell.com",), "ing": ("ing.com", "ing.es"),
    "correos": ("correos.es",), "agenciatributaria": ("agenciatributaria.gob.es",),
    "binance": ("binance.com",), "coinbase": ("coinbase.com",), "zoom": ("zoom.us",),
}
# Official domains of the same companies (a Microsoft brand on office.com is fine).
_OFFICIAL = {d for ds in BRANDS.values() for d in ds} | {
    "microsoft.com", "microsoftonline.com", "office.com", "office.net", "office365.com", "outlook.com",
    "live.com", "msn.com", "bing.com", "sharepoint.com", "onedrive.com", "windows.net", "azure.com",
    "microsoft365.com", "skype.com", "apple.com", "icloud.com", "me.com", "google.com", "gmail.com",
    "googleusercontent.com", "youtube.com", "amazon.com", "amazonaws.com", "paypal.com", "paypal.me",
    "facebook.com", "fb.com", "instagram.com", "whatsapp.com", "linkedin.com", "lnkd.in"}
_HOMO_SUBS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"),
              ("5", "s"), ("4", "a"), ("7", "t"), ("@", "a"), ("$", "s"))
# Scripting / bulk tools typical of phishing kits. Legitimate email service
# providers (SendGrid, Mailchimp, Brevo…) are NOT here: they are a legitimacy
# signal of the verdict (mailintel.ESP_HEADERS), not a finding.
_MASS_MAILERS = ("phpmailer", "swiftmailer", "swift mailer", "python", "microsoft cdo", "the bat",
                 "leaf phpmailer", "massmail", "powermta", "atomic mail", "gammadyne", "emkei", "anonymousemail",
                 "x-php-originating-script")
# Tracking-pixel vendors (by host), shown with the finding.
_PIXEL_VENDORS = (("list-manage.com", "Mailchimp"), ("mailchimp", "Mailchimp"), ("hubspot", "HubSpot"),
                  ("hs-analytics", "HubSpot"), ("sendgrid", "SendGrid"), ("mandrillapp", "Mailchimp Transactional"),
                  ("mailgun", "Mailgun"), ("sparkpost", "SparkPost"), ("exacttarget", "Salesforce Marketing Cloud"),
                  ("sfmc", "Salesforce Marketing Cloud"), ("pardot", "Salesforce Pardot"), ("eloqua", "Oracle Eloqua"),
                  ("en25.com", "Oracle Eloqua"), ("marketo", "Marketo"), ("mktoresp", "Marketo"), ("klaviyo", "Klaviyo"),
                  ("mailjet", "Mailjet"), ("sendinblue", "Brevo"), ("brevo", "Brevo"), ("sendibt", "Brevo"),
                  ("constantcontact", "Constant Contact"), ("createsend", "Campaign Monitor"), ("cmail", "Campaign Monitor"),
                  ("yesware", "Yesware"), ("mailtrack", "Mailtrack"), ("streak", "Streak"), ("mixmax", "Mixmax"),
                  ("superhuman", "Superhuman"), ("bananatag", "Bananatag"), ("getnotify", "GetNotify"),
                  ("awstrack", "Amazon SES"), ("google-analytics", "Google Analytics"), ("pixel", "generic pixel"))
_MAX_QR_IMAGES = 15
_IMG_EXT = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")


# Hosts recognised mail providers put in the Message-IDs they generate
# (subdomains included). Matched on a label boundary: evil-outlook.com is not outlook.com.
_MSGID_PROVIDERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Exchange Online (Microsoft 365)", ("prod.outlook.com", "outlook.com", "prod.exchangelabs.com",
                                         "exchangelabs.com", "protection.outlook.com", "hotmail.com", "live.com")),
    ("Gmail / Google Workspace", ("mail.gmail.com", "gmail.com", "googlemail.com", "google.com")),
    ("Yahoo / AOL", ("mail.yahoo.com", "yahoo.com", "aol.com")),
    ("iCloud Mail", ("icloud.com", "me.com", "mac.com")),
    ("Zoho Mail", ("zoho.com", "zohomail.com", "zoho.eu", "zohomail.eu")),
    ("Proton Mail", ("proton.me", "protonmail.com", "protonmail.ch")),
    ("Amazon SES", ("amazonses.com",)),
)


def messageid_provider(host: str) -> str:
    """The recognised mail provider that generated a Message-ID on ``host``, or ""."""
    h = (host or "").lower().strip(".")
    on = lambda d: h == d or h.endswith("." + d)  # noqa: E731
    for name, domains in _MSGID_PROVIDERS:
        if any(on(d) for d in domains):
            return name
    if any(on(d) for d in _mail_mod._ESP_BOUNCE):
        return "an email service provider"
    return ""


def _finding(rule: str, severity: str, detail: str, location: str, evidence: str = "") -> dict:
    return {"tool": "mailrules", "rule": rule, "severity": severity, "detail": detail,
            "location": location, "evidence": evidence[:2000]}


# --- links --------------------------------------------------------------------------

def _all_links(email: dict[str, Any]) -> list[str]:
    links = list(email.get("html_links") or [])
    for text in (email.get("body_sample") or "", email.get("html_text_sample") or ""):
        links += re.findall(r"https?://[^\s<>\"')\]]+", text)
    seen: set[str] = set()
    return [u for u in links if not (u in seen or seen.add(u))]


def _decode_links(links: list[str], res: dict[str, Any]) -> list[str]:
    finals = []
    for u in links:
        chain = urlwrap.unwrap_all(u)
        if chain:
            dest, services, exact = urlwrap.original(u)
            if not exact and services and services[-1].startswith("Mimecast"):
                dest = urlparse(dest).hostname or dest          # only the domain is known
            res["decoded_urls"].append({"wrapped": u, "services": services, "original": dest, "exact": exact})
            finals.append(chain[-1][1])
        else:
            finals.append(u)
    # rewritten links are the recipient's own gateways at work: legitimate, so
    # no finding — the decoded destination is kept (``decoded_urls``) and every
    # rule below judges that destination, never the wrapper
    return finals


# where one signs in on behalf of another device, and where one gives an application access to the account
_DEVICE_PAGE = re.compile(r"(?i)^https?://(?:(?:www\.)?microsoft\.com/(?:devicelogin|link)\b|aka\.ms/devicelogin|login\.microsoft(?:online)?\.com/(?:\w+/)?(?:oauth2/)?"
                          r"device(?:auth|login)?\b|(?:www\.|accounts\.)?google\.com/device\b|github\.com/login/device\b)")
_DEVICE_CODE = re.compile(r"(?i:code|c[oó]digo|clave|pin)\b.{0,80}?\b((?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{8,9}|[A-Z0-9]{4}-[A-Z0-9]{4}|\d{3}-\d{3}-\d{3})\b")
_CONSENT = re.compile(r"(?i)^https://(?:login\.microsoftonline\.com/[^/]+/(?:oauth2/(?:v2\.0/)?authorize|(?:v2\.0/)?adminconsent)|accounts\.google\.com/(?:o/oauth2|signin/oauth))\b.*\?")


def _account_access(links: list[str], text: str, res: dict[str, Any]) -> None:
    """Phishing that needs no false page: the real one of Microsoft or Google, used so that the reader opens the account to the attacker."""
    page = next((u for u in links if _DEVICE_PAGE.match(u)), "")
    if page:
        code = _DEVICE_CODE.search(" ".join(text.split()))
        res["findings"].append(_finding(
            "device_code_phishing", "high" if code else "medium", "asks to sign in on the real page for devices" + (
                f" with the code {code[1]}: whoever sent it gets into the account, password and second factor included" if code else ""),
            "links", page + (f"\n{code[0][:120]}" if code else "")))
    for u in links:
        if _CONSENT.match(u):
            q = {k.lower(): v for k, v in parse_qsl(urlparse(u).query)}
            back = urlparse(q.get("redirect_uri", "")).hostname or ""
            wide = re.findall(r"(?i)\b(?:mail\.\w+(?:\.\w+)?|files\.\w+(?:\.\w+)?|offline_access|contacts\.\w+|full_access_as_user|directory\.\w+(?:\.\w+)?|"
                              r"mail\.google\.com|auth/(?:gmail|drive)[\w.]*)", q.get("scope", ""))
            if back and not re.search(r"(?i)(?:^|\.)(?:microsoft|microsoftonline|office|office365|live|azure|google|sharepoint)\.com$", back):
                res["findings"].append(_finding(
                    "oauth_consent_link", "high" if any(not w.lower().startswith("offline") for w in wide) else "medium",
                    f"asks for access to the account for an application of {back}" + (f" ({', '.join(dict.fromkeys(wide))})" if wide else ""), "links", u[:600]))
                break


# --- HTML body ---------------------------------------------------------------------

def _tame(html: str) -> str:
    """A page of thousands of tags that never close is not a page: it is there to keep whoever reads it busy. Of each run of them only the
    start is kept; any other page stays as it is."""
    if html.count("<") <= 200:
        return html
    parts = html.split(">")
    for i, p in enumerate(parts):
        if len(p) > 5000 and p.count("<") > 200 and p.count("<") * len(p) > 5_000_000:
            parts[i] = p[:5000]
    return ">".join(parts)


_UNSEEN = {"script": re.compile(r"(?i)</script\b[^>]{0,200}>"), "style": re.compile(r"(?i)</style\b[^>]{0,200}>")}


def _visible(html: str) -> str:
    """The text a reader sees: without the scripts, the styles and the tags."""
    kept, at = [], 0
    for m in re.finditer(r"(?i)<(script|style)\b", html):
        if m.start() < at:
            continue
        end = _UNSEEN[m[1].lower()].search(html, m.end())
        if not end:
            break
        kept.append(html[at:m.start()])
        at = end.end()
    return re.sub(r"<[^>]+>", " ", " ".join([*kept, html[at:]]))


def _script_blocks(html: str, low: str) -> tuple[list[str], list[str]]:
    """The code between the script tags, and the addresses of the ones that come from outside; one pass, whatever the page has."""
    if len(low) != len(html):                                   # a few letters change their length in lower case
        low = re.sub(r"(?i)</?script", lambda m: m[0].lower(), html)
    inline, outside, at = [], [], 0
    while (start := low.find("<script", at)) >= 0:
        close = html.find(">", start)
        if close < 0:
            break
        at = start + 7
        if re.match(r"\w", low[at:at + 1]):
            continue
        src = re.search(r"(?i)\bsrc\s{0,20}=\s{0,20}[\"']?([^\"'\s>]+)", html[start:min(close + 1, start + 20_000)])
        if src:
            outside.append(src[1])
        at = close + 1
        end = low.find("</script", at)
        if end < 0:
            break
        inline.append(html[at:end])
        at = end + 8
    return inline, outside


def analyze_html(html: str, location: str = "body", commands: list[str] | None = None) -> list[dict[str, Any]]:
    """Phishing / smuggling patterns in an HTML document (body or attachment)."""
    out: list[dict[str, Any]] = []
    if not html:
        return out
    html = _tame(html)
    low = html.lower()
    web = not re.match(r"(?i)body|attachment", location)              # a page looked at on its own, not something that came by mail
    for m in re.finditer(r"<form\b[^>]*>", html, re.IGNORECASE):
        tag = m.group(0)
        action = re.search(r"action\s*=\s*[\"']?([^\"'\s>]+)", tag, re.IGNORECASE)
        target = action.group(1) if action else ""
        segment = low[m.start(): m.start() + 4000]
        has_pw = re.search(r"type\s*=\s*[\"']?password", segment) is not None
        if has_pw:
            # any website has a sign-in form; one that sends the password to another place, or that comes in a message, is another matter
            out.append(_finding("html_credential_form", "high" if not web or re.match(r"(?i)\s*(?:https?:)?//|\s*mailto:|.*\.php\b", target) else "medium",
                                "HTML form asking for a password" + (f" posted to {target}" if target else ""),
                                location, tag[:300]))
        elif re.search(r"method\s*=\s*[\"']?get\b", tag, re.IGNORECASE) or not re.search(r"method\s*=", tag, re.IGNORECASE):
            if target.lower().startswith(("http:", "https:")):
                out.append(_finding("html_search_form", "low", f"HTML form that opens {target} with what is typed (a search box)", location, tag[:300]))
        elif target.lower().startswith(("http:", "https:")):
            out.append(_finding("html_external_form", "medium", f"HTML form posts data to {target}",
                                location, tag[:300]))
    for m in re.finditer(r"<meta\b[^>]*http-equiv\s*=\s*[\"']?refresh[^>]*>", html, re.IGNORECASE):
        url = re.search(r"url\s*=\s*([^\"'>;\s]+)", m.group(0), re.IGNORECASE)
        # tag: MH22fELbKP
        out.append(_finding("meta_refresh_redirect", "medium",
                            "Meta refresh redirects the reader" + (f" to {url.group(1)}" if url else ""),
                            location, m.group(0)[:300]))
    scripts, ext_scripts = _script_blocks(html, low)
    if scripts or ext_scripts:
        out.append(_finding("html_script", "info" if web else "medium",
                            f"{len(scripts)} inline script(s), {len(ext_scripts)} external script(s) in HTML",
                            location, "\n".join(ext_scripts[:5]) or (scripts[0][:300] if scripts else "")))
    js_links = re.findall(r"href\s*=\s*[\"']?\s*javascript:[^\"'>]{0,200}", html, re.IGNORECASE)
    if js_links:
        out.append(_finding("javascript_link", "medium", f"{len(js_links)} javascript: link(s)",
                            location, "\n".join(js_links[:5])))
    data_uris = re.findall(r"data:(?!image/|font/|audio/|video/|text/css|application/(?:x-)?(?:font|vnd\.ms-fontobject|json))([\w.+-]+/[\w.+-]+)(?=[;,])",
                           html, re.IGNORECASE)
    if data_uris:
        out.append(_finding("data_uri_payload", "high",
                            f"data: URI carrying non-image content ({', '.join(sorted(set(data_uris))[:5])})",
                            location, ", ".join(sorted(set(data_uris)))))
    smuggle = [k for k in ("new blob(", "createobjecturl", "mssaveoropenblob", ".download", "atob(",
                           "uint8array", "fromcharcode") if k in low]
    if ("new blob(" in low or "mssaveoropenblob" in low) and ("createobjecturl" in low or "mssaveoropenblob" in low):
        carries = re.search(r"[A-Za-z0-9+/]{200,}|(?:0x[0-9a-f]{1,2},\s*){40}|(?:\d{1,3},\s*){60}|(?:[0-9a-f]{2}){150}", html, re.IGNORECASE)
        sure = carries or len(smuggle) >= 4 or not web
        out.append(_finding("html_smuggling", "high" if sure else "medium",
                            "HTML smuggling: script builds a file in the browser and triggers its download" if sure else
                            "a script builds a file in the browser and offers it (web applications export this way)",
                            location, ", ".join(smuggle)))
    pixels = re.findall(r"<img\b[^>]*(?:width\s*=\s*[\"']?[01]\b[^>]*height\s*=\s*[\"']?[01]\b|"
                        r"height\s*=\s*[\"']?[01]\b[^>]*width\s*=\s*[\"']?[01]\b)[^>]*>", html, re.IGNORECASE)
    remote_px = [p for p in pixels if re.search(r"src\s*=\s*[\"']?https?://", p, re.IGNORECASE)]
    if remote_px:
        vendors = sorted({v for px in remote_px for k, v in _PIXEL_VENDORS if k in str(px).lower()})
        out.append(_finding("tracking_pixel", "low", f"{len(remote_px)} remote 1x1 tracking image(s)"
                            + (f" — {', '.join(vendors)}" if vendors else "") + " (opening the email tells the sender)",
                            location, remote_px[0][:300]))
    hidden = re.findall(r"<[^>]+style\s*=\s*[\"'][^\"']*(?:font-size\s*:\s*0(?:px|pt|em|%)?\b|display\s*:\s*none|"
                        r"visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|[\"'])|"
                        r"(?:left|top|right|bottom|text-indent)\s*:\s*-\d{3,5}px|"
                        r"color\s*:\s*(?:#fff(?:fff)?|white)\b[^\"']*background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white))",
                        html, re.IGNORECASE)
    if len(hidden) >= 2:
        out.append(_finding("hidden_text", "low",
                            f"{len(hidden)} element(s) with zero-size/hidden/invisible text (filter evasion)",
                            location, hidden[0][:300]))
    out += _html_surface(html, low, location, commands)
    out += _svg(html, location)
    if not location.startswith("body"):                              # the message itself is looked at with its links
        out += _device_page(html, location)
    return out


def _device_page(html: str, location: str) -> list[dict[str, Any]]:
    """A page that sends the reader to type a code on the real sign-in page for devices. A manual that explains it is long and copies nothing."""
    from html import unescape
    links = list(dict.fromkeys(re.findall(r"(?i)https?://[^\s\"'<>\\)]{4,400}", unescape(html[:2_000_000]).replace("\\/", "/"))))
    if not any(_DEVICE_PAGE.match(u) for u in links):
        return []
    seen = " ".join(unescape(_visible(html[:2_000_000])).split())
    copies = re.search(r"(?i)clipboard|execCommand\(\s*[\"']copy", html)
    if len(seen) > (12_000 if copies else 2500):
        return []
    res: dict[str, Any] = {"findings": []}
    _account_access([u for u in links if _DEVICE_PAGE.match(u)][:1], seen, res)
    if not _DEVICE_CODE.search(seen) and not copies:
        return []
    return [{**f, "location": location} for f in res["findings"]]


_SVG_START = re.compile(r"(?i)\s{0,200}(?:\ufeff)?(?:<\?xml[^>]{0,300}>|<!doctype svg[^>]{0,600}>|<!--[^>]{0,2000}-->|\s){0,12}<svg\b")
_SVG_FRAME = re.compile(r"(?i)<foreignObject\b")
_SVG_ACTS = re.compile(r"(?i)<(form|iframe|input)\b|http-equiv\s*=\s*[\"']?refresh")
_SVG_MOVES = re.compile(r"(?i)<(?:set|animate)\b[^>]{0,400}attributeName\s*=\s*[\"'](?:xlink:)?href[\"'][^>]{0,2000}")


def _svg(html: str, location: str) -> list[dict[str, Any]]:
    """A picture that behaves as a page: it opens in the browser, with its scripts, its forms and its frames."""
    if not _SVG_START.match(html[:8192]):
        return []
    does = []
    code = " ".join(_script_blocks(html, html.lower())[0])
    if (jump := _JS_REDIRECT.search(code)) or (jump := re.search(r"(?i)\bon(?:load|click|begin)\s*=\s*[\"'][^\"']{0,2000}location", html)):
        does.append(("takes the reader to another page", jump.group(0)))
    if (frame := _SVG_FRAME.search(html)) and (acts := _SVG_ACTS.search(html, frame.start())):
        does.append(("has a page inside with a form" if (acts.group(1) or "").lower() in ("form", "input") else "has another page inside", acts.group(0)))
    if (moves := _SVG_MOVES.search(html)) and re.search(r"(?i)https?:|javascript:|data:", moves.group(0)):
        does.append(("changes the address of its own link", moves.group(0)))
    if not does:
        return []
    return [{**_finding("svg_acts_as_page", "high", f"a picture (SVG) that {' and '.join(w for w, _ in does)}: a drawing has no need to",
                        location, " · ".join(e[:200] for _, e in does)), "attack": "T1027.017"}]


# --- HTML surface: forms, scripts, frames, obfuscation, URI schemes -----------------------
_PAY_FIELD = re.compile(r"<input\b[^>]*(?:name|id|autocomplete|placeholder)\s*=\s*[\"']?[^\"'>]*"
                        r"(?:card.?num|cc-?num|cc-?number|cardnumber|cvv|cvc|ccv|csc|cc-?exp|expir|ssn|"
                        r"social.?security|pin\b|iban|tarjeta|caducidad)", re.IGNORECASE)
_JS_REDIRECT = re.compile(r"(?:\b(?:window|document|top|parent|self)\.)?location(?:\.href)?\s*=(?!=)|"
                          r"location\.(?:replace|assign)\s*\(|window\.open\s*\(\s*[\"']https?:", re.IGNORECASE)
_OBF_SIGNS = (("eval(", r"\beval\s*\("), ("new Function(", r"new\s+Function\s*\("), ("atob(", r"\batob\s*\("),
              ("unescape(", r"\bunescape\s*\("), ("String.fromCharCode", r"String\.fromCharCode\s*\("),
              ("decodeURIComponent of a long string", r"decodeURI(?:Component)?\s*\(\s*[\"'][^\"']{60,}"),
              ("\\x / \\u escapes", r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){20,}"),
              ("split('').reverse().join('')", r"\.split\(\s*[\"']{2}\s*\)\s*\.reverse\(\)\s*\.join\("),
              ("setTimeout with a string", r"setTimeout\s*\(\s*[\"']"))
_EXFIL_SINKS = re.compile(r"\bfetch\s*\(|XMLHttpRequest|navigator\.sendBeacon|\$\.(?:ajax|post)\s*\(|axios\.", re.IGNORECASE)
_EXFIL_CHANNELS = re.compile(r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/|hooks\.slack\.com/|"
                             r"formspree\.io/|getform\.io/|submit-form\.com/|script\.google\.com/macros/", re.IGNORECASE)
# URI schemes that open local programs: Windows Search over a remote share (search-ms), the
# diagnostics tool (ms-msdt, Follina), App Installer, Office opening a remote document, file shares
_BAD_SCHEMES = re.compile(
    r"(?:href|src|action|location(?:\.href)?)\s*=\s*[\"']?\s*("
    r"search-ms:|search:|ms-msdt:|ms-appinstaller:|ms-officecmd:|ms-cxh(?:-full)?:|ms-settings:|"
    r"ms-(?:word|excel|powerpoint|visio|access|project|publisher):(?:ofe|ofv|nft)\||"
    r"file:(?://)?|\\\\[\w.-]+\\|shell:|itms-services:|mk:@MSITStore|ms-its:|"
    r"vbscript:|jar:|ldap:)[^\"'\s>]{0,160}", re.IGNORECASE)
_ENTITY_RUN = re.compile(r"(?:&#x?[0-9a-fA-F]{2,6};){8,}")
_HREF_ENTITY = re.compile(r"href\s*=\s*[\"']?[^\"'>]*(?:&#x?[0-9a-fA-F]{2,6};){3,}", re.IGNORECASE)


def _html_surface(html: str, low: str, location: str, commands: list[str] | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    scripts = "\n".join(_script_blocks(html, low)[0])
    handlers = "\n".join(re.findall(r"\bon(?:load|error|click|mouseover|focus|submit)\s*=\s*[\"']([^\"']{1,400})",
                                    html, re.IGNORECASE))
    code = scripts + "\n" + handlers
    forms = list(re.finditer(r"<form\b[^>]*>", html, re.IGNORECASE))
    # payment-card / identity fields
    pay = [m.group(0)[:200] for m in _PAY_FIELD.finditer(html)]
    if pay:
        out.append(_finding("html_payment_form", "high",
                            f"HTML asks for payment-card / identity data ({len(pay)} field(s): card, CVV, expiry, SSN, PIN, IBAN)",
                            location, "\n".join(pay[:4])))
    for m in forms:
        action = re.search(r"action\s*=\s*[\"']?\s*mailto:([^\"'\s>]+)", m.group(0), re.IGNORECASE)
        if action:
            out.append(_finding("html_form_mailto", "medium",
                                f"HTML form sends what is typed by email to {action.group(1)}", location, m.group(0)[:300]))
            break
    if forms and re.search(r"\.submit\s*\(\s*\)", code):
        out.append(_finding("html_auto_submit", "medium",
                            "A script submits the form by itself (the data is sent without the reader pressing anything)",
                            location, re.search(r".{0,80}\.submit\s*\(\s*\).{0,40}", code).group(0)[:200]))
    # where typed data goes: a chat bot / webhook / form relay, or a script posting a password form
    chan = sorted({m.group(0).lower() for m in _EXFIL_CHANNELS.finditer(html)})
    has_pw = re.search(r"type\s*=\s*[\"']?password", low) is not None
    if chan or (has_pw and _EXFIL_SINKS.search(code)):
        out.append(_finding("html_exfil_script", "high",
                            "The page sends what is typed to " + (", ".join(chan) if chan else "a server, from a script")
                            + " (credentials posted by script, not by the form)", location,
                            (chan[0] if chan else _EXFIL_SINKS.search(code).group(0))))
    # frames
    frames = re.findall(r"<iframe\b[^>]*>", html, re.IGNORECASE)
    hidden_f = [f for f in frames if re.search(r"(?<![\w-])(?:width|height)\s*=\s*[\"']?0\b|display\s*:\s*none|"
                                               r"visibility\s*:\s*hidden|(?<![\w-])(?:width|height)\s*:\s*0(?:px)?\s*(?:[;\"']|$)", f, re.IGNORECASE)]
    if hidden_f:
        out.append(_finding("html_hidden_iframe", "medium",
                            f"{len(hidden_f)} invisible iframe(s): a page loads in the background", location, hidden_f[0][:300]))
    elif any(re.search(r"src\s*=\s*[\"']?https?://", f, re.IGNORECASE) for f in frames):
        out.append(_finding("html_remote_iframe", "low", f"{len(frames)} iframe(s) loading a remote page",
                            location, frames[0][:300]))
    # scripts that move the reader, decode themselves or load more script
    red = _JS_REDIRECT.search(code)
    if red:
        out.append(_finding("html_js_redirect", "medium", "A script sends the reader to another page",
                            location, code[max(0, red.start() - 60):red.end() + 100].strip()[:250]))
    obf = [name for name, rx in _OBF_SIGNS if re.search(rx, code)]
    if len(obf) >= 2:
        out.append(_finding("html_script_obfuscated", "medium",
                            f"Obfuscated script ({', '.join(obf)})", location, ", ".join(obf)))
    if (re.search(r"createElement\s*\(\s*[\"']script[\"']\s*\)", code, re.IGNORECASE)
            or re.search(r"document\.write\s*\(\s*(?:unescape|atob|decodeURI|String\.fromCharCode)", code, re.IGNORECASE)):
        out.append(_finding("html_dynamic_script", "medium",
                            "A script writes / injects more script at run time (the real code is not in the message)",
                            location, ""))
    # HTML entity obfuscation (text and links spelled as &#x..;)
    ent = _ENTITY_RUN.search(html) or _HREF_ENTITY.search(html)
    if ent:
        out.append(_finding("html_entity_obfuscation", "medium",
                            "Text or links written as runs of HTML character entities (hides words and URLs from filters)",
                            location, ent.group(0)[:200]))
    text = " ".join(_htmlmod.unescape(_visible(html)).split())
    out += [{**_finding(f["rule"], f["severity"], f["detail"], location, f["evidence"]), "attack": f["attack"]} for f in lure.read(text, html, commands)]
    if has_pw:
        shown = re.search(r"(?i)(?<![\w\"'=(/])https://(?:accounts\.google\.com|login\.(?:microsoftonline|live|yahoo)\.com|appleid\.apple\.com|"
                          r"(?:www\.)?(?:facebook|paypal|dropbox|docusign|linkedin)\.com)/", text)
        if shown:
            out.append(_finding("html_fake_address_bar", "high", f"writes the address {shown[0]} as a text next to a password box: a false browser window "
                                "(browser in the browser)", location, shown[0]))
        logo = re.search(r"(?i)logo\.clearbit\.com/|google\.com/s2/favicons\?|icons\.duckduckgo\.com/ip3/|image\.thum\.io/get/|t\d\.gstatic\.com/faviconV2", html)
        if logo:
            out.append(_finding("html_logo_by_domain", "high", "puts the logo or the website of the victim's company next to a password box: a page made for any victim",
                                location, logo[0]))
    if re.search(r"(?i)-webkit-text-security\s*:\s*(?:disc|circle|square)", html) and re.search(r"(?i)<input\b", html):
        out.append(_finding("html_disguised_password", "high", "a text box that hides what is typed without saying it is a password (so that filters do not see a sign-in form)",
                            location, "-webkit-text-security"))
    # URI schemes that launch local programs or reach file shares
    bad = sorted({m.group(1)[:120] for m in _BAD_SCHEMES.finditer(html)})
    if bad:
        out.append(_finding("html_dangerous_uri", "high",
                            "Link / form with a URI scheme that opens a local program or a file share "
                            "(search-ms, ms-msdt, ms-appinstaller, Office ofe|, file://, UNC…)", location,
                            "\n".join(bad[:5])))
    return out


# --- DKIM (offline) ----------------------------------------------------------------

def _dkim(raw: bytes, from_domain: str, res: dict[str, Any]) -> None:
    try:
        import dkim  # noqa: F401
        from dkim.canonicalization import CanonicalizationPolicy
    except Exception:  # noqa: BLE001
        return
    msg = message_from_bytes(raw, policy=compat32)
    sigs = msg.get_all("DKIM-Signature") or []
    if not sigs:
        return
    sep = raw.find(b"\r\n\r\n")
    sep_len = 4
    if sep < 0 or (raw.find(b"\n\n") >= 0 and raw.find(b"\n\n") < sep):
        sep, sep_len = raw.find(b"\n\n"), 2
    body = raw[sep + sep_len:] if sep >= 0 else b""
    body = body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    for s in sigs:
        tags = {}
        for part in re.sub(r"\s+", "", str(s)).split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.lower()] = v
        rec: dict[str, Any] = {"domain": tags.get("d", ""), "selector": tags.get("s", ""),
                               "algorithm": tags.get("a", ""), "canonicalization": tags.get("c", "simple/simple"),
                               "signed_headers": [h.lower() for h in tags.get("h", "").split(":") if h]}
        try:
            pol = CanonicalizationPolicy.from_c_value(rec["canonicalization"].encode())
            cbody = pol.canonicalize_body(body)
            if "l" in tags:
                cbody = cbody[:int(tags["l"])]
                rec["length_limit"] = int(tags["l"])
            import hashlib
            h = hashlib.sha1 if rec["algorithm"].endswith("sha1") else hashlib.sha256
            computed = __import__("base64").b64encode(h(cbody).digest()).decode()
            rec["body_hash_ok"] = computed == tags.get("bh", "")
        except Exception as exc:  # noqa: BLE001
            rec["body_hash_ok"] = None
            rec["error"] = str(exc)
        res["dkim"].append(rec)
        loc = "DKIM-Signature"
        if rec["body_hash_ok"] is False:
            res["findings"].append(_finding("dkim_body_hash_mismatch", "high",
                                            f"DKIM body hash does not match (d={rec['domain']}): the body was "
                                            "modified after signing", loc, f"s={rec['selector']} c={rec['canonicalization']}"))
        missing = [x for x in ("subject", "date", "to") if x not in rec["signed_headers"]]
        if missing:
            res["findings"].append(_finding("dkim_weak_coverage", "low",
                                            f"DKIM signature (d={rec['domain']}) does not cover: {', '.join(missing)}",
                                            loc, "h=" + ":".join(rec["signed_headers"])))
        if "l" in tags:
            res["findings"].append(_finding("dkim_length_limit", "medium",
                                            f"DKIM l= tag: only the first {tags['l']} body bytes are signed "
                                            "(content can be appended)", loc, f"l={tags['l']}"))
        if from_domain and rec["domain"] and not (from_domain == rec["domain"].lower()
                                                  or from_domain.endswith("." + rec["domain"].lower())):
            res["findings"].append(_finding("dkim_not_aligned", "medium",
                                            f"DKIM signing domain {rec['domain']} is not aligned with From {from_domain}",
                                            loc, f"d={rec['domain']}"))


# --- look-alike domains -------------------------------------------------------------

def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "gob", "gov", "org", "net", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def check_domain(host: str) -> list[tuple[str, str, str]]:
    """(rule, severity, explanation) for a suspicious-looking domain."""
    out: list[tuple[str, str, str]] = []
    host = (host or "").lower().strip(".")
    if not host or re.fullmatch(r"[\d.]+|[0-9a-f:]+", host):
        return out
    uni = host
    if "xn--" in host:
        # sJkzUVgDiA
        try:
            uni = host.encode("ascii").decode("idna")
            out.append(("idn_domain", "medium", f"Internationalised (punycode) domain: {host} = {uni}"))
        except Exception:  # noqa: BLE001
            pass
    try:
        from confusable_homoglyphs import confusables
        if any(ord(c) > 127 for c in uni) and (confusables.is_mixed_script(uni) or confusables.is_dangerous(uni)):
            out.append(("homoglyph_domain", "high", f"Domain mixes look-alike characters from several scripts: {uni}"))
    except Exception:  # noqa: BLE001
        pass
    from .. import trusted
    view, platform = trusted.matcher().view(host)
    if view is None:                              # a generic legitimate service (Settings)
        return out
    host = view                                   # on a platform only the tenant part is judged
    reg = _registrable(host)
    if reg in _OFFICIAL:
        return out
    label = reg.split(".")[0]
    norm = label
    for a, b in _HOMO_SUBS:
        norm = norm.replace(a, b)
    from .. import similarity
    th = similarity.thresholds()
    sub = host[: -len(reg)].rstrip(".")           # subdomains also carry brands
    words = set(re.split(r"[-_.]", f"{sub}.{norm}")) - {""}
    for brand, official in BRANDS.items():
        if reg in official or platform and label == brand:
            continue
        hit = None
        if norm == brand and label != brand:
            hit = f"'{label}' imitates '{brand}' with look-alike characters"
        elif label != brand and (dist := similarity.lookalike_distance(norm, brand, th)):
            hit = f"'{label}' is {dist} edit{'s' if dist > 1 else ''} away from '{brand}'"
        elif len(brand) >= 4 and (brand in words or similarity.name_inside(brand, norm)):
            how = " with look-alike characters" if brand not in label and brand in norm else ""
            hit = f"uses the brand '{brand}'{how} in a domain that is not {brand}'s ({reg})"
        if hit:
            if platform:
                hit = hit.replace(".invalid", "." + platform) + f" (a tenant on {platform})"
            # the brand only in the part before the domain (outlook.provider.example) names a product as often as it deceives
            loose = brand in words and not similarity.name_inside(brand, norm) and "edit" not in hit and "imitates" not in hit
            lures = words & similarity.LURE_WORDS
            out.append(("brand_in_subdomain" if loose and not lures else "lookalike_domain", "medium" if loose and not lures else "high",
                        f"Look-alike of {brand}: {hit}"))
            break
    return out


def _lookalikes(email: dict[str, Any], links: list[str], res: dict[str, Any]) -> None:
    addrs = email.get("addresses") or {}
    targets: list[tuple[str, str]] = []
    for field in ("from", "reply_to", "return_path", "sender"):
        a = addrs.get(field) or ""
        if "@" in a:
            targets.append((field, a.rsplit("@", 1)[1]))
    for u in links:
        try:
            h = urlparse(u).hostname
        except ValueError:
            h = None
        if h:
            targets.append(("link", h))
    seen: set[tuple[str, str]] = set()
    for where, host in targets:
        for rule, sev, why in check_domain(host):
            # AeWckx3pKh
            if (rule, host) in seen:
                continue
            seen.add((rule, host))
            res["lookalikes"].append({"where": where, "domain": host, "rule": rule, "why": why})
            res["findings"].append(_finding(rule, sev, f"{why} ({where})", where, host))


# --- Received chain / sender fingerprint -----------------------------------------------

def _is_local(ip: str) -> bool:
    """Loopback or link-local (``::1``, ``fe80::…``): the same machine or its cable."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_loopback or a.is_link_local


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# Mail infrastructure that hands a message between its own differently named
# domains: Exchange Online receives on …prod.exchangelabs.com / …prod.outlook.com
# and relays from …outbound.protection.outlook.com — one provider, not a break.
_MAIL_INFRA: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Microsoft 365", ("outlook.com", "exchangelabs.com", "office365.com", "outlook.office365.com", "microsoft.com",
                       "office.com", "hotmail.com", "live.com")),
    ("Google", ("google.com", "gmail.com", "googlemail.com", "1e100.net")),
    ("Amazon SES", ("amazonses.com", "amazonaws.com")),
    ("Yahoo / AOL", ("yahoo.com", "yahoodns.net", "aol.com")),
    ("Proofpoint", ("pphosted.com", "proofpoint.com", "ppe-hosted.com")),
    ("Mimecast", ("mimecast.com", "mimecast-offshore.com", "mimecastprotect.com")),
    ("Zoho", ("zoho.com", "zohomail.com", "zoho.eu", "zohomail.eu")),
)


def same_provider(a: str, b: str) -> str:
    """The provider both hosts belong to (subdomains, label boundary), or ""."""
    on = lambda h, d: h == d or h.endswith("." + d)  # noqa: E731
    for name, doms in _MAIL_INFRA:
        if any(on(a, d) for d in doms) and any(on(b, d) for d in doms):
            return name
    return ""


def _received(email: dict[str, Any], res: dict[str, Any]) -> None:
    hops = email.get("received_chain") or []
    for i, h in enumerate(hops):
        d = h.get("delta_seconds")
        if d is not None and d < -120:
            # minutes are a clock that is not on time and whole hours a badly set time zone
            skew = abs(d) <= 1800 or (abs(d) <= 50400 and min(abs(d) % 3600, 3600 - abs(d) % 3600) <= 600)
            res["findings"].append(_finding("received_clock_skew" if skew else "received_time_reversed", "low" if skew else "medium",
                                            f"Hop {i + 1} is timestamped {abs(d)}s before the previous hop "
                                            "(forged or clock-skewed Received header)", "received", h.get("timestamp", "")))
        elif d is not None and d > 86400:
            res["findings"].append(_finding("received_long_delay", "low",
                                            f"Hop {i + 1} arrives {d // 3600}h after the previous one",
                                            "received", h.get("timestamp", "")))
    seen_public = False
    for i, h in enumerate(hops):
        ip = h.get("ip") or ""
        if ip and _is_local(ip):
            continue                                   # a server handing the message to itself: no network hop
        if ip and not _is_private(ip):
            seen_public = True
        elif ip and _is_private(ip) and seen_public and i < len(hops) - 1:
            res["findings"].append(_finding("received_private_after_public", "low",
                                            f"Hop {i + 1} shows a private IP ({ip}) after public hops",
                                            "received", f"from {h.get('from')} by {h.get('by')}"))
    # gmzpt
    for i in range(len(hops) - 1):
        by, nxt = (hops[i].get("by") or "").lower(), (hops[i + 1].get("from") or "").lower()
        if by and nxt and by != nxt and by.split(".")[-2:] != nxt.split(".")[-2:] and not same_provider(by, nxt):
            res["findings"].append(_finding("received_chain_break", "low",
                                            f"Hop {i + 1} was received by {by} but hop {i + 2} claims to come from {nxt}",
                                            "received", f"{by} -> {nxt}"))
            break
    addrs = email.get("addresses") or {}
    date = addrs.get("date") or ""
    first_ts = hops[0].get("timestamp") if hops else ""
    try:
        dd = parsedate_to_datetime(date) if date else None
        ft = parsedate_to_datetime(first_ts) if first_ts else None
        if isinstance(dd, datetime) and isinstance(ft, datetime) and abs((ft - dd).total_seconds()) > 86400:
            res["findings"].append(_finding("date_header_mismatch", "medium",
                                            "Date header is more than a day away from the first Received hop",
                                            "headers", f"Date: {date}\nfirst hop: {first_ts}"))
    except (TypeError, ValueError):
        pass


def _fingerprint(email: dict[str, Any], res: dict[str, Any]) -> None:
    addrs = email.get("addresses") or {}
    mailer = (addrs.get("x_mailer") or "").strip()
    fp: dict[str, Any] = {"mailer": mailer}
    if mailer and any(k in mailer.lower() for k in _MASS_MAILERS):
        res["findings"].append(_finding("mass_mailer_client", "low",
                                        f"Sent with a scripting / mass-mailing client: {mailer}", "headers", mailer))
    mid = addrs.get("message_id") or ""
    from_dom = (addrs.get("from") or "").rsplit("@", 1)[-1].lower() if "@" in (addrs.get("from") or "") else ""
    m = re.search(r"@([^>\s]+)>?\s*$", mid)
    fp["message_id_domain"] = m.group(1).lower() if m else ""
    if not mid:
        res["findings"].append(_finding("missing_message_id", "low", "No Message-ID header", "headers"))
    elif m and from_dom and _registrable(fp["message_id_domain"]) != _registrable(from_dom):
        # Kept as a finding either way, but when a recognised mail provider wrote the
        # Message-ID (Exchange Online names it after the mailbox server, Gmail after
        # mail.gmail.com…) the difference is how that provider works: context (info,
        # no score), never a spoofing sign. The Message-ID is not mined for IOCs.
        prov = messageid_provider(fp["message_id_domain"])
        fp["message_id_provider"] = prov
        detail = f"Message-ID domain ({fp['message_id_domain']}) differs from From ({from_dom})"
        if prov:
            detail += f" — generated by {prov}: normal when the sender's mail is hosted or sent there, not a spoofing sign"
        f = _finding("messageid_domain_mismatch", "info" if prov else "low", detail, "headers")
        f.update(message_id=mid, provider=prov)
        res["findings"].append(f)
    res["fingerprint"] = fp


# --- QR codes in images ------------------------------------------------------------------

def _qr_images(email: dict[str, Any], case_root: Path | None, res: dict[str, Any]) -> None:
    if case_root is None:
        return
    from ..qr import judge as qr_judge
    imgs = [a for a in email.get("attachments") or []
            if a.get("stored_path") and ((a.get("detected_mime") or "").startswith("image/")
                                         or (a.get("filename") or "").lower().endswith(_IMG_EXT))]
    for a in imgs[:_MAX_QR_IMAGES]:
        path = case_root / a["stored_path"]
        rec = toolrun.run([sys.executable, "-m", "docutracex.parsers.pdf_qr", str(path)],
                          f"qr {a.get('filename')}", timeout=tmo(60), extra_env=toolrun.with_package_path())
        try:
            data = json.loads(rec.get("output") or "{}")
        except ValueError:
            continue
        for c in data.get("codes") or []:
            res["qr"].append({"image": a.get("filename"), "format": c.get("format"), "text": c.get("text")})
            url = re.match(r"(?i)^(https?://|www\.)", c.get("text") or "")
            sev, why = qr_judge(c["text"], bait=True) if url else ("low", "")
            res["findings"].append(_finding(
                "qr_code_url" if url else "qr_code", sev, f"QR code in image '{a.get('filename')}'" + (f" {why}" if url else ""),
                "attachment", c.get("text") or ""))


_HTML_ATT_EXT = (".html", ".htm", ".shtml", ".xhtml", ".svg", ".mht", ".mhtml")


def _html_attachments(email: dict[str, Any], case_root: Path | None, res: dict[str, Any]) -> None:
    """The same HTML phishing checks on HTML/SVG attachments (the usual lure)."""
    if case_root is None:
        return
    for a in email.get("attachments") or []:
        name = (a.get("filename") or "").lower().strip()
        if not a.get("stored_path") or not (name.endswith(_HTML_ATT_EXT)
                                            or "html" in (a.get("detected_mime") or "")
                                            or "svg" in (a.get("detected_mime") or "")):
            continue
        try:
            text = (case_root / a["stored_path"]).read_bytes()[:2_000_000].decode("utf-8", "replace")
        except OSError:
            continue
        loc = f"attachment:{a.get('filename')}"
        found = analyze_html(text, loc)
        for f in found:
            f["detail"] = f"[{a.get('filename')}] {f['detail']}"
        res["findings"] += found
        res["html"] += [{"rule": f["rule"], "detail": f["detail"]} for f in found]
        links = re.findall(r"https?://[^\s<>\"')\]]+", text)
        _lookalikes({"addresses": {}}, [u for u in links][:200], res)


def _emldump_parts(path: Path, ext: str, res: dict[str, Any]) -> None:
    script = didier_dir() / "emldump.py"
    if ext == ".msg" or not script.is_file():
        return
    listing = toolrun.run(quiet.python_tool_cmd(str(script), [str(path)], script=True),
                          f"emldump.py {path.name}", timeout=tmo(60), extra_env=toolrun.with_package_path())
    res["tools"]["emldump"] = listing
    for line in (listing.get("output") or "").splitlines():
        m = re.match(r"\s*(\d+):\s+\S+\s+(text/[\w.+-]+|application/[\w.+-]+|image/[\w.+-]+)", line)
        if not m or len(res["tools"]) > 10:
            continue
        idx = m.group(1)
        res["tools"][f"emldump part {idx} ({m.group(2)})"] = toolrun.run(
            quiet.python_tool_cmd(str(script), ["-s", idx, "-d", str(path)], script=True),
            f"emldump.py -s {idx} -d {path.name}", timeout=tmo(60), bound=20000,
            extra_env=toolrun.with_package_path())


# --- entry point ----------------------------------------------------------------------

def analyze(original_path: Path, declared_ext: str, email: dict[str, Any],
            case_root: Path | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"module": "mailrules", "status": "ok", "findings": [], "decoded_urls": [],
                           "dkim": [], "lookalikes": [], "qr": [], "html": [], "tools": {}, "fingerprint": {}}
    ext = (declared_ext or "").lower()
    links = _all_links(email)
    finals = _decode_links(links, res)
    html_findings = analyze_html(email.get("html_source_sample") or "", "body")
    res["html"] = [{"rule": f["rule"], "detail": f["detail"]} for f in html_findings]
    res["findings"] += html_findings
    _account_access(finals, " ".join(str(email.get(k) or "") for k in ("body_sample", "html_text_sample")), res)
    if ext != ".msg":
        try:
            raw = original_path.read_bytes()
            if ext == ".emlx":
                nl = raw.find(b"\n")
                if nl != -1 and raw[:nl].strip().isdigit():
                    raw = raw[nl + 1: nl + 1 + int(raw[:nl].strip())]
            from_addr = (email.get("addresses") or {}).get("from") or ""
            _dkim(raw, from_addr.rsplit("@", 1)[-1].lower() if "@" in from_addr else "", res)
        except Exception as exc:  # noqa: BLE001
            res["dkim_error"] = str(exc)
    _lookalikes(email, finals, res)
    _received(email, res)
    _fingerprint(email, res)
    _qr_images(email, case_root, res)
    _html_attachments(email, case_root, res)
    _emldump_parts(original_path, ext, res)
    _engine(email, res, case_root)
    res["counts"] = {"findings": len(res["findings"])}
    if res["findings"]:
        res["status"] = "ok_with_findings"
    return res


# --- declarative rules + verdict (mailengine) -------------------------------------------

def _rule_finding(m: dict[str, Any]) -> dict[str, Any]:
    f = _finding(m["id"], m["severity"], m["title"], "rules", m.get("evidence", ""))
    if m.get("attack"):
        f["attack"] = m["attack"]
    return f


def _signals(email: dict[str, Any], res: dict[str, Any], matched: list[dict[str, Any]],
             legit: bool) -> list[dict[str, Any]]:
    from .. import mailengine
    sig = []
    seen = set()
    for f in list(email.get("findings") or []) + [x for x in res["findings"] if x.get("location") != "rules"]:
        key = f.get("rule", "")
        if key in seen:
            continue
        seen.add(key)
        w = mailengine.weight(key, f.get("severity", "info"))
        if legit and key in ("from_returnpath_mismatch", "messageid_domain_mismatch", "replyto_mismatch",
                             "tracking_pixel", "received_long_delay"):
            w = 0                       # normal for authenticated bulk mail
        if key == "messageid_domain_mismatch" and f.get("provider"):
            w = 0                       # a recognised provider wrote the Message-ID: context only
        if w:
            sig.append({"id": key, "score": w, "why": f.get("detail", ""), "kind": "check"})
    for m in matched:
        if m["score"]:
            sig.append({"id": m["id"], "score": m["score"], "why": m.get("evidence") or m["title"], "kind": "rule"})
    return sig


def _tenant(email: dict[str, Any], res: dict[str, Any]) -> None:
    """X-MS-Exchange-CrossTenant-Id → organisation (AZMap), crossed with the
    message's domains. Optional and never blocking."""
    import os
    import sys
    ms = email.get("microsoft") or {}
    if not ms.get("tenant_ids"):
        return
    if os.environ.get("DOCUTRACEX_TENANT_LOOKUP") == "0" or (
            "pytest" in sys.modules and os.environ.get("DOCUTRACEX_TENANT_LOOKUP") != "1"):
        res["tenant"] = {"status": "skipped", "tenants": []}
        return
    try:
        from .. import appsettings, tenantintel
        addrs = email.get("addresses") or {}
        doms = [a.rsplit("@", 1)[-1] for a in [addrs.get("from"), addrs.get("reply_to"), addrs.get("return_path"),
                                               addrs.get("sender")] if a and "@" in a]
        doms += [p.get("domain", "") for p in (email.get("chain") or {}).get("participants") or []]
        for u in email.get("html_links") or []:
            try:
                h = urlparse(u).hostname
            except ValueError:
                h = None
            if h:
                doms.append(h)
        res["tenant"] = tenantintel.resolve(ms, sorted(set(doms)), appsettings.email_settings()["own_domains"],
                                            appsettings.proxy_url())
    except Exception as exc:  # noqa: BLE001
        res["tenant"] = {"status": "error", "error": str(exc)[:300], "tenants": []}


def _engine(email: dict[str, Any], res: dict[str, Any], case_root: Path | None) -> None:
    from .. import mailengine, mailtriage
    _tenant(email, res)
    try:
        f = mailengine.facts(email, res, case_root)
        fired = {x.get("rule", "") for x in list(email.get("findings") or []) + res["findings"]}
        matched = mailengine.run(f, "email", {"rules_fired": fired})
    except Exception as exc:  # noqa: BLE001  (the rules never break the email analysis)
        log.warning("email rules failed: %s", exc)
        res["engine"] = {"error": str(exc)[:300]}
        return
    for m in matched:
        if m["score"] > 0 and m["severity"] != "info":
            res["findings"].append(_rule_finding(m))
    legit = bool(f["esp"]["known"] and (f["auth"]["dkim_aligned_pass"] or f["auth"]["dmarc"] == "pass"))
    facts_view = {k: ({kk: vv for kk, vv in v.items() if kk != "all"} if isinstance(v, dict) else v)
                  for k, v in f.items()}
    points = mailengine.doubts(f, legit) + mailtriage.carried(email)
    res["engine"] = {"facts": facts_view, "matched": matched, "legit_bulk": legit, "doubts": points}
    res["verdict"] = mailengine.verdict(_signals(email, res, matched, legit), points)


def case_stage(case_root: Path) -> dict[str, Any] | None:
    """After the whole case ran: rules over what the attachments' / links'
    analysis found, then the final verdict (written into the mailrules result,
    plus an ``email_verdict`` finding)."""
    from .. import mailengine
    from ..storage import CasePaths, read_json, write_subresult
    paths = CasePaths(case_root.name, cases_dir=case_root.parent)
    res = read_json(paths.subresult("mailrules"))
    email = read_json(paths.subresult("email")) or {}
    if not res or "engine" not in res or res["engine"].get("error"):
        return None
    case: list[dict[str, Any]] = []

    def walk(nodes: list[dict[str, Any]], chain: str) -> None:
        for n in nodes or []:
            here = f"{chain} › {n.get('filename', '')}" if chain else n.get("filename", "")
            for x in n.get("findings") or []:
                case.append({"rule": x.get("rule", ""), "severity": x.get("severity", "info"), "location": here,
                             "nested": True})
            walk(n.get("children") or [], here)
    walk((read_json(paths.subresult("nested")) or {}).get("tree") or [], "")
    for x in (read_json(paths.subresult("c2")) or {}).get("findings") or []:
        case.append({"rule": x.get("rule", ""), "severity": x.get("severity", "info"), "location": x.get("location", ""),
                     "nested": True})
    f = res["engine"].get("facts") or {}
    matched = mailengine.run(f, "case", {"case_findings": case})
    res["findings"] = [x for x in res["findings"] if x.get("rule") != "email_verdict"
                       and not any(x.get("rule") == m["id"] for m in matched)]
    for m in matched:
        res["findings"].append(_rule_finding(m))
    em_matched = [m for m in res["engine"].get("matched") or [] if not m.get("stage")]
    all_matched = [m for m in em_matched if all(m["id"] != c["id"] for c in matched)] + matched
    res["engine"]["case_matched"] = matched
    res["verdict"] = v = mailengine.verdict(_signals(email, {"findings": [x for x in res["findings"]
                                                                        if x.get("location") != "rules"]},
                                                     all_matched, bool(res["engine"].get("legit_bulk"))),
                                           res["engine"].get("doubts"))
    sev = {"malicious": "high", "phishing": "high", "suspicious": "medium", "inconclusive": "info", "clean": "info"}[v["verdict"]]
    top = "; ".join(f"{s['id']} (+{s['score']})" for s in v["raised"][:5])
    low = "; ".join(f"{s['id']} ({s['score']})" for s in v["lowered"][:3])
    res["findings"].append(_finding("email_verdict", sev, f"Email verdict: {v['verdict']} (score {v['score']})",
                                    "verdict", f"raised by: {top or '—'}" + (f" · lowered by: {low}" if low else "")
                                    + (f" · not clean because {'; '.join(v['doubts'])}" if v["doubts"] else "")))
    res["counts"] = {"findings": len(res["findings"])}
    res["status"] = "ok_with_findings" if res["findings"] else "ok"
    write_subresult(paths, "mailrules", res)
    return v
