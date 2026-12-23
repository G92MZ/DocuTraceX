"""Reputation: what VirusTotal, MalwareBazaar and AbuseIPDB already know about a case's indicators.

On demand (the Reputation tab's button, or after each analysis when the analyst turns that on), every hash
of the case (the file itself and each component), every domain, IP and URL the IOC extraction found, and the
hashes the sample's content carries, are looked up — never uploaded:

- VirusTotal (API v3): files, domains, IPs, URLs — detections, threat label, first seen;
- MalwareBazaar (abuse.ch, the same free Auth-Key as the URLhaus export): files — family, tags, first seen;
- AbuseIPDB (API v2): IPs — abuse confidence, reports, country, ISP, Tor.

Before anything leaves the machine, indicators that say nothing or that should not be sent are left out and
listed as skipped: private, reserved and documentation IPs; reserved names (``.example``, ``.test``,
``.local``…); the trusted services and the organisation's own domains (Settings). Answers are cached for a
day for every case (``tools/reputation/cache.json``). Every provider is paced below its quota and shared
by all runs (a free VirusTotal key: 3 a minute and 450 a day, under its 4 / 500); an HTTP 429 waits a
minute and tries once more before that provider is left for the run. The result is written after each answer
so the tab fills while it runs.

The analyst can add indicators of their own (hashes, IPs, domains, URLs, defanged or not) to a case's run, or
look only those up with no case (``tools/reputation/adhoc.json``). Lookups go out directly from this machine
(the APIs, never the sample's servers), or through the Settings proxy when the analyst ticks that.

Keys live in ``config/settings.json`` (``reputation``) and are never shown back in full.
"""

from __future__ import annotations

import base64
import ipaddress
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import settings
from .logging_config import get_logger
from .storage import CasePaths, read_json, write_json, write_subresult

log = get_logger(__name__)

CACHE_TTL_S = 24 * 3600
MAX_CONTENT_HASHES = 20        # hashes found in the sample's text (often keys or ids, not files)
TIMEOUT_S = 30
_RESERVED_TLDS = ("example", "test", "invalid", "localhost", "local", "lan", "internal", "home", "corp",
                  "arpa", "onion")
_RESERVED_DOMAINS = ("example.com", "example.net", "example.org")      # RFC 2606

PROVIDERS = {
    "vt": {"name": "VirusTotal", "kinds": ("file", "domain", "ip", "url")},
    "mb": {"name": "MalwareBazaar", "kinds": ("file",)},
    "abuseipdb": {"name": "AbuseIPDB", "kinds": ("ip",)},
}


# ------------------------------------------------------------------ settings
def keys() -> dict[str, str]:
    """{"vt", "mb", "abuseipdb"}: the keys in force ("" = not set). MalwareBazaar uses the abuse.ch key."""
    import os

    from . import appsettings
    r = appsettings.load().get("reputation") or {}
    return {"vt": (os.environ.get("DOCUTRACEX_VT_KEY") or str(r.get("vt_key") or "")).strip(),
            "abuseipdb": (os.environ.get("DOCUTRACEX_ABUSEIPDB_KEY") or str(r.get("abuseipdb_key") or "")).strip(),
            "mb": appsettings.abusech_key()}


def options() -> dict[str, Any]:
    from . import appsettings
    r = appsettings.load().get("reputation") or {}
    return {"vt_premium": bool(r.get("vt_premium")), "auto": bool(r.get("auto")),
            "use_proxy": bool(r.get("use_proxy"))}


def public_settings() -> dict[str, Any]:
    def hint(k: str) -> str:
        return ("…" + k[-4:]) if len(k) >= 8 else ("set" if k else "")
    k = keys()
    return {"vt": {"configured": bool(k["vt"]), "hint": hint(k["vt"])},
            "abuseipdb": {"configured": bool(k["abuseipdb"]), "hint": hint(k["abuseipdb"])},
            "mb": {"configured": bool(k["mb"]), "hint": hint(k["mb"]), "shared_with": "abuse.ch Auth-Key (URLhaus)"},
            **options()}


def save_settings(body: dict[str, Any]) -> dict[str, Any]:
    """Store what ``body`` carries: ``vt_key`` / ``abuseipdb_key`` ("" removes one), ``vt_premium``, ``auto``,
    ``use_proxy``."""
    from . import appsettings
    data = appsettings.load()
    r = dict(data.get("reputation") or {})
    for name in ("vt_key", "abuseipdb_key"):
        if name in body:
            v = str(body.get(name) or "").strip()
            if v and (len(v) > 200 or not all(c.isalnum() or c in "-_" for c in v)):
                raise ValueError(f"{name}: letters, digits, '-' and '_' only")
            r[name] = v
    for name in ("vt_premium", "auto", "use_proxy"):
        if name in body:
            r[name] = bool(body.get(name))
    data["reputation"] = r
    appsettings.save(data)
    return public_settings()


# ------------------------------------------------------------------ what to look up
def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ip_skip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "not an IP address"
    if not ip.is_global:
        return "private, reserved or documentation address"
    return None


def _domain_skip(host: str, trusted: Any, own: list[str]) -> str | None:
    h = host.lower().strip(".")
    if "." not in h:
        return "not a domain name"
    if h.rsplit(".", 1)[-1] in _RESERVED_TLDS or any(h == d or h.endswith("." + d) for d in _RESERVED_DOMAINS):
        return "reserved name (never registered)"
    if any(h == d or h.endswith("." + d) for d in own):
        return "your organisation's domain"
    m = trusted.match(h) if trusted else None
    if m and m[0] == "service":
        return f"trusted service ({m[1]})"
    return None


def _url_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _c2_iocs(c2: dict[str, Any]) -> list[dict[str, Any]]:
    """The servers in the C2 tab's configurations (``host:port``, URLs, dead drops) as IOC records."""
    out: list[dict[str, Any]] = []
    for cfg in c2.get("configs") or []:
        s = cfg.get("summary") or {}
        fam = str(cfg.get("family") or "C2")
        vals = [*(cfg.get("c2") or []), *(s.get("C2") or []), *(s.get("Hosts") or []), *(cfg.get("dead_drop") or [])]
        for raw in vals:
            raw = str(raw).strip()
            if not raw:
                continue
            occ = [{"module": "c2", "location": f"{fam} configuration"}]
            if raw.lower().startswith(("http://", "https://")):
                out.append({"type": "url", "value": raw, "occurrences": occ, "count": 1})
                host = _url_host(raw)
            else:
                host = raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw
                host = host.strip("[]").lower()
            c = classify(host) if host else None
            if c and c["kind"] in ("ip", "domain"):
                out.append({"type": "ipv4" if c["kind"] == "ip" and ":" not in c["value"] else
                            "ipv6" if c["kind"] == "ip" else "domain", "value": c["value"],
                            "occurrences": occ, "count": 1})
    return out


def collect(root: Path) -> list[dict[str, Any]]:
    """The case's indicators: [{kind, value, where, skip?}], files first (the case itself, then its components),
    then IPs, domains, URLs, then hashes found in the content."""
    paths = CasePaths(root.name, cases_dir=root.parent)
    manifest = read_json(paths.manifest) or {}
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str, where: str, skip: str | None = None) -> None:
        key = (kind, value.lower())
        if not value or key in seen:
            return
        seen.add(key)
        item = {"kind": kind, "value": value, "where": where}
        if skip:
            item["skip"] = skip
        out.append(item)

    orig = manifest.get("original") or {}
    sha = ((orig.get("hashes") or {}).get("sha256") or "").lower()
    if sha:
        add("file", sha, f"{orig.get('filename') or 'the file'} (the case)")

    def walk(nodes: list[dict[str, Any]], trail: str) -> None:
        for n in nodes or []:
            name = n.get("filename") or "component"
            label = f"{trail} › {name}" if trail else name
            if n.get("sha256"):
                derived = str(name).startswith("decrypted_") or n.get("decrypted_from")
                add("file", str(n["sha256"]).lower(), label,
                    "decoded by DocuTraceX (not a file of the sample)" if derived else None)
            walk(n.get("children") or [], label)
    walk(((read_json(paths.subresult("nested")) or {}).get("tree")) or [], "")

    try:
        from . import appsettings, trusted
        tm = trusted.matcher()
        own = [d.lower() for d in (appsettings.email_settings().get("own_domains") or [])]
    except Exception:  # noqa: BLE001  (settings unreadable: no trusted / own filtering)
        tm, own = None, []
    from .dynamic.queue import with_dynamic_iocs
    iocs = list((with_dynamic_iocs(paths, read_json(paths.subresult("iocs"))) or {}).get("iocs") or [])
    iocs += _c2_iocs(read_json(paths.subresult("c2")) or {})

    def where(i: dict[str, Any]) -> str:
        occ = i.get("occurrences") or []
        n = int(i.get("count") or len(occ))
        first = occ[0] if occ else {}
        at = " · ".join(x for x in (first.get("module"), first.get("location")) if x)
        return at + (f" (+{n - 1} more)" if n > 1 else "")
    for kind, types in (("ip", ("ipv4", "ipv6")), ("domain", ("domain",)), ("url", ("url",))):
        for i in iocs:
            if i.get("type") not in types:
                continue
            v = str(i.get("value") or "").strip()
            if kind == "ip":
                add(kind, v, where(i), _ip_skip(v))
            elif kind == "domain":
                add(kind, v.lower().strip("."), where(i), _domain_skip(v, tm, own))
            else:
                host = _url_host(v)
                why = _ip_skip(host) if host.replace(".", "").isdigit() or ":" in host else (
                    _domain_skip(host, tm, own) if host else "no host")
                add(kind, v, where(i), why)
    n = 0
    for i in iocs:
        if i.get("type") != "hash_like":
            continue
        v = str(i.get("value") or "").lower()
        if i.get("type") == "hash_like" and len(v) in (32, 40, 64) and n < MAX_CONTENT_HASHES:
            n += 1
            add("file", v, f"hash in the content: {where(i)}")
    return out


# ------------------------------------------------------------------ providers
class QuotaExhausted(Exception):
    """The provider's quota is spent: nothing more is asked of it in this run."""


def _session():
    """Direct from this machine by default: the lookups go to the services' APIs, never to the sample's
    infrastructure, so the Settings proxy (meant to hide this machine from it) is not needed, and a free
    proxy would see the keys' traffic and slow it. ``use_proxy`` sends them through it (a network that only
    reaches the Internet through a proxy)."""
    from . import appsettings
    from .netcheck import http
    return http.session(appsettings.proxy_url() if options()["use_proxy"] else None)


def _get_json(s: Any, method: str, url: str, **kw: Any) -> tuple[int, Any]:
    kw["headers"] = {"User-Agent": "DocuTraceX", **(kw.get("headers") or {})}   # the session sends none of its own
    r = s.request(method, url, timeout=TIMEOUT_S, **kw)
    if r.status_code == 429:
        raise QuotaExhausted("quota reached (HTTP 429)")
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


def _ts(v: Any) -> str | None:
    try:
        return datetime.fromtimestamp(int(v), timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return None


def _why(exc: Exception) -> str:
    """A network failure in a few words the analyst can act on (no key, no URL with a key in it)."""
    name = type(exc).__name__
    text = str(exc)
    for k in keys().values():
        if k:
            text = text.replace(k, "…")
    hint = ("the proxy refused or failed" if "Proxy" in name else
            "TLS certificate not trusted (a TLS-inspecting proxy? set DOCUTRACEX_CA_BUNDLE)" if "SSL" in name else
            "no answer in time" if "Timeout" in name else
            "could not connect (network / firewall / DNS)" if "Connection" in name else "")
    return f"{name}: {hint}" if hint else f"{name}: {text}"[:160]


def vt_lookup(s: Any, key: str, kind: str, value: str) -> dict[str, Any]:
    base = "https://www.virustotal.com/api/v3/"
    if kind == "file":
        path, gui = f"files/{value}", f"https://www.virustotal.com/gui/file/{value}"
    elif kind == "domain":
        path, gui = f"domains/{value}", f"https://www.virustotal.com/gui/domain/{value}"
    elif kind == "ip":
        path, gui = f"ip_addresses/{value}", f"https://www.virustotal.com/gui/ip-address/{value}"
    else:
        uid = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        path, gui = f"urls/{uid}", f"https://www.virustotal.com/gui/url/{uid}"
    code, data = _get_json(s, "GET", base + path, headers={"x-apikey": key, "Accept": "application/json"})
    if code == 404:
        return {"found": False, "link": gui}
    if code in (401, 403):
        raise QuotaExhausted(f"key refused (HTTP {code})")
    if code != 200 or not isinstance(data, dict):
        return {"error": f"HTTP {code}"}
    a = (data.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    mal, sus = int(st.get("malicious") or 0), int(st.get("suspicious") or 0)
    total = sum(int(v or 0) for v in st.values() if isinstance(v, (int, float)))
    out = {"found": True, "link": gui, "malicious": mal, "suspicious": sus, "engines": total,
           "reputation": a.get("reputation"), "tags": (a.get("tags") or [])[:8]}
    label = ((a.get("popular_threat_classification") or {}).get("suggested_threat_label"))
    if label:
        out["label"] = label
    if kind == "file":
        out.update(name=a.get("meaningful_name"), type=a.get("type_description"),
                   first_seen=_ts(a.get("first_submission_date")))
    elif kind == "ip":
        out.update(country=a.get("country"), owner=a.get("as_owner"))
    elif kind == "domain":
        out.update(registrar=a.get("registrar"), created=_ts(a.get("creation_date")))
    return out


def mb_lookup(s: Any, key: str, kind: str, value: str) -> dict[str, Any]:
    code, data = _get_json(s, "POST", "https://mb-api.abuse.ch/api/v1/",
                           data={"query": "get_info", "hash": value}, headers={"Auth-Key": key})
    if code in (401, 403):
        raise QuotaExhausted(f"key refused (HTTP {code})")
    if code != 200 or not isinstance(data, dict):
        return {"error": f"HTTP {code}"}
    status = data.get("query_status")
    if status in ("hash_not_found", "no_results"):
        return {"found": False}
    if status != "ok":
        return {"error": str(status)[:80]}
    d = (data.get("data") or [{}])[0]
    sha = d.get("sha256_hash") or value
    return {"found": True, "link": f"https://bazaar.abuse.ch/sample/{sha}/", "label": d.get("signature"),
            "tags": (d.get("tags") or [])[:8], "first_seen": (d.get("first_seen") or "")[:10] or None,
            "name": d.get("file_name"), "type": d.get("file_type")}


def abuseipdb_lookup(s: Any, key: str, kind: str, value: str) -> dict[str, Any]:
    code, data = _get_json(s, "GET", "https://api.abuseipdb.com/api/v2/check",
                           params={"ipAddress": value, "maxAgeInDays": 90},
                           headers={"Key": key, "Accept": "application/json"})
    if code in (401, 403):
        raise QuotaExhausted(f"key refused (HTTP {code})")
    if code != 200 or not isinstance(data, dict):
        return {"error": f"HTTP {code}"}
    d = data.get("data") or {}
    return {"found": True, "link": f"https://www.abuseipdb.com/check/{value}",
            "score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"),
            "country": d.get("countryCode"), "isp": d.get("isp"), "usage": d.get("usageType"),
            "tor": d.get("isTor"), "last_reported": (d.get("lastReportedAt") or "")[:10] or None}


LOOKUPS: dict[str, Callable[..., dict[str, Any]]] = {"vt": vt_lookup, "mb": mb_lookup,
                                                     "abuseipdb": abuseipdb_lookup}


def verdict(results: dict[str, Any]) -> str:
    """malicious / suspicious / clean / unknown, from every provider's answer."""
    vt, mb, ab = results.get("vt") or {}, results.get("mb") or {}, results.get("abuseipdb") or {}
    if mb.get("found") or int(vt.get("malicious") or 0) >= 3 or int(ab.get("score") or 0) >= 50:
        return "malicious"
    if int(vt.get("malicious") or 0) or int(vt.get("suspicious") or 0) or int(ab.get("score") or 0) >= 15:
        return "suspicious"
    if vt.get("found") or ab.get("found"):
        return "clean"
    return "unknown"


# ------------------------------------------------------------------ cache and pacing
_CACHE_LOCK = threading.Lock()


def _cache_file() -> Path:
    return settings.tools_dir / "reputation" / "cache.json"


def _cache_get(prov: str, kind: str, value: str) -> dict[str, Any] | None:
    with _CACHE_LOCK:
        c = read_json(_cache_file()) or {}
    e = c.get(f"{prov}:{kind}:{value.lower()}")
    if e and time.time() - float(e.get("t") or 0) < CACHE_TTL_S:
        return {**e["r"], "cached": True}
    return None


def _cache_put(prov: str, kind: str, value: str, res: dict[str, Any]) -> None:
    if "error" in res:
        return
    with _CACHE_LOCK:
        f = _cache_file()
        f.parent.mkdir(parents=True, exist_ok=True)
        c = read_json(f) or {}
        now = time.time()
        c = {k: v for k, v in c.items() if now - float(v.get("t") or 0) < CACHE_TTL_S}
        c[f"{prov}:{kind}:{value.lower()}"] = {"t": now, "r": res}
        write_json(f, c)


class _Pacer:
    """At most ``per_min`` calls in any 60 s and ``per_day`` a day (0 = no limit), shared by every run of the
    process (two cases looked up at once share one quota). Waiting is interruptible."""

    def __init__(self, per_min: int, per_day: int, sleep: Callable[[float], None] = time.sleep):
        self.per_min, self.per_day, self.sleep = per_min, per_day, sleep
        self.calls: list[float] = []
        self.day, self.day_key = 0, time.strftime("%Y-%m-%d")
        self.lock = threading.Lock()

    def wait(self, stop: threading.Event) -> None:
        while True:
            with self.lock:
                today = time.strftime("%Y-%m-%d")
                if today != self.day_key:
                    self.day, self.day_key = 0, today
                if self.per_day and self.day >= self.per_day:
                    raise QuotaExhausted(f"today's budget of {self.per_day} lookups is spent (resumes tomorrow)")
                now = time.monotonic()
                self.calls = [t for t in self.calls if now - t < 60]
                if not self.per_min or len(self.calls) < self.per_min or stop.is_set():
                    self.calls.append(now)
                    self.day += 1
                    return
                pause = min(60 - (now - self.calls[0]) + 0.5, 5)
            self.sleep(pause)


# Gentler than each service's limit, so a long case never gets the key throttled or blocked:
# (per minute, per day) for a free key; VirusTotal's own free quota is 4 / min and 500 / day,
# AbuseIPDB's 1,000 / day, MalwareBazaar's unpublished (fair use).
PACE = {"vt": (3, 450), "vt_premium": (30, 0), "mb": (10, 0), "abuseipdb": (10, 900)}
BACKOFF_S = 70                 # after an HTTP 429: wait this long, try once more, then leave that provider
_PACERS: dict[str, _Pacer] = {}
_PACERS_LOCK = threading.Lock()


def _pacer(prov: str) -> _Pacer:
    name = "vt_premium" if prov == "vt" and options()["vt_premium"] else prov
    with _PACERS_LOCK:
        if name not in _PACERS:
            _PACERS[name] = _Pacer(*PACE[name])
        return _PACERS[name]


def estimate(items: list[dict[str, Any]], providers: list[str]) -> dict[str, Any]:
    """How many lookups a run asks of each provider, and about how long the pacing makes it take."""
    n = {p: sum(1 for i in items if not i.get("skip") and i["kind"] in PROVIDERS[p]["kinds"]) for p in providers}
    mins = 0.0
    for p, c in n.items():
        per_min = PACE["vt_premium" if p == "vt" and options()["vt_premium"] else p][0]
        mins = max(mins, c / per_min if per_min else 0)
    return {"lookups": n, "minutes": round(mins, 1)}


# ------------------------------------------------------------------ indicators the analyst types
_HEX = set("0123456789abcdef")


def classify(raw: str) -> dict[str, Any] | None:
    """One indicator typed or pasted by the analyst: a hash (MD5 / SHA-1 / SHA-256), an IP, a URL or a domain.
    Defanged forms are accepted (``hxxp``, ``[.]``). None when it is none of those."""
    v = (raw or "").strip().strip("\"'<>,;")
    v = v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    if v.lower().startswith(("hxxp://", "hxxps://")):
        v = "http" + v[4:]
    if not v or len(v) > 2048 or any(c.isspace() for c in v):
        return None
    low = v.lower()
    if len(low) in (32, 40, 64) and set(low) <= _HEX:
        return {"kind": "file", "value": low}
    try:
        return {"kind": "ip", "value": str(ipaddress.ip_address(v.strip("[]")))}
    except ValueError:
        pass
    if low.startswith(("http://", "https://")) and _url_host(v):
        return {"kind": "url", "value": v}
    h = low.rstrip(".")
    labels = h.split(".")
    if len(labels) >= 2 and all(0 < len(x) <= 63 and all(c.isalnum() or c == "-" for c in x) for x in labels) \
            and labels[-1].isalpha():
        return {"kind": "domain", "value": h}
    return None


def manual_items(lines: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
    """The analyst's indicators as items (non-public IPs and reserved names still skipped: no service knows
    them), and the lines that are no indicator."""
    out, bad, seen = [], [], set()
    for raw in lines or []:
        if not str(raw).strip():
            continue
        c = classify(str(raw))
        if c is None:
            bad.append(str(raw).strip()[:200])
            continue
        if (c["kind"], c["value"]) in seen:
            continue
        seen.add((c["kind"], c["value"]))
        skip = _ip_skip(c["value"]) if c["kind"] == "ip" else None
        if c["kind"] in ("domain", "url"):
            host = c["value"] if c["kind"] == "domain" else _url_host(c["value"])
            if host and host.rsplit(".", 1)[-1] in _RESERVED_TLDS:
                skip = "reserved name (never registered)"
        out.append({**c, "where": "added by you", "manual": True, **({"skip": skip} if skip else {})})
    return out[:500], bad


# ------------------------------------------------------------------ the run
_RUNS: dict[str, threading.Event] = {}
_RUNS_LOCK = threading.Lock()
ADHOC = "adhoc"                     # the run with no case: the analyst's own indicators


def _out_path(root: Path | None) -> Path:
    if root is None:
        return settings.tools_dir / "reputation" / "adhoc.json"
    return CasePaths(root.name, cases_dir=root.parent).subresult("reputation")


def _run_key(root: Path | None) -> str:
    return ADHOC if root is None else root.name


def _write(root: Path | None, res: dict[str, Any]) -> None:
    f = _out_path(root)
    f.parent.mkdir(parents=True, exist_ok=True)
    write_json(f, res)


def state(root: Path | None) -> dict[str, Any]:
    """The last run (filled while it runs); before any run, a case's indicators as they will be looked up."""
    cur = read_json(_out_path(root)) or {"state": "never", "items": []}
    with _RUNS_LOCK:
        if cur.get("state") == "running" and _run_key(root) not in _RUNS:
            cur["state"] = "stopped"                     # the app restarted mid-run
    k = keys()
    providers = [p for p in PROVIDERS if k.get(p)]
    if root is not None and cur["state"] != "running":
        cur["items"] = _merge(collect(root), cur.get("items") or [], looked_up=cur["state"] != "never")
        its = cur["items"]
        cur["counts"] = {v: sum(1 for i in its if i.get("verdict") == v) for v in ("malicious", "suspicious", "clean",
                                                                                 "unknown")}
        cur["counts"].update(skipped=sum(1 for i in its if i.get("skip")), new=sum(1 for i in its if i.get("new")))
    if cur["state"] in ("never", "done", "stopped", "failed"):
        cur["estimate"] = estimate([i for i in cur.get("items") or [] if not i.get("manual") and not i.get("results")],
                                   providers)
    cur["settings"] = public_settings()
    return cur


def _merge(fresh: list[dict[str, Any]], stored: list[dict[str, Any]], looked_up: bool) -> list[dict[str, Any]]:
    """The case's indicators as they are now (the C2 tab, Dynamic or a re-run may have added some), with the
    answers of the last lookup on those it covered; the rest marked new. The analyst's own stay."""
    old = {(i["kind"], str(i["value"]).lower()): i for i in stored}
    out = []
    for i in fresh:
        prev = old.pop((i["kind"], str(i["value"]).lower()), None)
        if prev and prev.get("results"):
            i = {**i, "results": prev["results"], **({"verdict": prev["verdict"]} if prev.get("verdict") else {})}
        elif looked_up and not i.get("skip"):
            i = {**i, "new": True}
        out.append(i)
    out += [i for i in old.values() if i.get("manual")]
    return out


def start(root: Path | None, *, force: bool = False, extra: list[str] | None = None) -> dict[str, Any]:
    """Look a case up (``root``), with the analyst's ``extra`` indicators added; or, with no case, only those
    indicators. In the background, one run per case (and one case-less run) at a time."""
    k = keys()
    if not any(k.values()):
        raise ValueError("no reputation key is set (Settings → API keys)")
    mine, bad = manual_items(extra or [])
    if root is None and not mine:
        raise ValueError("no indicator to look up" + (f" ({len(bad)} line(s) are no hash, IP, domain or URL)"
                                                         if bad else ""))
    with _RUNS_LOCK:
        if _run_key(root) in _RUNS:
            return state(root)
        stop = _RUNS[_run_key(root)] = threading.Event()
    threading.Thread(target=_run_safe, args=(root, stop, force, mine, bad), daemon=True,
                     name=f"reputation-{_run_key(root)}").start()
    return state(root)


def cancel(root: Path | None) -> None:
    with _RUNS_LOCK:
        ev = _RUNS.get(_run_key(root))
    if ev:
        ev.set()


def _run_safe(root: Path | None, stop: threading.Event, force: bool, mine: list[dict[str, Any]],
              bad: list[str]) -> None:
    try:
        run(root, stop=stop, force=force, extra_items=mine, rejected=bad)
    except Exception as exc:  # noqa: BLE001
        log.warning("reputation run for %s failed: %s", _run_key(root), exc)
        cur = read_json(_out_path(root)) or {}
        cur.update(state="failed", error=str(exc)[:300], finished_utc=_now())
        _write(root, cur)
    finally:
        with _RUNS_LOCK:
            _RUNS.pop(_run_key(root), None)


def _ask(prov: str, s: Any, key: str, item: dict[str, Any], stop: threading.Event,
         sleep: Callable[[float], None]) -> dict[str, Any]:
    """One lookup, paced; after a 429 it waits ``BACKOFF_S`` and tries once more."""
    for attempt in (1, 2):
        _pacer(prov).wait(stop)
        try:
            return LOOKUPS[prov](s, key, item["kind"], item["value"])
        except QuotaExhausted as exc:
            if "429" not in str(exc) or attempt == 2 or stop.is_set():
                raise
            sleep(BACKOFF_S)
    raise QuotaExhausted("quota reached (HTTP 429)")


def run(root: Path | None, *, stop: threading.Event | None = None, force: bool = False, session: Any = None,
        extra_items: list[dict[str, Any]] | None = None, rejected: list[str] | None = None,
        sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Look every indicator up with every provider that has a key and knows its kind; returns the result."""
    stop = stop or threading.Event()
    k = keys()
    items = collect(root) if root is not None else []
    have = {(i["kind"], i["value"].lower()) for i in items}
    items += [i for i in extra_items or [] if (i["kind"], i["value"].lower()) not in have]
    providers = [p for p in PROVIDERS if k.get(p)]
    res: dict[str, Any] = {"state": "running", "started_utc": _now(), "providers": providers,
                           "items": items, "notes": {}, "estimate": estimate(items, providers)}
    if rejected:
        res["notes"]["input"] = f"{len(rejected)} line(s) are no hash, IP, domain or URL: " + ", ".join(rejected[:5])
    todo = [(i, p) for i in items if not i.get("skip") for p in providers if i["kind"] in PROVIDERS[p]["kinds"]]
    res["progress"] = {"done": 0, "total": len(todo)}
    _write(root, res)
    s = session or _session()
    dead: dict[str, str] = {}
    for n, (item, prov) in enumerate(todo, 1):
        if stop.is_set():
            res["notes"]["stopped"] = "stopped by the analyst"
            break
        out = item.setdefault("results", {})
        if prov in dead:
            out[prov] = {"error": dead[prov]}
        else:
            hit = None if force else _cache_get(prov, item["kind"], item["value"])
            if hit is None:
                try:
                    hit = _ask(prov, s, k[prov], item, stop, sleep)
                    _cache_put(prov, item["kind"], item["value"], hit)
                except QuotaExhausted as exc:
                    dead[prov] = str(exc)
                    res["notes"][prov] = str(exc)
                    hit = {"error": str(exc)}
                except Exception as exc:  # noqa: BLE001  (network: this answer only)
                    hit = {"error": _why(exc)}
            out[prov] = hit
        item["verdict"] = verdict(out)
        res["progress"]["done"] = n
        _write(root, res)
    for item in items:
        if not item.get("skip") and item.get("results"):
            item["verdict"] = verdict(item["results"])
    res["counts"] = {v: sum(1 for i in items if i.get("verdict") == v)
                     for v in ("malicious", "suspicious", "clean", "unknown")}
    res["counts"]["skipped"] = sum(1 for i in items if i.get("skip"))
    res.update(state="stopped" if stop.is_set() else "done", finished_utc=_now())
    _write(root, res)
    return res


def auto_after_analysis(root: Path) -> None:
    """Called when an analysis ends: start the lookups when the analyst asked for that and a key is set."""
    try:
        if options()["auto"] and any(keys().values()):
            start(root)
    except Exception as exc:  # noqa: BLE001
        log.debug("reputation auto-run skipped: %s", exc)


# ------------------------------------------------------------------ for findings, the report and the AI
def describe(prov: str, r: dict[str, Any] | None) -> str:
    """One provider's answer in a few words ("" when it has nothing to say)."""
    if not r or r.get("error") or not r.get("found"):
        return ""
    if prov == "vt":
        bits = [f"{r.get('malicious', 0)}/{r.get('engines', 0)} engines"]
        bits += [x for x in (r.get("label"), r.get("first_seen") and f"first seen {r['first_seen']}") if x]
    elif prov == "mb":
        bits = [r.get("label") or "known sample", *(r.get("tags") or [])[:3]]
    else:
        bits = [f"abuse {r.get('score', 0)}%", f"{r.get('reports', 0)} reports",
                *[x for x in (r.get("country"), r.get("isp")) if x], *(["Tor"] if r.get("tor") else [])]
    return f"{PROVIDERS[prov]['name']}: " + ", ".join(str(b) for b in bits if b)


def looked_up(root: Path) -> list[dict[str, Any]]:
    """The case's indicators the last lookup answered, malicious first (empty when it was never looked up)."""
    if not _out_path(root).is_file():
        return []
    st = state(root)
    rank = {"malicious": 0, "suspicious": 1, "unknown": 2, "clean": 3}
    return sorted((i for i in st.get("items") or [] if i.get("verdict")), key=lambda i: rank.get(i["verdict"], 9))


def findings(root: Path) -> list[dict[str, Any]]:
    """A finding per indicator the services know as malicious (high) or suspicious (medium)."""
    from .findings import finding_id
    out = []
    for i in looked_up(root):
        if i["verdict"] not in ("malicious", "suspicious"):
            continue
        res = i.get("results") or {}
        said = "; ".join(x for x in (describe(p, res.get(p)) for p in PROVIDERS) if x)
        detail = f"{i['kind']} {i['value']} is known as {i['verdict']}: {said}"[:600]
        links = " ".join(r["link"] for r in res.values() if isinstance(r, dict) and r.get("link"))
        rule = f"reputation:{i['kind']}"
        out.append({"id": finding_id("reputation", rule, i.get("where", ""), f"{i['kind']} {i['value']}"),
                    "severity": "high" if i["verdict"] == "malicious" else "medium", "source": "reputation",
                    "rule": rule, "detail": detail, "location": i.get("where", ""),
                    "evidence": f"looked up {st_date(root)}; {links}".strip()})
    return out


def coverage(st: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The names of the services a lookup asked, and of the ones it left out for want of a key: a service that
    was never asked must not read as one that knows nothing."""
    asked = [p for p in PROVIDERS if p in (st.get("providers") or [])]
    return ([PROVIDERS[p]["name"] for p in asked],
            [PROVIDERS[p]["name"] for p in PROVIDERS if p not in asked and not keys().get(p)])


def coverage_text(st: dict[str, Any]) -> str:
    """"VirusTotal and AbuseIPDB (not asked, no key: MalwareBazaar)"."""
    asked, no_key = coverage(st)
    said = " and ".join(x for x in (", ".join(asked[:-1]), asked[-1] if asked else "") if x) or "no service"
    return said + (f" (not asked, no key: {', '.join(no_key)})" if no_key else "")


def st_date(root: Path) -> str:
    cur = read_json(_out_path(root)) or {}
    return str(cur.get("finished_utc") or cur.get("started_utc") or "")
