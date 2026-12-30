"""User settings that persist across runs (``config/settings.json``, git-ignored).

Currently the network section:

- ``proxy``: optional HTTP/HTTPS/SOCKS4/SOCKS5 proxy (``free``: picked from the
  ProxyScrape free list, see ``netcheck.freeproxy``) used by every feature of the app
  that goes to the Internet (URL/domain/IP checks). The installer and
  ``update.py`` never use it.
- ``risk_accepted``: the analyst chose, once, to run network checks without a
  proxy (from their own IP). Can be reset from the Settings tab.

The secrets in it (:data:`_PROTECTED`) never leave the machine. On Windows they are encrypted for
the account that runs the app (``secretstore.py``); elsewhere the file is readable by it only.
"""

from __future__ import annotations

import copy
import json
import os
import re
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import secretstore
from .config import APP_ROOT

_LOCK = threading.Lock()
_SCHEMES = ("http", "https", "socks4", "socks5")

DEFAULTS: dict[str, Any] = {
    "network": {
        "proxy": {"enabled": False, "scheme": "http", "host": "", "port": 8080, "username": "", "password": "",
                  "free": False, "free_info": {}},
        "risk_accepted": False,
    },
    "analysis": {
        # How many files are analysed at once (the rest queue). Editable from the
        # UI; env ``DOCUTRACEX_MAX_CONCURRENCY`` sets the initial default.
        "concurrency": max(1, min(8, int(os.environ.get("DOCUTRACEX_MAX_CONCURRENCY", "1")))),
        # Emulators that run a script's code inside a hooked engine (V8 for JavaScript,
        # box-ps for PowerShell, ViperMonkey for VBA / VBScript): "always", "fallback" (only
        # when the static evaluation reached no stage) or "off" (static analysis only).
        "sandbox": os.environ.get("DOCUTRACEX_SANDBOX", "always"),
        # Decryption routines of a program run on an emulated CPU (emulation/): only if the owner turns it on
        "emulate_decryption": False,
    },
    # Email rules: the organisation's own domains (spoofing / look-alikes of
    # them weigh most) and extra brands to protect, besides the built-in ones.
    "email": {"own_domains": [], "brands": [], "trusted_senders": []},
    # What the drafts of rules carry (ruledraft.py): the start of the title and the level
    "rules": {"prefix": "", "level": "high"},
    # Findings the analyst does not want to count (exceptions.py)
    "exceptions": [],
}

MIN_CONCURRENCY, MAX_CONCURRENCY = 1, 8


def analysis_concurrency() -> int:
    try:
        n = int(load().get("analysis", {}).get("concurrency", 1))
    except (TypeError, ValueError):
        n = 1
    return max(MIN_CONCURRENCY, min(MAX_CONCURRENCY, n))


def set_concurrency(n: int) -> int:
    n = max(MIN_CONCURRENCY, min(MAX_CONCURRENCY, int(n)))
    data = load()
    data.setdefault("analysis", {})["concurrency"] = n
    save(data)
    return n


SANDBOX_MODES = ("always", "fallback", "off")


def sandbox_mode() -> str:
    m = str(load().get("analysis", {}).get("sandbox", "always")).lower()
    return m if m in SANDBOX_MODES else "always"


def set_sandbox_mode(mode: str) -> str:
    m = str(mode).lower()
    if m not in SANDBOX_MODES:
        raise ValueError(f"sandbox must be one of {', '.join(SANDBOX_MODES)}")
    data = load()
    data.setdefault("analysis", {})["sandbox"] = m
    save(data)
    return m


def rule_settings() -> dict[str, str]:
    from .ruledraft import LEVELS
    r = load().get("rules") or {}
    level = str(r.get("level") or "high")
    return {"prefix": str(r.get("prefix") or "")[:40], "level": level if level in LEVELS else "high"}


def set_rule_settings(prefix: Any, level: Any) -> dict[str, str]:
    from .ruledraft import LEVELS
    prefix = str(prefix or "").strip()
    if not re.fullmatch(r"[\w .-]{0,40}", prefix):
        raise ValueError("the prefix can have letters, digits, spaces, dots, dashes and underscores, up to 40")
    if level not in LEVELS:
        raise ValueError(f"level must be one of {', '.join(LEVELS)}")
    data = load()
    data["rules"] = {"prefix": prefix, "level": level}
    save(data)
    return rule_settings()


def emulate_decryption() -> bool:
    return load().get("analysis", {}).get("emulate_decryption") is True


def set_emulate_decryption(on: bool) -> bool:
    if not isinstance(on, bool):
        raise ValueError("emulate_decryption must be true or false")
    data = load()
    data.setdefault("analysis", {})["emulate_decryption"] = on
    save(data)
    return on


def sandbox_wanted(resolution: dict | None, obfuscated: bool = True) -> bool:
    """Should an emulator run on a script, given what the static evaluation found?"""
    m = sandbox_mode()
    if m == "off":
        return False
    if m == "always":
        return True
    r = resolution or {}
    return not (r.get("stages") or r.get("downloads")) and (obfuscated or bool(r.get("unresolved")))


def config_dir() -> Path:
    return Path(os.environ.get("DOCUTRACEX_CONFIG_DIR") or APP_ROOT / "config")


def settings_path() -> Path:
    return config_dir() / "settings.json"


def _merge(base: dict, over: dict) -> dict:
    """Deep merge into a *copy* of ``base`` (never hand out DEFAULTS itself)."""
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


_PROTECTED = (("network", "proxy", "password"), ("abusech", "auth_key"), ("reputation", "vt_key"), ("reputation", "abuseipdb_key"))


def map_protected(data: dict[str, Any], f: Any) -> dict[str, Any]:
    """A copy with ``f`` applied to every secret set."""
    out = copy.deepcopy(data)
    for path in _PROTECTED:
        d: Any = out
        for k in path[:-1]:
            d = d.get(k) if isinstance(d, dict) else None
        if isinstance(d, dict) and isinstance(d.get(path[-1]), str) and d[path[-1]]:
            d[path[-1]] = f(d[path[-1]])
    return out


def encrypt_stored() -> None:
    """Settings of an earlier version: encrypt what is still in clear (Windows)."""
    try:
        raw = json.loads(settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if isinstance(raw, dict) and map_protected(raw, secretstore.protect) != raw:
        save(load())


def load() -> dict[str, Any]:
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return map_protected(_merge(DEFAULTS, data if isinstance(data, dict) else {}), secretstore.reveal)


def save(data: dict[str, Any]) -> dict[str, Any]:
    merged = _merge(DEFAULTS, data)
    with _LOCK:
        p = settings_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(map_protected(merged, secretstore.protect), indent=2))
        tmp.replace(p)
    # id: gmzpt
    return merged


def validate_proxy(proxy: dict[str, Any]) -> dict[str, Any]:
    """Normalise and check a proxy dict coming from the UI. Raises ValueError."""
    scheme = str(proxy.get("scheme") or "http").lower()
    if scheme not in _SCHEMES:
        raise ValueError(f"proxy type must be one of {', '.join(_SCHEMES)}")
    host = str(proxy.get("host") or "").strip()
    enabled = bool(proxy.get("enabled"))
    # id: gmzpt
    try:
        port = int(proxy.get("port") or 0)
    except (TypeError, ValueError):
        raise ValueError("port must be a number") from None
    if enabled and (not host or not 0 < port < 65536):
        raise ValueError("host and a valid port are required")
    if any(c in host for c in "/@ "):
        raise ValueError("host must be a hostname or IP, without scheme or path")
    # A proxy typed in by the analyst is not a "free proxy" any more.
    return {"enabled": enabled, "scheme": scheme, "host": host, "port": port or 8080,
            "username": str(proxy.get("username") or ""), "password": str(proxy.get("password") or ""),
            "free": False, "free_info": {}}


def proxy_url(net: dict[str, Any] | None = None) -> str | None:
    """requests-style proxy URL, or None when no proxy is enabled.
    SOCKS5 uses ``socks5h`` so host names are resolved by the proxy too."""
    p = (net or load()["network"])["proxy"]
    if not p.get("enabled") or not p.get("host"):
        return None
    scheme = {"socks5": "socks5h", "socks4": "socks4"}.get(p["scheme"], p["scheme"])
    auth = ""
    if p.get("username"):
        auth = quote(p["username"], safe="") + (":" + quote(p.get("password") or "", safe="")) + "@"
    return f"{scheme}://{auth}{p['host']}:{p['port']}"


def proxy_is_free(net: dict[str, Any] | None = None) -> bool:
    """The active proxy is a free public one (untrusted: strict TLS, labelled)."""
    n = net or load()["network"]
    return bool(proxy_url(n) and n["proxy"].get("free"))


def public_network() -> dict[str, Any]:
    """Network settings for the UI (password masked)."""
    net = load()["network"]
    p = dict(net["proxy"])
    p["password_set"] = bool(p.pop("password", ""))
    return {"proxy": p, "risk_accepted": net["risk_accepted"], "proxy_active": proxy_url(net) is not None}


def email_settings() -> dict[str, Any]:
    from . import mailtrust, similarity
    data = load()
    e = data.get("email") or {}
    clean = lambda xs: sorted({str(x).strip().lower().lstrip("@").rstrip(".") for x in xs or [] if str(x).strip()})  # noqa: E731
    return {"own_domains": clean(e.get("own_domains")), "brands": clean(e.get("brands")),
            "trusted_senders": mailtrust.parse(e.get("trusted_senders"))[0],
            "similarity": similarity.clean(data.get("similarity")), "similarity_defaults": dict(similarity.DEFAULTS)}


def set_email_settings(own_domains: list[str], brands: list[str],
                       similarity_values: dict[str, Any] | None = None,
                       trusted_senders: list[str] | None = None) -> dict[str, Any]:
    """``trusted_senders`` None: the list stays as it is. The answer says which entries were left out, and why."""
    from . import mailtrust, similarity
    data = load()
    before = (data.get("email") or {}).get("trusted_senders") or []
    trusted, rejected = mailtrust.parse(before if trusted_senders is None else trusted_senders)
    # no cap: the look-alike engine pre-filters each pair cheaply (domainsim._may_match),
    # so thousands of own domains stay fast; duplicates are dropped
    data["email"] = {"own_domains": list(dict.fromkeys(own_domains or [])),
                     "brands": list(dict.fromkeys(brands or [])), "trusted_senders": trusted}
    if similarity_values is not None:
        data["similarity"] = {**similarity.clean({**similarity_values, "rev": similarity.REV}), "rev": similarity.REV}
    save(data)
    return {**email_settings(), "trusted_rejected": rejected}


def trusted_domains() -> dict[str, Any]:
    """Generic legitimate domains in force (defaults ± the user's changes)."""
    from . import trusted
    cur = trusted.lists(load().get("trusted_domains") or {})
    return {**cur, "defaults": {"services": list(trusted.SERVICES), "platforms": list(trusted.PLATFORMS)}}


def set_trusted_domains(services: list[str] | None, platforms: list[str] | None,
                        restore: bool = False) -> dict[str, Any]:
    from . import trusted
    data = load()
    data["trusted_domains"] = {} if restore else trusted.to_stored(services or [], platforms or [])
    save(data)
    return trusted_domains()


def abusech_key() -> str:
    """abuse.ch Auth-Key (free, auth.abuse.ch) for the URLhaus export; env
    ``DOCUTRACEX_ABUSECH_KEY`` wins. Kept locally, never shown back in full."""
    import os
    return (os.environ.get("DOCUTRACEX_ABUSECH_KEY") or str((load().get("abusech") or {}).get("auth_key") or "")).strip()


def set_abusech_key(key: str) -> dict[str, Any]:
    key = str(key or "").strip()
    if key and (len(key) > 200 or not all(c.isalnum() or c in "-_" for c in key)):
        raise ValueError("the Auth-Key is letters, digits, '-' and '_' only")
    data = load()
    data["abusech"] = {"auth_key": key}
    save(data)
    return public_abusech()


def public_abusech() -> dict[str, Any]:
    k = abusech_key()
    return {"configured": bool(k), "hint": ("…" + k[-4:]) if len(k) >= 8 else ("set" if k else "")}
