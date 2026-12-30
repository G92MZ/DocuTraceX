"""The senders the analyst trusts (suppliers, clients): *Settings → Your organisation*.

Being on the list proves nothing: a From is typed by whoever writes the message. It counts only when the message is
authenticated (:func:`verified`), and then it only answers the doubts of an ordinary message from outside ("it is about
money", "it has links"…). It lowers no score and silences no rule: the account of a real supplier can be stolen, and that
is how most changes of bank details arrive.
"""

from __future__ import annotations

import re
from typing import Any

_LABEL = re.compile(r"[a-z0-9-]{1,63}")
_TLD = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{2,59}")
_LOCAL = re.compile(r"[^\s@<>\"',;:()\[\]\\]{1,64}")


def _host(domain: str) -> str:
    d = domain.strip().strip(".").lower()
    try:
        return d.encode("ascii").decode() if d.isascii() else d.encode("idna").decode()
    except UnicodeError:
        return d


def _is_host(host: str) -> bool:
    """A domain name, checked label by label (one expression for all of it can be slow with a long text)."""
    labels = host.split(".") if len(host) <= 253 else []
    return (len(labels) > 1 and bool(_TLD.fullmatch(labels[-1]))
            and all(_LABEL.fullmatch(x) and x[0] != "-" and x[-1] != "-" for x in labels))


def _why_not(host: str) -> str:
    """Why a whole domain cannot be trusted ("" when it can)."""
    from . import mailengine, mailintel
    from .domainsim import registrable
    if not _is_host(host):
        return "it is not a domain or an address"
    if mailintel.is_freemail(host):
        return "anybody can open an address there: write the whole address"
    if mailintel.is_disposable(host):
        return "it gives throw-away addresses"
    if host in mailengine._THROWAWAY_SENDERS:
        return "anybody can take a name there: write the whole name"
    if registrable("x." + host) != registrable(host):
        return "it is not one domain but the ending of many"
    return ""


def parse(entries: Any) -> tuple[list[str], list[dict[str, str]]]:
    """The entries that can be used, normalised, and the ones that cannot, with the reason."""
    good: list[str] = []
    bad: list[dict[str, str]] = []
    for raw in entries if isinstance(entries, (list, tuple)) else []:
        e = re.sub(r"^(mailto:|\*?@|\*\.)", "", str(raw).strip().lower())
        if not e:
            continue
        local, at, dom = e.rpartition("@")
        host = _host(dom)
        if at:
            why = "" if _LOCAL.fullmatch(local) and _is_host(host) else "it is not a domain or an address"
        else:
            why = _why_not(host)
        if why:
            bad.append({"entry": str(raw).strip()[:200], "why": why})
        elif (v := f"{local}@{host}" if at else host) not in good:
            good.append(v)
    return sorted(good), bad


def match(address: str, entries: list[str]) -> str:
    """The entry an address is under: itself, its domain or a parent of it."""
    local, _, dom = (address or "").strip().lower().rpartition("@")
    host = _host(dom)
    if not local or not host:
        return ""
    if f"{local}@{host}" in entries:
        return f"{local}@{host}"
    return next((e for e in entries if "@" not in e and (host == e or host.endswith("." + e))), "")


def verified(auth: dict[str, Any]) -> bool:
    """Stricter than what is asked of the rest: the receiving server has to say that DMARC passed, or that DKIM did with a
    signature of the sender's domain. A body hash that matches is not enough: anybody can compute one."""
    return auth.get("dmarc") == "pass" or bool(auth.get("dkim_aligned_pass")) and auth.get("dkim") == "pass"
