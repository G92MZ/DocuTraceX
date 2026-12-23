"""HTTPS of the web service: which certificate it serves, and where it listens.

- **On this computer only** (``--host 127.0.0.1``): plain HTTP, nothing leaves the machine.
- **On the network** (the default): always HTTPS. With ``--cert`` / ``--key`` it serves that
  certificate; without them, one of its own, issued by a local CA made on the first start
  (``config/tls/``, kept across updates). It is renewed on start when it is about to expire or
  the machine's name or address changed, by the same CA: the computers that trust it notice nothing.
- If no certificate can be made, the service stays on ``127.0.0.1``: it is never opened to the
  network unencrypted unless asked for (``--http``).

``DOCUTRACEX_TLS`` = ``auto`` (default) / ``on`` (also on 127.0.0.1) / ``off``;
``DOCUTRACEX_TLS_CERT`` and ``DOCUTRACEX_TLS_KEY`` = certificate (with its chain) and key, PEM.

From the console::

    python -m docutracex.certs             # what is served, the CA's fingerprint
    python -m docutracex.certs renew       # a new server certificate, same CA
    python -m docutracex.certs new-ca      # a new CA (the key leaked): trust it again everywhere
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .appsettings import config_dir
from .logging_config import get_logger

log = get_logger(__name__)
RENEW_DAYS = 60
LOOPBACK = ("127.0.0.1", "localhost", "::1")


class TLSError(RuntimeError):
    """What to fix, for the console."""


@dataclass
class Plan:
    host: str
    cert: str = ""
    key: str = ""
    own: bool = False          # the certificate of the local CA
    note: str = ""             # why the plan is not the one asked for

    @property
    def scheme(self) -> str:
        return "https" if self.cert else "http"

    def uvicorn(self) -> dict[str, Any]:
        """Arguments for ``uvicorn.run``: the certificate, and whose forwarded headers count."""
        proxy = os.environ.get("DOCUTRACEX_TRUSTED_PROXY", "").strip()
        kw: dict[str, Any] = {"host": self.host, "proxy_headers": bool(proxy)}
        if proxy:
            kw["forwarded_allow_ips"] = proxy
        if self.cert:
            kw.update(ssl_certfile=self.cert, ssl_keyfile=self.key)
        return kw


def folder() -> Path:
    return config_dir() / "tls"


def mode() -> str:
    v = os.environ.get("DOCUTRACEX_TLS", "auto").strip().lower()
    return {"1": "on", "true": "on", "0": "off", "false": "off", "": "auto"}.get(v, v)


def lan_ips() -> list[str]:
    """IPv4 addresses other computers reach this one by, the default route's first."""
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    try:                                     # the interface of the default route (no packet is sent)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
            if not ip.startswith("127."):
                if ip in ips:
                    ips.remove(ip)
                ips.insert(0, ip)
    except OSError:
        pass
    return ips


def _identity(host: str = "") -> tuple[list[str], list[str]]:
    """The names and addresses the certificate must have."""
    names: list[str] = []
    short = socket.gethostname().split(".")[0]
    for n in (socket.gethostname(), socket.getfqdn(), f"{short}.local", "localhost"):
        n = n.strip(".").lower()
        if re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?", n) and not n.endswith(".arpa") and n not in names \
                and not re.fullmatch(r"[\d.]+", n):
            names.append(n)
    ips = ["127.0.0.1", *lan_ips()]
    if re.fullmatch(r"\d+(\.\d+){3}", host) and host != "0.0.0.0" and host not in ips:
        ips.append(host)
    return names, ips


def _meta() -> dict[str, Any]:
    try:
        return json.loads((folder() / "tls.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _loads(cert: str, key: str) -> str:
    """"" when the pair can be served, else why not."""
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(cert, key, password=lambda: "")
        return ""
    except (OSError, ssl.SSLError, ValueError) as exc:
        return str(exc) or type(exc).__name__


def _current(names: list[str], ips: list[str]) -> bool:
    m, d = _meta(), folder()
    try:
        left = datetime.fromisoformat(m["until"]) - datetime.now(timezone.utc)
    except (KeyError, ValueError, TypeError):
        return False
    return (left > timedelta(days=RENEW_DAYS) and set(names) <= set(m.get("names") or [])
            and set(ips) <= set(m.get("ips") or []) and not _loads(str(d / "server.crt"), str(d / "server.key")))


def _python() -> str | None:
    """An interpreter with ``cryptography``: the portable one, or this one."""
    from .config import settings
    for py in (settings.portable_python(), Path(sys.executable)):
        if py and subprocess.run([str(py), "-c", "import cryptography.x509"], capture_output=True, check=False,
                                 timeout=60).returncode == 0:
            return str(py)
    return None


def _only_me(p: Path) -> None:
    """Windows: the key readable by this account, administrators and the system only (elsewhere
    the file is created 0600)."""
    if os.name != "nt" or not p.is_file():
        return
    who = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".strip("\\")
    subprocess.run(["icacls", str(p), "/inheritance:r", "/grant:r", f"{who}:F", "*S-1-5-32-544:F", "*S-1-5-18:F"],
                   capture_output=True, check=False, timeout=30)


def make(host: str = "", new_ca: bool = False) -> dict[str, Any]:
    names, ips = _identity(host)
    try:
        py = _python()
        if not py:
            raise TLSError("no Python with 'cryptography' yet: run python install.py (the portable Python has it)")
        r = subprocess.run([py, str(Path(__file__).with_name("certmake.py")), str(folder()),
                            json.dumps({"names": names, "ips": ips, "new_ca": new_ca})],
                           capture_output=True, text=True, check=False, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise TLSError(str(exc)) from exc
    if r.returncode != 0:
        raise TLSError((r.stderr.strip().splitlines() or ["the certificate could not be made"])[-1])
    for n in ("ca.key", "server.key"):
        _only_me(folder() / n)
    return json.loads(r.stdout.strip().splitlines()[-1])


def plan(host: str) -> Plan:
    """What to serve on ``host``. :class:`TLSError` when a certificate was given and is not usable."""
    cert, key = os.environ.get("DOCUTRACEX_TLS_CERT", ""), os.environ.get("DOCUTRACEX_TLS_KEY", "")
    if cert or key:
        if not (cert and key):
            raise TLSError("both the certificate (--cert) and its key (--key) are needed")
        if why := _loads(cert, key):
            raise TLSError(f"the certificate or its key cannot be used: {why}")
        return Plan(host, cert, key)
    m = mode()
    if m == "off" or (m != "on" and host in LOOPBACK):
        return Plan(host)
    names, ips = _identity(host)
    if not _current(names, ips):
        try:
            made = make(host)
            if made.get("ca_created"):
                log.info("HTTPS: local CA made: trust %s on the other computers", folder() / "ca.crt")
            else:
                log.info("HTTPS: certificate renewed for %s", ", ".join([*names, *ips]))
        except TLSError as exc:
            if _loads(str(folder() / "server.crt"), str(folder() / "server.key")):
                return Plan("127.0.0.1", note=f"no HTTPS certificate ({exc}): listening on this computer only")
            log.warning("HTTPS: certificate not renewed (%s): serving the one there is", exc)
    return Plan(host, str(folder() / "server.crt"), str(folder() / "server.key"), own=True)


def fingerprint(p: Path) -> str:
    """SHA-256 of the certificate, as browsers and openssl show it."""
    try:
        pem = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", p.read_text(encoding="ascii"), re.S)
        h = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.group(0))).hexdigest().upper() if pem else ""
    except (OSError, ValueError):
        return ""
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def _public_cas() -> str:
    """The public CAs (Mozilla's list, PEM) of ``certifi``: this Python's, or the portable one's."""
    try:
        import certifi
        where = certifi.where()
    except ImportError:
        try:
            r = subprocess.run([_python() or sys.executable, "-I", "-c", "import certifi; print(certifi.where())"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise TLSError(f"the public CAs cannot be read: {exc}") from exc
        where = r.stdout.strip() if r.returncode == 0 else ""
    try:
        text = Path(where).read_text(encoding="utf-8") if where else ""
    except OSError:
        text = ""
    if "-----BEGIN CERTIFICATE-----" not in text:
        raise TLSError("the list of public CAs (certifi) is missing: run  python install.py")
    return text


def bundle() -> bytes:
    """The public CAs and this installation's, in one PEM: for clients that keep their own list of CAs instead of the
    system's (most of those made with Python). Certificates only, no key."""
    ca = folder() / "ca.crt"
    if not ca.is_file():
        raise FileNotFoundError(ca)
    pem = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", ca.read_text(encoding="ascii"), re.S)
    if not pem:
        raise TLSError("ca.crt has no certificate")
    return f"{_public_cas().rstrip()}\n\n# DocuTraceX local CA\n{pem.group(0)}\n".encode()


def info() -> dict[str, Any]:
    """For Settings and the console (no secret in it)."""
    ca, m = folder() / "ca.crt", _meta()
    given = os.environ.get("DOCUTRACEX_TLS_CERT", "")
    return {"mode": "own certificate given" if given else mode(), "local_ca": ca.is_file() and not given,
            "fingerprint": fingerprint(ca), "names": m.get("names") or [], "ips": m.get("ips") or [],
            "until": m.get("until", ""), "ca_until": m.get("ca_until", "")}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m docutracex.certs", description="The HTTPS certificate of DocuTraceX.")
    ap.add_argument("cmd", nargs="?", choices=("show", "renew", "new-ca"), default="show")
    a = ap.parse_args(argv)
    if a.cmd != "show":
        try:
            make(new_ca=a.cmd == "new-ca")
        except TLSError as exc:
            print(exc)
            return 1
        print("Done: restart DocuTraceX to serve it.")
    i = info()
    if not i["fingerprint"]:
        print("No certificate yet: it is made the first time the app starts on the network.")
        return 0
    print(f"CA to trust:  {folder() / 'ca.crt'}\nSHA-256:      {i['fingerprint']}\nCA until:     {i['ca_until'][:10]}\n"
          f"Certificate:  {', '.join(i['names'] + i['ips'])} (until {i['until'][:10]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
