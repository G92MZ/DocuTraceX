"""Requests the app makes for somebody else never reach the internal network.

A URL under analysis is the attacker's, and it redirects wherever they want: without this, checking it
could make this machine ask a router, an intranet or a cloud's metadata service. The address
is judged when the connection is opened — the same one that was resolved, on every redirect —
so a name that changes its answer does not get past.

Standard library only: the web service and the portable Python both use it. Through a proxy the
proxy resolves the name (looking it up here would tell the attacker's DNS about us), so there
only what is internal by its very text is refused.

``DOCUTRACEX_ALLOW_INTERNAL`` lists what may be reached all the same (a lab): networks,
addresses or host names separated by commas, or ``*``.
"""

from __future__ import annotations

import http.client
import ipaddress
import os
import re
import socket
import ssl
import urllib.request
from typing import Any
from urllib.parse import urlsplit

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_LOCAL_NAMES = (".localhost", ".local", ".internal", ".intranet", ".lan", ".home", ".corp", ".home.arpa")


class InternalAddress(OSError):
    """Where the request was going, for the analyst."""


def _allowed() -> tuple[list[Any], set[str], bool]:
    nets, names, every = [], set(), False
    for x in re.split(r"[,;\s]+", os.environ.get("DOCUTRACEX_ALLOW_INTERNAL", "")):
        if x == "*":
            every = True
        elif x:
            try:
                nets.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                names.add(x.lower().rstrip("."))
    return nets, names, every


def is_public(ip: str) -> bool:
    """A routable address of the internet, also looking inside the IPv6 forms that carry an IPv4."""
    a = ipaddress.ip_address(ip.split("%", 1)[0])
    if isinstance(a, ipaddress.IPv6Address):
        inner = a.ipv4_mapped or a.sixtofour or (a.teredo[1] if a.teredo else None)
        if a in _NAT64:
            inner = ipaddress.ip_address(int(a) & 0xFFFFFFFF)
        if inner is not None:
            return is_public(str(inner))
    return a.is_global and not a.is_multicast


def literal_ip(host: str) -> str:
    """The address a host *is* (also written as 2130706433, 0x7f.1, 0177.0.0.1), else ""."""
    h = host.strip("[]").rstrip(".")
    try:
        return str(ipaddress.ip_address(h.split("%", 1)[0]))
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", h, re.I):
        try:
            return socket.inet_ntoa(socket.inet_aton(h))
        except OSError:
            return ""
    return ""


def check_ip(ip: str, host: str = "") -> None:
    if is_public(ip):
        return
    nets, names, every = _allowed()
    a = ipaddress.ip_address(ip.split("%", 1)[0])
    if every or host.lower().rstrip(".") in names or any(a.version == n.version and a in n for n in nets):
        return
    where = f"{host} is {ip}" if host and host != ip else ip
    raise InternalAddress(f"not requested: {where}, an address of the internal network")


def check_host(host: str) -> None:
    """What can be told from the text alone, with nothing looked up."""
    h = host.lower().strip("[]").rstrip(".")
    if ip := literal_ip(h):
        check_ip(ip, h)
        return
    _, names, every = _allowed()
    if (h == "localhost" or h.endswith(_LOCAL_NAMES) or (h and "." not in h)) and not every and h not in names:
        raise InternalAddress(f"not requested: {h} is a name of the internal network")


def check_url(url: str) -> None:
    p = urlsplit(url)
    if p.scheme.lower() not in ("http", "https"):
        raise InternalAddress(f"not requested: {p.scheme or 'no'} is not http(s)")
    check_host(p.hostname or "")


def connect(address: tuple[str, int], timeout: Any = None, source_address: Any = None,
            socket_options: Any = None) -> socket.socket:
    """``socket.create_connection`` that only reaches public addresses: it resolves, judges and
    connects to that same address."""
    host, port = address[0].strip("[]"), address[1]
    last: OSError | None = None
    for fam, kind, proto, _, sa in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        try:
            check_ip(str(sa[0]), host)
        except InternalAddress as exc:
            last = exc
            continue
        s = socket.socket(fam, kind, proto)
        try:
            for o in socket_options or ():
                s.setsockopt(*o)
            if timeout is None or isinstance(timeout, (int, float)):
                s.settimeout(timeout)
            if source_address:
                s.bind(source_address)
            s.connect(sa)
            return s
        except OSError as exc:
            s.close()
            last = exc
    raise last or OSError(f"no address for {host}")


# --- requests ------------------------------------------------------------------------
def guard_session(s: Any) -> Any:
    """Make a ``requests`` session connect only through :func:`connect` (when it uses no proxy)."""
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

    def new_conn(self: Any) -> socket.socket:
        t = self.timeout if isinstance(self.timeout, (int, float)) else None
        try:
            return connect((self._dns_host, self.port), t, self.source_address, self.socket_options)
        except TimeoutError as exc:
            raise ConnectTimeoutError(self, f"Connection to {self.host} timed out") from exc
        except OSError as exc:
            raise NewConnectionError(self, f"{exc}") from exc

    class Http(HTTPConnection):
        _new_conn = new_conn

    class Https(HTTPSConnection):
        _new_conn = new_conn

    class HttpPool(HTTPConnectionPool):
        ConnectionCls = Http

    class HttpsPool(HTTPSConnectionPool):
        ConnectionCls = Https

    class Adapter(HTTPAdapter):
        def init_poolmanager(self, *a: Any, **kw: Any) -> None:
            super().init_poolmanager(*a, **kw)
            self.poolmanager.pool_classes_by_scheme = {"http": HttpPool, "https": HttpsPool}

    s.mount("http://", Adapter())
    s.mount("https://", Adapter())
    return s


# --- urllib ----------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:
        return None                           # the 3xx is the answer


def opener(trusted: bool = False) -> urllib.request.OpenerDirector:
    """urllib without redirects and, unless the destination is ``trusted``, only to public
    addresses. A proxy of the environment is used as always (it resolves the name)."""
    handlers: list[Any] = [_NoRedirect()]
    if not trusted:
        proxies = {(urlsplit(u if "//" in u else f"//{u}").hostname or "").lower()
                   for k, u in urllib.request.getproxies().items() if k in ("http", "https", "all")}

        def open_to(address: tuple[str, int], *a: Any, **k: Any) -> socket.socket:
            if address[0].lower() in proxies:
                return socket.create_connection(address, *a, **k)
            return connect(address, *a, **k)

        class Http(http.client.HTTPConnection):
            def __init__(self, *a: Any, **k: Any) -> None:
                super().__init__(*a, **k)
                self._create_connection = open_to

        class Https(http.client.HTTPSConnection):
            def __init__(self, *a: Any, **k: Any) -> None:
                super().__init__(*a, **k)
                self._create_connection = open_to

        class HttpH(urllib.request.HTTPHandler):
            def http_open(self, req: Any) -> Any:
                return self.do_open(Http, req)

        class HttpsH(urllib.request.HTTPSHandler):
            def https_open(self, req: Any) -> Any:
                return self.do_open(Https, req, context=ssl.create_default_context())

        handlers += [HttpH(), HttpsH()]
    return urllib.request.build_opener(*handlers)


# --- a browser -------------------------------------------------------------------------
class BrowserProxy:
    """A proxy on loopback for the browser of the live screenshot: it opens its connections
    with :func:`connect`, so no image, frame or redirect reaches the internal network."""

    def __init__(self) -> None:
        import threading
        self._srv = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._srv.getsockname()[1]}"
        self.refused: list[str] = []
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._srv.close()

    def _accept(self) -> None:
        import threading
        while True:
            try:
                c, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c: socket.socket) -> None:
        up = None
        try:
            c.settimeout(60)
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 65536:
                got = c.recv(8192)
                if not got:
                    return
                head += got
            head, _, rest = head.partition(b"\r\n\r\n")
            line, *fields = head.split(b"\r\n")
            method, target, ver = line.decode("latin-1").split(" ", 2)
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                up = self._open(host, int(port))
                c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                up.sendall(rest)
            else:
                u = urlsplit(target)
                up = self._open(u.hostname or "", u.port or 80)
                path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                keep = [f for f in fields if not f.lower().startswith((b"proxy-", b"connection:"))]
                up.sendall(b"\r\n".join([f"{method} {path} {ver}".encode("latin-1"), *keep, b"Connection: close", b"", b""]) + rest)
            self._pipe(c, up)
        except InternalAddress as exc:
            self.refused.append(str(exc))
            self._answer(c, b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except (OSError, ValueError):
            self._answer(c, b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        finally:
            for s in (c, up):
                if s is not None:
                    s.close()

    @staticmethod
    def _open(host: str, port: int) -> socket.socket:
        return connect((host, port), 20)

    @staticmethod
    def _answer(c: socket.socket, data: bytes) -> None:
        try:
            c.sendall(data)
        except OSError:
            pass

    @staticmethod
    def _pipe(a: socket.socket, b: socket.socket) -> None:
        import select
        other = {a: b, b: a}
        while True:
            ready, _, _ = select.select([a, b], [], [], 60)
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                other[s].sendall(data)
