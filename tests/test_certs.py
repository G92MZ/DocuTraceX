"""HTTPS: where the service listens, the local CA, and a real TLS connection."""

from __future__ import annotations

import os
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest

x509 = pytest.importorskip("cryptography.x509")

from docutracex import certs


@pytest.fixture(autouse=True)
def _clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # noqa: ANN202
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    for v in ("DOCUTRACEX_TLS", "DOCUTRACEX_TLS_CERT", "DOCUTRACEX_TLS_KEY", "DOCUTRACEX_TRUSTED_PROXY"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(certs, "_python", lambda: __import__("sys").executable)
    monkeypatch.setattr(certs, "lan_ips", lambda: ["192.168.7.20"])
    monkeypatch.setattr(certs.socket, "gethostname", lambda: "puesto-forense")
    monkeypatch.setattr(certs.socket, "getfqdn", lambda: "puesto-forense.lab.example")


def _crt(name: str):  # noqa: ANN202
    return x509.load_pem_x509_certificate((certs.folder() / name).read_bytes())


def test_the_network_is_always_https() -> None:
    p = certs.plan("0.0.0.0")
    assert p.scheme == "https" and p.host == "0.0.0.0" and p.own
    kw = p.uvicorn()
    assert kw["ssl_certfile"].endswith("server.crt") and kw["proxy_headers"] is False
    san = _crt("server.crt").extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert {"puesto-forense", "puesto-forense.lab.example", "puesto-forense.local", "localhost"} <= set(san.get_values_for_type(x509.DNSName))
    assert {"127.0.0.1", "192.168.7.20"} <= {str(i) for i in san.get_values_for_type(x509.IPAddress)}
    if os.name != "nt":
        assert all((certs.folder() / k).stat().st_mode & 0o077 == 0 for k in ("ca.key", "server.key"))


def test_this_computer_only_stays_http_unless_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    assert certs.plan("127.0.0.1").scheme == "http" and not certs.folder().exists()
    monkeypatch.setenv("DOCUTRACEX_TLS", "on")
    assert certs.plan("127.0.0.1").scheme == "https"
    monkeypatch.setenv("DOCUTRACEX_TLS", "off")
    p = certs.plan("0.0.0.0")
    assert p.scheme == "http" and p.host == "0.0.0.0"                     # only because it was asked for


def test_without_a_certificate_it_is_not_opened_to_the_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(certs, "_python", lambda: None)
    p = certs.plan("0.0.0.0")
    assert p.host == "127.0.0.1" and p.scheme == "http" and "this computer only" in p.note


def test_renewal_keeps_the_ca(monkeypatch: pytest.MonkeyPatch) -> None:
    certs.plan("0.0.0.0")
    ca, first = certs.fingerprint(certs.folder() / "ca.crt"), _crt("server.crt").serial_number
    certs.plan("0.0.0.0")
    assert _crt("server.crt").serial_number == first                      # still good: not touched
    monkeypatch.setattr(certs, "lan_ips", lambda: ["10.9.8.7"])           # another address
    certs.plan("0.0.0.0")
    assert _crt("server.crt").serial_number != first and certs.fingerprint(certs.folder() / "ca.crt") == ca
    second = _crt("server.crt").serial_number
    monkeypatch.setattr(certs, "RENEW_DAYS", 400)                         # about to expire
    certs.plan("0.0.0.0")
    assert _crt("server.crt").serial_number != second and certs.fingerprint(certs.folder() / "ca.crt") == ca
    assert certs.main(["new-ca"]) == 0 and certs.fingerprint(certs.folder() / "ca.crt") != ca


def test_the_ca_is_limited_to_this_machine() -> None:
    certs.plan("0.0.0.0")
    ca = _crt("ca.crt")
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    nc = ca.extensions.get_extension_for_class(x509.NameConstraints)
    names = {g.value for g in nc.value.permitted_subtrees if isinstance(g, x509.DNSName)}
    assert nc.critical and names == {"puesto-forense", "puesto-forense.lab.example", "puesto-forense.local", "localhost"}


def test_a_given_certificate_is_used_or_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    certs.plan("0.0.0.0")
    for n in ("server.crt", "server.key", "ca.key"):
        (tmp_path / n).write_bytes((certs.folder() / n).read_bytes())
    monkeypatch.setenv("DOCUTRACEX_TLS_CERT", str(tmp_path / "server.crt"))
    with pytest.raises(certs.TLSError, match="--key"):
        certs.plan("0.0.0.0")
    monkeypatch.setenv("DOCUTRACEX_TLS_KEY", str(tmp_path / "ca.key"))    # another certificate's
    with pytest.raises(certs.TLSError, match="cannot be used"):
        certs.plan("0.0.0.0")
    monkeypatch.setenv("DOCUTRACEX_TLS_KEY", str(tmp_path / "server.key"))
    p = certs.plan("0.0.0.0")
    assert p.cert == str(tmp_path / "server.crt") and not p.own


def _serve(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):  # noqa: ANN202
    import uvicorn

    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setenv("DOCUTRACEX_TEST_NO_AUTH", "0")
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    kw = certs.plan("127.0.0.1").uvicorn()
    srv = uvicorn.Server(uvicorn.Config(create_app(), port=port, log_level="error", **kw))
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(200):
        if srv.started:
            break
        time.sleep(0.05)
    return srv, port


def test_a_real_connection_trusts_only_the_ca(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import http.client

    from docutracex import users
    monkeypatch.setenv("DOCUTRACEX_TLS", "on")
    srv, port = _serve(monkeypatch, tmp_path)
    try:
        ctx = ssl.create_default_context(cafile=str(certs.folder() / "ca.crt"))
        for host in ("127.0.0.1", "localhost"):
            c = http.client.HTTPSConnection(host, port, context=ctx, timeout=10)
            c.request("GET", "/health")
            assert c.getresponse().status == 200
        body = f'{{"password": "Clave-prueba-77x", "code": "{users.setup_code()}"}}'
        c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
        c.request("POST", "/api/auth/setup", body, {"Content-Type": "application/json", "X-DTX": "1"})
        r = c.getresponse()
        cookies = r.headers.get_all("set-cookie")
        assert r.status == 200 and len(cookies) == 2 and all("Secure" in k and "HttpOnly" in k for k in cookies)
        with pytest.raises(ssl.SSLCertVerificationError):
            http.client.HTTPSConnection("127.0.0.1", port, context=ssl.create_default_context(), timeout=10).request("GET", "/")
        with pytest.raises((http.client.HTTPException, OSError)):         # no plain HTTP on that port
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request("GET", "/health")
            c.getresponse()
    finally:
        srv.should_exit = True


@pytest.mark.parametrize(("trusted", "addr", "secure"), [("", "127.0.0.1", False), ("127.0.0.1", "198.51.100.7", True)])
def test_forwarded_headers_only_from_a_trusted_proxy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, trusted: str, addr: str,
                                                      secure: bool) -> None:
    import http.client

    from docutracex import audit, users
    if trusted:
        monkeypatch.setenv("DOCUTRACEX_TRUSTED_PROXY", trusted)
    srv, port = _serve(monkeypatch, tmp_path)
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("POST", "/api/auth/setup", f'{{"password": "Clave-prueba-77x", "code": "{users.setup_code()}"}}',
                  {"Content-Type": "application/json", "X-DTX": "1", "X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"})
        r = c.getresponse()
        assert r.status == 200 and all(("Secure" in k) is secure for k in r.headers.get_all("set-cookie"))
        assert audit.read()[0]["addr"] == addr
    finally:
        srv.should_exit = True


def test_the_bundle_trusts_the_public_sites_and_this_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """For clients that ignore the system's CAs: one file, no key in it, from Settings."""
    pytest.importorskip("certifi")
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    client = TestClient(create_app())
    assert client.get("/api/settings/tls/bundle.pem").status_code == 404                 # no CA yet
    certs.make("0.0.0.0")
    r = client.get("/api/settings/tls/bundle.pem")
    assert r.status_code == 200 and "docutracex-bundle.pem" in r.headers["content-disposition"]
    assert "PRIVATE KEY" not in r.text
    ctx = ssl.create_default_context(cadata=r.text)
    own = ssl.PEM_cert_to_DER_cert((certs.folder() / "ca.crt").read_text().strip())
    got = ctx.get_ca_certs(binary_form=True)
    assert own in got and len(got) > 50
    monkeypatch.setitem(__import__("sys").modules, "certifi", None)                       # the web's Python has none: the portable one's
    assert certs.bundle() == r.content
    monkeypatch.setattr(certs, "_python", lambda: "/no/existe")
    r = client.get("/api/settings/tls/bundle.pem")
    assert r.status_code == 503 and "public CAs" in r.json()["detail"]


def test_the_mcp_tab_has_the_command_without_encryption(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    client = TestClient(create_app(), base_url="http://192.168.7.20")
    i = client.get("/api/mcp/info").json()
    assert "DOCUTRACEX_TLS" not in i["http_run"] and i["http_url"] == "https://192.168.7.20:8001/mcp" and not i["local_ca"]
    assert "DOCUTRACEX_TLS" in i["plain_run"] and i["plain_run"].endswith(i["http_run"])
    assert i["plain_url"] == "http://192.168.7.20:8001/mcp"
    certs.make("0.0.0.0")
    assert client.get("/api/mcp/info").json()["local_ca"]
    monkeypatch.setenv("DOCUTRACEX_TLS", "off")                       # the web app without encryption: one command, and it matches its URL
    i = client.get("/api/mcp/info").json()
    assert "DOCUTRACEX_TLS" in i["http_run"] and i["http_url"].startswith("http://") and not i["plain_run"]
