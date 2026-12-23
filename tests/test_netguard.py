"""Requests made for a sample or a user stay out of the internal network."""

from __future__ import annotations

import http.server
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from docutracex import netguard as G


@pytest.fixture(autouse=True)
def _no_exceptions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DOCUTRACEX_ALLOW_INTERNAL", raising=False)
    monkeypatch.setenv("no_proxy", "localhost")
    for v in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(v, raising=False)


@pytest.fixture()
def site():  # noqa: ANN201
    hits: list[str] = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            self.send_response(302 if self.path == "/go" else 200)
            self.send_header("Location", "/other")
            self.end_headers()
            self.wfile.write(b"INTERNAL")
        do_POST = do_GET  # noqa: N815

        def log_message(self, *a) -> None:  # noqa: ANN002
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], hits
    srv.shutdown()


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
                                "::1", "fe80::1%eth0", "fc00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:0a00:0001::", "224.0.0.1",
                                "255.255.255.255", "198.18.0.1"])
def test_internal_addresses(ip: str) -> None:
    assert not G.is_public(ip)


def test_public_addresses() -> None:
    assert all(G.is_public(i) for i in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"))


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://2130706433/", "http://0x7f.1/", "http://0177.0.0.1/", "http://[::1]/",
                                 "http://localhost/", "http://localhost./", "http://router/", "http://nas.local/", "http://intranet.corp/",
                                 "http://metadata.google.internal/", "file:///etc/hosts", "gopher://a.example/"])
def test_refused_by_their_text(url: str) -> None:
    with pytest.raises(G.InternalAddress):
        G.check_url(url)


def test_allowed_on_purpose(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCUTRACEX_ALLOW_INTERNAL", "10.9.0.0/16, lab.corp")
    G.check_url("http://10.9.1.1/")
    G.check_url("http://lab.corp/")
    for u in ("http://10.8.1.1/", "http://other.corp/"):
        with pytest.raises(G.InternalAddress):
            G.check_url(u)


def test_a_name_that_points_inside_is_not_connected(monkeypatch: pytest.MonkeyPatch, site) -> None:  # noqa: ANN001
    port, hits = site
    asked: list[str] = []

    def lookup(host, p, *a, **k):  # noqa: ANN001, ANN002, ANN003, ANN202
        asked.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
    monkeypatch.setattr(G.socket, "getaddrinfo", lookup)
    with pytest.raises(G.InternalAddress, match="kit.example is 127.0.0.1"):
        G.connect(("kit.example", port), 5)
    assert asked == ["kit.example"] and not hits                          # judged on the one lookup it connects with


def test_checks_follow_no_redirect_inside(monkeypatch: pytest.MonkeyPatch, site) -> None:  # noqa: ANN001
    pytest.importorskip("requests")
    from docutracex.netcheck import http as nh
    port, hits = site
    real = socket.getaddrinfo
    monkeypatch.setattr(G.socket, "getaddrinfo", lambda h, *a, **k: real("127.0.0.1" if h == "kit.example" else h, *a, **k))
    out = nh.fetch(nh.session(None), f"http://kit.example:{port}/go", nh.profile("desktop"))
    assert "internal network" in out["error"] and out["internal"] and not hits
    # the site itself is reachable (a public one), the place it sends to is not
    judged = G.check_ip
    monkeypatch.setattr(G, "check_ip", lambda ip, host="": None if host == "kit.example" else judged(ip, host))

    class Back(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/admin")
            self.end_headers()

        def log_message(self, *a) -> None:  # noqa: ANN002
            pass
    kit = http.server.HTTPServer(("127.0.0.1", 0), Back)
    threading.Thread(target=kit.serve_forever, daemon=True).start()
    out = nh.fetch(nh.session(None), f"http://kit.example:{kit.server_address[1]}/x", nh.profile("desktop"))
    kit.shutdown()
    assert out["hops"][0]["status"] == 302 and "127.0.0.1" in out["error"] and not hits


def test_urllib_opener(site) -> None:  # noqa: ANN001
    port, hits = site
    with pytest.raises(urllib.error.URLError) as e:
        G.opener().open(f"http://127.0.0.1:{port}/x", timeout=5)
    assert isinstance(e.value.reason, G.InternalAddress) and not hits
    with pytest.raises(urllib.error.HTTPError) as e2:                      # trusted: reached, its redirect not followed
        G.opener(trusted=True).open(f"http://127.0.0.1:{port}/go", timeout=5)
    assert e2.value.code == 302 and hits == ["/go"]


def test_browser_proxy(site) -> None:  # noqa: ANN001
    port, hits = site
    p = G.BrowserProxy()
    try:
        for first in (f"GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: a\r\n\r\n", f"CONNECT localhost:{port} HTTP/1.1\r\n\r\n"):
            with socket.create_connection(("127.0.0.1", int(p.url.rsplit(":", 1)[1])), 5) as s:
                s.sendall(first.encode())
                assert s.recv(100).startswith(b"HTTP/1.1 403")
        assert not hits and len(p.refused) == 2
    finally:
        p.close()


def test_browser_proxy_carries_allowed_traffic(site, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    port, hits = site
    monkeypatch.setenv("DOCUTRACEX_ALLOW_INTERNAL", "127.0.0.1")
    p = G.BrowserProxy()
    try:
        op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": p.url}))
        assert op.open(f"http://127.0.0.1:{port}/a?b=1", timeout=5).read() == b"INTERNAL" and hits == ["/a?b=1"]
    finally:
        p.close()


# --- AI endpoints ------------------------------------------------------------------------
def test_ai_reaches_only_listed_internal_endpoints(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, site) -> None:  # noqa: ANN001
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path))
    port, hits = site
    c = TestClient(create_app())
    ask = {"base_url": f"http://127.0.0.1:{port}", "model": "x", "message": "hola"}
    r = c.post("/api/ai/chat", json=ask)
    assert r.status_code == 400 and "admin has to allow it" in r.json()["detail"] and not hits
    for bad in ("file:///etc/hosts#", "http://"):
        assert c.post("/api/ai/chat", json={**ask, "base_url": bad}).status_code == 400
    assert "http://localhost:11434" in c.get("/api/settings/ai-endpoints").json()["endpoints"]      # Ollama
    assert c.put("/api/settings/ai-endpoints", json={"endpoints": "ftp://x"}).status_code == 400
    r = c.put("/api/settings/ai-endpoints", json={"endpoints": f"http://127.0.0.1:{port}/v1/\nhttps://LiteLLM.corp.example"})
    assert r.json()["endpoints"] == [f"http://127.0.0.1:{port}", "https://litellm.corp.example:443"]
    c.post("/api/ai/chat", json=ask)
    assert hits == ["/chat/completions"]


def test_urllib_through_a_proxy_of_the_environment(site, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    """The proxy itself may be internal; it is the one that resolves the destination."""
    port, hits = site
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{port}")
    assert G.opener().open("http://api.example/v1", timeout=5).read() == b"INTERNAL"
    assert hits == ["http://api.example/v1"]
