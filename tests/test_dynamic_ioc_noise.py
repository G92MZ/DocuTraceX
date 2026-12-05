"""IOCs seen in emulation leave out the emulator's own answers: its made-up DNS address, and the host:port
rebuilt from a connection when the sample's URL to that host is already there."""
from __future__ import annotations

from docutracex.dynamic import trace


def _t(network: list[dict], calls: list[dict] | None = None) -> dict:
    t = {"network": network, "calls": calls or [], "files": [], "registry": [], "processes": [], "_memstrings": []}
    trace._iocs(t)
    return {(i["type"], i["value"]) for i in t["iocs"]}


def test_dns_answer_and_rebuilt_url_are_not_iocs() -> None:
    got = _t([{"op": "net_dns", "query": "factura-sync.example.net", "response": "10.1.2.3"},
              {"op": "net_http", "server": "factura-sync.example.net", "port": 443, "proto": "https"},
              {"op": "http_request", "url": "https://factura-sync.example.net/stage2.bin", "server": "", "query": ""}],
             [{"args": ["https://factura-sync.example.net/stage2.bin"]}])
    assert ("url", "https://factura-sync.example.net/stage2.bin") in got
    assert ("domain", "factura-sync.example.net") in got
    assert not any(v == "10.1.2.3" for _k, v in got)
    assert not any(v.endswith(":443/") for _k, v in got)


def test_a_raw_connection_keeps_its_host_and_port() -> None:
    got = _t([{"op": "net_connect", "server": "198.51.100.7", "port": 8443, "proto": "tcp"}])
    assert ("ipv4", "198.51.100.7") in got
