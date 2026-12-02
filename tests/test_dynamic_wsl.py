"""WSL distro listing for the Dynamic tab, with wsl.exe simulated (UTF-16LE, localised, WSL 1)."""

from __future__ import annotations

from docutracex.dynamic import wsl

TABLE = ("  NAME            STATE           VERSION\r\n"
         "* Ubuntu-24.04    Running         2\r\n"
         "  dtx-sandbox     Stopped         2\r\n"
         "  legacy-box      Stopped         1\r\n")


def _fake(raw: bytes, code: int = 0):
    calls = []

    def run(args):
        calls.append(args)
        return code, raw
    return run, calls


def test_lists_utf16_table() -> None:
    run, calls = _fake(b"\xff\xfe" + TABLE.encode("utf-16-le"))
    r = wsl.distros(run, exe="wsl.exe")
    assert calls == [["wsl.exe", "--list", "--verbose"]] and r["available"] and not r["error"]
    names = {d["name"]: d for d in r["distros"]}
    assert names["Ubuntu-24.04"]["default"] and names["Ubuntu-24.04"]["state"] == "Running"
    assert names["dtx-sandbox"]["selectable"] and not names["dtx-sandbox"]["default"]
    assert not names["legacy-box"]["selectable"] and "set-version legacy-box 2" in names["legacy-box"]["reason"]


def test_localised_state_with_spaces_utf8() -> None:
    text = "  NOMBRE          ESTADO          VERSIÓN\n* dtx-sandbox     En ejecución    2\n"
    (d,) = wsl.distros(_fake(text.encode())[0], exe="wsl.exe")["distros"]
    assert d["name"] == "dtx-sandbox" and d["state"] == "En ejecución" and d["version"] == 2


def test_no_distros() -> None:
    msg = "Windows Subsystem for Linux has no installed distributions.\r\n"
    r = wsl.distros(_fake(msg.encode("utf-16-le"), code=1)[0], exe="wsl.exe")
    assert r["available"] and r["distros"] == [] and "no installed distributions" in r["error"]


def test_endpoint(monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    monkeypatch.setattr(wsl, "executable", lambda: None)
    r = TestClient(create_app()).get("/api/dynamic/distros")
    assert r.status_code == 200 and r.json()["available"] is False and "not installed" in r.json()["error"]
