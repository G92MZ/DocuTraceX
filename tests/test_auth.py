"""Sign-in gate, first start, users, audit trail and the MCP token."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from docutracex import audit, users

H = {"X-DTX": "1"}


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOCUTRACEX_TEST_NO_AUTH", "0")              # the real gate
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    users._failures.clear()
    from docutracex.app import create_app
    with TestClient(create_app()) as c:
        yield c


def _setup(c: TestClient, pw: str = "Adm1n-pass-77") -> None:
    r = c.post("/api/auth/setup", json={"password": pw, "code": users.setup_code()}, headers=H)
    assert r.status_code == 200, r.text


def test_setup_needs_the_code_of_the_console(client: TestClient) -> None:
    for code in ("", "AAAA-AAAA-AAAA"):
        r = client.post("/api/auth/setup", json={"password": "Adm1n-pass-77", "code": code}, headers=H)
        assert r.status_code == 403 and users.needs_setup()
    code = users.setup_code()
    assert code not in client.get("/login").text and code not in client.get("/api/auth/status").text
    r = client.post("/api/auth/setup", json={"password": "Adm1n-pass-77", "code": code.lower().replace("-", " ")}, headers=H)
    assert r.status_code == 200 and not users.needs_setup()


def test_setup_code_guesses_are_locked_out(client: TestClient) -> None:
    for _ in range(users.MAX_FAILURES):
        client.post("/api/auth/setup", json={"password": "Adm1n-pass-77", "code": "nope"}, headers=H)
    r = client.post("/api/auth/setup", json={"password": "Adm1n-pass-77", "code": users.setup_code()}, headers=H)
    assert r.status_code == 429 and users.needs_setup()


def test_failed_sign_ins_never_push_the_history_out(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup(client)
    monkeypatch.setattr(audit, "MAX_BYTES", 2000)
    monkeypatch.setattr(audit, "FAILURES_MAX_BYTES", 2000)
    before = Path(audit._path()).read_bytes()
    anon = TestClient(client.app)
    for i in range(60):
        anon.post("/api/auth/login", json={"username": f"n{i}" + "x" * 5000, "password": "x"}, headers=H)
    assert Path(audit._path()).read_bytes() == before                    # untouched
    logs = list(Path(audit._path()).parent.glob("signin_failures.log*"))
    assert 1 < len(logs) <= audit.FAILURES_KEEP + 1 and all(p.stat().st_size < 4000 for p in logs)
    entries = client.get("/api/audit").json()["entries"]
    assert any(e["action"].startswith("set the admin password") for e in entries)
    assert all(len(e["user"]) <= 64 for e in entries)


def test_first_start_gate(client: TestClient) -> None:
    assert client.get("/api/auth/status").json()["setup_required"] is True
    r = client.get("/api/cases")
    assert r.status_code == 401 and r.json()["setup_required"] is True
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert "First start" in client.get("/login").text
    assert client.post("/api/auth/setup", json={"password": "short", "code": users.setup_code()}, headers=H).status_code == 400
    _setup(client)
    assert client.get("/api/cases").status_code == 200                # signed in by the setup
    assert client.post("/api/auth/setup", json={"password": "another-pass"}, headers=H).status_code == 409
    assert "Sign in" in client.get("/login").text


def test_login_logout_and_csrf_header(client: TestClient) -> None:
    _setup(client)
    client.post("/api/auth/logout", headers=H)
    assert client.get("/api/cases").status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "nope"}, headers=H).status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-pass-77"},
                       headers=H).status_code == 200
    # a change without the page's header is refused (CSRF), with it it goes through
    assert client.put("/api/settings/email", json={"own_domains": ["grupoejemplo.example"], "brands": []}).status_code == 403
    assert client.put("/api/settings/email", json={"own_domains": ["grupoejemplo.example"], "brands": []},
                      headers=H).status_code == 200


def test_lockout(client: TestClient) -> None:
    _setup(client)
    client.post("/api/auth/logout", headers=H)
    for _ in range(users.MAX_FAILURES):
        client.post("/api/auth/login", json={"username": "admin", "password": "bad"}, headers=H)
    r = client.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-pass-77"}, headers=H)
    assert r.status_code == 429


def test_users_admin_only_and_password_changes(client: TestClient) -> None:
    _setup(client)
    r = client.post("/api/users", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    assert r.status_code == 200 and r.json()["role"] == "user"
    assert client.post("/api/users", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H).status_code == 400
    client.post("/api/auth/logout", headers=H)
    client.post("/api/auth/login", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    assert client.get("/api/cases").status_code == 200                # same cases for everyone
    assert client.get("/api/users").status_code == 403                # but no user management
    assert client.get("/api/audit").status_code == 403
    r = client.post("/api/auth/password", json={"current": "wrong", "new": "Nueva-clave-1"}, headers=H)
    assert r.status_code == 400
    r = client.post("/api/auth/password", json={"current": "Portatil-gris-7", "new": "Nueva-clave-1"}, headers=H)
    assert r.status_code == 200 and client.get("/api/cases").status_code == 200
    # admin disables the user: their session ends
    other = TestClient(client.app)
    other.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-pass-77"}, headers=H)
    assert other.put("/api/users/analista", json={"active": False}, headers=H).status_code == 200
    assert client.get("/api/cases").status_code == 401
    assert other.put("/api/users/admin", json={"active": False}, headers=H).status_code == 400
    assert other.delete("/api/users/admin", headers=H).status_code == 400
    assert other.delete("/api/users/analista", headers=H).status_code == 200


def test_shared_settings_are_the_admins(client: TestClient) -> None:
    _setup(client)
    client.post("/api/users", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    user = TestClient(client.app)
    user.post("/api/auth/login", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    for method, url, body in (
            ("PUT", "/api/settings/network", {"proxy": {"enabled": False}}), ("PUT", "/api/settings/analysis", {"sandbox": "off"}),
            ("PUT", "/api/settings/email", {"own_domains": [], "brands": []}), ("POST", "/api/settings/tlds/refresh", {}),
            ("POST", "/api/yara/path", {"path": "/"}), ("POST", "/api/yara/upload", {}), ("DELETE", "/api/yara/path", {"path": "/"}),
            ("POST", "/api/yara/reset", {"scope": "all"}), ("POST", "/api/diagnostics/retry", {"component": "upx"}),
            ("PUT", "/api/dynamic/enabled", {"on": True}), ("PUT", "/api/dynamic/images/dir", {"path": "/tmp"}),
            ("POST", "/api/dynamic/images", {"distro": "x"}), ("DELETE", "/api/dynamic/images/abc", {}),
            ("POST", "/api/version/update", {}), ("POST", "/api/version/check", {})):
        r = user.request(method, url, json=body, headers=H)
        assert r.status_code == 403 and "admin" in r.json()["detail"], url
    for url in ("/api/settings/network", "/api/settings/analysis", "/api/yara", "/api/dynamic/enabled", "/api/diagnostics"):
        assert user.get(url).status_code == 200                           # they still see them
    r = user.post("/api/cases/quick", files={"file": ("factura.bin", b"hola")}, data={"tool": "hex"}, headers=H)
    assert r.status_code == 201                                           # and analyse
    assert client.put("/api/settings/analysis", json={"sandbox": "always"}, headers=H).status_code == 200
    refused = [e for e in client.get("/api/audit?user=analista").json()["entries"] if e["action"].startswith("refused")]
    assert len(refused) == 15


def test_every_shared_setting_is_covered(client: TestClient) -> None:
    """A new endpoint under these prefixes is the admin's without having to list it."""
    from docutracex.authmw import admin_only
    changing = [(m.upper(), p) for p, ops in client.app.openapi()["paths"].items() for m in ops if m != "get"]
    assert len(changing) > 40
    for m, path in changing:
        shared = path.startswith(("/api/settings/", "/api/yara/", "/api/diagnostics/"))
        assert admin_only(m, path) or not shared, path
        deletes = (m, path) == ("DELETE", "/api/cases/{analysis_id}")      # the one thing of a case that is the admin's
        assert admin_only(m, path) == deletes or not path.startswith("/api/cases"), path


def test_guessing_elsewhere_does_not_lock_a_known_browser(client: TestClient) -> None:
    _setup(client)                                                        # this browser signed in as admin
    client.post("/api/auth/logout", headers=H)
    other = TestClient(client.app)                                        # same address (a reverse proxy)
    for _ in range(users.MAX_FAILURES + 1):
        r = other.post("/api/auth/login", json={"username": "admin", "password": "x"}, headers=H)
    assert r.status_code == 429
    good = {"username": "admin", "password": "Adm1n-pass-77"}
    assert other.post("/api/auth/login", json=good, headers=H).status_code == 429
    assert client.post("/api/auth/login", json=good, headers=H).status_code == 200
    # another user name from that address is not locked either
    r = other.post("/api/auth/login", json={"username": "otro", "password": "x"}, headers=H)
    assert r.status_code == 401
    # the cookie is one user's, and only while the password is the same
    cookie = client.cookies.get(users.DEVICE_COOKIE, path="/api/auth") or users.device_cookie("admin")
    assert users.device_of(cookie, "admin") and not users.device_of(cookie, "analista") and not users.device_of("a.9999999999.b", "admin")
    users.update_user("admin", password="Otra-clave-larga-9")
    assert not users.device_of(cookie, "admin")


def test_limits_per_address_and_per_name(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup(client)
    monkeypatch.setattr(users, "hash_password", lambda p: "x")            # speed: only the counting matters here
    monkeypatch.setattr(users, "check_password", lambda p, h: False)
    for i in range(users.MAX_ADDR_FAILURES):
        users.authenticate(f"n{i}", "x", "198.51.100.1")
    assert users.locked_out("198.51.100.1", "nuevo") and not users.locked_out("198.51.100.2", "nuevo")
    for i in range(users.MAX_NAME_FAILURES):
        users.authenticate("admin", "x", f"203.0.113.{i}")
    assert users.locked_out("198.51.100.9", "admin")
    assert not users.locked_out("198.51.100.9", "admin", users.device_cookie("admin"))


def test_unknown_names_cost_the_same_work(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup(client)
    calls: list[str] = []
    real = users.check_password
    monkeypatch.setattr(users, "check_password", lambda p, h: calls.append(h.split("$")[1]) or real(p, h))
    users.authenticate("admin", "x", "a")
    users.authenticate("nadie", "x", "b")
    assert len(calls) == 2 and calls[0] == calls[1]


@pytest.mark.parametrize("pw", ["corta", "aaaaaaaaaaaaaa", "123456789012", "abcdefghijklm", "Password12345", "P4ssw0rd!2026",
                                "analista-2026-x", "qwerty-123456"])
def test_weak_passwords_are_refused(client: TestClient, pw: str) -> None:
    _setup(client)
    assert client.post("/api/users", json={"username": "analista", "password": pw}, headers=H).status_code == 400


def test_security_headers_and_no_inline_scripts(client: TestClient) -> None:
    import re
    page = client.get("/login")
    _setup(client)
    for r in (page, client.get("/"), client.get("/static/app.js"), client.get("/api/cases"), client.get("/api/nope")):
        csp = r.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "frame-ancestors 'self'" in csp
        assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "SAMEORIGIN"
    for html in (page.text, client.get("/").text):
        assert all("src=" in t for t in re.findall(r"<script[^>]*>", html))
        assert not re.search(r"<[^>]+\son[a-z]+=", html)
    js = client.get("/static/app.js").text                                 # markup the page builds: none either
    assert not re.search(r"<[^>`]*\son[a-z]+=\\?[\"']", js)
    assert client.get("/docs").status_code == 404


def test_csv_exports_hold_no_formulas(client: TestClient) -> None:
    from docutracex import csvsafe
    _setup(client)
    client.post("/api/auth/login", json={"username": "=1+1", "password": "x"}, headers=H)
    line = next(ln for ln in client.get("/api/audit.csv").text.splitlines() if "1+1" in ln)
    assert ",'=1+1," in line
    assert csvsafe.row(["=A1", "+x", "-x", "@x", "\tx", " =x", "-5", "+1,5", "-3.2e4", "a=b", "", None, 7]) == \
        ["'=A1", "'+x", "'-x", "'@x", "'\tx", "' =x", "-5", "+1,5", "-3.2e4", "a=b", "", None, 7]


def test_audit_trail(client: TestClient) -> None:
    _setup(client)
    client.put("/api/settings/email", json={"own_domains": ["grupoejemplo.example"], "brands": ["grupoejemplo"]},
               headers=H)
    client.post("/api/users", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    client.post("/api/auth/logout", headers=H)
    client.post("/api/auth/login", json={"username": "analista", "password": "mal"}, headers=H)
    client.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-pass-77"}, headers=H)
    entries = client.get("/api/audit").json()["entries"]
    acts = [(e["user"], e["action"]) for e in entries]
    assert ("admin", "set the admin password (first start)") in acts
    assert ("admin", "changed settings") in acts
    assert ("admin", "created a user") in acts
    assert ("analista", "failed sign-in") in acts
    settings_e = next(e for e in entries if e["action"] == "changed settings")
    assert settings_e["detail"] == "fields: brands, own_domains"
    raw = (Path(audit._path())).read_text()
    assert "Portatil-gris-7" not in raw and "Adm1n-pass-77" not in raw          # never a password
    csv = client.get("/api/audit.csv?user=analista").text
    assert csv.splitlines()[0].startswith("time,user,action") and "failed sign-in" in csv


def test_rerun_detail_and_uploader(client: TestClient) -> None:
    _setup(client)
    r = client.post("/api/cases", files={"file": ("factura.txt", b"hola")}, headers=H)
    aid = r.json()["analysis_id"]
    assert r.json()["uploaded_by"] == "admin"
    client.post(f"/api/cases/{aid}/rerun", json={"module": "yara"}, headers=H)
    e = client.get(f"/api/audit?case={aid}").json()["entries"]
    assert any(x["action"] == "uploaded a file for analysis" and x["detail"] == "factura.txt" for x in e)
    assert any(x["action"] == "re-ran the analysis" and x["detail"] == "yara" for x in e)


def test_sessions_stored_hashed_and_scrypt(client: TestClient, tmp_path: Path) -> None:
    _setup(client)
    tok = client.cookies.get(users.COOKIE)
    sess = json.loads((tmp_path / "config" / "sessions.json").read_text())
    assert tok not in sess and len(sess) == 1                           # the file alone signs nobody in
    stored = json.loads((tmp_path / "config" / "users.json").read_text())["users"]["admin"]["hash"]
    assert stored.startswith("scrypt$") and users.check_password("Adm1n-pass-77", stored)


def test_reset_admin_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path))
    assert users.main(["reset-admin", "--password", "Primera-prueba-1"]) == 0     # creates it on a fresh install
    assert users.main(["reset-admin", "--password", "Segunda-prueba-1"]) == 0
    assert users.authenticate("admin", "Segunda-prueba-1", "t") == "admin"
    assert users.main(["reset-admin", "--password", "corta"]) == 1


def test_sessions_end_however_active(client: TestClient, tmp_path: Path) -> None:
    _setup(client)
    f = tmp_path / "config" / "sessions.json"
    s = json.loads(f.read_text())
    key = next(iter(s))
    s[key]["created"] -= (users.SESSION_MAX_DAYS * 24 - 1) * 3600
    f.write_text(json.dumps(s))
    assert client.get("/api/cases").status_code == 200
    s[key]["created"] -= 2 * 3600                                         # in use, but a week old
    f.write_text(json.dumps(s))
    assert client.get("/api/cases").status_code == 401


def test_close_sessions_everywhere(client: TestClient) -> None:
    _setup(client)
    client.post("/api/users", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    good = {"username": "analista", "password": "Portatil-gris-7"}
    a, b = TestClient(client.app), TestClient(client.app)
    for c in (a, b):
        assert c.post("/api/auth/login", json=good, headers=H).status_code == 200
    assert a.post("/api/auth/logout-all", json={"everyone": True}, headers=H).status_code == 403
    assert a.post("/api/auth/logout-all", json={}, headers=H).status_code == 200
    assert b.get("/api/cases").status_code == 401 and client.get("/api/cases").status_code == 200
    a.post("/api/auth/login", json=good, headers=H)
    assert client.post("/api/auth/logout-all", json={"everyone": True}, headers=H).status_code == 200
    assert a.get("/api/cases").status_code == 401 and client.get("/api/cases").status_code == 401


def test_mcp_token_per_user(client: TestClient) -> None:
    _setup(client)
    (Path(audit._path()).parent / "mcp_token.txt").write_text("dtx_the-shared-one-of-earlier-versions")
    client.post("/api/users", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    user = TestClient(client.app)
    user.post("/api/auth/login", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    assert not users.mcp_token_user("dtx_the-shared-one-of-earlier-versions") and not users.mcp_token_user("")
    assert user.get("/api/mcp/token").json() == {"has_token": False, "created": ""}
    mine, theirs = (c.post("/api/mcp/token", headers=H).json()["token"] for c in (client, user))
    assert users.mcp_token_user(mine) == "admin" and users.mcp_token_user(theirs) == "analista"
    raw = "".join(p.read_text() for p in Path(audit._path()).parent.iterdir())
    assert mine not in raw and theirs not in raw and theirs not in user.get("/api/mcp/token").text     # shown once
    again = user.post("/api/mcp/token", headers=H).json()["token"]
    assert not users.mcp_token_user(theirs) and users.mcp_token_user(again) == "analista" and users.mcp_token_user(mine)
    client.put("/api/users/analista", json={"active": False}, headers=H)
    assert not users.mcp_token_user(again)
    client.put("/api/users/analista", json={"active": True}, headers=H)
    assert users.mcp_token_user(again)
    client.delete("/api/users/analista", headers=H)
    client.post("/api/users", json={"username": "analista", "password": "Portatil-gris-7"}, headers=H)
    assert not users.mcp_token_user(again)                                # another person with that name
    assert client.delete("/api/mcp/token", headers=H).json()["dropped"] and not users.mcp_token_user(mine)


def _code(secret: str, ahead: int = 0) -> str:
    import time

    from docutracex import totp
    return totp.code_at(secret, int(time.time() // totp.STEP) + ahead)


def _two_factor(c: TestClient) -> tuple[str, list[str]]:
    r = c.post("/api/auth/2fa/start", json={"password": "Adm1n-pass-77"}, headers=H).json()
    assert r["qr"].startswith("data:image/svg+xml;base64,")
    j = c.post("/api/auth/2fa/confirm", json={"code": _code(r["secret"], -1)}, headers=H)
    return r["secret"], j.json()["recovery_codes"]


def test_two_step_sign_in(client: TestClient) -> None:
    _setup(client)
    assert client.post("/api/auth/2fa/start", json={"password": "x"}, headers=H).status_code == 400
    assert client.post("/api/auth/2fa/confirm", json={"code": "123456"}, headers=H).status_code == 400
    client.post("/api/auth/2fa/start", json={"password": "Adm1n-pass-77"}, headers=H)
    good = {"username": "admin", "password": "Adm1n-pass-77"}
    fresh = lambda: TestClient(client.app)  # noqa: E731
    assert fresh().post("/api/auth/login", json=good, headers=H).status_code == 200      # not on until confirmed
    secret, recovery = _two_factor(client)
    assert len(set(recovery)) == users.RECOVERY_CODES and client.get("/api/auth/status").json()["two_factor"]
    r = fresh().post("/api/auth/login", json=good, headers=H)
    assert r.status_code == 401 and r.json()["need_code"] is True and "set-cookie" not in r.headers
    r = fresh().post("/api/auth/login", json={**good, "password": "bad"}, headers=H)
    assert "need_code" not in r.json()                                    # says nothing without the password
    assert fresh().post("/api/auth/login", json={**good, "code": "000000"}, headers=H).status_code == 401
    code = _code(secret)
    assert fresh().post("/api/auth/login", json={**good, "code": code}, headers=H).status_code == 200
    assert fresh().post("/api/auth/login", json={**good, "code": code}, headers=H).status_code == 401      # once
    assert fresh().post("/api/auth/login", json={**good, "code": recovery[0].lower()}, headers=H).status_code == 200
    assert fresh().post("/api/auth/login", json={**good, "code": recovery[0]}, headers=H).status_code == 401
    assert recovery[1] not in (Path(audit._path()).parent / "users.json").read_text()
    assert client.post("/api/auth/2fa/off", json={"password": "Adm1n-pass-77"}, headers=H).status_code == 400
    r = client.post("/api/auth/2fa/off", json={"password": "Adm1n-pass-77", "code": recovery[1]}, headers=H)
    assert r.status_code == 200 and not users.totp_on("admin")
    acts = [e["action"] for e in client.get("/api/audit").json()["entries"]]
    assert "turned two-step sign-in on" in acts and "turned two-step sign-in off" in acts


def test_two_step_guesses_are_locked_out_and_reset(client: TestClient) -> None:
    _setup(client)
    _two_factor(client)
    c = TestClient(client.app)
    for i in range(users.MAX_FAILURES):
        c.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-pass-77", "code": f"00000{i}"}, headers=H)
    r = c.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-pass-77", "code": "1"}, headers=H)
    assert r.status_code == 429
    client.put("/api/users/admin", json={"reset_2fa": True}, headers=H)   # the admin, for who lost the phone
    assert not users.totp_on("admin")
    _two_factor(client)
    assert users.main(["reset-2fa", "admin"]) == 0 and not users.totp_on("admin")
    assert users.main(["reset-2fa", "nadie"]) == 1


def test_totp_is_the_standard() -> None:
    import base64

    from docutracex import totp
    s = base64.b32encode(b"12345678901234567890").decode()                # RFC 6238, appendix B
    for t, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert totp.code_at(s, t // 30) == want and totp.match(s, want, now=t) and not totp.match(s, want, now=t + 90)
    assert "<path" in totp.qr_svg(totp.uri(s, "ana", "puesto"))


def test_secrets_at_rest() -> None:
    import os

    from docutracex import secretstore as S
    for v in ("clave ñ", ""):
        p = S.protect(v)
        assert S.reveal(p) == v and S.protect(p) == p
        assert not (os.name == "nt" and v) or (p.startswith("dpapi:") and v not in p)
    assert S.reveal("dpapi:AAAA") == ""                                   # of another machine
