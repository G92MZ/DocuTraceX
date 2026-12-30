"""What a JAR hides: Allatori's strings, the program under AES or DES, and the settings of STRRAT and jRAT / Adwind."""

from __future__ import annotations

import base64
import io
import json
import random
import sys
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from docutracex.c2 import java_rats
from docutracex.parsers import java, java_crypt

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import make_samples as ms  # noqa: E402


def _aes(key: bytes, data: bytes) -> bytes:
    n = 16 - len(data) % 16
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(data + bytes([n]) * n) + e.finalize()


def _jar(files: dict[str, bytes]) -> bytes:
    """The files in a JAR with a class that uses javax.crypto."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(ms.java_strrat_jar())) as z, zipfile.ZipFile(out, "w") as n:
        n.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n")
        n.writestr("a/Visor.class", z.read("facturvisor/Visor.class"))
        for k, v in files.items():
            n.writestr(k, v)
    return out.getvalue()


def test_strrat_settings_and_strings() -> None:
    (r,) = java_rats.extract(ms.java_strrat_jar())
    assert r["family"] == "STRRAT" and r["summary"]["C2"] == ["cdn-update.example.net:4787", "203.0.113.47:4788"]
    assert (r["summary"]["Campaign"], r["summary"]["Password"]) == ("Factura 2026", "facturas26")
    jar = java_crypt.read(ms.java_strrat_jar())
    assert jar and "http://cdn-update.example.net/visor/ping.php?lid=" in jar.strings.values()


def test_the_loader_is_opened_with_its_own_key(tmp_path: Path) -> None:
    p = tmp_path / "factura.jar"
    p.write_bytes(ms.java_layers_jar())
    r = java_crypt.unpack(p, tmp_path / "o", "factura.jar")
    ((path, name, origin),) = r["files"]
    assert Path(path).read_bytes() == ms.java_strrat_jar() and name.endswith(".jar") and "AES-GCM" in origin
    assert [f["rule"] for f in r["findings"]] == ["java_encrypted_payload"]


@pytest.fixture(scope="module")
def key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


@pytest.mark.parametrize(("pad", "network"), [
    (padding.PKCS1v15(), {"NETWORK": [{"PORT": 1010, "DNS": "cdn-update.example.net"}], "NICKNAME": "Factura"}),
    (padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA1(), None),  # noqa: S303
     {"network": [{"port": 1010, "dns": "cdn-update.example.net"}], "nickName": "Factura"}),
])
def test_jrat_settings_under_rsa(key: rsa.RSAPrivateKey, pad, network: dict) -> None:  # noqa: ANN001
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    secret = b"0123456789abcdef"
    body = json.dumps(network | {"x": "y" * 300}, separators=(",", ":")).encode()
    data = _jar({"server/resources/config.json": _aes(secret, body), "server/resources/Key2.json": key.public_key().encrypt(secret, pad),
                 "server/resources/Key1.json": b"\xac\xed\x00\x05sr\x00\x14java.security.KeyRep" + der + b"xpt"})
    (r,) = java_rats.extract(data)
    assert (r["family"], r["summary"]["C2"], r["summary"]["Name"]) == ("jRAT / Adwind", ["cdn-update.example.net:1010"], "Factura")


def test_layers_whose_key_goes_in_a_list_of_settings() -> None:
    inner = ms.java_strrat_jar()
    rows = "".join(f'<entry key="r{i}">{"abcdefghij" * 9}</entry>' for i in range(20)) + '<entry key="PASSWORD">bablSvofPdaqnrbo</entry>'
    xml = f'<?xml version="1.0"?>\r\n<properties>{rows}</properties>'.encode()
    data = _jar({"x/one.dat": _aes(b"AES/CBC/PKCS5PAD"[:16], xml), "x/two.dat": _aes(b"bablSvofPdaqnrbo", inner)})
    jar = java_crypt.read(data)
    assert jar
    jar.literals.append("AES/CBC/PKCS5PAD")
    assert {str(p["name"]): p["data"] for p in java_crypt.payloads(jar)} == {"x/one.dat": xml, "x/two.dat": inner}


def test_the_older_strings_of_allatori() -> None:
    def hide(text: str, first: int, even: int, odd: int) -> str:                # (a XOR: the same way there and back)
        out, gone = [], 0
        for step, i in enumerate(range(len(text) - 1, -1, -1)):
            out.append(chr(ord(text[i]) ^ (((odd if step & 1 else even) ^ gone) & 0x3F if step else first)))
            gone ^= i
        return "".join(reversed(out))
    words = ["/server/resources/config.json", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "java.security.KeyFactory", "cmd.exe /c start factura.jar",
             "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "AES/ECB/PKCS5Padding", "getResourceAsStream", "http://cdn-update.example.net/visor"]
    lit = {w: "".join(f"\\u{ord(c):04x}" for c in hide(w, 0x6E, 0x2E, 0x0E)) for w in words}
    code = {"a": "\n".join(f'v = b.tl("{x}");' for x in lit.values())}
    assert set(java_crypt.decode_strings(code).values()) == set(words)


def test_ordinary_strings_are_left_alone() -> None:
    code = {"a": "\n".join(f'v = Log.info("{t}");' for t in ("connection opened", "user logged in", "closing the file", "done\\n"))}
    assert java_crypt.decode_strings(code) == {}


def test_a_key_as_java_writes_it_does_not_break_the_analysis(tmp_path: Path) -> None:
    for name, body in (("Key1.json", b"\xac\xed\x00\x05sr\x00\x14java.security.KeyRep\xbd"), ("lista.ser", b"\xac\xed\x00\x05sr\x00\x13java.util.ArrayList")):
        (tmp_path / name).write_bytes(body)
    p = tmp_path / "a.jar"
    p.write_bytes(b"PK")
    rules = {f["rule"]: f for f in java.analyze(p, tmp_path)["findings"]}
    assert rules["java_key_inside"]["severity"] == "medium" and rules["java_serialized_object"]["attack"] == "T1190"


def test_damaged_jars_never_raise() -> None:
    rnd = random.Random(11)
    for good in (ms.java_strrat_jar(), ms.java_layers_jar()):
        for _ in range(25):
            bad = bytearray(good)
            for _i in range(3):
                bad[rnd.randrange(len(bad))] ^= 1 << rnd.randrange(8)
            jar = java_crypt.read(bytes(bad))
            if jar:
                java_crypt.payloads(jar)
    assert java_crypt.b64("no es base64 !!") is None and base64.b64decode("QQ==") == b"A"
