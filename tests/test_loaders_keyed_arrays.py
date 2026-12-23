"""Payloads and settings that lie next to their key: a .NET loader's encrypted static array, and a DarkCloud build
whose mail settings share one key. Nothing is run: only the ciphers are computed."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import samplegen  # noqa: E402

from docutracex import decrypted, dotnet  # noqa: E402
from docutracex.c2 import darkcloud, modern  # noqa: E402

ms = samplegen.load()


@pytest.mark.parametrize(("cipher", "step"), [("aes", "aes-256-cbc"), ("3des", "3des-ecb(key md5('Factura0187Visor'))")])
def test_static_array_opened_with_the_key_beside_it(cipher, step):
    r = dotnet.parse(ms.dotnet_keyed_array_exe(cipher))
    ((blob, recipe),) = r["_packed_payloads"]
    assert blob[:2] == b"MZ" and recipe[0] == "static array" and step in recipe[1]
    if cipher == "aes":
        assert recipe[2:] == ["size prefix", "gzip"]
    pa = r["cil"]["packed_array"]
    assert pa["keyed"] and pa["payloads"] == 1 and "emulation" not in pa["how"]
    assert modern.pure(blob)["c2"] == ["cdn-update.example.net"]


def test_the_finding_says_how_it_was_opened():
    r = dotnet.parse(ms.dotnet_keyed_array_exe())
    f = next(x for x in dotnet._findings({"label": "a.exe", "stored_path": "a.exe", "sha256": "0" * 64, "result": r})
             if x["rule"] == "dotnet:packed_payload")
    assert "the key the assembly keeps beside it" in f["detail"] and f["severity"] == "high"


def test_a_wrong_key_opens_nothing():
    data = ms.dotnet_keyed_array_exe("3des")
    data = data.replace("Factura0187Visor".encode("utf-16-le"), "Factura9999Visor".encode("utf-16-le"))
    assert not dotnet.parse(data).get("_packed_payloads")


def test_gzip_behind_its_size():
    import gzip
    z = gzip.compress(b"MZ" + b"\x00" * 200)
    assert decrypted.sized_gzip((202).to_bytes(4, "little") + z)
    assert not decrypted.sized_gzip(z) and not decrypted.sized_gzip(b"\x00" * 4 + z)


def test_darkcloud_settings_far_from_their_key():
    got = darkcloud.extract(ms.darkcloud_shared_key_exe())
    s = got["summary"]
    assert got["kind"] == "stealer" and got["confidence"] == "high" and "banner" in s["Recognised by"]
    assert s["SMTP server"] == "mail.billing-portal.example:465"              # the port, from the code
    assert s["SMTP user"] == "facturas@billing-portal.example" and s["SMTP password"] == "Fct0187Clave"
    assert s["Mail recipient"] == "cuentas@recogida.example" and got["c2"] == ["mail.billing-portal.example"]


def test_a_short_far_match_has_to_read_like_a_word():
    # a key far away can turn a short ciphertext into symbols by chance: that is not a decryption
    pool = ["aabbccddee", *(f"palabra {i}" for i in range(6)), "ClaveCualquiera"]
    out, n = darkcloud.decrypt_pool(pool)
    assert n == 0 and out == pool
