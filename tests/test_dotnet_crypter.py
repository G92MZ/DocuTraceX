"""The .NET crypter of 2025-26: a key made of a number, the methods .NET Reactor takes out, the sealed resource and the program
cut in pictures (dotnet/strdec.py, necrobit.py, crypter.py)."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import struct
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from docutracex import dotnet
from docutracex.dotnet import crypter, necrobit, strdec

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import make_samples as ms  # noqa: E402

SALT, NONCE, WORD, ROUNDS = bytes(range(16)), b"lote0187", "260187", 5000
INNER = b"MZ" + b"factura, not a program " * 60


def _enc(key: bytes, mode: object, data: bytes) -> bytes:
    e = Cipher(algorithms.AES(key), mode).encryptor()
    return e.update(data) + e.finalize()


def _pad(b: bytes) -> bytes:
    return b + bytes([16 - len(b) % 16]) * (16 - len(b) % 16)


def _box(keys: bytes, head: bytes, body: bytes) -> bytes:
    return head + body + hmac.new(keys[32:64], head + body, "sha256").digest()


def test_sealed_resource_both_forms() -> None:
    dk = hashlib.pbkdf2_hmac("sha1", WORD.encode(), SALT, ROUNDS, 64)
    once = _box(dk, b"MV\x01\x01" + SALT + NONCE, _enc(dk[:32], modes.CTR(NONCE + bytes(8)), gzip.compress(INNER)))
    iv = bytes(range(50, 66))
    second = hashlib.sha512(b"otra").digest()
    twice = b"MV\x02\x01" + _box(dk, SALT + iv, _enc(dk[:32], modes.CBC(iv), _pad(second + b"\x10"))) + _box(second, iv, _enc(second[:32], modes.CBC(iv), _pad(INNER)))
    words = ["svchost.exe", "%Delay%", WORD]
    for blob, how in ((once, "CTR"), (struct.pack("<I", len(once)) + once, "CTR"), (twice, "CBC")):
        got = crypter.unseal(blob, words, [100_000, ROUNDS])
        assert got and got[0] == INNER and how in got[1] and WORD in got[1]
    assert crypter.unseal(once, words[:2], [ROUNDS]) is None and crypter.unseal(once[:-1] + b"\0", words, [ROUNDS]) is None


def test_settings_of_the_crypter() -> None:
    def text(t: str) -> bytes:
        return bytes([0x0C, len(t)]) + t.encode()
    d = bytes([8]) + text("%MainFile%") + b"\x02\x05\x00\x00\x00MZabc" + text("%VM%") + b"\x00\x01" + text("%Delay%") + b"\x07\x02\x00\x00\x00" + text("%InstallationKey%") + text("lote")
    s = crypter.settings(d + b"filler")
    assert s == {"%MainFile%": b"MZabc", "%VM%": True, "%Delay%": 2, "%InstallationKey%": "lote"}
    assert crypter.told(s) == ["Run value: lote", "stops in a virtual machine", "waits (seconds): 2"]
    assert crypter.settings(d[:20]) == {} and crypter.settings(b"\x0a\xff\xff") == {}


def test_ordinary_pictures_are_not_pieces() -> None:
    white = b"BM" + struct.pack("<IIIIiiHHIIiiII", 54 + 3072, 0, 54, 40, 32, 32, 1, 24, 0, 3072, 0, 0, 0, 0) + b"\xff" * 3072
    assert crypter.gather([(f"icon{i}", white) for i in range(12)]) == []


@pytest.mark.parametrize("newer", [False, True])
def test_table_of_methods(newer: bool) -> None:
    """Both layouts: plain ``[RVA][flags][length]``, and ``[length][flags][RVA]`` with each column under its own XOR."""
    code = {0x2050 + 16 * i + 12: (i + 1, 0, 12) for i in range(9)}
    bodies = [(rva, bytes([0x2B, 5, 0x28, i]) * (3 + i) + b"\x2a") for i, rva in enumerate(code)]
    if newer:
        table = bytes(32) + struct.pack("<I", 9) + b"".join(struct.pack("<III", r - 4, 4, 0x11000001) for r in code) + b"\x55" * 4
        table += b"".join(struct.pack("<III", len(b) ^ 0xA1B2C3D4, 0x51525354, r ^ 0xC0C1C2C3) + b for r, b in bodies)
    else:
        table = bytes(16) + struct.pack("<II", 9, 0) + b"".join(struct.pack("<II", r - 4, 0x11000001) for r in code) + struct.pack("<I", 9)
        table += b"".join(struct.pack("<III", r, 0x19F, len(b)) + b for r, b in bodies)
    patches, got = necrobit.read(table, code, 0x20000)
    assert got == bodies and patches[0] == (0x2050 + 8, struct.pack("<I", 0x11000001))
    assert necrobit.read(hashlib.sha512(b"noise").digest() * 40, code, 0x20000) is None


def test_password_derive_bytes_in_two_requests() -> None:
    """The key and then the IV, as programs ask for them: what is left of the second block goes first."""
    one = strdec._password_bytes(b"clave", b"sal-0187", 100, (32,))
    two = strdec._password_bytes(b"clave", b"sal-0187", 100, (32, 16))
    base = hashlib.sha1(b"clavesal-0187").digest()
    for _ in range(98):
        base = hashlib.sha1(base).digest()
    blocks = [hashlib.sha1(p + base).digest() for p in (b"", b"1", b"2")]
    assert one == (blocks[0] + blocks[1])[:32] == two[:32] and two[40:48] == blocks[2][:8]


def test_sample_from_the_invoice_to_the_stealer(tmp_path: Path) -> None:
    (tmp_path / "original").mkdir()
    exe = tmp_path / "original" / "InvoiceDesk.exe"
    exe.write_bytes(ms.dotnet_picture_crypter_exe())
    first = dotnet.analyze_case(tmp_path, exe, [])
    core = next(c for c in first["_children"] if "decrypted" in c["filename"])
    assert "the number 260187" in core["recipe"][-1] and Path(core["path"]).read_bytes()[:2] == b"MZ"
    node = {"stored_path": Path(core["path"]).relative_to(tmp_path).as_posix(), "path": core["path"], "filename": "core.dll", "label": "core.dll", "children": []}
    second = dotnet.analyze_case(tmp_path, exe, [node])
    final = next(c for c in second["_children"] if c["filename"].startswith("pictures_"))
    assert Path(final["path"]).read_bytes() == ms.darkcloud_shared_key_exe()
    found = next(f for f in second["findings"] if f["rule"] == "dotnet:crypter")
    assert "6 pictures" in found["detail"] and "file name: factura-0187.exe" in found["detail"] and "waits (seconds): 15" in found["detail"]


def test_payload_with_each_byte_against_the_next() -> None:
    """The loop goes one step too far and touches the first byte twice."""
    plain = ms.formbook_shape_exe()
    word, n = "tLoteFactura", len(plain) + 1
    k = [ord(word[i % len(word)]) for i in range(n + 1)]
    d = bytearray(n)
    d[-1] = 0x5A
    for i in range(n - 2, 0, -1):                # from the end: b[i] = (out[i] + b[i + 1]) ^ key[i]
        d[i] = ((plain[i] + d[i + 1]) & 255) ^ k[i]
    middle = ((plain[0] + plain[1]) & 255) ^ k[n]
    d[0] = ((middle + d[1]) & 255) ^ k[0]
    got = crypter.chained(bytes(d), ["svchost.exe", word])
    assert got and got[0] == plain and word in got[1]
    assert crypter.chained(bytes(d), ["svchost.exe", "MSBuild.exe"]) is None


def test_formbook_is_recognised_by_its_shape() -> None:
    from docutracex.c2 import modern
    d = ms.formbook_shape_exe()
    got = modern.formbook(d)
    assert got and got["family"] == "Formbook / XLoader" and not got["c2"]
    assert modern.formbook(b"MZ" + d[2:3] + b"\0" + d[4:]) is None and modern.formbook(d[:0x300]) is None


def test_umbral_settings() -> None:
    from docutracex.c2 import stealers
    got = stealers.extract_all(ms.umbral_exe())
    assert [r["family"] for r in got] == ["Umbral Stealer"] and got[0]["fields"]["version"] == "v1.3"
    assert got[0]["c2"][0].startswith("https://discord.com/api/webhooks/000000000000000187/") and got[0]["fields"]["mutex"]


def _chain(plain: bytes, word: str) -> bytes:
    """The other way round of ``crypter.chained``."""
    n = len(plain) + 1
    k = [ord(word[i % len(word)]) for i in range(n + 1)]
    d = bytearray(n)
    d[-1] = 0x5A
    for i in range(n - 2, 0, -1):
        d[i] = ((plain[i] + d[i + 1]) & 255) ^ k[i]
    d[0] = ((((plain[0] + plain[1]) & 255) ^ k[n]) + d[1] & 255) ^ k[0]
    return bytes(d)


def test_a_gzip_that_opens_into_too_much_is_not_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    """In the three places that open one: both forms of the sealed resource, and the payload with each byte against the next."""
    dk = hashlib.pbkdf2_hmac("sha1", WORD.encode(), SALT, ROUNDS, 64)
    iv, second, word = bytes(range(50, 66)), hashlib.sha512(b"otra").digest(), "tLoteFactura"

    def packed(plain: bytes) -> list:
        z = gzip.compress(plain, mtime=0)
        z += b"\0" * max(0, 1100 - len(z))
        once = _box(dk, b"MV\x01\x01" + SALT + NONCE, _enc(dk[:32], modes.CTR(NONCE + bytes(8)), z))
        twice = b"MV\x02\x01" + _box(dk, SALT + iv, _enc(dk[:32], modes.CBC(iv), _pad(second + b"\x10"))) + _box(second, iv, _enc(second[:32], modes.CBC(iv), _pad(z)))
        return [crypter.unseal(once, [WORD], [ROUNDS]), crypter.unseal(twice, [WORD], [ROUNDS]), crypter.chained(_chain(z, word), [word])]

    limit = 200_000
    monkeypatch.setattr(crypter, "MAX_PLAIN", limit)
    assert [g and len(g[0]) for g in packed(bytes(limit))] == [limit] * 3
    assert packed(bytes(limit + 1)) == [None] * 3 and packed(bytes(50 * limit)) == [None] * 3


def test_a_cut_gzip_is_not_a_payload() -> None:
    assert crypter._gunzip(gzip.compress(INNER)[:-9]) is None and crypter._gunzip(b"\x1f\x8bnothing") is None
