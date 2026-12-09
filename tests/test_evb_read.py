"""Own Enigma Virtual Box reader (parsers/evb_read.py), evbunpack's replacement."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from docutracex.parsers import evb_read as evb
from docutracex.parsers import unpack

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "windows-pe" / "sample_evb_packed.exe"


@pytest.mark.parametrize("n", [1, 2, 3, 17, 300, 5000, 70000])
def test_aplib_round_trip(n: int) -> None:
    rnd = random.Random(n)
    data = bytes(rnd.choice(b"ab Factura 2026-0187\r\n\x00") for _ in range(n))
    assert evb.aplib_depack(evb.aplib_pack(data)) == data


def test_aplib_hand_made_stream() -> None:
    # 'a' literal, 0 'b' literal, 110 short match offset 2 length 3 ("aba"), 111 + 0001 the byte
    # 1 back ("a"), 110 + offset 0 = end. The second tag byte is fetched when the first runs out.
    bits = "0" + "110" + "1110001" + "110"
    tags = int(bits.ljust(16, "0"), 2).to_bytes(2, "big")
    stream = b"a" + tags[:1] + b"b" + bytes([(2 << 1) | 1]) + tags[1:] + b"\x00"
    assert evb.aplib_depack(stream) == b"ababaa"
    with pytest.raises(evb.APLibError):
        evb.aplib_depack(b"a\x40\x05")                 # match before the start


def test_reads_the_sample() -> None:
    res = evb.parse(SAMPLE.read_bytes())
    assert not res["errors"] and res["folders"] == ["", "plugins"]
    files = {f["path"]: f for f in res["files"]}
    assert set(files) == {"factura_2026-0187.dll", "plugins/visor.ini", "plugins/leeme.txt"}
    assert files["factura_2026-0187.dll"]["compressed"] and files["factura_2026-0187.dll"]["data"][:2] == b"MZ"
    assert b"gate=https://cdn-update.example.net/gate.php" in files["plugins/visor.ini"]["data"]
    assert not files["plugins/leeme.txt"]["compressed"]


def test_damaged_packages_never_raise(tmp_path: Path) -> None:
    blob = SAMPLE.read_bytes()
    at = blob.find(evb.MAGIC)
    rnd = random.Random(187)
    for _ in range(200):
        b = bytearray(blob)
        for _k in range(rnd.randint(1, 8)):
            b[rnd.randrange(at, len(b))] = rnd.randrange(256)
        res = evb.parse(bytes(b))
        assert isinstance(res["files"], list)
    assert evb.parse(b"MZ no package")["errors"]
    # names cannot leave the output folder
    pkg = evb.build({"..\\..\\evil.txt": b"x", "ok/a.txt": b"y"})
    got = evb.extract(pkg, tmp_path / "out")
    assert "ok/a.txt" in got["written"] and all(".." not in Path(w).parts for w in got["written"])
    assert not (tmp_path / "evil.txt").exists()


def test_unpacker_uses_the_own_reader_and_compares(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(unpack, "_has_module", lambda _m: False)
    res = unpack._unpack_evb(SAMPLE, tmp_path / "evb")
    assert res["status"] == "ok" and res["tool"] == "DocuTraceX EVB reader"
    assert (tmp_path / "evb" / "plugins" / "visor.ini").is_file() and "compare" not in res

    def fake_tool(cmd, _timeout):
        out = Path(cmd[-1])
        (out / "plugins").mkdir(parents=True)
        (out / "plugins" / "visor.ini").write_bytes(evb.parse(SAMPLE.read_bytes())["files"][1]["data"])
        (out / "sample_evb_packed.exe").write_bytes(b"MZ restored")
        return {"duration_s": 0.1}
    monkeypatch.setattr(unpack, "_has_module", lambda _m: True)
    monkeypatch.setattr(unpack, "_run", fake_tool)
    res = unpack._unpack_evb(SAMPLE, tmp_path / "evb2")
    c = res["compare"]
    assert any(x.startswith("plugins/visor.ini ") for x in c["both"])
    assert [x.split()[0] for x in c["only_evbunpack"]] == ["sample_evb_packed.exe"]
    assert (tmp_path / "evb2" / "sample_evb_packed.exe").is_file()     # what only evbunpack gives is kept
    assert "evbunpack added sample_evb_packed.exe" in res["detail"]
