"""Own MS-SHLLINK reader (docutracex/parsers/lnk_read.py) and its use in shortcut.py."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from docutracex.parsers import lnk_read as L
from docutracex.parsers import shortcut

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import zipcrypto

SAMPLES = ["shortcuts/sample_shortcut.pdf.lnk", "shortcuts/sample_fingerprints.lnk",
           "shortcuts/sample_lnk_hidden_args.pdf.lnk"]


def _sample(name: str) -> bytes:
    return zipcrypto.read(ROOT / "samples" / "samples.zip", name)


def _lnkparse3(blob: bytes) -> dict:
    LnkParse3 = pytest.importorskip("LnkParse3")
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return LnkParse3.lnk_file(io.BytesIO(blob)).get_json()


@pytest.mark.parametrize("name", SAMPLES)
def test_same_fields_as_lnkparse3(name: str) -> None:
    blob = _sample(name)
    own = L.parse(blob)
    assert not own["errors"]
    cmp = L.compare(own, _lnkparse3(blob))
    assert not cmp["only_lnkparse3"], cmp["only_lnkparse3"]
    assert cmp["both"]


def test_hidden_args_sample() -> None:
    d = L.parse(_sample("shortcuts/sample_lnk_hidden_args.pdf.lnk"))
    assert L.target(d) == "C:\\Windows\\System32\\cmd.exe"
    assert d["data"]["working_directory"].strip() == "C:\\Users\\Public"
    assert d["data"]["command_line_arguments"].lstrip().startswith('/c findstr /b "MZ"')
    assert "Windows reads 260" in d["anomalies"][0]
    assert d["appended"]["head"].startswith("4d5a") and d["appended"]["size"] > 64
    ex = d["extra"]
    assert ex["DISTRIBUTED_LINK_TRACKER_BLOCK"]["machine_identifier"] == "fact-pc12"
    assert ex["KNOWN_FOLDER_LOCATION_BLOCK"]["known_folder_id"] == "1AC14E77-02E7-4E5D-B744-2EB1AE5198B7"
    assert ex["METADATA_PROPERTIES_BLOCK"]["property_store"][0]["value"] == "Factura 2026-0187"
    assert d["link_info"]["location_info"]["volume_label"] == "FACTURAS"
    assert d["header"]["windowstyle"] == "SW_SHOWMINNOACTIVE"


def test_shortcut_tab_rules(tmp_path: Path) -> None:
    p = tmp_path / "f.pdf.lnk"
    p.write_bytes(_sample("shortcuts/sample_lnk_hidden_args.pdf.lnk"))
    item = shortcut.analyze_lnk(p, p.name)
    rules = {f["rule"] for f in item["findings"]}
    assert {"lnk_truncated_string", "lnk_padded_arguments", "lnk_appended_data", "lnk_lolbin_target",
            "lnk_hidden_window", "shortcut_double_extension"} <= rules
    assert item["reader"] == "DocuTraceX" and "rundll32" in item["command"]
    if "lnkparse3_compare" in item:
        assert not item["lnkparse3_compare"]["only_lnkparse3"]


def test_network_share_and_uri_items() -> None:
    import struct
    import uuid
    li = struct.pack("<7I", 0, 0x1C, 2, 0, 0, 0x1C, 0x1C + 20 + 19)
    cnr = struct.pack("<5I", 20 + 19, 3, 20, 20 + 16, 0x20000) + b"\\\\fs01\\facturas\x00Z:\x00"
    li += cnr[:20] + b"\\\\fs01\\facturas\x00" + b"Z:\x00" + b"2026\\fac.pdf\x00"
    li = struct.pack("<I", len(li)) + li[4:]
    hdr = struct.pack("<I16sIIQQQIiIH", 0x4C, uuid.UUID(L.CLSID).bytes_le, 2, 0, 0, 0, 0, 0, 0, 1, 0) + bytes(10)
    d = L.parse(hdr + li + bytes(4))
    assert d["link_info"]["location"] == "Network"
    assert L.target(d) == "\\\\fs01\\facturas\\2026\\fac.pdf"


def test_malformed_never_raise() -> None:
    blob = _sample("shortcuts/sample_lnk_hidden_args.pdf.lnk")
    for cut in range(0, len(blob), 37):
        d = L.parse(blob[:cut])
        assert isinstance(d["errors"], list)
    assert L.parse(b"not a shortcut")["errors"]
    bad = bytearray(blob)
    bad[0x4C:0x4E] = b"\xff\xff"                       # IDList size past the end
    assert L.parse(bytes(bad))["errors"]
