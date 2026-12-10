"""AsyncRAT / DcRAT in depth: settings named by their field, the pinned certificate,
the Pastebin dead drop, options and persistence in plain words, builder defaults,
and indicators when nothing decrypts."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import make_samples as ms  # noqa: E402

from docutracex.c2 import correlate, dotnet_rats  # noqa: E402


def test_settings_named_by_field() -> None:
    names, cls = dotnet_rats.settings_fields(ms.asyncrat_exe())
    assert cls == "Client.Settings"
    assert {"Hosts", "Ports", "MTX", "Pastebin", "Certificate", "Anti", "BDOS", "Delay"} <= {f for fs in names.values() for f in fs}


def test_asyncrat_card() -> None:
    r = dotnet_rats.extract(ms.asyncrat_exe())
    s = r["summary"]
    assert r["family"] == "AsyncRAT" and r["c2"] == ["cdn-update.example.net", "203.0.113.47"]
    assert s["C2"][0] == "cdn-update.example.net:6606" and len(s["C2"]) == 6        # the delay (3) is not a port
    assert s["Install path"] == "%AppData%\\WinUpdate.exe"
    assert any("WinUpdate" in p for p in s["Persistence"])
    assert s["Certificate CN"] == "AsyncRAT Server" and len(s["Certificate SHA-1"]) == 40
    assert any("builder default mutex" in d for d in s["Builder defaults"])
    assert "named from Client.Settings" in r["method"] and r["fields"]["MTX"] == "AsyncMutex_6SI8OkPnk"
    assert "Certificate" not in r["fields"]                                           # the blob stays out of the card
    assert correlate.fingerprints({"summary": s})["pubkey"] == s["Certificate SHA-1"]


def test_pastebin_dead_drop_and_options() -> None:
    r = dotnet_rats.extract(ms.asyncrat_pastebin_exe())
    s = r["summary"]
    assert s["Dead drop (Pastebin)"] == "https://paste.invoice-support.example/raw/Fct0187"
    assert r["c2"] == ["paste.invoice-support.example"] and "C2" not in s
    assert any(o.startswith("anti-analysis") for o in s["Options"]) and any(o.startswith("BDOS") for o in s["Options"])
    assert s["Install"].startswith("no")


def test_traces_when_nothing_decrypts() -> None:
    r = dotnet_rats.extract(ms.asyncrat_traces_exe())
    assert r["kind"] == "indicators" and r["c2"] == [] and len(r["indicators"]) >= 3
    assert dotnet_rats.traces(b"MZ BSJB just a Pastebin word") is None


def test_ratking_undecrypted_is_nothing() -> None:
    from docutracex.c2 import ratking
    v = ratking.view({"status": "found", "lib": "4.2.4", "report": {"key": "None", "config": {"Hosts": ["Zm9v=="]}}})
    assert v["status"] == "nothing" and "could not decrypt" in v["note"]


def test_family_cards_and_markdown(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    import io
    import os

    from docutracex import analyze, cases, mdreport
    from docutracex.c2 import families
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    assert {"cobalt", "asyncrat", "rmm"} <= {f["id"] for f in families.FAMILIES}
    assert families.for_family("RMM: AnyDesk")["id"] == "rmm" and families.for_family("Unknown") is None
    monkeypatch.setitem(os.environ, "DOCUTRACEX_AUTO_MODULES", "c2")
    m = cases.create_case(io.BytesIO(ms.asyncrat_exe()), "factura.exe", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m["analysis_id"])
    md = {s["id"]: s["markdown"] for s in mdreport.build(m["analysis_id"])}
    assert "### About AsyncRAT / DcRAT" in md["c2"] and "Certificate SHA-1" in md["c2"]
    assert "### About Cobalt Strike" not in md["c2"]                       # only the families present
    assert md["yara"].startswith("# YARA") and md["rmm"].startswith("# RMM / remote-access tools")
    m2 = cases.create_case(io.BytesIO(ms.rmm_screenconnect_msi()), "VisorFacturas.msi", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m2["analysis_id"])
    rmm_md = {s["id"]: s["markdown"] for s in mdreport.build(m2["analysis_id"])}["rmm"]
    assert "### About RMM / remote-access tools" in rmm_md and ms.RMM_RELAY in rmm_md


def test_quasar_named_layout() -> None:
    r = dotnet_rats.extract(ms.quasar_exe())
    s = r["summary"]
    assert r["family"] == "QuasarRAT" and r["c2"] == ["cdn-update.example.net", "203.0.113.47"]   # no port in the host
    assert s["C2"] == ["cdn-update.example.net:4782", "203.0.113.47:4782"]
    assert s["Install path"] == "%AppData%\\SubDir\\Client.exe (hidden file)"
    assert s["Mutex"] == "QSR_MUTEX_k3Hd9xA1Lm" and s["Group"] == "Office04"
    assert any("Run\\Quasar Client Startup" in x for x in s["Persistence"])
    assert any(o.startswith("keylogger on") for o in s["Options"])
    assert s["Certificate CN"] == "Quasar Server CA" and len(s["Builder defaults"]) == 5
    assert "named from Quasar.Client.Config.Settings" in r["method"]


def test_renamed_fields_fall_back_to_the_values(monkeypatch) -> None:  # noqa: ANN001
    """An obfuscator renamed the settings fields: the names say nothing, the values still give the C2."""
    real = dotnet_rats.settings_fields

    def renamed(data: bytes):  # noqa: ANN202
        names, cls = real(data)
        return {lit: [f"\u0002{i}" for i, _ in enumerate(fs)] for lit, fs in names.items()}, "\u0003.\u0004"
    monkeypatch.setattr(dotnet_rats, "settings_fields", renamed)
    r = dotnet_rats.extract(ms.asyncrat_exe())
    assert r["kind"] == "RAT" and "203.0.113.47" in r["c2"] and "fields are renamed" in r["method"]
    assert r["summary"]["Mutex"] == "AsyncMutex_6SI8OkPnk"


def test_quasar_constants_read_like_the_strings() -> None:
    """The real 1.4 builder stores the reconnect delay, the flags and the install folder as constants
    (ldc.i4 → stsfld), not encrypted strings: they are read from the .cctor with their field types and
    still give the install path, persistence and options — what rat-king-parser listed and the own
    decoder left out."""
    r = dotnet_rats.extract(ms.quasar_exe())
    consts = dotnet_rats.settings_constants(ms.quasar_exe(), "Quasar.Client.Config.Settings")
    assert ("RECONNECTDELAY", "int", "3000") in consts and ("DIRECTORY", "special folder", "ApplicationData") in consts
    assert ("INSTALL", "bool", "True") in consts and ("UNATTENDEDMODE", "bool", "False") in consts
    s = r["summary"]
    assert s["Install path"].startswith("%AppData%\\SubDir\\Client.exe") and "reconnects every 3 s" in s["Options"]
    assert r["fields"]["RECONNECTDELAY"] == "3000"


def test_ratking_hosts_from_renamed_settings() -> None:
    """rat-king-parser names renamed settings obfuscated_key_N (no "Hosts"): the hosts come from the
    values that look like host:port lists, so the comparison with the own decoder is not "differ"."""
    from docutracex.c2 import ratking
    v = ratking.view({"status": "found", "lib": "4.2.4", "report": {
        "yara_possible_family": "No match", "key": "k",
        "config": {"obfuscated_key_1": "1.4.1", "obfuscated_key_2": "cdn-update.example.net:4782;203.0.113.47:4782;",
                   "obfuscated_key_3": "3000", "obfuscated_key_10": "https://cdn-update.example.net"}}})
    assert v["status"] == "found" and v["hosts"] == ["cdn-update.example.net:4782", "203.0.113.47:4782"]


def test_venomrat_salt_read_from_the_il() -> None:
    """A fork with its own PBKDF2 salt (``Salt = Encoding.UTF8.GetBytes("…")``) and underscored
    settings names (``H_osts``, ``M_TX``) decrypts and names its settings."""
    data = ms.venomrat_exe()
    assert dotnet_rats.salt_literals(data) == [b"VenomRATBy0187Fct"]
    r = dotnet_rats.extract(data)
    assert r["family"] == "VenomRAT" and "salt 'VenomRATBy0187Fct' from the IL" in r["method"]
    assert r["summary"]["C2"] == ["cdn-update.example.net:4449", "203.0.113.47:4449"]
    assert r["summary"]["Mutex"] == "Fct0187VenomMtx"
    assert dotnet_rats.salt_literals(ms.asyncrat_exe()) == []


def test_ratking_compared_with_the_family_decoder(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    """When rat-king-parser reads an XWorm, it is compared with the own XWorm decoder (not reported
    as found by rat-king-parser only)."""
    from docutracex import c2
    from docutracex.c2 import ratking, registry
    p = tmp_path / "xw.exe"
    p.write_bytes(ms.xworm_exe())
    own = c2.scan_object(p, p.read_bytes())
    hosts = own[0]["c2"]
    monkeypatch.setattr(registry, "_available", lambda *a: True)
    monkeypatch.setattr(ratking, "extract", lambda path: {"tool": "rat-king-parser", "status": "found",
                                                          "method": "rat-king-parser (stub)", "family": "xworm",
                                                          "summary": {}, "fields": {}, "hosts": hosts})
    r = c2.scan_object(p, p.read_bytes())
    x = next(c for c in r if c.get("tools"))
    assert x["family"] == "XWorm" and x["agreement"] == "agree"
    assert x["tools"]["own"]["status"] == "found"


def test_cobalt_tlv_cut_short_is_not_a_crash() -> None:
    """A blob that looks like a beacon config header but whose int field is cut short (seen on a
    large .NET loader) ends the TLV walk instead of raising struct.error."""
    import struct

    from docutracex.c2 import cobalt
    buf = struct.pack(">HHHH", 1, 1, 2, 0) + struct.pack(">HHH", 2, 2, 2) + b"\x11\x22"
    assert list(cobalt._decode_tlv(buf)) == [cobalt.NAMES.get(1, "0x0001")]


def test_cobalt_stager_with_its_own_api_hashing_in_a_pe(tmp_path: Path) -> None:
    """A stager kept as is in a loader's .text, without the ROR13 block_api up front, is read."""
    from docutracex.c2 import cobalt
    data = ms.cs_stager_custom_hash_exe()
    p = tmp_path / "s.exe"
    p.write_bytes(data)
    r = cobalt.extract(p, data)
    assert r["kind"] == "stager" and r["c2"] == ["203.0.113.47"]
    assert r["summary"]["GET URI"] == ["/FcaS"] and r["summary"]["Architecture"] == "x64"
    assert "not ROR13" in str(r["fields"]["api hashing"])
