"""Trace-only C2 families need a trace of the family itself: generic strings alone are not a family."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import zipcrypto  # noqa: E402

from docutracex import c2  # noqa: E402
from docutracex.c2 import cobalt, dotnet_rats, familyspec, modern, stealers  # noqa: E402

ZIP = ROOT / "samples" / "samples.zip"


def test_generic_strings_sample_has_no_c2_family(tmp_path: Path) -> None:
    data = zipcrypto.read(ZIP, "windows-pe/sample_c2_generic_strings.dll")
    p = tmp_path / "helper.dll"
    p.write_bytes(data)
    assert not c2.scan_object(p, data)                       # was Cobalt Strike + Warzone indicators


def test_cobalt_weak_traces_need_a_specific_one() -> None:
    generic = b"MZ" + b"%02d/%02d/%02d %02d:%02d:%02d\x00ReflectiveLoader\x00status_%x\x00"
    assert cobalt.indicators(generic) == []
    assert cobalt.indicators(generic + b"$var_code\x00")      # a template variable of its own
    assert cobalt.indicators(b"MZ msagent_%x")                # a strong trace alone


def test_brute_ratel_badger_alone_is_not_brc4() -> None:
    blob = b"\x00QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIz\x00"      # base64 that decrypts to nothing
    go_badger = b"MZ" + blob + b"\x00badger_\x00" + "badger".encode("utf-16-le")
    assert modern.brute_ratel(go_badger + b"\x00" * 64) is None
    assert modern.brute_ratel(go_badger + b"\x00BRc4\x00")["kind"] == "indicators"


def test_spec_traces_need_a_strong_one() -> None:
    firefox = b"nss3.dll mozglue.dll softokn3.dll freebl3.dll sqlite3.dll \\Local State"
    assert familyspec.traces(stealers.RACCOON, firefox) is None
    assert familyspec.traces(stealers.RACCOON, firefox + b" machineId=")["family"] == "Raccoon Stealer v2"
    mail = b"DESCryptoServiceProvider MD5CryptoServiceProvider SmtpClient encryptedPassword Login Data"
    assert familyspec.traces(stealers.SNAKE, mail) is None
    wcf = b"ScanResult StringDecrypt net.tcp:// Login Data wallet"
    assert familyspec.traces(stealers.REDLINE, wcf) is None
    setup = b"InstallFolder Pastebin MessagePackLib"
    assert dotnet_rats.traces(setup) is None
    assert dotnet_rats.traces(setup + b" Anti_Analysis")["family"] == "AsyncRAT"
