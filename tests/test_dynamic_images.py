"""Crear imagen: export a hardened distro to a hashed tar + manifest, with wsl.exe simulated."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_hardening import HARDENED, OPEN, _run

from docutracex import appsettings
from docutracex.dynamic import images


@pytest.fixture(autouse=True)
def _dirs(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    images.JOB.clear()
    monkeypatch.setattr(images, "PAUSE", 0)
    images.set_images_dir(str(tmp_path / "images"))
    return tmp_path


def _export(code=0, body=b"tar of dtx-sandbox"):
    calls = []

    def long_run(args):
        calls.append(args)
        if code == 0:
            Path(args[3]).write_bytes(body)
        return code, b"" if code == 0 else "Error: disk full".encode("utf-16-le")
    return long_run, calls


def test_creates_hashed_image_and_manifest(tmp_path) -> None:
    run, calls = _run(HARDENED)
    long_run, ecalls = _export()
    r = images.create("dtx-sandbox", run, "wsl.exe", long_run, wait=True)
    assert r["started"] and images.JOB["state"] == "done", images.JOB
    assert ["wsl.exe", "--terminate", "dtx-sandbox"] in calls
    assert ecalls[0][:3] == ["wsl.exe", "--export", "dtx-sandbox"] and ecalls[0][3].endswith(".partial.vhdx")
    assert ecalls[0][4:] == ["--vhd"]
    (img,) = images.status()["images"]
    assert img["format"] == "vhdx" and img["file"].endswith(".vhdx")
    assert images.verify(img) == (True, "unchanged since its last full check")      # hashed at creation
    assert img["sha256"] == hashlib.sha256(b"tar of dtx-sandbox").hexdigest() and img["present"]
    assert img["tools"] == {"speakeasy": "2.1.0", "Qiling": "1.4.6"} and Path(img["path"]).parent == tmp_path / "images"
    assert not list((tmp_path / "images").glob("*.partial"))
    assert json.loads(Path(img["path"]).with_suffix(".json").read_text())["file"] == img["file"]


def test_refuses_a_distro_that_fails_the_checks() -> None:
    long_run, ecalls = _export()
    r = images.create("dtx-sandbox", _run(OPEN)[0], "wsl.exe", long_run, wait=True)
    assert not r["started"] and "No network" in r["error"] and not ecalls


def test_failed_export_leaves_nothing(tmp_path) -> None:
    images.create("dtx-sandbox", _run(HARDENED)[0], "wsl.exe", _export(code=1)[0], wait=True)
    assert images.JOB["state"] == "failed" and "disk full" in images.JOB["error"]
    assert not list((tmp_path / "images").iterdir())


def test_images_dir_must_be_absolute() -> None:
    with pytest.raises(ValueError):
        images.set_images_dir("relative/dir")
    assert appsettings.load()["dynamic"]["images_dir"]


def test_vhd_export_retries_while_the_disk_is_busy(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(images, "PAUSE", 0)
    run, calls = _run(HARDENED)
    tries = []

    def long_run(args):
        tries.append(args)
        if len(tries) < 3:
            return 1, "Wsl/Service/ERROR_SHARING_VIOLATION".encode("utf-16-le")
        Path(args[3]).write_bytes(b"vhdx of dtx-sandbox")
        return 0, b""
    images.create("dtx-sandbox", run, "wsl.exe", long_run, wait=True)
    (img,) = images.status()["images"]
    assert images.JOB["state"] == "done" and img["format"] == "vhdx" and len(tries) == 3
    assert sum(1 for c in calls if c[1:] == ["--terminate", "dtx-sandbox"]) >= 3


def test_falls_back_to_tar_without_vhd_support(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(images, "PAUSE", 0)
    calls = []

    def long_run(args):
        calls.append(args)
        if "--vhd" in args or "vhd" in args:
            return 1, "Invalid command line option: --vhd".encode("utf-16-le")
        Path(args[3]).write_bytes(b"tar of dtx-sandbox")
        return 0, b""
    images.create("dtx-sandbox", _run(HARDENED)[0], "wsl.exe", long_run, wait=True)
    (img,) = images.status()["images"]
    assert images.JOB["state"] == "done" and img["format"] == "tar" and img["file"].endswith(".tar")
    exports = [c for c in calls if "--export" in c]
    assert len(exports) == 6 and exports[3][4:] == ["--format", "vhd"] and not list((tmp_path / "images").glob("*partial*"))
    assert "Invalid command line option" in img["vhd_error"]
