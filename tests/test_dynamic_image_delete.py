"""Deleting an image from the Dynamic tab: its files go, a run in progress keeps it."""

from __future__ import annotations

import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from docutracex.app import create_app
from docutracex.dynamic import images


def _image(d, name: str, data: bytes) -> dict:
    f = d / f"{name}.vhdx"
    f.write_bytes(data)
    info = {"distro": "dtx-sandbox", "file": f.name, "path": str(f), "sha256": hashlib.sha256(data).hexdigest(),
            "created": f"2026-12-02T00:00:0{len(name) % 10}Z"}
    f.with_suffix(".json").write_text(json.dumps(info))
    images.remember_verified(f, info["sha256"])
    return info


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    images.set_images_dir(str(tmp_path / "images"))
    (tmp_path / "images").mkdir(exist_ok=True)
    return TestClient(create_app())


def test_delete_removes_the_image_and_its_files(client, tmp_path) -> None:
    d = tmp_path / "images"
    a, b = _image(d, "dtx-sandbox-1", b"one"), _image(d, "dtx-sandbox-22", b"two")
    r = client.delete(f"/api/dynamic/images/{a['sha256']}")
    assert r.status_code == 200 and r.json()["deleted"] == "dtx-sandbox-1.vhdx"
    assert sorted(p.name for p in d.iterdir()) == ["dtx-sandbox-22.json", "dtx-sandbox-22.vhdx", "dtx-sandbox-22.vhdx.verified.json"]
    assert [i["sha256"] for i in client.get("/api/dynamic/images").json()["images"]] == [b["sha256"]]
    assert client.delete(f"/api/dynamic/images/{a['sha256']}").status_code == 404


def test_an_image_in_use_is_kept(client, tmp_path) -> None:
    a = _image(tmp_path / "images", "dtx-sandbox-1", b"one")
    with images.in_use(a["path"]):
        r = client.delete(f"/api/dynamic/images/{a['sha256']}")
        assert r.status_code == 409 and "using this image" in r.json()["detail"]
    assert client.delete(f"/api/dynamic/images/{a['sha256']}").status_code == 200
    assert not images._USED
