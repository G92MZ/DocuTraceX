"""Libraries that must stay at one version, whatever Dependabot proposes."""

from __future__ import annotations

from pathlib import Path


def test_signify_is_the_version_the_features_use() -> None:
    root = Path(__file__).resolve().parent.parent
    assert '"signify==0.7.1"' in (root / "pyproject.toml").read_text(encoding="utf-8")       # 0.8+: no iter_signed_datas
    assert "signed_pe.iter_signed_datas()" in (root / "docutracex/ml/ember_features.py").read_text(encoding="utf-8")
