"""The verdicts of the invented emails of mail_battery.py: none may get worse."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mail_battery as mb  # noqa: E402

from docutracex import mailengine  # noqa: E402


@pytest.fixture(scope="module")
def got(tmp_path_factory: pytest.TempPathFactory) -> dict:
    from docutracex import appsettings
    from docutracex.config import settings
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(settings, "tools_dir", tmp_path_factory.mktemp("tools"))       # without the downloaded lists
        mp.setattr(appsettings, "email_settings", lambda: {"own_domains": [], "brands": []})
        mailengine._load_rules.cache_clear()
        return mb.verdicts()


EXPECTED = json.loads(Path(mb.EXPECTED).read_text(encoding="utf-8"))


def test_every_message_has_its_expected_verdict() -> None:
    assert {g: set(c) for g, c in EXPECTED.items()} == {"deceptive": set(mb.DECEPTIVE), "ordinary": set(mb.ORDINARY)}


@pytest.mark.parametrize("group", ["deceptive", "ordinary"])
def test_no_verdict_gets_worse(got: dict, group: str) -> None:
    worse = []
    for name, was in EXPECTED[group].items():
        now, a, b = got[group][name], mb.LEVELS.index(got[group][name]["verdict"]), mb.LEVELS.index(was)
        if (a < b) if group == "deceptive" else (a > b):
            worse.append(f"{name}: {was} -> {now['verdict']} ({now['score']}: {', '.join(now['raised'])})")
    assert not worse, "\n".join(worse) + "\nIf it is right: python tests/mail_battery.py --update"
