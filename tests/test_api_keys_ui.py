"""Settings → API keys: every key in one group, and the page's script finds its controls."""

from __future__ import annotations

import re
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "docutracex" / "web"


def test_keys_are_together() -> None:
    html = (WEB / "templates" / "index.html").read_text(encoding="utf-8")
    js = (WEB / "static" / "app.js").read_text(encoding="utf-8")
    group = html[html.index('id="set-keys"'):]
    group = group[:group.index("</section>")]
    for key, save in (("abusech-key", "abusech-save"), ("vt-key", "vt-key-save"), ("abuseipdb-key", "abuseipdb-key-save")):
        assert re.search(rf'<input id="{key}" type="password"', group)
        for i in (key, save, f"{key}-state", f"{key}-msg", f"{key}-remove"):
            assert group.count(f'id="{i}"') == 1 == html.count(f'id="{i}"')
        assert f'"{key}": {{' in js
    for jump in set(re.findall(r'data-settings-jump="(set-[\w-]+)"', html + js)):
        assert f'id="{jump}"' in html, jump
