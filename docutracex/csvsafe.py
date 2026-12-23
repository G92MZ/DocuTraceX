"""CSV cells a spreadsheet will not run.

Excel and LibreOffice read a cell that starts with ``=``, ``+``, ``-``, ``@``, a tab or a line
break as a formula. Much of what the app exports comes from the sample or from whoever tried to
sign in, so such a text gets a leading apostrophe (shown as text, the usual convention). Numbers
stay as they are.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

_NUMBER = re.compile(r"[-+]?\d+(?:[.,]\d+)*(?:[eE][-+]?\d+)?%?$")


def cell(v: Any) -> Any:
    if not isinstance(v, str) or not v:
        return v
    if (v[0] in "=+-@\t\r\n" or v.lstrip()[:1] in ("=", "+", "-", "@")) and not _NUMBER.match(v):
        return "'" + v
    return v


def fields(d: dict[str, Any]) -> dict[str, Any]:
    return {k: cell(v) for k, v in d.items()}


def row(values: Iterable[Any]) -> list[Any]:
    return [cell(v) for v in values]
