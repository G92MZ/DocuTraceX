"""Which literals a regular expression cannot match without.

A catalogue of hundreds of patterns is slow because each one walks the whole script. Nearly all of them need some word to be there
(``vssadmin``, ``lsass``…): it is taken out of the pattern itself, looked for with ``str.find``, and the pattern only sees the
lines that have it. The result is the same; a pattern without such a word is simply not filtered."""

from __future__ import annotations

try:
    from re import _constants as _c
    from re import _parser as _p
except ImportError:                                    # Python 3.10
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p  # type: ignore[no-redef]

MIN = 3
MAX_WORDS = 120


def _best(options: list[frozenset[str]]) -> frozenset[str] | None:
    """The most telling set: the one whose shortest word is the longest."""
    return max(options, key=lambda s: (min(min(map(len, s)), 6), -len(s)), default=None)


def _need(seq) -> frozenset[str] | None:  # noqa: ANN001
    """Words such that whatever matches ``seq`` has at least one of them, or None."""
    options: list[frozenset[str]] = []
    run = ""

    def close() -> None:
        nonlocal run
        if len(run) >= MIN:
            options.append(frozenset((run.lower(),)))
        run = ""
    for op, arg in seq:
        if op is _c.LITERAL and arg < 128:
            run += chr(arg)
            continue
        if op is _c.MAX_REPEAT and arg[0] >= 1 and len(arg[2]) == 1 and arg[2][0][0] is _c.LITERAL and arg[2][0][1] < 128:
            run += chr(arg[2][0][1])                   # one or more of a letter: it is there once, and the word ends
            close()
            continue
        if op is _c.AT or op is _c.ASSERT_NOT:
            continue                                   # takes no text: the word goes on
        close()
        got = None
        if op is _c.SUBPATTERN:
            got = _need(arg[3])
        elif op is _c.BRANCH:
            parts = [_need(b) for b in arg[1]]
            if all(parts):
                got = frozenset().union(*parts)
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT) and arg[0] >= 1:
            got = _need(arg[2])
        if got and len(got) <= MAX_WORDS:
            options.append(got)
    close()
    return _best(options)


def words(pattern: str) -> tuple[str, ...] | None:
    """The words of a pattern (lower case), one of which any match has; None when it cannot be told."""
    try:
        got = _need(_p.parse(pattern))
    except Exception:  # noqa: BLE001  (an unknown construct: the pattern goes unfiltered)
        return None
    if not got:
        return None
    # a word that has another one inside is already found by it
    return tuple(sorted(w for w in got if not any(o != w and o in w for o in got)))


_ASCII = {c: c + 32 for c in range(65, 91)}


def lower(text: str) -> str:
    """Lower case without changing the length (some letters grow when they change)."""
    low = text.lower()
    return low if len(low) == len(text) else text.translate(_ASCII)
