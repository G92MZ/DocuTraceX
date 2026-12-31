"""The elements of a page, for the code that reads them.

A page often keeps the address or the file it hides out of its scripts: in the text of an element, in an attribute, in a template.
This is the tree a script asks with ``getElementById`` or ``querySelector``, and the pages a page carries inside (``srcdoc`` and
``data:`` addresses). Nothing is drawn and nothing runs."""

from __future__ import annotations

import base64
import binascii
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote_to_bytes

MAX_MARKUP = 16 * 1024 * 1024
MAX_NODES = 20_000
MAX_DEPTH = 300
MAX_TEXT = 12 * 1024 * 1024
MAX_INSIDE = 20
MAX_VISITS = 4_000_000            # elements looked at, by all the searches of a page
VOID = {"input", "br", "img", "meta", "link", "hr", "source", "area", "base", "col", "embed", "track", "wbr"}


class Node:
    __slots__ = ("tag", "attrs", "kids", "up")

    def __init__(self, tag: str, attrs: dict[str, str], up: "Node | None") -> None:
        self.tag, self.attrs, self.up = tag, attrs, up
        self.kids: list[Node | str] = []

    def text(self, limit: int = MAX_TEXT) -> str:
        out: list[str] = []
        left, todo = limit, list(reversed(self.kids))
        while todo and left > 0:
            k = todo.pop()
            if isinstance(k, str):
                out.append(k[:left])
                left -= len(k)
            else:
                todo.extend(reversed(k.kids))
        return "".join(out)

    def nodes(self) -> list["Node"]:
        return [k for k in self.kids if isinstance(k, Node)]


class _Reader(HTMLParser):
    CDATA_CONTENT_ELEMENTS = ("script", "style")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node("", {}, None)
        self.open = [self.root]
        self.all: list[Node] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if len(self.all) >= MAX_NODES:
            return
        n = Node(tag, {k: v or "" for k, v in attrs}, self.open[-1])
        self.open[-1].kids.append(n)
        self.all.append(n)
        if tag not in VOID and len(self.open) < MAX_DEPTH:
            self.open.append(n)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self.open) - 1, max(0, len(self.open) - 60), -1):
            if self.open[i].tag == tag:
                del self.open[i:]
                return

    def handle_data(self, data: str) -> None:
        self.open[-1].kids.append(data)

    def unknown_decl(self, data: str) -> None:                             # <![CDATA[ … ]]> of an SVG
        if data.startswith("CDATA["):
            self.open[-1].kids.append(data[6:])


_STEP = re.compile(r"(?: ?(>) ?| )?((?:[\w*-]+)?(?:#[\w-]+|\.[\w-]+|\[[^\]]{1,200}\]|:[\w-]+(?:\([^)]{0,80}\))?)*)")
_BIT = re.compile(r"^[\w*-]+|#[\w-]+|\.[\w-]+|\[[^\]]{1,200}\]|:[\w-]+(?:\([^)]{0,80}\))?")


def _fits(n: Node, step: str) -> bool:
    for bit in _BIT.findall(step):
        c = bit[0]
        if c == "#":
            ok = n.attrs.get("id") == bit[1:]
        elif c == ".":
            ok = bit[1:] in n.attrs.get("class", "").split()
        elif c == "[":
            m = re.fullmatch(r"\[\s*([\w:-]+)\s*(?:([~|^$*]?=)\s*[\"']?(.*?)[\"']?\s*)?\]", bit)
            v = n.attrs.get(m[1].lower()) if m else None
            if v is None or m is None:
                return False
            op, want = m[2], m[3] or ""
            ok = (not op or op == "=" and v == want or op == "^=" and v.startswith(want) or op == "$=" and v.endswith(want)
                  or op == "*=" and want in v or op == "~=" and want in v.split() or op == "|=" and v.split("-")[0] == want)
        elif c == ":":
            ok = True
        else:
            ok = bit == "*" or n.tag == bit.lower()
        if not ok:
            return False
    return True


class Page:
    def __init__(self, markup: str) -> None:
        r = _Reader()
        try:
            r.feed(markup[:MAX_MARKUP])
            r.close()
        except Exception:  # noqa: BLE001  (a broken page still gives what was read)
            pass
        self.nodes = r.all
        self.left = MAX_VISITS
        self.known: dict[tuple[str, int], list[Node]] = {}
        self.ids: dict[str, Node] = {}
        for n in r.all:
            if n.attrs.get("id"):
                self.ids.setdefault(n.attrs["id"], n)

    def select(self, selector: str, under: Node | None = None, limit: int = 2000) -> list[Node]:
        """The elements a CSS selector chooses, in the order of the page."""
        asked = (selector[:1000], id(under))
        if asked in self.known:
            return self.known[asked]
        ways: list[list[tuple[str, str]]] = []
        for one in selector[:1000].split(",")[:20]:
            steps: list[tuple[str, str]] = []
            at, one = 0, " ".join(one.split())
            while at < len(one):
                m = _STEP.match(one, at)
                if not m or not m[2]:
                    steps = []
                    break
                steps.append((m[1] or " ", m[2]))
                at = m.end()
            if steps:
                ways.append(steps[:12])
        out = []
        for n in self.nodes:
            if any(self._chosen(n, w) for w in ways) and (under is None or self._inside(n, under)):
                out.append(n)
            self.left -= 1
            if len(out) >= limit or self.left <= 0:
                break
        if len(self.known) < 5000:
            self.known[asked] = out
        return out

    def _inside(self, n: Node, under: Node) -> bool:
        up = n.up
        while up is not None and self.left > 0:
            self.left -= 1
            if up is under:
                return True
            up = up.up
        return False

    def _chosen(self, n: Node, steps: list[tuple[str, str]]) -> bool:
        if not _fits(n, steps[-1][1]):
            return False
        at: Node | None = n
        for i in range(len(steps) - 1, 0, -1):
            near = steps[i][0] == ">"
            at = at.up if at else None
            while at is not None and at.tag and not _fits(at, steps[i - 1][1]):
                self.left -= 1
                if near:
                    return False
                at = at.up
            if at is None or not at.tag or self.left <= 0:
                return False
        return True


_DATA = re.compile(r"\s*data:([^,]{0,200}),(.*)", re.I | re.S)
_ACTIVE = re.compile(r"<script\b|<form\b|<foreignObject\b|javascript:|\bon(?:load|error|click|begin)\s*=|http-equiv\s*=\s*[\"']?refresh|<iframe\b", re.I)
_PASSIVE = re.compile(r"(?i)image/(?!svg)|font/|audio/|video/|text/(?:css|plain|javascript)|application/(?:x-)?(?:font|vnd\.ms-fontobject|json|javascript)")


def data_address(url: str) -> tuple[str, bytes] | None:
    """(type, content) of a ``data:`` address."""
    m = _DATA.match(url)
    if not m:
        return None
    mime = m[1].split(";")[0].strip().lower()
    raw = unquote_to_bytes(m[2])
    if ";base64" in m[1].lower():
        try:
            raw = base64.b64decode(re.sub(rb"[^A-Za-z0-9+/_=-]", b"", raw).replace(b"-", b"+").replace(b"_", b"/").rstrip(b"=") + b"==")
        except (binascii.Error, ValueError):
            return None
    return (mime or "text/plain", raw) if raw else None


def page_ext(mime: str, text: str) -> str:
    """``.svg`` or ``.html`` when the content is a page that does something, or an empty text."""
    if not _ACTIVE.search(text):
        return ""
    return ".svg" if "svg" in mime or text.lstrip()[:4].lower() == "<svg" else ".html"


def inside(page: Page) -> list[dict[str, Any]]:
    """The pages and files a page carries in its attributes, as ``decoded_stages``."""
    out: list[dict[str, Any]] = []
    seen: set[bytes] = set()

    def add(raw: bytes, mime: str, recipe: list[str], sink: str) -> None:
        if raw in seen or len(out) >= MAX_INSIDE:
            return
        seen.add(raw)
        text = raw.decode("utf-8", "replace") if b"<" in raw[:1 << 20] else ""
        ext = page_ext(mime, text) if text else ""
        if ext:
            out.append({"recipe": recipe, "text": text, "sink": sink, "resolved": True, "ext": ext})
        elif not mime.startswith(("text/", "image/")) and len(raw) >= 64:
            out.append({"recipe": recipe, "data_b64": base64.b64encode(raw).decode(), "sink": sink, "resolved": True})

    for n in page.nodes:
        if n.tag == "script":
            continue
        if n.tag == "iframe" and _ACTIVE.search(n.attrs.get("srcdoc", "")):
            add(n.attrs["srcdoc"].encode("utf-8", "replace"), "text/html", ["the srcdoc of an iframe"], "<iframe srcdoc>")
        for k in ("src", "href", "xlink:href", "data", "action", "content"):
            v = n.attrs.get(k, "")
            if k == "content":
                m = re.match(r"\s{0,20}\d{0,9}\s{0,20};?\s{0,20}url\s{0,9}=\s{0,9}[\"']?(data:.*)", v, re.I | re.S)
                v = m[1] if m else ""
            if v[:200].lstrip()[:5].lower() != "data:" or _PASSIVE.match(v.lstrip()[5:]):
                continue
            got = data_address(v)
            if got:
                add(got[1], got[0], ["data: address", *(["Base64"] if ";base64" in v[:200].lower() else [])], f"<{n.tag} {k}>")
    return out

