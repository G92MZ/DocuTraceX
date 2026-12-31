"""What a picture, a sound or a video carries besides what is seen: after its end, in its texts and blocks, between two marks, in one
channel of its pixels, or as a script; and the SVG and HTML pages that keep what they hide in their own elements."""

from __future__ import annotations

import base64
import io
import json
import struct
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from test_js_techniques import _analyze, _ms, _tree
from test_js_techniques import client  # noqa: F401  (the fixture)

import binkit as bk

from docutracex import media, stego
from docutracex.parsers import mail_rules
from docutracex.resolve import js_eval, page_tree

PE = bk.pe(bits=32, gui=False)
B64 = base64.b64encode(PE)
URL = "https://facturas-portal.example.net/voz?id=2026-0205"


def _nodes(res: Path) -> list[dict]:
    out, todo = [], list(_tree(res))
    while todo:
        n = todo.pop(0)
        out.append(n)
        todo += n.get("children") or []
    return out


def _wav(data: bytes) -> bytes:
    return (b"RIFF" + struct.pack("<I", 36 + len(data)) + b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 16000, 2, 16)
            + b"data" + struct.pack("<I", len(data)) + data)


@pytest.mark.parametrize("name, how", [
    ("photo_marks_jpg", "written backwards"), ("photo_channel_png", "blue channel"), ("meeting_mp4", "in the middle of the file"),
    ("photo_note_png", "(zTXt)")])
def test_the_samples_give_what_they_carry(name: str, how: str) -> None:
    got = stego.extract(getattr(_ms(), name)())
    assert got
    where = got[0]
    assert how in where or name == "meeting_mp4" and "the box mdat" in where
    assert got[2] == {"photo_marks_jpg": "exe", "photo_channel_png": "exe", "meeting_mp4": "hta", "photo_note_png": "ps1"}[name]


def test_text_between_marks_plain_hexadecimal_and_far_from_the_end() -> None:
    photo = _ms()._photo("PNG")
    noise = bytes(i * i * 31 >> 3 & 0xFF for i in range(9000))
    for tail in (b"<<S>>" + B64 + b"<<E>>", b"IN-" + B64.replace(b"A", b"#") + b"-in1", b"##" + PE.hex().encode(), noise + b"Start-" + B64 + b"-End"):
        got = stego.extract(photo + tail)
        assert got and got[1][:2] == b"MZ" and got[2] == "exe", tail[:20]


def test_sounds_videos_and_icons() -> None:
    ms = _ms()
    assert stego.extract(_wav(bytes(4000)) + PE)[2] == "exe"            # type: ignore[index]
    bits = [b >> (7 - i) & 1 for b in PE for i in range(8)]
    low = b"".join(struct.pack("<H", (i * 37 & 0xFFFE) | b) for i, b in enumerate(bits))
    assert "lowest bit of the samples" in stego.extract(_wav(low))[0]   # type: ignore[index]
    assert "the box free" in stego.extract(ms.meeting_mp4("box"))[0]    # type: ignore[index]
    assert stego.extract(ms.meeting_mp4("box")[:-len(PE) - 8]) is None


def test_ordinary_files_carry_nothing() -> None:
    from PIL import Image, PngImagePlugin
    ms = _ms()
    note = PngImagePlugin.PngInfo()
    note.add_text("Comment", "Photo of the powershell training room, invoice 2026-0187. See https://example.com/photos for the rest.")
    note.add_text("thumbnail", base64.b64encode(ms._photo("JPEG")).decode())
    note.add_text("XML:com.adobe.xmp", '<?xpacket begin=""?><x:xmpmeta><rdf:li>curl hair, eval session</rdf:li></x:xmpmeta>')
    for data in (ms._photo("PNG", pnginfo=note), ms._photo("JPEG", comment=b"Created with a camera, var x = 3"), _wav(bytes(range(256)) * 40),
                 ms._photo("JPEG") + ms._photo("JPEG"), ms._photo("PNG") + bytes(5000)):
        assert stego.extract(data) is None
        assert not list(stego.code(data))
    flat = io.BytesIO()
    Image.new("RGB", (300, 300), (0x41, 0x41, 0x41)).save(flat, "PNG")
    assert stego.extract(flat.getvalue()) is None


def test_damaged_and_hostile_files_end_soon() -> None:
    t = time.monotonic()
    for data in (b"\x89PNG\r\n\x1a\n" + b"\xff" * 5000, b"\xff\xd8\xff\xe1\0\0" * 5000, b"GIF89a" + b"\xff" * 5000, b"RIFF\xff\xff\xff\xffWAVE" + b"a" * 9,
                 b"\0\0\0\x08ftyp" + b"\0\0\0\x08free" * 20000, b"\0\0\1\0\xff\xff" + b"\xff" * 100, b"ID3" + b"\xff" * 20,
                 b"\xff\xd8\xff\xd9" + b"TVqQ#" * 200_000, b"\xff\xd8\xff\xd9" + b"!\"#$%&'()*" * 100_000, b"\xff\xd8\xff\xd9" + b"4d5a90" * 100_000):
        stego.extract(data)
    assert time.monotonic() - t < 30


def test_the_key_comes_from_the_script_next_to_the_picture(client) -> None:  # noqa: F811
    _, res = _analyze(client, "factura.zip", _ms().photo_key_zip())
    hit = next(n for n in _nodes(res) if n["filename"].endswith(".hidden.exe"))
    assert hit
    assert "Factura-2026-0187-Sincro" in (res / "nested.json").read_text("utf-8")


def test_a_video_with_a_script_is_followed_to_its_address(client) -> None:  # noqa: F811
    _, res = _analyze(client, "sample_meeting.mp4", _ms().meeting_mp4())
    nodes = _nodes(res)
    assert any(n["filename"].endswith(".hidden.hta") for n in nodes)
    assert "hidden in the video sample_meeting.mp4" in (res / "nested.json").read_text("utf-8")
    assert "https://factura-sync.example.net/estado.txt" in (res / "iocs.json").read_text("utf-8")


@pytest.mark.parametrize("name", ["svg_voicemail", "svg_frame"])
def test_an_svg_that_keeps_its_address_in_its_own_elements(client, name: str) -> None:  # noqa: F811
    _, res = _analyze(client, "nota.svg", getattr(_ms(), name)())
    assert URL in {i["value"] for i in json.loads((res / "iocs.json").read_text("utf-8"))["iocs"]}
    rules = {f["rule"] for f in json.loads((res / "html.json").read_text("utf-8"))["findings"]}
    assert "svg_acts_as_page" in rules


def test_a_file_smuggled_from_several_scripts_and_elements(client) -> None:  # noqa: F811
    _, res = _analyze(client, "factura.html", _ms().smuggling_dom_html())
    assert any(n["filename"].endswith("factura_2026_0187.txt") for n in _nodes(res))


def test_a_drawing_is_not_a_page() -> None:
    svg = '<svg xmlns="http://www.w3.org/2000/svg">%s</svg>'
    for body in ('<path d="M0 0h9v9z"/>', '<a href="https://example.com/build"><text>build: passing</text></a>',
                 '<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">A label of a diagram</div></foreignObject>',
                 '<script>document.querySelectorAll("path").forEach(p=>p.onmouseover=()=>p.setAttribute("fill","red"))</script>',
                 '<animate attributeName="opacity" from="0" to="1"/><animate attributeName="href" values="#a;#b"/>'):
        assert not [f for f in mail_rules.analyze_html(svg % body, "a.svg") if f["rule"] == "svg_acts_as_page"], body
    for body in ('<script>location.href=u</script >', '<foreignObject><form action="https://portal.example/x"><input type="password"/></form></foreignObject>',
                 '<a><set attributeName="href" to="https://portal.example/x"/><text>Listen</text></a>', '<script>window.location.href=u</script>'):
        assert [f for f in mail_rules.analyze_html(svg % body, "a.svg") if f["rule"] == "svg_acts_as_page"], body
    assert not [f for f in mail_rules.analyze_html(f"<html>{svg % '<script>location.href=u</script>'}</html>", "a.html") if f["rule"] == "svg_acts_as_page"]


def test_the_elements_a_script_asks_for() -> None:
    page = page_tree.Page('<div id="a" class="x y" data-long-name="uno"><p title="t1">Hola <b>mundo</b></p><p title="t2">dos</p></div>'
                          '<template id="t"><i>plantilla</i></template><input name="q" value="v">')
    assert [n.attrs["title"] for n in page.select("div.x > p[title^=t]")] == ["t1", "t2"]
    assert page.select("section p") == [] and page.select("p >") == page.select("[[") == []
    for code, want in (("document.getElementById('a').dataset.longName", "uno"), ("document.querySelector('.y p').textContent", "Hola mundo"),
                       ("document.querySelectorAll('p')[1].getAttribute('title')", "t2"), ("document.getElementsByName('q')[0].value", "v"),
                       ("document.querySelector('#t i').innerHTML", "plantilla"), ("document.getElementById('a').children[1].innerText", "dos"),
                       ("document.getElementsByClassName('x')[0].firstElementChild.title", "t1")):
        s = js_eval.resolve(f"location.href='https://portal.example/'+btoa({code})", page=page)
        assert s.downloads and s.downloads[0]["url"].endswith(base64.b64encode(want.encode()).decode()), code


def test_addresses_that_hold_their_own_content() -> None:
    inner = base64.b64encode(b"<form action=https://portal.example/x><input type=password></form>").decode()
    for code in (f"location='data:text/html;base64,{inner}'", f"window.open('data:text/html;base64,{inner}')"):
        s = js_eval.resolve(code)
        assert [st for st in s.stages if "portal.example/x" in str(st.data) and st.ext == ".html"] and not s.downloads
    s = js_eval.resolve(f"fetch('data:text/plain;base64,{base64.b64encode(URL.encode()).decode()}').then(r=>r.text()).then(t=>{{location.href=t}})")
    assert s.downloads[0]["url"] == URL


def test_a_page_with_many_elements_is_read_soon() -> None:
    t = time.monotonic()
    page = page_tree.Page("<div class='a'>" * 5000 + "x" * 100 + "<p class='b'>y</p>" * 30000)
    assert len(page.nodes) <= page_tree.MAX_NODES
    js_eval.resolve("for(let i=0;i<300;i++){document.querySelectorAll('.a .a .a .c,.b .b,.a > .a > .z')}", page=page)
    assert time.monotonic() - t < 40


def test_addresses_put_together_with_the_url_object() -> None:
    for code, want in (("location.href=new URL('/a?x=1','https://portal.example').href", "https://portal.example/a?x=1"),
                       ("const u=new URL(atob('aHR0cHM6Ly9wb3J0YWwuZXhhbXBsZS96'));u.searchParams.set('q','hola');location.replace(u)", "https://portal.example/z?q=hola"),
                       ("location.assign(new URL(atob('aHR0cHM6Ly9wb3J0YWwuZXhhbXBsZS96')).toString())", "https://portal.example/z")):
        s = js_eval.resolve(code)
        assert [d["url"] for d in s.downloads] == [want], code
