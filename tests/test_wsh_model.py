"""The STPyV8 sandbox's own WSH / ActiveX model (box-js replacement, step 1)."""

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from docutracex import js_sandbox
from docutracex.parsers import javascript

pytest.importorskip("STPyV8")


def _ms():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import make_samples
    return make_samples


def _log() -> list[dict]:
    res = javascript.sandbox(_ms().wsh_activex_dropper_js().decode())
    return res.get("log") or []


def test_activex_objects_record_the_behaviour() -> None:
    log = _log()
    names = [(e["kind"], e["name"]) for e in log]
    url = next(e for e in log if e["kind"] == "url")
    assert url["args"][1] == "http://cdn-update.example.net/invoice/factura-2026-0187.bin"
    drop = next(e for e in log if e["kind"] == "drop")
    assert drop["name"].endswith("\\Temp\\factura.exe") and "simulated download" in drop["args"][0]
    assert any(n.endswith("Win32_Process).Create") for _, n in names)
    assert ("call", "Shell.Application.ShellExecute") in names
    reg = next(e for e in log if e["name"] == "WScript.Shell.RegWrite")
    assert "CurrentVersion\\Run\\FacturaSync" in reg["args"][0]
    task = next(e for e in log if e["name"] == "Schedule.Service.RegisterTaskDefinition")
    assert task["args"] == ["FacturaUpdate", "C:\\Users\\user\\AppData\\Local\\Temp\\factura.exe /daily"]
    lnk = next(e for e in log if e["name"] == "WScript.Shell.CreateShortcut.Save")
    assert lnk["args"][0].endswith("\\Startup\\Factura.lnk")
    assert any(e["name"] == "WScript.Echo" and e["args"] == ["DESKTOP-DTX01 0"] for e in log)
    assert not any(e["name"] == "WScript.Quit" for e in log), "the empty AV query must not stop the script"


def test_findings_and_comparison() -> None:
    out: list[dict] = []
    javascript._sandbox_findings({"log": _log()}, "x.js", out)
    rules = {f["rule"] for f in out}
    assert {"js_sandbox_command", "js_sandbox_network", "js_sandbox_drop", "js_sandbox_persistence"} <= rules
    boxjs_events = [
        {"kind": "network", "detail": "http://cdn-update.example.net/invoice/factura-2026-0187.bin"},
        {"kind": "command", "detail": "cmd.exe /c start C:\\Users\\user\\AppData\\Local\\Temp\\factura.exe"},
        {"kind": "command", "detail": "powershell -nop -c only-box-js"},
    ]
    c = javascript._compare_wsh(boxjs_events, _log())
    assert "powershell -nop -c only-box-js" in c["only_boxjs"]
    assert "http://cdn-update.example.net/invoice/factura-2026-0187.bin" in c["both"]
    assert any("win32_process" not in x and "factura.exe /invoice" in x for x in c["only_docutracex"])


# what only JScript has, or a real Windows answers: each fragment has to reach its end
JSCRIPT = {
    "itemset": r"""var d=new ActiveXObject('Scripting.Dictionary');d.Item('a')=5;d('b')=6;if(d.Item('a')!=5||d('b')!=6||d.Count!=2)throw 'd';d.Key('a')='z';""",
    "ccon": r"""var x=0;/*@cc_on x=1;@*/if(!x)throw 'cc';/*@cc_on @if(@_win32) x=2; @else x=3; @end @*/if(x!=2)throw x;""",
    "ccif": r"""//@cc_on
@if (@_jscript_version >= 5)
var y=7;
@end
if(y!=7)throw y;""",
    "specials": r"""var s=new ActiveXObject('WScript.Shell');var a=s.SpecialFolders('Startup');var b=s.SpecialFolders.Item('AppData');var c=s.SpecialFolders('Desktop')+'';if(b.indexOf('Roaming')<0)throw b;""",
    "envs": r"""var s=WScript.CreateObject('WScript.Shell');var e=s.Environment('PROCESS');var p=e('TEMP');if(!p)throw 'e';if(e.Item('COMPUTERNAME')=='')throw 'c';e.Item('x')='1';var u=s.Environment('USER');u('k')='v';""",
    "argsx": r"""var a=WScript.Arguments;if(a.length>0||a.Count()>0){a(0);a.Item(0)}if(a.Named.Exists('e'))throw 1;for(var i=0;i<a.length;i++)a(i);WScript.Arguments.Unnamed.length;""",
    "regerr": r"""var s=new ActiveXObject('WScript.Shell');var v='';try{v=s.RegRead('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProductName')}catch(e){}if(v.indexOf('Windows')<0)throw v;s.RegWrite('HKCU\\a\\b',1,'REG_DWORD');if(s.RegRead('HKCU\\a\\b')!=1)throw 'r';""",
    "execout": r"""var s=new ActiveXObject('WScript.Shell');var e=s.Exec('cmd /c whoami');while(e.Status==0)WScript.Sleep(100);var o='';while(!e.StdOut.AtEndOfStream)o+=e.StdOut.ReadLine();if(o.length==0)throw 'vacio';""",
    "getobj": r"""var a;try{a=GetObject('','Excel.Application')}catch(e){}var x=new ActiveXObject('Excel.Application');x.Visible=false;x.DisplayAlerts=false;x.Workbooks.Add();x.Quit();""",
    "dates": r"""var d=new Date();d.getYear();d.toLocaleDateString();Date.parse('01/01/2026');var n=new Date(2026,0,1).valueOf();new Date().getVarDate;""",
    "wmiloop": r"""var w=GetObject('winmgmts:\\\\.\\root\\cimv2');var c=w.ExecQuery('Select * from Win32_OperatingSystem');for(var e=new Enumerator(c);!e.atEnd();e.moveNext()){var o=e.item();o.Caption;}var q=new Enumerator(w.InstancesOf('Win32_Process'));q.atEnd();""",
    "sched2": r"""var s=new ActiveXObject('Schedule.Service');s.Connect();var r=s.GetFolder('\\');var t=s.NewTask(0);t.RegistrationInfo.Author='a';t.Settings.Hidden=true;var g=t.Triggers.Create(1);g.StartBoundary='x';g.Repetition.Interval='PT1M';g.Enabled=true;var a=t.Actions.Create(0);a.Path='cmd';a.Arguments='/c';r.RegisterTaskDefinition('n',t,6,'','',3);""",
    "streamcopy": r"""var a=new ActiveXObject('ADODB.Stream');a.Type=1;a.Open();var b=new ActiveXObject('ADODB.Stream');b.Type=1;b.Open();a.CopyTo(b);a.Flush();a.SetEOS();b.Close();""",
    "domload": r"""var x=new ActiveXObject('Msxml2.DOMDocument.6.0');x.async=false;x.loadXML('<a><b>1</b></a>');x.load('http://a.example/x.xml');var n=x.selectSingleNode('//b');x.documentElement;x.parseError.errorCode;""",
    "vbarray": r"""var d=new ActiveXObject('Scripting.Dictionary');d.Add('a',1);if(d.Exists('a'))d.Item('a');new VBArray(d.Keys()).toArray();""",
    "option": r"""var x=new ActiveXObject('WinHttp.WinHttpRequest.5.1');x.Open('POST','http://a.example/x',false);x.SetRequestHeader('a','b');x.Option(4)=13056;x.Send('z');x.ResponseText;x.WaitForResponse(5);""",
    "regex_and_strings": r"""var a='x(1)=2';if(!/f(\w)=b/.test('fa=b'))throw 'regex';/* c(1)=2 */""",
}


def _ran(code: bytes) -> dict:
    r = subprocess.run([sys.executable, "-m", "docutracex.js_sandbox"], input=code, capture_output=True, timeout=60)
    return js_sandbox.parse_output(r.stdout.decode("utf-8", "replace"))


def test_jscript_reaches_its_end() -> None:
    for name, code in JSCRIPT.items():
        res = _ran(code.encode() + b"\n;WScript.Echo('fin');")
        assert res["error"] is None and res["log"][-1]["args"] == ["fin"], (name, res["error"])


def test_code_in_a_conditional_comment(tmp_path) -> None:
    code = zipfile.ZipFile(Path(__file__).resolve().parents[1] / "samples" / "samples.zip").read("javascript/sample_wsh_jscript_only.js", pwd=b"infected")
    for raw in (code, b"\xff\xfe" + code.decode().encode("utf-16-le")):
        res = _ran(raw)
        assert res["error"] is None
        log = {e["name"]: e["args"] for e in res["log"]}
        assert log["WinHttp.WinHttpRequest.5.1.open"] == ["GET", "http://cdn-update.example.net/registro/2026-0187"]
        assert log["WScript.Echo"] == ["Factura 2026-0187 done"]
        drop = next(e for e in res["log"] if e["kind"] == "drop")
        assert drop["name"].endswith("\\Startup\\factura.txt") and drop["args"][0].endswith("\\user")


def test_only_jscript_is_rewritten() -> None:
    for same in ("if (a(1) == 2) b = (3)", "f = (a) => 1", "var s = 'x(1)=2';", "s.replace(/k(1)=\"/, '')", "(a) = 5", "// c(1)=3\nz = 1", "a@b.com"):
        assert js_sandbox._jscript(same) == same
    assert js_sandbox._jscript("x.Option(4)=1") == "_dtx_set(x, 'Option', [4]).v =1"
    assert js_sandbox._jscript("/*@cc_on @if(@_win64) A @elif(@_jscript_version>5) B @else C @end @*/").strip() == "B"
    assert js_sandbox._cc_value("__import__('os')") == 0 and js_sandbox._cc_value("(@_win32 && !@_win64)") == 1
