"""Own reader of the compiled VBA of an Office document (its p-code), and the source written back from it.

Office keeps every VBA module twice: its source, compressed, and the p-code it was compiled to, which is what it runs
when the document comes from the same version of Office. A document can carry a harmless source over a p-code that
does something else (*VBA stomping*), or no source at all; only the p-code says what the macro does.

* ``_VBA_PROJECT`` holds the version of Office and the names used by the project (``_identifiers``).
* Each module's stream starts with its tables — declarations, the records of procedures and variables, the types
  they use — and then its lines: a table with 12 bytes a line (among them its indentation) and their p-code.
* An instruction is a 16-bit word: 10 bits of opcode, 6 of flags, then its operands. The numbers changed with the
  versions of VBA: each one lacks some of the instructions of the latest, and the rest follow (``_LACKS``).
* The p-code is a stack machine that keeps what the editor needs to show the text again — parentheses, comments,
  the places where a line is broken —, so the source comes back line by line (``_Line``).

Nothing is executed. Sizes are bounded, and what cannot be read is said in its line, never guessed.
"""

from __future__ import annotations

import datetime
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any

MAX_LINES = 65000
MAX_IDENTIFIERS = 65536

# The instructions of VBA 7 in the order of their numbers. After the colon, the operands: n a name, w a word,
# o an object type, f a procedure, v a variable, r a record, t a type (4 bytes each), c a context, s a counted text.
_OPS = tuple(tuple((x + ":").split(":")[:2]) for x in """
Imp Eqv Xor Or And Eq Ne Le Ge Lt Gt Add Sub Mod IDiv Mul Div Concat Like Pwr Is Not UMi FnAbs FnFix FnInt FnSgn FnLen
FnLenB Paren Sharp LdLHS:n Ld:n MemLd:n DictLd:n IndexLd:w ArgsLd:nw ArgsMemLd:nw ArgsDictLd:nw St:n MemSt:n DictSt:n
IndexSt:w ArgsSt:nw ArgsMemSt:nw ArgsDictSt:nw Set:n Memset:n Dictset:n Indexset:w ArgsSet:nw ArgsMemSet:nw
ArgsDictSet:nw MemLdWith:n DictLdWith:n ArgsMemLdWith:nw ArgsDictLdWith:nw MemStWith:n DictStWith:n ArgsMemStWith:nw
ArgsDictStWith:nw MemSetWith:n DictSetWith:n ArgsMemSetWith:nw ArgsDictSetWith:nw ArgsCall:nw ArgsMemCall:nw
ArgsMemCallWith:nw ArgsArray:nw Assert BoS:w BoSImplicit BoL LdAddressOf:n MemAddressOf:n Case CaseTo CaseGt CaseLt
CaseGe CaseLe CaseNe CaseEq CaseElse CaseDone Circle:w Close:w CloseAll Coerce CoerceVar Context:c Debug DefType:ww Dim
DimImplicit Do DoEvents DoUntil DoWhile Else ElseBlock ElseIfBlock ElseIfTypeBlock:o End EndContext EndFunc EndIf
EndIfBlock EndImmediate EndProp EndSelect EndSub EndType EndWith Erase:w Error EventDecl:f RaiseEvent:nw
ArgsMemRaiseEvent:nw ArgsMemRaiseEventWith:nw ExitDo ExitFor ExitFunc ExitProp ExitSub FnCurDir FnDir Empty0 Empty1
FnError FnFormat FnFreeFile FnInStr FnInStr3 FnInStr4 FnInStrB FnInStrB3 FnInStrB4 FnLBound:w FnMid FnMidB FnStrComp
FnStrComp3 FnStringVar FnStringStr FnUBound:w For ForEach ForEachAs:o ForStep FuncDefn:f FuncDefnSave:f GetRec GoSub:n
GoTo:n If IfBlock TypeOf:o IfTypeBlock:o Implements:rww Input InputDone InputItem Label:n Let Line:w LineCont:s
LineInput LineNum:n LitCy:wwww LitDate:wwww LitDefault LitDI2:w LitDI4:ww LitDI8:wwww LitHI2:w LitHI4:ww LitHI8:wwww
LitNothing LitOI2:w LitOI4:ww LitOI8:wwww LitR4:ww LitR8:wwww LitSmallI2 LitStr:s LitVarSpecial Lock Loop LoopUntil
LoopWhile LSet Me MeImplicit MemRedim:nwt MemRedimWith:nwt MemRedimAs:nwt MemRedimAsWith:nwt Mid MidB Name New:o Next
NextVar OnError:n OnGosub:s OnGoto:s Open:w Option OptionBase ParamByVal ParamOmitted ParamNamed:n PrintChan PrintComma
PrintEoS PrintItemComma PrintItemNL PrintItemSemi PrintNL PrintObj PrintSemi PrintSpc PrintTab PrintTabComma PSet:w
PutRec QuoteRem:ws Redim:nwt RedimAs:nwt Reparse:s Rem:s Resume:n Return RSet Scale:w Seek SelectCase SelectIs:o
SelectType SetStmt Stack:ww Stop Type:r Unlock VarDefn:v Wend While With WriteChan ConstFuncExpr LbConst:n LbIf LbElse
LbElseIf LbEndIf LbMark EndForVariable StartForVariable NewRedim StartWithExpr SetOrSt:n EndEnum Illegal
""".split())
_64BIT = {"LitDI8", "LitHI8", "LitOI8"}
_SINCE_6 = _64BIT | {"Assert", "LdAddressOf", "MemAddressOf", "EventDecl", "RaiseEvent", "ArgsMemRaiseEvent",
                     "ArgsMemRaiseEventWith", "Implements"}
_LACKS = {5: _SINCE_6, 6: _64BIT, 7: _64BIT}         # (VBA 7 has them only in the 64-bit Office)

# The names the language itself uses, by their number; the project's own come after them.
_WORDS = tuple("""
<crash> 0 Abs Access AddressOf Alias And Any Append Array As Assert B Base BF Binary Boolean ByRef Byte ByVal Call Case
CBool CByte CCur CDate CDec CDbl CDecl ChDir CInt Circle CLng Close Compare Const CSng CStr CurDir CurDir$ CVar CVDate
CVErr Currency Database Date Date$ Debug Decimal Declare DefBool DefByte DefCur DefDate DefDec DefDbl DefInt DefLng
DefObj DefSng DefStr DefVar Dim Dir Dir$ Do DoEvents Double Each Else ElseIf Empty End EndIf Enum Eqv Erase Error
Error$ Event WithEvents Explicit F False Fix For Format Format$ FreeFile Friend Function Get Global Go GoSub Goto If
Imp Implements In Input Input$ InputB InputB InStr InputB$ Int InStrB Is Integer Left Len LenB LBound Lib Let Line Like
Load Local Lock Long Loop LSet Me Mid Mid$ MidB MidB$ Mod Module Name New Next Not Nothing Null Object On Open Option
Optional Or Output ParamArray Preserve Print Private Property PSet Public Put RaiseEvent Random Randomize Read ReDim Rem
Resume Return RGB RSet Scale Seek Select Set Sgn Shared Single Spc Static Step Stop StrComp String String$ Sub Tab Text
Then To True Type TypeOf UBound Unload Unlock Unknown Until Variant WEnd While Width With Write Xor #Const #Else #ElseIf
#End #If Attribute VB_Base VB_Control VB_Creatable VB_Customizable VB_Description VB_Exposed VB_Ext_Key VB_HelpID
VB_Invoke_Func VB_Invoke_Property VB_Invoke_PropertyPut VB_Invoke_PropertyPutRef VB_MemberFlags VB_Name
VB_PredeclaredId VB_ProcData VB_TemplateDerived VB_VarDescription VB_VarHelpID VB_VarMemberFlags VB_VarProcData
VB_UserMemId VB_VarUserMemId VB_GlobalNameSpace , . " _ ! # & ' ( ) * + - / : ; < <= <> = =< => > >< >= ? \\ ^ :=
""".split())
_TYPES = {1: "Null", 2: "Integer", 3: "Long", 4: "Single", 5: "Double", 6: "Currency", 7: "Date", 8: "String", 9: "Object",
          10: "Error", 11: "Boolean", 12: "Variant", 14: "Decimal", 17: "Byte", 20: "LongLong"}
_SUFFIX = {2: "%", 3: "&", 4: "!", 5: "#", 6: "@", 8: "$", 20: "^"}


class PcodeError(ValueError):
    pass


class _Bytes:
    """Numbers of a stream, in the byte order of the machine it was made on (Office for old Macs is big-endian)."""

    def __init__(self, data: bytes, big: bool = False) -> None:
        self.data, self.end = bytes(data), ">" if big else "<"

    def u8(self, at: int) -> int:
        if not 0 <= at < len(self.data):
            raise PcodeError("truncated")
        return self.data[at]

    def u16(self, at: int) -> int:
        if at < 0 or at + 2 > len(self.data):
            raise PcodeError("truncated")
        return struct.unpack_from(self.end + "H", self.data, at)[0]

    def u32(self, at: int) -> int:
        if at < 0 or at + 4 > len(self.data):
            raise PcodeError("truncated")
        return struct.unpack_from(self.end + "I", self.data, at)[0]

    def table(self, at: int) -> "_Bytes":
        """A table preceded by its size."""
        return _Bytes(self.data[at + 4:at + 4 + self.u32(at)], self.end == ">")


# --- the project: its names and its modules ------------------------------------------------------------

def _dir(data: bytes) -> dict[str, Any]:
    """What the (decompressed) ``dir`` stream says: 64-bit or not, code page, and each module's stream and where its
    source starts in it ([MS-OVBA] 2.3.4.2)."""
    out: dict[str, Any] = {"wide": False, "mac": False, "codepage": 1252, "modules": []}
    at = 0
    while at + 6 <= len(data):
        kind, size = struct.unpack_from("<HI", data, at)
        size = 6 if kind == 9 else size                       # PROJECTVERSION: its size field says 4
        value = data[at + 6:at + 6 + size]
        at += 6 + size
        if kind == 1 and size == 4:
            out["wide"] = value[0] == 3
        elif kind == 3 and size == 2:
            out["codepage"] = struct.unpack("<H", value)[0]
            out["mac"] = 10000 <= out["codepage"] < 10100
        elif kind == 0x32:
            out["modules"].append({"name": value.decode("utf-16-le", "replace"), "offset": None, "class": False})
        elif kind == 0x22 and out["modules"]:
            out["modules"][-1]["class"] = True                # a class, a form or the document's own module
        elif kind == 0x31 and size == 4 and out["modules"]:
            out["modules"][-1]["offset"] = struct.unpack("<I", value)[0]
        elif kind == 0x10:
            break
    return out


def _codec(codepage: int) -> str:
    import codecs
    name = {10000: "mac_roman", 10007: "mac_cyrillic", 65001: "utf-8"}.get(codepage, f"cp{codepage}")
    try:
        return codecs.lookup(name).name
    except LookupError:
        return "latin-1"


def _identifiers(b: _Bytes, version: int, codec: str) -> list[str]:
    """The names used by the project, in the order of their numbers. They come last in ``_VBA_PROJECT``, after the
    references, the project's strings and a description of each module, whose sizes have to be walked."""
    new_names = version >= 0x59 and version not in (0x60, 0x62, 0x63) or version == 0x4E
    new_refs = new_names and version not in (0x59, 0x5A)
    at = 0x1E

    def skip(unit: int = 1, *, none: bool = False) -> None:
        """A 16-bit count and what it counts (``none``: 0xFFFF means there is nothing)."""
        nonlocal at
        n = b.u16(at)
        at += 2 + (0 if none and n == 0xFFFF else n * unit)
    refs = b.u16(at)
    at += 4
    for _ in range(refs):
        n = b.u16(at)
        at += 2
        if not n:
            at += 6
        else:
            kind = b.u8(at + (4 if new_refs else 2)) if n >= (5 if new_refs else 3) else 0
            at += n
            if kind in b"CD":                                 # *\C, *\D: a second path follows
                skip()
        at += 12
        if b.u16(at - 2):
            skip()
            n = b.u16(at)
            at += 2 + (n + 2 if n else 0) + 30
    skip(2)                                                   # classes and forms
    skip(4)                                                   # conditional compilation constants
    at += 2
    for _ in range(3):                                        # type library, description, help file
        skip(none=True)
    at += 0x64
    modules = b.u16(at)
    at += 2
    for _ in range(modules):
        n = b.u16(at)
        at += 2
        if new_names:
            at += n
        if version <= 0x59 and version != 0x4E:
            if n:
                n = b.u16(at)
                at += 2
            at += n
        skip()
        skip(none=True)
        at += 2
        if version >= 0x6B:
            skip(none=True)
        skip(none=True)
        at += 2 if version == 0x51 else 6
        skip(8)
        at += 11
    at += 6
    at += 4 + b.u32(at) + 6
    first, total, used = b.u16(at), b.u16(at + 2), b.u16(at + 4)
    at += 10

    def name() -> str | None:
        """One name: its length and kind, some with 6 bytes more, the text, and 4 bytes of hash."""
        nonlocal at
        n, kind = (b.u8(at + 1), b.u8(at)) if b.end == ">" else (b.u8(at), b.u8(at + 1))
        at += 2
        return n, kind  # type: ignore[return-value]
    for _ in range(max(0, total + used - first)):             # names of the references, not of the code
        at += 4
        n, kind = name()  # type: ignore[misc]
        at += n + (6 if kind & 0x80 else 0)
    out: list[str] = []
    for _ in range(min(first - used, MAX_IDENTIFIERS)):
        word = False
        n, kind = name()  # type: ignore[misc]
        if not n and not kind:
            at += 2
            n, kind = name()  # type: ignore[misc]
            word = True
        if kind & 0x80:
            at += 6
        out.append(b.data[at:at + n].decode(codec, "replace"))
        at += n + (0 if word else 4)
    return out


class _Project:
    """Names and version: what every module of the project needs."""

    def __init__(self, stream: bytes, wide: bool, codec: str, mac: bool = False) -> None:
        if stream[:2] != b"\xcc\x61":
            raise PcodeError("not a _VBA_PROJECT stream")
        self.version = struct.unpack_from("<H", stream, 2)[0]
        if self.version == 0xFFFF:
            raise PcodeError("no p-code: only the source (written by a program other than Office, or cleaned)")
        self.vba = 7 if self.version >= 0x97 else 6 if self.version >= 0x6B else 5
        self.wide, self.codec = wide and self.vba == 7, codec
        # PtrSafe and LongPtr came with VBA 7, LongLong and its kin with the 64-bit one; Office 2011 for Mac has none
        self.first = 0x100 + (0 if self.vba < 7 or mac and self.version < 0xD9 else 7 if self.wide else 4)
        self.error = ""
        self.names: list[str] = []
        try:
            self.names = _identifiers(_Bytes(stream, stream[5:6] == b"\x0e"), self.version, codec)
        except PcodeError as exc:
            self.error = f"names of the project: {exc}"
        lacks = _LACKS[self.vba] if not self.wide else set()
        self.ops = [op for op in _OPS if op[0] not in lacks]

    def name(self, code: int) -> str:
        if code == 0xFFFF:
            return "Me"
        n = code >> 1
        if n < 0x100:
            n -= 1 if self.first > 0x100 and n >= 0xC3 else 0
            return _WORDS[n] if n < len(_WORDS) else f"id_{code:04X}"
        n -= self.first
        return self.names[n] if 0 <= n < len(self.names) else f"id_{code:04X}"


# --- a module: its tables and its lines ----------------------------------------------------------------

class _Module:
    def __init__(self, project: _Project, data: bytes, is_class: bool = True) -> None:
        self.project, self.is_class = project, is_class
        self.b = _Bytes(data, len(data) > 4 and struct.unpack_from("<H", data, 2)[0] > 0xFF)
        self.partial = ""
        try:
            at = self._tables()
            if self.b.u16(at) != 0xCAFE:
                raise PcodeError("no p-code (the module was never compiled, or by another program)")
        except PcodeError as exc:
            # its tables cannot be read (an old Mac, a header somebody touched): the lines still can
            at = self._search()
            if at < 0:
                raise
            self.partial = str(exc)
            self.declarations = self.records = self.objects = self.qualified = _Bytes(b"")
        self.count = min(self.b.u16(at + 4), MAX_LINES)
        self.table, self.code = at + 6, at + 6 + 12 * self.b.u16(at + 4) + 10

    def _tables(self) -> int:
        """Reads where each table is; returns where the lines start."""
        b, project = self.b, self.project
        if project.vba >= 6:
            self.declarations = b.table(0x3F)
            self.records = b.table(b.u32(0x11) + (12 if project.wide else 10))
            objects = b.u32(5) + 0x8A
            lines = b.u32(0x19)
        else:
            self.declarations = b.table(11)
            at = 15 + b.u32(11) + 64
            at += 2 + 16 * b.u16(at)
            at += 4 + b.u32(at) + 6
            at += 4 + b.u32(at)
            self.records = b.table(b.u32(at + 8) + 10)
            objects = b.u32(at) + 0x8A
            lines = b.u32(at + 77)
        self.objects = b.table(objects)
        try:                                                  # names with their library, right after: FFFF, 0101, size
            self.qualified = b.table(objects + 8 + len(self.objects.data))
        except PcodeError:
            self.qualified = _Bytes(b"")
        return lines + 0x3C

    def _search(self) -> int:
        """The table of lines by its mark, when every line it lists fits in the module."""
        data, mark = self.b.data, struct.pack(self.b.end + "HH", 0xCAFE, 1)
        at = data.find(mark)
        while at >= 0:
            count = self.b.u16(at + 4) if at + 6 <= len(data) else 0
            code = at + 6 + 12 * count + 10
            if count and code <= len(data) and all(
                    (w := self.b.u32(at + 14 + 12 * i)) == 0xFFFFFFFF or code + w + self.b.u16(at + 10 + 12 * i) <= len(data)
                    for i in range(count)):
                return at
            at = data.find(mark, at + 1)
        return -1

    def lines(self) -> list[dict[str, Any]]:
        out = []
        for i in range(self.count):
            at = self.table + 12 * i
            try:
                indent, size, where = self.b.u32(at) >> 24, self.b.u16(at + 4), self.b.u32(at + 8)
            except PcodeError:
                break
            line: dict[str, Any] = {"indent": indent, "ops": [], "error": ""}
            out.append(line)
            if size and where != 0xFFFFFFFF:
                try:
                    line["ops"] = self._ops(self.code + where, size)
                except PcodeError as exc:
                    line["error"] = str(exc)
        return out

    def _ops(self, at: int, size: int) -> list[tuple[str, int, list[Any]]]:
        """The instructions of a line: name, flags, operands."""
        out: list[tuple[str, int, list[Any]]] = []
        end = at + size
        b, table = self.b, self.project.ops
        while at + 2 <= end:
            word = b.u16(at)
            at += 2
            if word & 0x3FF >= len(table):
                raise PcodeError(f"unknown instruction 0x{word & 0x3FF:X}")
            op, kinds = table[word & 0x3FF]
            flags, args = word >> 10, []
            for k in kinds:
                if k in "nwo":
                    args.append(b.u16(at))
                    at += 2
                elif k == "s":
                    n = b.u16(at)
                    args.append(b.data[at + 2:at + 2 + n])
                    at += 2 + n + (n & 1)
                else:
                    args.append(b.u32(at))
                    at += 8 if k == "c" and self.project.wide else 4
            if op == "VarDefn" and flags & 0x10:             # a fixed-length string: how long
                args.append(b.u16(at))
                at += 2
            out.append((op, flags, args))
        return out


# --- from the instructions of a line to its text --------------------------------------------------------

_BINARY = {"Imp": "Imp", "Eqv": "Eqv", "Xor": "Xor", "Or": "Or", "And": "And", "Eq": "=", "Ne": "<>", "Le": "<=", "Ge": ">=",
           "Lt": "<", "Gt": ">", "Add": "+", "Sub": "-", "Mod": "Mod", "IDiv": "\\", "Mul": "*", "Div": "/", "Concat": "&",
           "Like": "Like", "Pwr": "^", "Is": "Is"}
_WRAP = {"Not": "Not {}", "UMi": "-{}", "Paren": "({})", "Sharp": "#{}", "ParamByVal": "ByVal {}", "FnAbs": "Abs({})",
         "FnFix": "Fix({})", "FnInt": "Int({})", "FnSgn": "Sgn({})", "FnLen": "Len({})", "FnLenB": "LenB({})",
         "FnError": "Error({})", "FnCurDir": "CurDir({})", "PrintSpc": "Spc({})", "PrintTab": "Tab({})"}
_FIXED = {"Me": "Me", "MeImplicit": "", "Empty0": "", "Empty1": "", "LitNothing": "Nothing", "LitDefault": "",
          "ParamOmitted": "", "OptionBase": "", "FnFreeFile": "FreeFile", "PrintTabComma": "Tab", "Debug": "Debug"}
_WORD_STATEMENTS = {
    "CaseElse": "Case Else", "CloseAll": "Close", "Do": "Do", "DoEvents": "DoEvents", "ElseBlock": "Else", "End": "End",
    "EndFunc": "End Function", "EndIfBlock": "End If", "EndProp": "End Property", "EndSelect": "End Select",
    "EndSub": "End Sub", "EndType": "End Type", "EndEnum": "End Enum", "EndWith": "End With", "ExitDo": "Exit Do",
    "ExitFor": "Exit For", "ExitFunc": "Exit Function", "ExitProp": "Exit Property", "ExitSub": "Exit Sub", "Loop": "Loop",
    "Next": "Next", "Return": "Return", "Stop": "Stop", "Wend": "Wend", "LbElse": "#Else", "LbEndIf": "#End If"}
_EXPR_STATEMENTS = {
    "DoUntil": "Do Until {}", "DoWhile": "Do While {}", "LoopUntil": "Loop Until {}", "LoopWhile": "Loop While {}",
    "While": "While {}", "IfBlock": "If {} Then", "ElseIfBlock": "ElseIf {} Then", "SelectCase": "Select Case {}",
    "With": "With {}", "Assert": "Debug.Assert {}", "Error": "Error {}", "LbIf": "#If {} Then", "LbElseIf": "#ElseIf {} Then"}
_CASE = {"CaseGt": "Is > {}", "CaseLt": "Is < {}", "CaseGe": "Is >= {}", "CaseLe": "Is <= {}", "CaseNe": "Is <> {}",
         "CaseEq": "Is = {}", "Case": "{}"}
_CALLS = {"FnDir": ("Dir", 2), "FnFormat": ("Format", 4), "FnInStr": ("InStr", 2), "FnInStr3": ("InStr", 3),
          "FnInStr4": ("InStr", 4), "FnInStrB": ("InStrB", 2), "FnInStrB3": ("InStrB", 3), "FnInStrB4": ("InStrB", 4),
          "FnMid": ("Mid", 3), "FnMidB": ("MidB", 3), "FnStrComp": ("StrComp", 2), "FnStrComp3": ("StrComp", 3),
          "FnStringVar": ("String", 2), "FnStringStr": ("String$", 2)}
_OPTIONS = ("Base 0", "Base 1", "Compare Text", "Compare Binary", "Explicit", "Private Module")
_COERCE = {2: "CInt", 3: "CLng", 4: "CSng", 5: "CDbl", 6: "CCur", 7: "CDate", 8: "CStr", 11: "CBool", 12: "CVar",
           14: "CDec", 17: "CByte", 20: "CLngLng"}


def _number(value: float, suffix: str) -> str:
    """A number as the editor writes it: 15 digits, and with an exponent when they do not fit."""
    if value != value or value in (float("inf"), float("-inf")):
        raise PcodeError("not a number")
    digits, _, power = f"{value:.14e}".partition("e")
    digits, exponent = digits.rstrip("0").rstrip("."), int(power)
    count = len(digits.replace(".", "").lstrip("-"))
    if exponent >= 15 or exponent < 0 and count - exponent - 1 > 15:
        return f"{digits}E{exponent:+03d}" + ("" if suffix == "#" else suffix)
    text = f"{value:.{max(count - exponent - 1, 0)}f}"
    return text + (suffix if suffix != "#" or "." not in text else "")


_TOKEN = re.compile(r"""\s+|"(?:[^"]|"")*"|\#[^#\s][^#]*\#|'.*|&[HO][0-9A-F]+&?|\d[\d.]*(?:E[+-]\d+)?[!#@&^]?|\w+[%&!#@$^]?|<=|>=|<>|:=|.""", re.S)


class _Line:
    """The text of one line. Values wait in a stack until the instruction that takes them; a statement goes to
    ``parts``. What does not fit the source language raises: the line is then given as its instructions."""

    def __init__(self, module: _Module, line: dict[str, Any]) -> None:
        self.m, self.p, self.line = module, module.project, line
        self.stack: list[str] = []
        self.parts: list[str] = []
        self.prefix = ""                 # Let, Set or Call, written before its statement
        self.items: list[str] = []       # of a Case, a Dim, a Print…
        self.head = ""                   # what those items follow
        self.breaks: list[int] = []
        self.remark: tuple[int, str] | None = None

    def pop(self) -> str:
        if not self.stack:
            raise PcodeError("the instructions do not make a statement")
        return self.stack.pop()

    def many(self, n: int) -> list[str]:
        if n > len(self.stack):
            raise PcodeError("the instructions do not make a statement")
        got = self.stack[len(self.stack) - n:]
        del self.stack[len(self.stack) - n:]
        return got

    def args(self, n: int) -> str:
        return ", ".join(self.many(n)).rstrip() if n else ""

    def say(self, text: str) -> None:
        self.parts.append(self.prefix + text)
        self.prefix = ""

    def name(self, code: int, flags: int = 0) -> str:
        n = self.p.name(code)
        return f"[{n}]" if flags == 32 else n + _SUFFIX.get(flags, "")

    def text(self) -> str:
        for op, flags, args in self.line["ops"]:
            self.step(op, flags, args)
        self.flush()
        if self.stack:
            raise PcodeError("the instructions leave something unused")
        text = "".join(self.parts).rstrip()
        text = " " * self.line["indent"] + (self.broken(text) if self.breaks else text)
        if self.remark:
            column, remark = self.remark
            here = len(text) - text.rfind("\n") - 1
            text += " " * (max(column - here, 1) if text.strip() else 0) + remark
        return text.rstrip()

    def broken(self, text: str) -> str:
        """The line broken where the author broke it: after that many words and signs, and with that indentation."""
        out: list[str] = []
        count, places, fresh = 0, {n: c for n, c in zip(self.breaks[::2], self.breaks[1::2]) if not c & 0x8000}, False
        for m in _TOKEN.finditer(text):
            word = m.group(0)
            if word.isspace():
                if not fresh:
                    out.append(word)
                continue
            out.append(word)
            count += 1
            if fresh := count in places:
                out.append(" _\n" + " " * places[count])
        return "".join(out)

    def flush(self) -> None:
        if self.head or self.items:
            self.say(self.head + ", ".join(self.items))
            self.head, self.items = "", []

    # --- instructions
    def step(self, op: str, flags: int, a: list[Any]) -> None:
        s = self.stack
        if op in _BINARY:
            right, left = self.pop(), self.pop()
            s.append(f"{left} {_BINARY[op]} {right}")
        elif op in _WRAP:
            s.append(_WRAP[op].format(self.pop()))
        elif op in _FIXED:
            s.append(_FIXED[op])
        elif op.startswith("Lit"):
            s.append(self.literal(op, flags, a))
        elif op in _CALLS:
            name, n = _CALLS[op]
            values = self.many(n)
            while values and not values[-1]:
                values.pop()
            s.append(f"{name}({', '.join(values)})")
        elif op in ("Coerce", "CoerceVar"):
            s.append(f"{'CVErr' if op == 'CoerceVar' and flags == 10 else _COERCE.get(flags, 'CVar')}({self.pop()})")
        elif re.match(r"(Args|Index)?(Mem|Dict)?(Ld|St|[Ss]et|Call|LHS)(With)?$", op) or op in ("LdLHS", "SetOrSt", "ArgsArray"):
            self.access(op, flags, a)
        elif op in ("LdAddressOf", "MemAddressOf"):
            s.append(f"AddressOf {self.pop() + '.' if op[0] == 'M' else ''}{self.name(a[0])}")
        elif op in ("FnLBound", "FnUBound"):
            extra = [x for x in self.many(a[0]) if x]
            s.append(f"{op[2:]}({', '.join([self.pop(), *extra])})")
        elif op == "New":
            s.append(f"New {self.type_name(a[0])}")
        elif op == "TypeOf":
            s.append(f"TypeOf {self.pop()} Is {self.type_name(a[0])}")
        elif op == "ParamNamed":
            s.append(f"{self.name(a[0])}:={self.pop()}")
        else:
            self.statement(op, flags, a)

    def literal(self, op: str, flags: int, a: list[Any]) -> str:
        if op == "LitStr":
            return '"' + a[0].decode(self.p.codec, "replace").replace('"', '""') + '"'
        if op == "LitVarSpecial":
            return ("False", "True", "Null", "Empty")[flags]
        if op == "LitSmallI2":
            return str(flags)
        if self.m.b.end == ">":
            a = a[::-1]
        raw = b"".join(struct.pack("<H", x) for x in a)
        if op[4:5] == "I":                                    # LitDI4: decimal, hexadecimal or octal; integer; bytes
            n = int.from_bytes(raw, "little")
            size = {"2": "", "4": "&", "8": "^"}[op[-1]]
            if op[3] == "D":
                n = int.from_bytes(raw, "little", signed=True)
                return str(n) + (size if op[-1] == "8" or -32768 <= n <= 32767 else "")
            return f"&{op[3]}{n:{'X' if op[3] == 'H' else 'o'}}" + (size if op[-1] == "8" or n <= 0xFFFF else "")
        if op == "LitR4":
            return _number(float(f"{struct.unpack('<f', raw)[0]:.7g}"), "!")
        if op == "LitR8":
            return _number(struct.unpack("<d", raw)[0], "#")
        if op == "LitCy":
            return f"{int.from_bytes(raw, 'little', signed=True) / 10000:.4f}".rstrip("0").rstrip(".") + "@"
        if op == "LitDate":
            days = struct.unpack("<d", raw)[0]
            try:
                when = datetime.datetime(1899, 12, 30) + datetime.timedelta(days=days)
            except OverflowError:
                raise PcodeError("impossible date") from None
            when = (when + datetime.timedelta(microseconds=500000)).replace(microsecond=0)
            day = f"{when.month}/{when.day}/{when.year}" if int(days) else ""
            hour = f"{when.hour % 12 or 12}:{when:%M:%S %p}" if when.time() != datetime.time() or not day else ""
            return f"#{(day + ' ' + hour).strip()}#"
        raise PcodeError(f"unknown literal {op}")

    def access(self, op: str, flags: int, a: list[Any]) -> None:
        """Reading, assigning and calling: a variable, a member (``.``), a default member (``!``), with arguments."""
        m = re.match(r"(Args|Index)?(Mem|Dict)?(Ld|St|[Ss]et|Call|LHS|Array)(With)?$", {"LdLHS": "Ld", "SetOrSt": "St"}.get(op, op))
        if m is None:
            raise PcodeError(f"unknown instruction {op}")
        indexed, member, what, with_ = m.groups()
        owner = self.pop() if indexed == "Index" or member and not with_ else ""      # written first, computed last
        args = self.args(a[-1]) if indexed else None
        if indexed == "Index":
            target = owner
        else:
            target = self.name(a[0], flags & 0x3F if what != "Call" else flags & 0x2F)
            if member:
                target = owner + (".", "!")[member == "Dict"] + target
        if what == "Call":
            call = flags < 16
            self.say(("Call " if call else "") + target + (f"({args})" if call and args else f" {args}" if args else ""))
            return
        if indexed:
            target += f"({args})"
        if what in ("St", "Set", "set"):
            self.say(f"{'Set ' if what != 'St' and not self.prefix else ''}{target} = {self.pop()}")
        else:
            self.stack.append(target)

    def statement(self, op: str, flags: int, a: list[Any]) -> None:
        s = self.stack
        if op in _WORD_STATEMENTS:
            self.flush()
            self.say(_WORD_STATEMENTS[op])
        elif op in _EXPR_STATEMENTS:
            self.say(_EXPR_STATEMENTS[op].format(self.pop()))
        elif op in _CASE:
            self.items.append(_CASE[op].format(self.pop()))
            self.head = "Case "
        elif op == "CaseTo":
            high, low = self.pop(), self.pop()
            self.items.append(f"{low} To {high}")
            self.head = "Case "
        elif op == "CaseDone":
            self.flush()
        elif op == "BoS":
            self.flush()
            self.parts.append(":")
            before = self.line["indent"] + len("".join(self.parts))
            self.parts.append(" " * max(a[0] - before, 1))
        elif op == "BoSImplicit":
            self.parts.append(" ")
        elif op in ("BoL", "StartForVariable", "EndForVariable", "StartWithExpr", "NewRedim", "LbMark",
                    "EndImmediate", "ConstFuncExpr", "Context", "EndContext", "Stack"):
            pass
        elif op == "Let":
            self.prefix = "Let "
        elif op == "SetStmt":
            self.prefix = "Set "
        elif op == "If":
            self.say(f"If {self.pop()} Then")
        elif op == "Else":
            self.flush()
            self.parts.append(" Else")
        elif op == "EndIf":
            self.flush()
        elif op in ("For", "ForStep"):
            step = f" Step {self.pop()}" if op == "ForStep" else ""
            last, first, var = self.pop(), self.pop(), self.pop()
            self.say(f"For {var} = {first} To {last}{step}")
        elif op == "ForEach":
            group, var = self.pop(), self.pop()
            self.say(f"For Each {var} In {group}")
        elif op == "NextVar":
            self.items.append(self.pop())
            self.head = "Next "
        elif op in ("GoTo", "GoSub"):
            self.say(f"{op} {self.name(a[0])}")
        elif op == "Label":
            self.say(f"{self.name(a[0])}:")
        elif op == "LineNum":
            self.say(f"{self.name(a[0])} ")
        elif op == "OnError":
            self.say("On Error " + ("Resume Next" if flags == 1 else "GoTo 0" if flags == 2 else f"GoTo {self.name(a[0])}"))
        elif op == "Resume":
            self.say("Resume" + (" Next" if flags == 1 else "" if flags else f" {self.name(a[0])}"))
        elif op in ("OnGoto", "OnGosub"):
            labels = [self.name(x) for (x,) in struct.iter_unpack(self.m.b.end + "H", a[0][:len(a[0]) // 2 * 2])]
            self.say(f"On {self.pop()} {'GoTo' if op == 'OnGoto' else 'GoSub'} {', '.join(labels)}")
        elif op == "QuoteRem":
            text = a[1]
            for count, column in reversed(list(zip(self.breaks[::2], self.breaks[1::2]))):
                if column & 0x8000:                           # a comment that goes on in the next line: where it is cut
                    text = text[:0x10000 - column] + b" _\n" + text[0x10000 - column:]
            self.comment(a[0], "'" + text.decode(self.p.codec, "replace"))
        elif op == "Rem":
            self.say("Rem" + a[0].decode(self.p.codec, "replace"))
        elif op == "Reparse":                                 # a line that does not compile, kept as it was written
            self.line["indent"] = 0
            self.say(a[0].decode(self.p.codec, "replace"))
        elif op == "LineCont":
            self.breaks = [x for (x,) in struct.iter_unpack(self.m.b.end + "H", a[0][:len(a[0]) // 2 * 2])]
        elif op == "Option":
            self.say(f"Option {_OPTIONS[flags]}" if flags < len(_OPTIONS) else "Option ?")
        elif op == "RaiseEvent":
            args = self.args(a[1])
            self.say(f"RaiseEvent {self.name(a[0])}" + (f"({args})" if args else ""))
        elif op in ("Mid", "MidB"):
            value = s.pop(0) if s else self.pop()
            got = self.many(len(s))
            while got and not got[-1]:
                got.pop()
            self.say(f"{op}{_SUFFIX.get(flags, '')}({', '.join(got)}) = {value}")
        elif op in ("LSet", "RSet"):
            target, value = self.pop(), self.pop()
            self.say(f"{op} {target} = {value}")
        elif op == "Erase":
            self.say(f"Erase {self.args(a[0])}")
        elif op == "Name":
            new, old = self.pop(), self.pop()
            self.say(f"Name {old} As {new}")
        elif op in ("Dim", "DimImplicit", "VarDefn", "Redim", "RedimAs", "FuncDefn", "FuncDefnSave", "EventDecl", "Type",
                    "MemRedim", "MemRedimAs", "MemRedimWith", "MemRedimAsWith", "DefType", "Implements", "LbConst"):
            self.declare(op, flags, a)
        else:
            self.files(op, flags, a)

    def comment(self, column: int, text: str) -> None:
        self.flush()
        if not "".join(self.parts).strip():
            self.line["indent"] = column
        self.remark = (column, text)

    def files(self, op: str, flags: int, a: list[Any]) -> None:
        """Open, Print #, Input #, Get and the rest of the file statements."""
        s = self.stack
        if op == "Open":
            mode, access, lock = a[0] & 0xFF, a[0] >> 8 & 15, a[0] >> 12
            kind = next((n for bit, n in ((1, "Input"), (2, "Output"), (4, "Random"), (8, "Append"), (32, "Binary")) if mode & bit), "?")
            size, channel, path = self.pop(), self.pop(), self.pop()
            text = f"Open {path} For {kind}"
            if access:
                text += " Access " + {1: "Read", 2: "Write", 3: "Read Write"}.get(access, "?")
            if lock:
                text += " " + {1: "Lock Read Write", 2: "Lock Write", 3: "Lock Read"}.get(lock, "Shared")
            self.say(f"{text} As {channel}" + (f" Len = {size}" if size else ""))
        elif op == "Close":
            self.say(f"Close {self.args(a[0])}")
        elif op in ("PrintChan", "WriteChan", "Input", "PrintObj"):
            who = self.pop()
            self.head = {"PrintChan": f"Print {who}, ", "WriteChan": f"Write {who}, ", "Input": f"Input {who}, ",
                         "PrintObj": f"{who}.Print "}[op]
            self.items = [""]
        elif op in ("PrintItemSemi", "PrintItemComma", "PrintItemNL"):
            self.items = [("".join(self.items) + self.pop() + {"S": "; ", "C": ", ", "N": ""}[op[9]])]
        elif op in ("PrintSemi", "PrintComma"):
            self.items = ["".join(self.items) + ("; " if op == "PrintSemi" else ", ")]
        elif op in ("PrintNL", "PrintEoS"):
            text = (self.head + "".join(self.items)).rstrip()
            self.head, self.items = "", []
            self.say(text)
        elif op == "InputItem":
            self.items = [x for x in self.items if x] + [self.pop()]
        elif op == "InputDone":
            self.flush()
        elif op == "LineInput":
            var, channel = self.pop(), self.pop()
            self.say(f"Line Input #{channel.lstrip('#')}, {var}")
        elif op in ("GetRec", "PutRec"):
            var, record, channel = self.pop(), self.pop(), self.pop()
            self.say(f"{op[:3]} {channel}, {record}, {var}")
        elif op == "Seek":
            where, channel = self.pop(), self.pop()
            self.say(f"Seek {channel}, {where}")
        elif op in ("Lock", "Unlock"):
            got = [x for x in self.many(len(s)) if x]
            self.say(f"{op} {got[0] if got else ''}" + (f", {' To '.join(got[1:])}" if got[1:] else ""))
        else:
            raise PcodeError(f"{op} has no text here")

    def declare(self, op: str, flags: int, a: list[Any]) -> None:
        """Variables, constants, types, procedures: their text is in the records of the module, not in the line."""
        records, wide = self.m.records, 4 if self.p.wide else 0
        if op in ("Dim", "DimImplicit"):
            words = [w for bit, w in ((4, "Global"), (8, "Public"), (16, "Private"), (32, "Static")) if flags & bit]
            if flags & 1:
                words.append("Const")
            self.head = " ".join(words or ([] if op == "DimImplicit" else ["Dim"])) + (" " if words or op == "Dim" else "")
        elif op == "VarDefn":
            at = a[0]
            kind = records.u32(at + 12 + wide)
            text = ("WithEvents " if flags & 0x20 else "") + self.p.name(records.u16(at + 2))
            shown = records.u8(at) & 0x20
            if flags & 2:                                     # a constant, and its value
                value = self.pop()
                self.items.append(text + (f" As {self.type_of(kind & 0xFFFF001F)}" if shown else "") + f" = {value}")
                return
            array, fixed = self.shape(kind)
            if array:
                inner = records.u16(kind + 6)
                fixed = inner & 0x3F == 0x20
            size = f" * {self.pop()}" if fixed else ""
            text += f"({self.bounds()})" if array else ""
            if shown:
                text += " As " + ("New " if records.u8(at + 1) & 0x20 else "") + self.type_of(kind) + size
            self.items.append(text)
        elif op in ("Redim", "RedimAs", "MemRedim", "MemRedimAs", "MemRedimWith", "MemRedimAsWith"):
            owner = "" if op.startswith("Redim") else "." if op.endswith("With") else self.pop() + "."
            limits = self.many(2 * a[1])
            pairs = [f"{low} To {high}" if low else high for low, high in zip(limits[::2], limits[1::2])]
            text = f"{owner}{self.name(a[0], flags & 15)}({', '.join(pairs)})"
            if "As" in op:
                text += f" As {self.type_of(a[2])}"
            self.head = "ReDim Preserve " if flags & 16 else "ReDim "
            self.items.append(text)
        elif op in ("FuncDefn", "FuncDefnSave", "EventDecl"):
            self.say(self.procedure(op, flags, a[0]))
        elif op == "Type":
            word = "" if not flags & 1 else "Public " if records.u16(a[0] + 18) & 1 else "Private "
            self.say(f"{word}{'Enum' if flags & 2 else 'Type'} {self.p.name(records.u16(a[0] + 2))}")
        elif op == "Implements":
            self.say(f"Implements {self.p.name(records.u16(a[0] + 2))}")
        elif op == "LbConst":
            self.say(f"#Const {self.name(a[0])} = {self.pop()}")
        else:
            raise PcodeError(f"{op} has no text here")

    def bounds(self) -> str:
        """The dimensions of an array: a lower limit and an upper one for each."""
        limits, self.stack = self.stack, []
        if len(limits) % 2:
            raise PcodeError("the instructions do not make a statement")
        return ", ".join(f"{low} To {high}" if low else high for low, high in zip(limits[::2], limits[1::2]))

    def shape(self, kind: int) -> tuple[bool, bool]:
        """Is the type an array, a string of fixed length?"""
        if kind >> 16 == 0xFFFF:
            return False, False
        what = self.m.records.u8(kind)
        return what & 0x1F == 0x1B, what & 0x3F == 0x20

    def type_of(self, kind: int) -> str:
        """The name of a type: a built-in one, or what its record says."""
        if kind >> 16 == 0xFFFF:
            if kind & 0x80 and kind & 0x1F in (3, 20):
                return "LongPtr"
            if kind & 0x1F == 0x18:
                return "Any"
            if kind & 0x1F not in _TYPES:
                raise PcodeError(f"unknown type 0x{kind & 0xFFFF:X}")
            return _TYPES[kind & 0x1F]
        what = self.m.records.u8(kind)
        if what & 0x3F == 0x20:
            return "String"
        if what & 0x1F == 0x1B:                               # an array: the type of its elements follows
            inner = self.m.records.u16(kind + 6)
            return self.type_of(0xFFFF0000 | inner if inner & 0x3F not in (0x1D, 0x20) else kind + 6)
        if what & 0x1F == 0x1D:
            return self.type_name(self.m.records.u16(kind + 2))
        raise PcodeError(f"unknown type record 0x{what:X}")

    def type_name(self, where: int) -> str:
        """A class, a form or a type of the project or of a library, with the library when it was written."""
        at = where // (8 if self.p.wide else 4) * 10
        name = self.m.objects.u16(at + 6)
        if not self.m.objects.u16(at + 2) & 0x100 and not self.m.objects.u8(at + 2) & 1:
            return self.p.name(name)
        n = self.m.qualified.u16(name)
        if not 1 <= n <= 8:
            raise PcodeError("unknown type name")
        return ".".join(self.p.name(self.m.qualified.u16(name + 2 + 2 * i)) for i in range(n))

    def procedure(self, op: str, flags: int, at: int) -> str:
        records, wide = self.m.records, 4 if self.p.wide else 0
        what, name = records.u16(at), self.p.name(records.u16(at + 2))
        tail = at + 36 + (4 if self.p.vba > 5 else 0) + 4 * wide
        last = tail + (24 if wide else 18)
        options, extra = records.u8(last), records.u8(last + 3)
        library = records.u16(tail + 8)
        declared = op != "EventDecl" and not options & 0x90 and library != 0xFFFF
        words = ["Public"] if flags & 4 else ["Friend"] if extra & 4 and self.m.is_class else [] if extra & 2 else ["Private"]
        if what & 0x80:
            words.append("Static")
        if declared:
            words += ["Declare", "PtrSafe"] if extra & 0x20 else ["Declare"]
        words.append("Event" if op == "EventDecl" else "Property Get" if what & 0x2000 else "Property Let" if what & 0x4000 else
                     "Property Set" if what & 0x8000 else "Function" if flags & 2 else "Sub")
        text = " ".join(words) + f" {name}"
        if declared:
            table = self.m.declarations
            raw = table.data[library + (32 if wide else 20):].split(b"\0", 1)[0].decode(self.p.codec, "replace")
            raw = f"#{table.u16(library + 4)}" if table.u16(library) & 1 else raw      # by its number in the DLL
            text += f' Lib "{self.p.name(table.u16(library + 2))}"' + (f' Alias "{raw}"' if raw and raw != name else "")
        args, where = [], records.u32(tail)
        while where not in (0, 0xFFFFFFFF) and len(args) < 256:
            if records.u16(where + 2) < 0xFFFE:               # (those are the value returned)
                args.append(where)
            where = records.u32(where + 20 + wide)
        rest = records.u8(last + 2) == 0x3F                   # the last one takes all the rest
        text += (" (" if declared else "(") + ", ".join([self.argument(x, wide, rest and x == args[-1]) for x in args]) + ")"
        if not what & 0x20:
            return text
        kind = records.u32(tail + 4)
        return f"{text} As {self.type_of(kind)}" + ("()" if self.shape(kind)[0] else "")

    def argument(self, at: int, wide: int, rest: bool) -> str:
        records = self.m.records
        kind, options = records.u32(at + 12 + wide), records.u16(at + 24 + wide)
        text = "Optional " if options & 0x200 else "ParamArray " if rest else ""
        text += "ByVal " if options & 4 else "ByRef " if options & 2 else ""
        text += self.p.name(records.u16(at + 2)) + ("()" if self.shape(kind)[0] else "")
        if records.u8(at) & 0x20:
            text += f" As {self.type_of(kind)}"
        return text + (f" = {self.pop()}" if options & 0x400 else "")      # the first default is on top


# --- the whole document --------------------------------------------------------------------------------

def _listing(project: _Project, op: str, flags: int, args: list[Any], kinds: str) -> str:
    """One instruction, as text."""
    out = [op + (f"/{flags}" if flags else "")]
    for kind, a in zip(kinds + "w" * len(args), args):
        out.append(project.name(a) if kind == "n" else repr(a.decode(project.codec, "replace")) if isinstance(a, bytes) else f"0x{a:04X}")
    return " ".join(out)


def _key(line: str) -> str:
    """A line for comparing: neither spaces, nor capitals (the editor changes them), nor where it is broken count."""
    parts = re.split(r'("[^"]*")', re.sub(r"[ \t]_\r?\n[ \t]*", " ", line))
    return "".join(p if i % 2 else re.sub(r"\s+", "", p).lower() for i, p in enumerate(parts))


def _source_lines(source: str) -> list[str]:
    """The lines of a module's source that are code: broken lines in one piece, without its Attribute lines."""
    out: list[str] = []
    for line in source.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if out and re.search(r"[ \t]_$", out[-1]):
            out[-1] += "\n" + line
        elif not line.startswith("Attribute "):
            out.append(line)
    return [x for x in out if x.strip()]


def _module(project: _Project, stream: bytes, info: dict[str, Any], decompress: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"name": info["name"], "lines": 0, "unread": 0, "code": "", "listing": "", "source_lines": 0,
                           "only_pcode": [], "only_source": [], "error": ""}
    source = ""
    if info["offset"] is not None and info["offset"] < len(stream):
        try:
            source = decompress(bytearray(stream[info["offset"]:])).decode(project.codec, "replace")
        except Exception as exc:  # noqa: BLE001  (a stomped or damaged source)
            out["source_error"] = str(exc)[:200]
    theirs = _source_lines(source)
    out["source_lines"] = len(theirs)
    try:
        module = _Module(project, stream, info["class"])
    except (PcodeError, struct.error) as exc:
        out["error"] = str(exc)
        return out
    out["error"] = module.partial
    code: list[str] = []
    listing: list[str] = []
    kinds = dict(project.ops)
    known = True
    for n, line in enumerate(module.lines()):
        shown = [_listing(project, op, flags, args, kinds[op]) for op, flags, args in line["ops"]]
        listing.append(f"Line #{n}:" + "".join(f"\n\t{x}" for x in shown) + (f"\n\t; {line['error']}" if line["error"] else ""))
        if not shown and not line["error"]:
            code.append("")
            continue
        out["lines"] += 1
        try:
            if line["error"]:
                raise PcodeError(line["error"])
            code.append(_Line(module, line).text())
        except (PcodeError, IndexError, ValueError, struct.error) as exc:
            out["unread"] += 1
            code.append(" " * min(line["indent"], 80) + f"' [p-code not written back: {exc}] " + "; ".join(shown))
        known = known and "id_" not in code[-1]
    out["code"], out["listing"] = "\n".join(code), "\n".join(listing)
    if out["lines"] and not out["unread"] and not module.partial and not project.error and known:
        # what each side has and the other has not: a line repeated counts as many times as it is
        mine = [x for x in code if x.strip()]
        here, there = Counter(map(_key, mine)), Counter(map(_key, theirs))
        for lines, extra, key in ((mine, here - there, "only_pcode"), (theirs, there - here, "only_source")):
            for x in lines:
                if extra[_key(x)] > 0:
                    extra[_key(x)] -= 1
                    out[key].append(x)
    return out


def fuzzed(data: bytes) -> dict[str, Any]:
    """A project and a module out of any bytes, for ``scripts/fuzz.py``: 4 bytes of size, _VBA_PROJECT, the module."""
    size = int.from_bytes(data[:4], "little") % (len(data) + 1)
    project = _Project(data[4:4 + size].ljust(8, b"\0"), bool(size & 1), "cp1252")
    return _module(project, data[4 + size:], {"name": "M", "offset": None, "class": False}, bytes)


def _projects(parser: Any) -> Any:
    """(OLE file, folder of the VBA project, its dir stream) in a document opened by olevba's parser, whatever wraps it."""
    if parser.ole_file is None:
        for sub in parser.ole_subfiles or []:
            yield from _projects(sub)
        return
    for root, _project, where in parser.find_vba_projects() or []:
        yield parser.ole_file, root, where


def read(path: Path) -> dict[str, Any]:
    """The p-code of every module of a document: ``{"version", "bits", "modules": [...], "errors": [...]}``.

    Each module: ``code`` (the source written back), ``listing`` (its instructions), ``lines``, ``unread`` (lines given
    only as instructions) and what differs from the source it carries: ``only_pcode`` and ``only_source``."""
    from oletools.olevba import VBA_Parser, decompress_stream
    out: dict[str, Any] = {"version": "", "bits": 32, "modules": [], "errors": []}
    try:
        parser = VBA_Parser(str(path))
    except Exception as exc:  # noqa: BLE001  (not an Office document)
        out["errors"].append(str(exc)[:200])
        return out
    try:
        for ole, root, where in _projects(parser):
            try:
                info = _dir(decompress_stream(bytearray(ole.openstream(where).read())))
                project = _Project(ole.openstream(root + "VBA/_VBA_PROJECT").read(), info["wide"], _codec(info["codepage"]), info["mac"])
            except Exception as exc:  # noqa: BLE001
                out["errors"].append(f"{root or 'project'}: {exc}"[:200])
                continue
            out["version"], out["bits"] = f"VBA {project.vba} (0x{project.version:X})", 64 if project.wide else 32
            if project.error:
                out["errors"].append(project.error)
            for m in info["modules"]:
                stream = f"{root}VBA/{m['name']}"
                try:
                    data = ole.openstream(stream).read()
                except OSError as exc:
                    out["errors"].append(f"{stream}: {exc}"[:200])
                    continue
                out["modules"].append({"stream": stream, **_module(project, data, m, decompress_stream)})
    finally:
        parser.close()
    return out


def as_run(modules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Of a document's modules (olevba's, and those recovered from the p-code), the ones Office runs: the compiled
    code of a module takes the place of the source it differs from."""
    compiled = {m.get("stream") for m in modules if m.get("from_pcode")}
    return [m for m in modules if m.get("from_pcode") or m.get("stream") not in compiled]


def differs(module: dict[str, Any]) -> bool:
    """Does the module run something that its source does not show? (*VBA stomping*: the source removed or changed.)"""
    return bool(module["lines"]) and (bool(module["only_pcode"]) or not module["source_lines"])
