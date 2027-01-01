# Scripts

JavaScript / JScript (`.js` `.jse` `.mjs` `.cjs`), VBScript (`.vbs` `.vbe` `.wsf` `.wsc` `.sct`), HTA,
PowerShell (`.ps1` `.psm1`), batch (`.bat` `.cmd`) and Python (`.py` `.pyc`). The same engines
run on a script **wherever it hides**: a loose file, an email attachment, a macro, the command
of a shortcut, a PDF, an archive entry — and on the stages those scripts decode.

## How a script is analysed

0. **Content before extension.** A file named like a script (`.au3`, `.py`, `.pl`, `.ps1`, `.js`, `.vbs`,
   `.bat`…) has to be text to be read as one. UTF-16 with or without BOM, ANSI and encoded
   `.vbe` / `.jse` count as text. Binary content is reported (*disguised_binary*: the extension says
   one thing, the content another) and **not** read as code. Instead it goes down the binary path:
   - it is identified by its content (a PE, a ZIP, an OLE…);
   - the pieces embedded anywhere in it are carved out as children: a compiled AutoIt blob with junk
     in front, PEs cut to their real size, ZIP / 7z / CAB / OLE / PDF.

   In the case view, the **File** tab says the file is named like source but binary and lists what
   was carved (kind, offset, size); the script recovered from it (a decompiled AutoIt script) gets
   a direct tab, *AutoIt · script.au3*, with its code, decrypted strings and findings.

   Compiled AutoIt is always decompiled: AutoIt-Ripper (MIT) ships with DocuTraceX and reads the
   script also when there are bytes before its mark.

1. **Deobfuscate first.** Script Encoder output (`.vbe`, `.jse`, `VBScript.Encode` /
   `JScript.Encode` blocks in a page) is decoded by DocuTraceX's own decoder — every block, with
   its length and checksum checked. Encodings (Base64, hex, percent, char codes), XOR and compression
   layers, string tricks (concatenation, reversal, `replace`, format operators) and the usual
   obfuscators (obfuscator.io, JSFuck, Invoke-Obfuscation, DOSfuscation, PyArmor…) are peeled,
   layer by layer, with the recipe of each.
2. **Name the techniques.** The obfuscation techniques found are listed with their evidence.
3. **Sandbox.** JavaScript, VBScript and PowerShell also run in **isolated sandboxes** that only
   record what the script would do (downloads, files written, processes, registry) — nothing
   reaches the system or the network.
4. **Behaviour.** The clean code is matched against a behaviour catalogue (execution, download,
   persistence, defence evasion, injection, credential access, C2…) with ATT&CK techniques.
5. **Stages.** Every decoded or decrypted stage becomes a **nested child**, analysed by the
   engine that fits it — a JScript that drops a VBScript that runs PowerShell is followed to
   the end.

## PowerShell resolved statically

PowerShell is not only deobfuscated: it is **evaluated statically**, step by step, without running
it. The evaluator follows variables and here-strings, the script's own functions with their
parameters, loops (a XOR loop over a byte array), conditions, pipelines and the .NET calls
loaders use: `[Convert]::FromBase64String`, `Text.Encoding`, `Aes` / `RijndaelManaged` +
`CreateDecryptor` + `CryptoStream`, `GZipStream` / `DeflateStream`, `MemoryStream`, `SHA256`,
`Reflection.Assembly::Load` + `GetMethod` + `Invoke`, `ConvertTo-SecureString -Key`… What reaches
a call that **runs** code (`Invoke-Expression`, `ScriptBlock::Create`, `-EncodedCommand`),
**loads** bytes (`Assembly.Load`, a PE handed to a loaded assembly's method) or **writes** a file is a
stage in **Nested**, with its recipe (`here-string $P → base64 → aes-256-cbc(key $K, iv $V) → gzip`).
Code it runs is evaluated too, so a second layer's binaries come out under it.

- **Computed command names** are resolved like any value: `& ("Inv"+"oke-Expression")`, `-f`,
  `$env:ComSpec[4,15,25] -join ''`, `$PSHome` / `$ShellId`, backticks and case, `gcm I*e-E*n`,
  `Set-Alias` / `sal`, `$ExecutionContext.InvokeCommand.InvokeScript`, reversed strings, computed
  types and methods (`New-Object ('Net.Web'+'Client')`, `.('Down'+'loadString')`). Conditions that
  always give the same result are worked out; one that cannot be is followed both ways.
- **Downloads** are not fetched: a finding gives the URL (resolved even when built in pieces), the
  method and what the script would do with it (run it, load it, save it to a path and launch it)
  — get it and analyse it as a new case.
- **Dynamic call not resolved**: when a command's name, a type or the data a call gets depends on
  something that only exists on the victim's machine (a file, the registry, the computer or user
  name, the date) or the C2, it cannot be worked out from the script. A finding shows the
  expression, what it depends on and why; the rest of the script is still resolved.
- **Code that could not be worked out** (`<lang>_code_not_followed`): a script can hand to `eval`, `iex`, `exec`,
  `ExecuteGlobal`… a text that the evaluator did not get, because of a construction it does not know. The finding gives the
  line and what stopped the reading. When much of the script is packed text it is medium: the verdict is then
  *Inconclusive* instead of clean, and the line is also in *What could not be seen*.
- Bounded: steps, time and loop rounds (a `while ($true)` watch loop runs a few rounds).
- The **Resolution** tab (and a block in each script card) shows it: what the script runs, loads
  or writes, each stage's recipe step by step, the downloads, the calls not resolved and the trace.
  The Markdown report has the same in its Resolution section.

## Python resolved statically

Python is evaluated the same way: the source is parsed (never run) and the evaluator follows
assignments, functions and lambdas, comprehensions, loops (an in-place XOR over a `bytearray`),
conditions and the library calls droppers use: `base64` / `binascii` / `codecs` (rot13, hex),
`zlib` / `gzip` / `lzma` / `bz2`, `marshal`, PyCryptodome (`AES.new(key, AES.MODE_CBC, iv)`,
`unpad`), `cryptography` (Fernet, `Cipher`), `hashlib`, `bytes.fromhex`. What reaches `exec` /
`eval` / `compile`, `ctypes` (a buffer, `RtlMoveMemory`, `VirtualAlloc`), `subprocess` / `os.system`
(a `powershell -enc` becomes a `.ps1` stage) or `open(…, 'wb').write` is a stage in Nested with its
recipe; code it runs is evaluated too.

- **Computed names**: `getattr(__builtins__, 'ex'+'ec')`, `__import__('ba'+'se64')`,
  `getattr(module, name)` with a computed name.
- **Downloads** (`urllib`, `requests`) are reported with what the script does with them; a call
  whose name or data comes from the environment, a file or the network is a **dynamic call not
  resolved**, with why.

## JavaScript resolved statically

JavaScript and JScript are evaluated the same way, next to the V8 sandbox: the script is parsed
(never run) and the evaluator follows variables, closures, the script's functions (`call` /
`apply` / `bind`), arrays and objects, loops, `try` / `catch` and the string and array methods
obfuscators use (obfuscator.io's string array and rotation loop too). What reaches `eval`,
`Function`, `setTimeout("…")` or `document.write` is a stage in Nested with its recipe; bytes
saved with `ADODB.Stream` / `FileSystemObject` / `fs` are a written file with its path; commands
(`WScript.Shell.Run`, WMI `Win32_Process.Create`, `ShellExecute`, `child_process`) are followed
(`powershell -enc` → a `.ps1` stage, `mshta`, `certutil -urlcache`, `cmd /c`).

- **Decoders**: `atob`, `unescape`, `decodeURIComponent`, `String.fromCharCode(.apply)`, MSXML
  `bin.base64` / `bin.hex`, `ADODB.Stream` charset tricks, CryptoJS (AES with a passphrase or a
  key + IV, DES, TripleDES, RC4), pako, Node `Buffer` / `zlib` / `crypto.createDecipheriv`; XOR,
  add and subtract loops are named in the recipe (`xor(key k)`).
- **Today's language**: classes with private names, fields and `static` blocks, `async` / `await` (also at the
  top of a module), generators, `import` and `import()` (a `data:` address is one more stage), `?.` `??` `||=`,
  `BigInt`, `Proxy` / `Reflect`, Node's `vm` and `module._compile`, workers. Ciphers: Node `crypto` (AES-GCM,
  `scrypt`, `pbkdf2`, `hkdf`) and the browser's `crypto.subtle`, the one HTML smuggling uses.
- **.NET by COM** (JScript and VBScript): `System.IO.MemoryStream`, `System.Text.*Encoding`,
  `RijndaelManaged` and the other ciphers and hashes are computed; the program that
  `BinaryFormatter.Deserialize_2` loads in memory (DotNetToJScript) is a stage.
- **Events**: what a page, an extension or a library would call later (`onload`, `addEventListener`,
  `$(document).ready`, `onMessage`) is followed too, once.
- **Computed names**: `this['ev'+'al']`, `window[a+b]`, `[]['constructor']['constructor'](code)`,
  `new Function(…)`.
- A script that **reads its own file** (`WScript.ScriptFullName`) gets its own source; a
  clock / sandbox check that would quit is followed on.
- **Downloads** (`MSXML2.XMLHTTP`, `WinHttpRequest`, `fetch`, `http(s).get`) are reported with
  what the script does with them; a name that comes from the registry or an environment variable
  is a **dynamic call not resolved**, with why.

## VBScript resolved statically

VBScript is tokenised, parsed and walked here (there is no VBScript engine in the loop): `Dim` /
`ReDim` / `Const`, `Set`, the script's `Function` / `Sub` (`ByRef`, the function name as its return
value, `GetRef`), `If` / `Select Case`, `For` / `For Each` / `Do` / `While`, `With`, arrays,
`On Error Resume Next` and the built-ins obfuscators use (`Chr` / `ChrW` / `Asc`, `Mid`,
`StrReverse`, `Replace`, `Split` / `Join`, `Xor` / `Mod` arithmetic). What reaches `Execute` /
`ExecuteGlobal` / `Eval` is a stage, evaluated in turn; the COM objects are the same ones the
JScript evaluator follows (`WScript.Shell`, `ADODB.Stream`, MSXML `bin.base64`, `XMLHTTP`,
`FileSystemObject`, WMI `Win32_Process.Create`), and a `Declare`d memory API fed from an array
(`RtlMoveMemory`) loads those bytes. Loops are named in the recipe (`literal d → reverse → sub(7)`).

## Batch resolved statically

A `.bat` / `.cmd` is walked the way `cmd.exe` reads it: `%var%` when a line is read, `!var!` when
a command runs, `%var:~s,l%` / `%var:a=b%`, `set /a`, carets, `&` / `&&` / `||` / `|`, blocks,
`if` / `for` (`/l`, lists, `/f` over text or a file) / `goto` / `call :label`, and `cmd /c "…"` as
a line of its own. Files go to a virtual folder: `echo … > x.vbs` / `>>`, `type` / `more +N`,
`copy /b a+b c`, `certutil -decode` / `-decodehex` (its own file too: a base64 block after the
code). What it writes is a stage with its recipe (`the script's own file → base64 (certutil
-decode) → writes and runs`); what it launches is followed (`powershell -enc` / `-c`,
`echo … | powershell -`, `mshta`, `certutil -urlcache`, `bitsadmin`, `curl`), and a command read
from the machine (`for /f` over `reg query`) is a dynamic call not resolved.

A script that came out of an archive or an installer also sees **the files beside it**, and only those: the pieces that
`copy /b a+b+c`, `findstr /V` or `extrac32` join are put together, and the program they make goes to Nested. Lines that run
nothing, which some loaders write by the hundred between the commands, are left out.

## PHP, Perl, Ruby, Lua, Tcl, shell, AppleScript, AutoIt and AutoHotkey resolved statically

The languages without an engine of their own are evaluated too (nothing runs):

- **PHP, Perl, Ruby, Lua, AutoHotkey** share one interpreter with a profile per language (strings,
  comments, variables, blocks, operators) and its library: PHP webshells (`eval(gzinflate(base64_decode(…)))`,
  decoder names built at run time like `$f = 'base'.'64_decode'`, `str_rot13`, `strrev`, `assert`,
  `create_function`, `preg_replace('/…/e')`, `openssl_decrypt`, `$_POST` / `$_GET` as what the request
  carries), Perl (`decode_base64`, `pack` / `unpack`, `s///`, `tr///`, backticks, `open` + `print`,
  `IO::Socket::INET`), Ruby (`Base64.decode64`, `Zlib::Inflate`, `pack`, `map { … }.join`,
  `instance_eval`, `File.binwrite`, `Net::HTTP`), Lua (`load` / `loadstring`, `string.char`,
  `:reverse()`, `~` XOR loops, `os.execute`, `io.open`, and LuaJIT's FFI: `ffi.cdef`, `ffi.C` / `ffi.load`,
  `VirtualAlloc` memory filled with `ffi.copy` or byte by byte, run with `CreateThread`, a callback API or a
  `ffi.cast` to a function pointer → a binary stage) and AutoHotkey (`UrlDownloadToFile`, `Run`,
  `ComObjCreate("WScript.Shell")`, `FileAppend`, `DllCall` + `NumPut`).
- **Shell (sh / bash)** is read like a shell: quotes, `$var` / `${…}` expansions, `$(…)`, here-documents,
  pipes — `echo … | base64 -d | gunzip | sh`, `printf '\x…'`, `xxd -r -p`, `openssl enc -d`, `rev`,
  `tr`; `curl` / `wget` downloads (saved, made executable, run), `python -c` / `perl -e` stages and
  `/dev/tcp` reverse shells. The commands the other languages run (`system`, `os.execute`,
  backticks, `exec`) go through the same reading. `osascript -e '…'` (or `| osascript`) hands
  AppleScript to the next stage (`-l JavaScript`: JXA).
- **AppleScript** (macOS droppers and stealers): `set` / `copy`, `&`, `as text`, `quoted form of`,
  `ASCII character` / `character id {…}`, `reverse of characters of`, `text items` with
  `AppleScript's text item delimiters`, `items … thru …`, handlers (`on f(x)` … `return`) and `repeat`
  loops. What reaches `do shell script` (or Terminal's `do script`) goes through the shell reading
  (its downloads, `| sh`…), and its output is used when it can be worked out (`echo … | base64 -D`);
  what reaches `run script` is the next stage (an `.applescript` child). A dialog's answer, `the
  clipboard` and `path to …` stay unknown. Fake password dialogs (`with hidden answer`), commands
  run `with administrator privileges` and keychain reads are flagged.
  **JXA** (JavaScript for Automation, `osascript -l JavaScript`) goes through the JavaScript evaluator:
  `Application(…).doShellScript` / `doScript`, and the `$` Objective-C bridge after `ObjC.import` (`$.NSTask`
  with `/bin/sh -c`, `$.system`, `$.NSData` base64 and `dataWithContentsOfURL`, `writeToFile…`).
  A script that downloads something and runs it is a high finding (`js_jxa_dropper`), and a **compiled** JXA
  (`.scpt`) gives its source in Nested, with a note when the code is pushed out of sight with blank lines.
  A **compiled** script (`.scpt`, or any file with the `FasdUAS` header) is read without decompiling
  it: its literals and the commands it sends (event codes such as `syso`/`exec` = `do shell script`)
  are written out as a reconstruction that the same evaluator reads. A **run-only** script (saved
  without its source) is flagged. How the literals were joined is not recovered.
- **Tcl**: `[…]` / `$var` substitution, `eval` / `uplevel`, `binary decode`, `zlib`, `string reverse`
  / `map`, `format %c`, `exec`, `open` + `puts`, `http::geturl`.
- **AutoIt** runs the script's top level on the same evaluator that decrypts its strings: `Execute`,
  `Run` / `ShellExecute`, `InetGet`, `FileWrite`, `_Crypt_DecryptData` (key from `CryptDeriveKey`),
  and shellcode copied with `DllStructSetData` into `VirtualAlloc` memory and run with
  `CallWindowProc`. A program kept as encrypted text (RC4, usually with LZNT1) is opened with the strings of the script.

Each stage goes to Nested with its recipe (`base64 → inflate → eval`, `number array d → sub(9) →
eval`, `Binary → decrypt (CryptDeriveKey) → DllStructSetData`); a value read from the machine or the
request (`RegRead`, `$_POST`, `$env(…)`, a file) makes the call a dynamic call not resolved.

## What each language resolves (and where it stops)

| Language | Follows to a stage | Decoders | Stops at |
|---|---|---|---|
| PowerShell | `iex` / `ScriptBlock::Create` / `-enc`, `Assembly.Load`, `WriteAllBytes`, `Start-Process` | base64, AES / 3DES (`CreateDecryptor`), GZip / Deflate, `-bxor` loops, `SecureString -Key`, here-strings | values from the machine (registry, files, `$env:` that is not standard), the network, `Add-Type` C# it does not compile |
| Python | `exec` / `eval` / `compile`, `ctypes` memory, `subprocess`, `open().write`, threads and `asyncio`; through classes, generators, decorators, `match`, context managers | base64 / b85 / hex, zlib / gzip / lzma / bz2, `marshal`, PyCryptodome / `cryptography` (AES, Fernet…), XOR comprehensions, `itertools` / `functools` / `operator` | metaclasses, functions made from bytecode, C extensions, `pickle`, network data, imported modules not in the file |
| JavaScript / JScript | `eval` / `Function` / `setTimeout("…")` / `document.write`, `ADODB.Stream` / FSO / `fs` writes, WSH and WMI commands, `<script src>` added to the page, Node `http.get` callbacks, `NODE_OPTIONS`, `node -e`, `Bun.spawn` / `Bun.$`, `Deno.Command` | `atob`, `unescape`, `fromCharCode`, MSXML `bin.base64`, CryptoJS, pako, Node `zlib` / `crypto`, obfuscator.io, JSFuck / JJEncode / AAEncode | what depends on the content of a page or on what an event brings, anti-analysis that needs a real engine (the V8 sandbox covers part of it) |
| VBScript | `Execute` / `ExecuteGlobal` / `Eval`, the same COM objects as JScript, `Declare`d memory APIs; through `Class … End Class`, `Property` and `GetRef` | `Chr` / `Asc` / `Mid` loops, `StrReverse`, `Replace`, `Split` / `Join`, `RegExp` (`Execute`, `Replace`), MSXML `bin.base64` | `GetObject` of live objects |
| Batch | `cmd /c`, files written with `echo` / `certutil -decode` / `copy /b` / `more`, `echo … \| powershell -` | `%var:~s,l%`, `%var:a=b%`, `set /a`, `!var!`, `certutil -decode` / `-decodehex`, `findstr` / `find` / `more` / `sort` over its own file or one it wrote, also inside `for /f` | `for /f` over what only the machine prints, `reg query`, `set /p` (what the user types); lines over 8191 characters (cmd's own limit) |
| PHP / Perl / Ruby / Lua / AutoHotkey | `eval` / `assert` / `create_function` / `preg_replace /e`, `load`, `instance_eval`; commands; written files | base64, gz*, `str_rot13`, `strrev`, `pack` / `unpack`, `openssl_decrypt`, `s///`, `tr`, `string.char`, XOR loops | the web request (`$_POST`, `$_GET`), extensions / gems / rocks not in the file, object-oriented frameworks |
| Shell | `\| sh`, `eval`, `sh -c`, `bash <<<`, `python -c` / `perl -e`, written files, `curl` / `wget` | `base64 -d`, `gunzip` / `xz` / `bzip2`, `xxd -r`, `openssl enc -d`, `printf`, `rev`, `tr`, `sed s///`, arrays, `$[ ]` and `base#n`, `md5sum` / `cut -b`, files read back by glob | commands whose output only the machine knows (`uname`, `cat /etc/…`) |
| AppleScript | `do shell script` / `do script`, `run script`, `osascript -e` from the shell | `&`, `character id`, `ASCII character` / `ASCII number` loops, `reverse`, `text items` / delimiters, `quoted form of`, handlers | dialogs (what the user types), `the clipboard`, application objects (`tell application …` properties) |
| Tcl | `eval` / `uplevel`, `exec`, `open \|…`, `puts` | `binary decode`, `zlib`, `string reverse` / `map`, `format %c` | Tk widgets, packages not in the file |
| AutoIt | `Execute`, `Run` / `ShellExecute`, `InetGet`, `FileWrite`, shellcode in `VirtualAlloc` memory | the script's own decoder functions, `_Crypt_DecryptData`, `BinaryToString`, `StringReverse` | `Exit` at the top, UDFs from `#include`s not in the file |

**Encoders measured with the real tools** (harmless scripts, own URLs at `example.net`): the
evaluators read what these produce, every setting, and the URL comes out.

| Language | Tool and settings | Read |
|---|---|---|
| JavaScript | javascript-obfuscator (every preset, RC4 / base64 string arrays, control-flow flattening), JSFuck, JJEncode, AAEncode, js-confuser low / medium / high | all but js-confuser *medium* on a page (its anti-tamper layer runs out of time) |
| PowerShell | Invoke-Obfuscation: Token, String 1-3, the eight Encoding ones (ASCII, hex, octal, binary, `-bxor`, special characters, whitespace), Compress, AST, and the eight launchers | all, also 12 random variants of each |
| Shell | Bashfuscator, one and two layers, random mutators | everything the real `bash` runs (25 of 60: the rest is broken output of the tool) and 18 more |
| VBScript / JScript | `.vbe` / `.jse` (Script Encoder) | all |

What makes it work, for whoever writes the next one: an empty `"$@"` or `${*…}` is no word; a word of
PowerShell after `.` is a member (`$x.Length-1` is a subtraction); `[char]` digits add as codes; a
method without `()` prints its signatures; code handed to PowerShell in a variable, its input or the
clipboard of the `cmd` that starts it is the stage.

**Blind trials.** A blob no evaluator reached (the script decrypts it with a module it imports, a
native helper, a function the evaluator stops at) is tried with the script's own key material:
XOR with one byte or with its arrays and strings, RC4, AES and 3DES with its keys as written and
as their MD5 / SHA-1 / SHA-256, IVs zero, in front of the data or from the script. A trial counts
only when it turns into a file, text or compressed data that inflates; the recipe says which key
(`aes-256-cbc(key sha256('…'), iv zero)`). Base64 written backwards is read the other way. Each
blob has a fixed budget of trials.

**Limits.** Every evaluator stops at a budget of steps and seconds, and every value at the output
limit (64 MB): an endless loop, endless recursion, a string that doubles, a huge array or a
decompression bomb ends the evaluation in seconds — the rest of the analysis stands.

## Emulation (sandbox): always, only where static stops, or off

Static evaluation never runs a script. Three **emulators** do run its code, inside a hooked engine
with no network and no real disk: the **V8 sandbox** for JavaScript (plus **box-js** for JScript /
WSH), **box-ps** for PowerShell (when provisioned) and **ViperMonkey** for VBA / VBScript
(when PyPy is provisioned). One setting, next to
*Analyze at a time*, decides when they run:

- **always** — on every script (the default);
- **only when static stops** — only on a script whose static evaluation reached no stage and no
  download (and is obfuscated or has calls not resolved);
- **off (static only)** — never: no script code runs on the machine.

What an emulator saw is shown in the script's **Resolution**, under *Seen in the sandbox*, next to the
static result (and in the Markdown report); the layers box-ps deobfuscates go to **Nested** as a
stage (recipe `sandbox (box-ps) → layers`), like the V8 sandbox's decoded and dropped stages.

### box-js (JScript / WSH)

[box-js](https://github.com/CapacitorSet/box-js) (MIT) emulates the Windows Script Host objects a
JScript dropper uses — `WScript.Shell`, `Scripting.FileSystemObject`, `ADODB.Stream`,
`MSXML2.XMLHTTP`, WMI, the registry — and records the files the script writes, the commands it
runs, the URLs it asks for (never fetched) and the code it evals. It is provisioned like the other
emulators — by the setup and on start, with npm on the portable Node (about 60 MB, no build tools);
*Diagnostics → box-js (Node) → Retry* or `python scripts/setup_portable_python.py --component boxjs`
installs it again.

It follows the same setting, runs on top-level scripts that use WSH objects (a
page's own code is left to V8), and adds to the V8 result: *Seen in the sandbox* lists both, each row
marked with the emulator that saw it; the files it writes and the code it evals go to **Nested** with
the recipe `sandbox (box-js) → writes …` / `→ eval` (a file the static evaluation or V8 already has
stays once, with its recipe); a command it saw run raises a finding.

box-js runs the script's code inside Node's `vm2`, which is no longer maintained and has known
escapes. Like every emulator here, it is best run on an analysis machine; *off* keeps all of them
from running.

### Busy loops

Droppers compute a key in a loop of millions of rounds that only turns numbers, to outlast
emulators. The static evaluation stops such a loop after its share of the budget, marks what it
assigns as unknown and goes on with the rest of the script (what does not depend on it is still
resolved); the loop is listed as a *call not resolved* — "a busy loop against emulators: its result
is left to the sandbox" — and nothing is decoded with a made-up key. A loop that builds a string or
an array (a long decoder) is not cut.

## A script whose extension says nothing

A `.txt`, `.dat`, `.log` or a file with no extension that holds a script — on its own or inside
an archive, an attachment, an installer — is recognised **by its content**: PowerShell,
JavaScript, VBScript, batch, Python, Perl, PHP, Ruby, Lua, Tcl, shell, AppleScript, AutoIt or AutoHotkey, by
the constructs that belong to each (`[Convert]::` and `-bxor` are PowerShell; `Dim` and
`End Sub` VBScript; `@echo off` batch…). Long encoded blobs are left out of the judgement. Only
the engines of that language read it, so no VBScript or batch rule fires on PowerShell code, and
the stages it decodes are named after it (`decrypted_powershell-…`). A text whose language is
not clear goes through every engine, as before. Scripts are read whole up to 64 MB.

## Polyglots: a page that is also a program

An HTML page can be a program at the same time: the page sits where the language ignores it — a
Python triple-quoted string, a PowerShell `<# #>` comment, a `<!-- :` batch / HTA hybrid, a
`/* */` comment (JScript, AutoHotkey), Lua `--[[ ]]`, Ruby `=begin`, Perl `__END__` / POD,
AutoIt `#cs`, Tcl `if 0 { }`, a shell here-document, PHP blocks — and a portable interpreter
(`pythonw.exe notes.html`) runs the code around it. Whatever the file's extension, DocuTraceX
reports **an HTML page that is also a *language* program** (high when the code decodes, runs or
downloads), and the code — with the page replaced by a placeholder — becomes a nested child
analysed by that language's engine: layers peeled, the loader recognised, the payload carved.

AutoIt, AutoHotkey, Lua, Ruby, Perl, Tcl, shell, PHP and similar scripts have no engine of their
own: a **generic** one flags shellcode loaders (`DllCall` / ffi / Fiddle / Win32::API with
`VirtualAlloc`, `CallWindowProc`…), downloads, command execution, dynamic evaluation and
persistence, and hands their byte arrays and encoded literals to the stage carver.

These scripts are analysed the same way when they are **uploaded on their own** (`.au3`, `.ahk`,
`.lua`, `.rb`, `.pl`, `.tcl`, `.sh`, `.php`…). A **compiled AutoIt script** written without the
interpreter (`.a3x`: `AU3!EA05` / `EA06` blob) is recognised by its content whatever its name;
AutoIt-Ripper recovers the script (as it does for compiled AutoIt EXEs) and the generic engine
reads it. Next to it, a renamed `AutoIt3.exe` is still found by the *OriginalFilename* of its
version information (the same goes for the other portable interpreters).

**A compiled script is found wherever it begins** in the first megabyte of a file, and read up to 128 MB. When a loader keeps a
program after the end mark of the script, under a short XOR key that repeats (DarkGate), it is put right and goes to Nested
(`autoit_hidden_program`).

**Obfuscated AutoIt strings are decrypted statically.** Obfuscated AutoIt (DarkGate and other
loaders) hides every string behind the script's own decoder functions: `F("C4B2CAC7…", "key")`. A
small AutoIt evaluator built into DocuTraceX runs those decoders on their constant arguments and
puts the result back in the code (*script_strings_decrypted*). Calls nested inside calls are
resolved too.

- **What the evaluator can do:** only pure string and number work — loops, `StringMid`, `Chr`,
  `BitXOR`, `Dec`… — inside a step budget.
- **What it never does:** nothing outside its own values is reachable. `DllCall` returns zeros,
  file, registry, process and network functions do not exist, and a decoder that needs one is
  simply left as it was.

The rules then read the decrypted code, which brings up process hollowing, AMSI / ETW patching,
ntdll unhooking and checks for security products. The URLs and IPs become IOCs. The AutoIt tab
shows the decrypted code, and the original stays one click away.

**AutoHotkey** is covered the same way:

- `.ahk` scripts, and scripts with **no extension** recognised by their content (`#NoEnv`,
  `#NoTrayIcon`, `:=`…).
- EXEs compiled with **Ahk2Exe**: the script is taken from the `>AUTOHOTKEY SCRIPT<` resource. Old
  `JB01` ones go through AutoIt-Ripper.
- A renamed `AutoHotkey.exe` next to its script, even with no extension.
- `DllCall` is followed through simple variables (`lib := "x.dat"` then `DllCall(lib . "\Export")`).
  A script that loads a library it brought along and calls its export is reported (*script_dll_load*,
  high). The archive's finding names the DLL in the bundle and whether its export table has that
  function: the side-loading shape of AutoHotkey loaders.

**Shellcode with PEs inside.** When a loader's bytes are a short stub (`jmp` over a few bytes)
followed by PEs — a reflective loader DLL and the program it maps — each PE becomes its own
child, **cut to the size its headers give**. What lies after it (zeros, a repeated pattern,
word lists or CSS used to inflate the file past size limits) is left out and named in the
recipe, so only the real program is analysed. A PE kept **in memory layout** (each section at its RVA, the
way a reflective loader maps it — its imports only make sense like that) is rebuilt as a file
first, so the usual engines can read it and padding hidden in its resources is stripped too.

The code of AutoIt, Lua, Ruby, Perl, Tcl, shell or PHP scripts has its own **Script** tab, with
the lines the rules flagged, like the other languages.

## Tabs

??? abstract "JavaScript"

    ![JavaScript tab of sample_obf_techniques.js](../assets/shots/scripts/javascript.webp){ .shot }

??? abstract "PowerShell"

    Also folds the stages a loader decrypts with key material written in the script (XOR,
    AES with `[byte[]]` keys, GZIP / Deflate).

    ![PowerShell tab of sample_crypto_loader.ps1](../assets/shots/scripts/powershell.webp){ .shot }

??? abstract "VBScript"

    ![VBScript tab of sample_xor_loader.vbs](../assets/shots/scripts/vbscript.webp){ .shot }

??? abstract "Batch"

    ![Batch tab of sample_dosfuscation.bat](../assets/shots/scripts/batch.webp){ .shot }

??? abstract "Python"

    Source, `exec` chains of public obfuscators, and byte-compiled `.pyc` (rebuilt as
    pseudo-source by the own bytecode reader).

    ![Python tab of sample_dropper.pyc](../assets/shots/scripts/python.webp){ .shot }

!!! note "A text file of unknown type"
    goes through every script analyser too, so a dropper saved as `.txt` is not missed.
