# Tools, licences and configuration

DocuTraceX stands on the shoulders of many open-source projects. They are
installed into the portable toolchain under `tools/` by
`scripts/setup_portable_python.py` (or picked up from `tools/<tool>/`), never
into your own Python, and each one's raw output is kept next to its findings.
The **Diagnostics** tab shows which ones are available; a **Retry** button on a warning/failed check reinstalls just that component (`python scripts/setup_portable_python.py --component NAME` does the same from a terminal).

Several of these tools are being replaced by DocuTraceX's own code; both run side by side, and a
tool is only removed once the [parity report](parity-report.md) on a real corpus says it finds
nothing the own code misses.

## Credits

| Area | Projects |
|---|---|
| Type identification | libmagic |
| Office / VBA | oletools (olevba, oleid, mraptor, msodde, oleobj, rtfobj), own VBA p-code reader (`vba_pcode`), pcodedmp, pcode2code, ViperMonkey (on PyPy 2.7), msoffcrypto-tool, own XLM evaluator (`xlm_eval`), XLMMacroDeobfuscator, pyxlsb2, own shellcode / embedded-file scan (`embedscan`) |
| PDF | own object parser (`pdf_objects`), pikepdf, peepdf-3, pyHanko, pdfium, zxing-cpp |
| Email | extract-msg, dkimpy |
| Didier Stevens Suite | oledump (+ plugins), zipdump, emldump, rtfdump, 1768 (Cobalt Strike configurations) |
| Shortcuts | own MS-SHLLINK reader (`lnk_read`) |
| .NET | dnfile and dncil (MIT) — CLR metadata, CIL and the readable IL listing; ILSpy CLI `ilspycmd` (MIT) on a portable .NET 10 runtime (MIT) — C# of the prioritised methods, on demand; de4dot-cex (GPL-3.0) — renaming + control-flow clean-up of obfuscated assemblies before ILSpy, only as `-p un --strtyp none --preserve-tokens` (never decrypts strings, so it never invokes or emulates the sample's methods) |
| Go | GoReSym (Mandiant, MIT) — contrast for the own Go parser; Unicorn (GPL-2) — emulates only Garble's string-decoding closures, in a separate process |
| Code analysis | Rizin (LGPL-3.0) with rz-ghidra (LGPL-3.0, embedding the Ghidra decompiler, Apache-2.0), taken from the Cutter release bundle (GPL-3.0) — functions, pseudocode and disassembly of Go and native binaries. On Windows the Microsoft Visual C++ runtime DLLs that ship inside that same bundle (`vc_redist.x64.exe`) are unpacked next to `rizin.exe` (app-local, as Microsoft's redistribution terms allow), so nothing is installed system-wide |
| Decompiler | Kuna (Noelo Lab, Apache-2.0; a Rust port of Ghidra's decompiler) — preferred for the pseudocode of native PE / ELF functions when it is in `tools/kuna/`; rz-ghidra writes the ones it cannot. The pinned release is SHA-256-checked; Diagnostics says when a newer one is out, and Retry there installs it, checked against the SHA-256 GitHub publishes for the asset. Releases with its deobfuscation plane (VMProtect / Themida devirtualisation) are used with it on |
| Ret-hidden calls (Perses) | own (`codeanalysis/demutate.py`; the emulation in `demutate_emu.py`, a separate resource-limited process, so Unicorn — GPL-2 — is never imported by DocuTraceX): calls, import calls and jumps a code obfuscator hides behind `ret` (target built from constants plus the PEB's image base) are emulated stub by stub and rewritten as plain `call` / `call [slot]` / `jmp` in a copy with the same addresses, which Rizin and Kuna analyse instead of the original |
| Instruction mutation (Alcatraz) | own (`codeanalysis/peephole.py`, byte arithmetic only): in the section an obfuscator added, `lea r,[rip+X+K]; pushf; sub r,K; popf`, `mov r32,A` + `pushf; not/neg/add/sub/xor/rol/ror; popf` chains and `jmp $-1` overlapping a `call / jmp [import slot]` are folded back into the plain instruction in the same copy Rizin and Kuna analyse; then its control-flow flattening (blocks ending `push rax; pushf; mov eax, state` into a `cmp eax, state; jne; popf; pop rax; jmp block` dispatcher) is undone by jumping straight to each state's block |
| Binaries | pefile, LIEF, debloat, FLOSS, capa, UPX, AutoIt-Ripper, own Inno Setup reader and extractor (`inno_read`, `inno_extract`), innoextract (only for setups before 5.4.2), 7-Zip, own Nuitka onefile reader (`nuitka_read`), own ent8 reader (`ent8`), own FSG 2.0 / 1.0 reader (`fsg`), own MPRESS reader (`mpress`), own ASPack reader (`aspack`), own MEW reader (`mew`), own PECompact reader (`pecompact`), own RLPack reader (`rlpack`), own NSPack reader (`nspack`), own PEtite reader (`petite`), own Packman reader (`packman`), own WinUpack reader (`winupack`), own BeRoEXEPacker reader (`bero`), own JDPack reader (`jdpack`), own Yoda's Crypter reader (`yoda`), own EXE32Pack reader (`exe32pack`), own Eronana Packer reader (`eronana`), own eXPressor reader (`expressor`), own Enigma Virtual Box reader (`evb_read`, with an aPLib decompressor), Detect It Easy |
| Python / Java | own bytecode reader (`pyc_disasm`, CPython 2.7, 3.0 and 3.2–3.14), own class-file reader (`class_disasm`, JVM bytecode → pseudo-code), Kuna (Java source; it needs no Java runtime) |
| Scripts | own Script Encoder decoder (`script_encoder`, `.vbe` / `.jse`), STPyV8 (JavaScript sandbox), own obfuscator.io unpacker (`js_obfio`), box-js (on a portable Node), box-ps (on portable PowerShell Core) |
| Containers | py7zr, pyzipper, pycdlib |
| Machine Learning | LightGBM, the EMBER2024 models and feature extractor (Apache-2.0) |
| Registry | regipy (MIT) — hive identification, transaction logs and the artifact plugins; DuckDB (MIT) — the per-case registry database; the RECmd batch files of Eric Zimmerman (`Kroll_Batch.reb`, `DFIRBatch.reb`, MIT) — bookmarks and catalogue, downloaded into `tools/recmd/` and refreshed weekly |
| Rules | YARA (yara-python), pySigma with its CrowdStrike backend |
| Network checks | Playwright + Chromium, DB-IP (CC BY 4.0), iptoasn.com, the IANA TLD list, ProxyScrape |
| Web / AI | FastAPI, Uvicorn, Jinja2, the MCP Python SDK |

**Limits on the tools that parse a binary.** GoReSym, rizin and the Garble emulator run in their own
process with limits the system enforces, so a file crafted to exhaust memory or loop forever only stops
that tool. On Windows this is a Job Object: a per-process memory limit, a CPU time limit, and the tool is
killed if DocuTraceX closes. On Linux / macOS it is `RLIMIT_DATA` / `RLIMIT_CPU`. A watchdog also checks
the resident memory. The tool's record says its limits and which one stopped it (`limit_hit`: `memory` /
`cpu` / `time`), and the Go and code-analysis results show it as the error.

## Licences

DocuTraceX is Apache-2.0 and ships no GPL code. GPL/LGPL tools (pcodedmp,
peepdf-3, py7zr, box-ps and de4dot-cex — GPL-3.0 —, UPX, 7-Zip, Rizin / rz-ghidra, Unicorn) are installed into
the portable at provisioning time or picked up from `tools/`, and invoked as
separate processes, never shipped in this repository. PowerShell Core and Node
are MIT.
**Programs installed on the computer are never used** as analysis tools (its Node, 7-Zip, UPX…): only
what is in `tools/`, or, for the tools that accept one, what you point to yourself with a `DOCUTRACEX_*` variable. What belongs to Windows itself is
another matter: PowerShell to check signatures, WSL for Dynamic. `python run.py` provisions
the optional runtimes on start when they are missing; a failed attempt is not
repeated until the next update — press **Retry** in Diagnostics to try again.

**Versions.** Each downloaded tool has a fixed version, tested with DocuTraceX and checked by its hash. When an update
of DocuTraceX changes it, the next start replaces the installed one; if that fails, the installed one stays.
**Diagnostics → Tool versions** shows both. UPX and Detect It Easy are the exception: they are installed at their
newest release, and Diagnostics says when that was more than 30 days ago. Every week a GitHub task
(`scripts/tool_updates.py`) looks for newer versions of all of them and keeps one issue with the list; for Node.js,
PowerShell and 7-Zip it also opens the pull request (`scripts/tool_bump.py`), which is merged by hand.

## Optional components

ILSpy CLI and the .NET runtime it runs on (`--component ilspy`, ~30 MB in
`tools/dotnet/` + `tools/ilspy/`, the runtime checked against Microsoft's
SHA-512 and ilspycmd against the nuget.org catalog) and de4dot-cex
(`--component de4dot`, `tools/de4dot/`; a .NET Framework program, so Windows
only, or wherever Mono is installed) run only when you press **Decompile** in
the .NET view, each in its own process with a time limit (120 s) and a memory
cap (1 GB: a Job Object on Windows, the .NET GC heap limit for ILSpy).

FLOSS and capa are Mandiant's Python libraries (flare-floss 3.2.0, flare-capa 10.0.0)
installed into the portable Python, with capa's rules downloaded from their pinned tag into
`tools/capa-rules/`; `docutracex/vivtools.py` runs them so that **one vivisect analysis per
binary** is saved (`.tools_cache/viv/`, the last 6) and shared by FLOSS, capa, FLOSS tight
and Deep FLOSS instead of each tool analysing the binary again.

FLOSS, capa, ILSpy, de4dot, box-ps, the PE unpackers and
the Machine Learning family model (459 MB, `DOCUTRACEX_EMBER_FAMILY=1` at
install or the button in the Machine Learning tab) are optional: provisioned
when possible, skipped cleanly when absent.

## Configuration variables

| Variable | What it sets |
|---|---|
| `DOCUTRACEX_HOST`, `DOCUTRACEX_PORT` | where the web service listens (default `0.0.0.0:8000`: every interface, so other computers reach it at `https://<IP>:8000`, see [HTTPS](https.md); `127.0.0.1` keeps it local, on plain HTTP) |
| `DOCUTRACEX_CASES_DIR`, `DOCUTRACEX_YARA_DIR`, `DOCUTRACEX_CONFIG_DIR` | where cases, YARA rules and settings live |
| `DOCUTRACEX_MAX_CONCURRENCY` | analyses run at once (1–8) |
| `DOCUTRACEX_TIMEOUT_FACTOR` | multiplier for every analysis time limit (default 5) |
| `DOCUTRACEX_LOG_LEVEL` | log level (default `INFO`) |
| `DOCUTRACEX_SKIP_SETUP` | `1` skips the start-up provisioning checks |
| `DOCUTRACEX_PYTHON`, `DOCUTRACEX_PYPY`, `DOCUTRACEX_NODE`, `DOCUTRACEX_PWSH`, `DOCUTRACEX_CHROMIUM` | explicit interpreters / runtimes |
| `DOCUTRACEX_FLOSS`, `DOCUTRACEX_CAPA` (a standalone floss.exe / capa.exe instead of the libraries), `DOCUTRACEX_CAPA_RULES`, `DOCUTRACEX_BOXPS` | existing binaries / installs of those tools |
| `DOCUTRACEX_UPX`, `DOCUTRACEX_INNOEXTRACT`, `DOCUTRACEX_7Z`, `DOCUTRACEX_DIEC` | the PE unpackers |
| `DOCUTRACEX_FLOSS_TIMEOUT`, `DOCUTRACEX_CAPA_TIMEOUT`, `DOCUTRACEX_UNPACK_TIMEOUT` | per-tool time limits (before the factor) |
| `DOCUTRACEX_CA_BUNDLE` | extra CA bundle for network checks behind a TLS-inspecting proxy |
| `DOCUTRACEX_EMBER_FAMILY` | `1` downloads the optional ML family model at install |
| `DOCUTRACEX_AUTO_MODULES` | YARA, Machine Learning and C2 run on demand (their tabs); list any of `yara,ml,c2` to run them in every full analysis too |
| `DOCUTRACEX_RIZIN` | an existing `rizin` (with the rz-ghidra plugin) for the code analysis |
| `DOCUTRACEX_KUNA` | an existing `kuna` for the code analysis, or `off` to decompile with rz-ghidra only |
| `DOCUTRACEX_DOTNET`, `DOCUTRACEX_ILSPYCMD`, `DOCUTRACEX_DE4DOT` | an existing `dotnet` host, `ilspycmd.dll` and `de4dot.exe` for the .NET decompilation |
| `DOCUTRACEX_CODE_AUTO` | `0` turns the automatic code analysis off (default on) |
| `DOCUTRACEX_CODE_BUDGET_MIN`, `DOCUTRACEX_CODE_MAX_MIN`, `DOCUTRACEX_CODE_MEM_MB` | code analysis limits per binary: budget (30 min), hard limit while still producing (40 min), memory (3072 MB) |
| `DOCUTRACEX_GO_MEM_MB`, `DOCUTRACEX_GO_CPU_S`, `DOCUTRACEX_EMU_MEM_MB`, `DOCUTRACEX_EMU_CPU_S` | memory and CPU time limits, enforced by the system, for GoReSym (2048 MB, 300 s) and the Garble emulator (4096 MB, 300 s; Unicorn reserves about 1 GB up front). `0` turns one off. rizin gets an OS memory limit too (`DOCUTRACEX_CODE_MEM_MB`) |
| `DOCUTRACEX_CODE_CACHE`, `DOCUTRACEX_CODE_CACHE_MB` | reuse the code analysis of a binary already analysed in another case (on; `0` turns it off) and the cache size (2048 MB, oldest out first; under the cases folder, `.code-cache/`) |
| `DOCUTRACEX_CODE_OBJECTS`, `DOCUTRACEX_CODE_DECOMPILE` | binaries analysed per case (3) and functions decompiled automatically per binary (100; the rest on demand) |
| `DOCUTRACEX_CODE_FUNCTIONS` | functions listed per binary, at most (4000) |
| `DOCUTRACEX_CODE_DECOMPILE_FN_S`, `DOCUTRACEX_CODE_DECOMPILE_TOTAL_S` | seconds for the automatic decompilation: per function (90) and in all (600) |
| `DOCUTRACEX_CODE_DEVIRT_FN_S`, `DOCUTRACEX_CODE_DEVIRT_TOTAL_S` | the same for a program protected by VMProtect or Code Virtualizer, when Kuna devirtualises: per function (150) and in all (1200). To give it more than the 40 minutes of `DOCUTRACEX_CODE_MAX_MIN`, raise that one too |
