# Dynamic analysis (WSL) — preparing the sandbox

Samples run only inside a disposable copy of a dedicated, hardened WSL 2 distro. DocuTraceX checks the distro
but never changes it; you prepare it once:

1. `wsl --install Ubuntu-24.04 --name dtx-sandbox` — a distro only for this.
2. Download `prepare_dtx.sh` (Dynamic tab, or `GET /api/dynamic/setup/script`) and read it.
3. `type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -c "tr -d '\r' | sh"` from cmd or PowerShell in the folder you saved it to
   (needs network this once; on stdin, so it does not depend on `/mnt/c`). To run it again later, turn the
   network back on for one boot first: `wsl -d dtx-sandbox -u root --exec sed -i "s/^command/#command/" /etc/wsl.conf`,
   `wsl --terminate dtx-sandbox`, run it, `wsl --terminate dtx-sandbox`.
4. `wsl --terminate dtx-sandbox`.
5. Run the checks (`GET /api/dynamic/distros/dtx-sandbox/checks`); all must pass.

To start from scratch (a broken distro, or a clean one): delete its images first (Dynamic tab, **Delete** next to
each image; runs already done keep their results), then, in PowerShell:

```
wsl --list --verbose
wsl --terminate dtx-sandbox
wsl --unregister dtx-sandbox
wsl --shutdown
```

`--unregister` deletes the distro and its virtual disk for good; `--shutdown` closes every WSL distro you have
open. Then start again from step 1 (`wsl --install Ubuntu-24.04 --name dtx-sandbox`), run the checks and create a
new image.

**Parts.** By default the script installs every part. To keep the distro smaller, name the parts you want after
`sh -s --` (or in `DTX_PARTS`, comma-separated):
`type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -c "tr -d '\r' | sh -s -- base scripts"`.

| part | installs | runs |
|---|---|---|
| `base` | speakeasy + Qiling and its rootfs | Windows programs (PE), shellcode, Linux ELF |
| `scripts` | Node + box-js, STPyV8 (the WSH model), PowerShell + box-ps, winmock (lupa) | JScript, PowerShell, Lua, Python scripts; the evaluators (VBScript, batch, shortcuts, HTA…) use the image's Python |
| `dotnet` | Mono, mcs, Mono.Cecil | .NET assemblies |
| `java` | OpenJDK 21 + ASM | `.jar` |
| `python` | CPython 3.8–3.14 in `/opt/dtx/py` | Python bytecode of each version |

The hardening (worker user, `/etc/wsl.conf`, no network) is always done. Running it again with another part adds it
(nothing is removed). A missing tool is a **warning** in the checks that names the part that adds it; an image needs
at least one (*Something to run samples with*, blocking), records what it has, and a run of a type it cannot run
ends as `not_supported` saying which part to add (*Run prepare_dtx.sh again with the 'dotnet' part …, then create a
new image*).

What the script leaves:

| | |
|---|---|
| `/etc/wsl.conf` | `[automount] enabled = false`, `[interop] enabled = false`, `[network] generateResolvConf = false`, `[boot] systemd = false` and runs `/opt/dtx/boot.sh` (every interface but `lo` down, DNS-tunnel address removed, `/mnt/wslg`, `/tmp/.X11-unix` and `/mnt/wsl` unmounted) |
| `/etc/resolv.conf` | no nameserver |
| user `dtx` | non-root, no login shell, in no privileged group and not in sudoers; the runs use it |
| `/opt/dtx/speakeasy` | venv with `speakeasy-emulator` 2.2.0 (unicorn 2.1.4), PE / shellcode — pinned, tested versions |
| `/opt/dtx/qiling` + `/opt/dtx/qiling-rootfs` | venv with `qiling` 1.4.6 and its rootfs at a fixed commit (ELF) — separate venvs because they need different unicorn versions |

`/opt/dtx` is owned by root and not writable by `dtx`.

## Crear imagen

Once the checks pass, **Crear imagen** (`POST /api/dynamic/images {"distro": "dtx-sandbox"}`) stops the distro,
runs `wsl --export` in the background and writes `dtx-sandbox-<UTC stamp>.tar` with a `.json` manifest
(SHA-256, size, tool versions, checks passed). A distro that fails any check is refused. Images go to
`data/dynamic/` unless you change it (`PUT /api/dynamic/images/dir {"path": "D:\\dtx-images"}`);
`GET /api/dynamic/images` lists them and the export in progress. Every run will start from a fresh copy of an
image whose hash still matches.

**Delete** next to an image removes its disk (or tar), manifest and hash cache
(`DELETE /api/dynamic/images/{sha256}`). It is refused while a run uses that image or while it is being created;
runs already done keep their results and the record of the image they used.

## A run

The task shows each preparation step with its time ("verifying the image", "listing WSL distros", "importing
the disposable copy", "checking the copy", "starting the emulator"; the run's log keeps how long each took), and
**Stop** works during all of them: the sample never runs. The image's SHA-256 is computed in full once (at
creation, or the first run) and kept next to it with its size and modification time; while those are unchanged
it is not read again, any change brings the full check back. New images are **virtual disks** (`.vhdx`,
`wsl --export --vhd`): a run imports them by copying the file (`wsl --import --vhd`), much faster than
unpacking a tar. Older images (`.tar`) still work; an older WSL without `--vhd` gets a tar.

1. The image's SHA-256 is checked against its manifest; a mismatch is refused.
2. `wsl --import dtx-run-<id>` creates a throw-away copy and the hardening checks run again on it.
3. The sample is sent on stdin together with the runner script (nothing is written to the image, no Windows
   path is involved) and runs as `dtx`: speakeasy for PE and shellcode, Qiling for ELF. Default limit 30 min,
   up to 2 h; API sleeps are emulated, not waited.
4. Stop (or the time limit) asks the emulation to end and still returns everything seen so far; after 90 s
   without an answer the copy is terminated.
5. Always: `wsl --terminate`, `wsl --unregister` (its disk is deleted), `wsl --shutdown` — **this closes every
   WSL distro you have open** — and the run folder is removed. Leftover `dtx-run-*` copies are removed when
   DocuTraceX starts.

## Running a sample

- **From the Dynamic tab**: `POST /api/dynamic/upload` (file, password, `unwrap`, `minutes`, `static`). The case
  is marked `origin: dynamic`; with `unwrap` every sample inside the archive gets its own case and run. The
  static analysis runs too unless `static=false`.
- **A file of an existing case**: `POST /api/dynamic/runs {"analysis_id", "path" (case-relative, default the
  original), "minutes"}`.

Both take an optional `image` (its SHA-256; the Dynamic tab has a selector *in the image of*): with several
sandbox distros, each with its image, you pick which one the sample runs in. Default: the newest image.

Runs appear in **Tasks** (`type: dynamic`), one at a time (the others wait as *queued*), with a live counter
(time · phase · API calls · instructions · last API). **Cancel** is Stop: what was seen is kept. Results:
`<case>/dynamic/<task id>/run.json` and `dropped.zip`; `GET /api/dynamic/runs/<case>` lists them.

## Extended mode: scripts

A `.js` / `.jse` sample runs in **DocuTraceX's own WSH / ActiveX model** (the JavaScript tab's sandbox on
STPyV8, shipped with each run; box-js 1.9.29, while it is still in the image, runs next to it and the two are
compared — `boxjs_compare`) and a `.ps1` / `.psm1` on **PowerShell** (7.4.6) under winmock's adapter, whose
**recorders** log what the cmdlets would do instead of doing it (downloads — `Invoke-WebRequest`, `WebClient` —,
`Start-Process`, COM `Run`, file writes including `[IO.File]::WriteAllBytes`, kept as dumps, Run keys, scheduled
tasks, Defender exclusions, sleeps) and run every `Invoke-Expression` layer the same way; **box-ps** (pinned
commit), while it is in the image, runs next to it and the two are compared (`boxps_compare`). Both are installed
by `prepare_dtx.sh` in `/opt/dtx` (step 4). Unlike the emulators,
the script **really runs** there: box-js runs the JScript in Node with emulated WScript / ActiveX objects, box-ps
runs the PowerShell with its cmdlets and .NET calls replaced by recorders. That is why it only happens inside
the same disposable, isolated copy (no network, non-root, seccomp, namespaces): box-js is never given
`--download` (URLs are only pretended), shell commands are logged, not run.

The trace lists what the script did in order (URLs it fetched, files it wrote, commands it ran, registry,
environment probes), each with the line or object behind it. Files it wrote go to the run's dumps and to Nested
under the name the script gave them; the code it built and ran (box-js snippets, box-ps `layers.ps1`, every
deobfuscated layer) too. Big contents are cut down in the report, the files themselves are kept whole.

The checks show *box-js / PowerShell / box-ps installed* as warnings: without them PE and ELF runs still work,
but scripts are refused (*run prepare_dtx.sh again and create a new image*). An image created before extended
mode has none of them.

**Python bytecode** — a `.pyc`, or the entry script of a **PyInstaller** executable (extracted on the host with
its own modules and packages from the PYZ; the standard library is the sandbox's) — runs with winmock like a `.py`, as
bytecode on **the Python of its version**: `prepare_dtx.sh` installs CPython 3.8, 3.9, 3.10, 3.11, 3.12, 3.13 and
3.14 side by side in `/opt/dtx/py/3.X/` (python-build-standalone builds, each pinned by version and SHA-256), the
checks list them (*Pythons for bytecode*, a warning when one is missing or not the tested build) and the image
records them. The version is read from the bytecode's magic number (the `.pyc` header, PyInstaller's cookie,
py2exe's `pythonXY.dll`) and the runner starts winmock on that Python. When the image does not have it, the run
ends as `not_supported` and
says which version it needs and what to do: *run prepare_dtx.sh again and create a new image* (an image from before
several Pythons only has winmock's), or *update DocuTraceX* for a version newer than it knows. **Python 2.7** (old
PyInstaller / py2exe programs, 2.7 `.pyc`) has no standalone build, so `prepare_dtx.sh` builds CPython 2.7.18 from
python.org's source (pinned by SHA-256) into `/opt/dtx/py/2.7`. winmock is Python 3, so 2.7 bytecode runs under
`winmock27.py`, its recorders in Python 2: processes (`subprocess`, `os.system`, `os.popen`), the network (`urllib`,
`urllib2`, sockets), files written (kept), sleeps (skipped) and `ctypes.windll` on a small Windows model (memory it
allocates and fills is kept, the code a thread would start is kept, never run). A PyInstaller executable with no entry script
found is emulated as a PE, as before.

A PyInstaller program starts as it would on Windows: `sys.frozen`, `sys.executable` and **`sys._MEIPASS`**, the temporary
folder with **the files bundled in the executable**. A program or document it opens from there is kept as a dump.
Extension modules (`.pyd`) are native code of Windows and cannot load: a program that needs one (`Crypto`, `numpy`…)
stops there, and the trace says where.

**The Windows a Python script finds.** The interpreter runs on Linux, so winmock gives the script what it expects:

- **A drive `C:`** in the run's private folder, with the user's folders. What the script writes can be read, copied or
  started by it later; each file is kept. What it looks for and is not there (browsers' data, wallets) is recorded.
- **The environment** (`%APPDATA%`, `%TEMP%`…), `sys.platform`, `os.name`, `platform` and the user and computer names.
- **The registry** (`winreg`): keys and values are recorded, and what it writes can be read back.
- **Processes** (`subprocess`, `os.startfile`, `os.exec…`): recorded, never started. The script is told they ended well, with
  no output, so it goes on; the file they would start is kept.
- **The network**: every request with its URL and body (`urllib`, `http.client`, `requests`, sockets), always answered *no network*.
- **Sleeps** are skipped, and the clock moves as if they had happened.
- **Modules of Windows only** (`win32api`, `wmi`, `pynput`…): their calls are recorded and answered as done.

When the script ends with an error, the highlights say so, with the file and line: what comes after it was not seen.

In the static analysis a `.pyc` whose magic number is newer than every Python DocuTraceX knows gets an *info*
finding (*py_pyc_newer_python*): probably a new Python release, the recovered code may be incomplete. And next to the
check for a newer DocuTraceX (same switch in Settings, once a day) the latest python-build-standalone release is
read: a final 3.x that the newest image lacks shows a ⚠ in **Sandbox → Image** (update DocuTraceX for a version it
does not pin yet; run prepare_dtx.sh again for one it pins and the image predates). Nothing is downloaded from there.

A **py2exe** program (its code in the `PYTHONSCRIPT` resource, its library appended to the executable or next to it)
and a **cx_Freeze** program (a launcher next to `lib/library.zip` with its `<name>__main__.pyc` — run the
distribution's folder or ZIP, the library is placed next to the launcher) run the same way: the code goes to winmock
as it is, on the image's Python of the version they were built with (`pythonXY.dll`). **Nuitka** compiles the
Python to C: there is no bytecode, so the program is emulated as a PE.

**VBScript, batch files, shortcuts, HTA and WSF** (`.vbs`, `.vbe`, `.bat`, `.cmd`, `.lnk`, `.hta`, `.wsf` — a shortcut is recognised by its
header whatever its name) run on DocuTraceX's own evaluators (`resolve.vbs_eval`, `resolve.bat_eval`, the
launcher model of `resolve.commands`), shipped with the runner and run by the image's Python: nothing to install,
any image works. The evaluator really runs the script (loops, functions, `Execute`, `set` / `for` / `call`, the
WSH / ActiveX objects) against a model of Windows; commands, downloads, registry writes and written files are
recorded, never done. A `.vbe` is decoded first. A shortcut runs the command it holds: its target and arguments
go through the same launchers (`cmd /c a & b`, `powershell -enc`, `mshta`…); padding, oversized fields and data
appended after it are listed, the appended data is a dump. An HTA or WSF runs its `<script>` blocks in order, each on the evaluator of its language (VBScript or JScript, encoded blocks decoded first); the browser engine itself (an HTA's DOM events, mshta / IE exploits) is not there. The trace is in winmock's format (tool `evaluator`);
code the script builds and runs, files it writes and bytes it loads are dumps and go to Nested. An Office file
(`.doc(m)`, `.xls(m/b)`, `.ppt(m)`…) runs its **VBA macros**: the project is read on the host with olevba (as the
static analysis does) and run in the sandbox on the own VBA evaluator, entry points (`AutoOpen`, `Document_Open`,
`Workbook_Open`, control events…) with the document's text, properties, document variables, cells and form controls.
An Excel workbook with **Excel 4.0 (XLM) macro sheets** (XLS, XLSM, XLSB…) also runs them on the own XLM
evaluator in the sandbox: `Auto_Open` and the other entry points, `FORMULA` / `EVALUATE` rewrites, `CALL` /
`REGISTER` (a `URLDownloadToFileA` is a download, `ShellExecute` a launch), `EXEC` through the launcher model and
`FOPEN` / `FWRITE` files. A file with neither VBA nor XLM ends as `not_supported`; what Office itself does (DDE, OLE,
remote templates) is not run.

The same evaluators run **AutoIt** (`.au3`), **shell** (`.sh`), **PHP**, **Perl**, **Ruby**, **Tcl**, **AutoHotkey**
and **AppleScript**. Windows "launcher" files are read for what Windows would do with them: a **`.reg`** gives its
registry writes and deletions (a Run key is persistence in the Timeline), a **`.url`** the URL Explorer opens (a
`file://` / UNC target is a launch, a remote `IconFile` a credential leak), a **`.wsh`** the script it runs, a setup
**`.inf`** (cmstp) its `RunPre/PostSetupCommands` (through the launcher model), the scriptlets it (un)registers and its
`AddReg` entries, and a **`.msc`** the `javascript:` / `vbscript:` it hides in its strings (GrimResource) or its
`<script>` blocks, run on the evaluators. Compiled AutoIt (`.a3x`) is not run.

A **container** — ISO / IMG (UDF-only images too, whatever their name), ZIP / 7z / RAR / CAB / TAR (the usual archive passwords tried, one archive inside opened
too) or a OneNote page's embedded files — is opened on the host as the static analysis does, and the file a victim
would open in it runs with its own runner: a shortcut first, then a script, a program, the other launchers, a macro
document, a DLL; at the top of the image before a sub-folder. The rest of the container is placed next to it, each
file in its sub-folder (a program that opens `datos\factura.cfg` finds it); the DLL a shortcut launches
(`rundll32 factlib.dll,Start`) is recorded in *Processes*, not run: run it as the dropper does. The run says which file ran and lists the others; a container with
nothing a victim would run ends as `not_supported`. A **VHD / VHDX** is opened the same way with 7-Zip (`tools/7zip`, downloaded by the setup or by *Retry* on 7-Zip in Diagnostics; without it the run says so):
the files of its volume, the shortcut first.

A **CHM** (compiled HTML help, by extension or its `ITSF` header) has its pages extracted with 7-Zip on the host;
in the sandbox each page's `<script>` blocks run on the evaluators and the HTML Help control used as a launcher
(`clsid:adb880a6-…`, `Command=ShortCut`, `Item1=",cmd.exe,/c …"`, clicked by the page) goes through the launcher
model.

## The Dynamic tab

Every trace has a **Timeline**: what the run did, in order, as the events Windows would have logged — Sysmon
EventIDs 1 (process), 3 (network), 7 (image load), 8 / 10 (injection), 11 (file), 12 / 13 (registry), 22 (DNS),
23 (delete), plus 4104 (PowerShell script block), 4698 (scheduled task) and 7045 (service) — with Sysmon's field
names; a Run key, a scheduled task or a service is tagged *persistence*, a remote thread or write *injection*. There
is no event log in the sandbox (and Sysmon for Linux would only see the emulator's Python process): it is built from
the trace. Times are emulated, so entries carry their order (`Sequence`), not a time of day. **Download the
timeline** gives JSON lines (`timeline_<run>.jsonl`, `TimeIsSimulated: true`) for Timesketch, a SIEM or next to a
case's EVTX: **WinHound** (1.7.0+) loads it like an EVTX — each line on its real channel (Sysmon, PowerShell,
Security, System), the sample as `Image` / `ParentImage`, the PowerShell a run produced as the 4104 `ScriptBlockText`
— so its Sigma rules run on the dynamic run too. Runs traced before it get theirs when opened.

The **Not covered** sub-tab lists what Dynamic runs and what it cannot show (Office run by Office, the browser engine, installers, the kernel, child processes, user interaction, a live C2), what often fails (VM-based protectors, anti-analysis, macOS / Android) and what is planned, so a clean trace is not read as "harmless" in those cases.

Off by default (**Enabled** switch; `PUT /api/dynamic/enabled`): while off nothing can be run or exported. It is
split in three tabs, in the order you use them:

- **1 · Sandbox** — the WSL distros (WSL 1 cannot be picked), the hardening checks with the fix for each
  failure, the preparation steps and script; then **Crear imagen** (only for a distro that passed every check),
  the image folder and the images, each with **Delete**.
- **2 · Run** — *Upload a sample* (password, unwrap *auto* / *always* / *never* — auto opens a password-protected ZIP / 7z / RAR, or one holding only archives, and runs everything else as it is: an ISO / VHD / OneNote, a .jar, a frozen Python program, a document, a plain ZIP —, static
  analysis too, run together / main) or *Or a file of a case* (the file, and the case files to put next to it),
  with the box *As the dropper runs it* when the case is a dropper; *Options* shared by both (image,
  time limit, process memory dump, export, arguments); and the guide *Running a program that needs its DLLs or
  files*. Starting a run opens Results.
- **3 · Results** — the runs in progress (live counter, *no progress* notice, Stop; the tab shows how many are
  running) and the finished ones of the case picked there, each with its **Trace**, `trace.json`, `run.json`,
  `dropped.zip`, `memdump.zip`.

A case opened in Components shows **▶ Run in Dynamic** next to its name while the Dynamic tab is on (*… (as the
dropper does)* when the case is a dropper whose run can be proposed): it opens 2 · Run with that case picked.
The same button sits in a script's Resolution when it writes a program.

## Results

Each finished run keeps, in `<case>/dynamic/<task id>/`:

- `trace.json` — every API call (arguments, return value, PC, repeat count) with its category (injection,
  process, network, registry, file, memory, loading, crypto, anti-analysis, service, sync, discovery), the
  highlights (persistence keys are flagged), files / registry / network / processes / modules / memory events,
  the APIs resolved with GetProcAddress, in-memory strings, exceptions and errors;
- `dumps/` — code generated at run time, PE images found in memory and the files the sample wrote, each with
  its YARA rules and any C2 configuration found;
- IOCs seen in emulation (the emulator's own environment is left out). They are merged into the case IOCs with
  the tag *seen in emulation*.

The **Trace** button in the Dynamic tab shows it (category filters, search over the calls, downloads). The
Markdown export and the HTML / PDF report get a *Dynamic analysis* section with all of it, and the AI chat /
MCP server a `get_dynamic` tool (what is too long for its first answer is asked for by name: `part=timeline`). `samples/windows-pe/sample_dynamic_inert.exe` exercises it end to end.

## Hardening checks

On WSL's 6.6 kernel the `WSLInterop` registration is kernel-wide: another distro with interop (or WSL itself)
can register it for the whole VM even though the sandbox disables interop. That case is a warning, because a run
cannot use it (sockets hidden, Hyper-V sockets refused); closing the other distros clears it.

**Each run is isolated** is checked from inside a real run: the same launch chain with a probe instead of the
runner must see uid `dtx`, a read-only filesystem with a private `/tmp`, only `lo`, no WSLg, `/mnt/wsl` or
Windows mounts, nothing listening, no capabilities, `no_new_privs` and only its own processes. WSL mounts WSLg
and `/mnt/wsl` after the boot command, so the distro itself may show them (a warning); every run detaches
them in its own mount namespace. A listener owned by WSL's `init` (its DNS relay) is a warning too: a run has
its own empty network namespace and cannot reach it.

Versions other than the tested ones (speakeasy 2.2.0, Qiling 1.4.6) are a warning; `prepare_dtx.sh` installs
exactly those.

Blocking (all must pass): Windows drives, Windows programs, interfaces / default route, WSLg, `/mnt/wsl`,
a real connection / DNS attempt (internet, the nameservers, `example.com`) that must fail, no DNS-tunnel
address on `lo`, nothing listening, no systemd, `dtx` without privileges, `/opt/dtx` root-owned and not
world-writable, at least one part installed (speakeasy, Qiling, the script tools, Mono or Java; each missing one is
a warning naming its part).

Warnings (`%USERPROFILE%\.wslconfig`, global to every distro, so they do not block): mirrored networking,
WSLg, DNS tunnelling, no memory cap. `wslconfig_dtx.ps1` (setup steps, `GET /api/dynamic/setup/wslconfig`)
sets `guiApplications=false`, `dnsTunneling=false` and `memory=4GB` (`-Memory` to change it; an existing cap is
kept), keeps the rest of the file and a backup: `powershell -ExecutionPolicy Bypass -File .\wslconfig_dtx.ps1`,
then `wsl --shutdown`. It runs on Windows: the sandbox itself has no access to `C:`.

Also blocking: the **kernel hardened against privilege escalation** (`user.max_user_namespaces=0`,
`kernel.unprivileged_bpf_disabled`, `kptr_restrict=2`, `dmesg_restrict`, `perf_event_paranoid`,
`fs.suid_dumpable=0`, protected links; and where the kernel has them `io_uring_disabled=2`,
`yama.ptrace_scope=2`, `kexec_load_disabled`, protected FIFOs / regular files, `sysrq=0`). `boot.sh` sets them
at every boot. **The WSL 2 kernel is shared by every distro**: while the sandbox is up (checks or a run) your
other open distros get these settings too (no user namespaces: rootless containers stop working) until the
next `wsl --shutdown`, which DocuTraceX runs after every analysis.

Warning too: WSL older than 2.0 (the in-box version, without security updates).

### Each run

Root is the one thing a sample must never reach: as root it could mount `C:` by hand or re-enable Windows
interop. So each run stacks, from the outside in:

1. `unshare --net --mount --pid --ipc --uts`: no interface at all, its own PIDs (it sees nothing else), its own
   mounts;
2. the whole filesystem **read-only**, a private `/tmp` and `/dev/shm` in memory, WSL's interop sockets
   (`/run/WSL`) hidden and an empty environment;
3. `prlimit`: 512 processes, 4096 files, 4 GB per file, no core dumps;
4. `setpriv`: user `dtx`, no capabilities, empty bounding set, `no_new_privs` (set-uid binaries do nothing);
5. **seccomp** in the runner, before the sample is read: `mount`, `unshare`, `setns`, `ptrace`, `bpf`,
   `perf_event_open`, `keyctl`, `userfaultfd`, `io_uring`, module loading, `kexec`, the new mount API,
   namespace-creating `clone`, `socket(AF_VSOCK)` (the Hyper-V socket WSL uses to reach Windows) and others are
   refused (x86_64 and aarch64; other architectures do not run). The filter is inherited across `execve`, so it
   also binds WSL's `/init` if a Windows program were started.
   If any layer cannot be applied, nothing runs.
6. **The run watches itself.** While it runs, the runner reads `/proc` of its own PID namespace every half second
   (no eBPF, no privileges): any process of the run that is not one of the tools it starts itself (`python*`,
   `mono`, `mcs`, `java` / `javac` / `jar`, `node`, `pwsh`) and any network socket (TCP, UDP, raw) held by any of
   them is reported. With the emulators and models in place neither should ever happen, so each one is a
   **highlight** (category *escape*: *possible escape attempt / activity outside the emulator*, with the process'
   command line and parent, or the socket's addresses, state and owner) and the first **warning** of the run. Best
   effort: a process that lives less than half a second can be missed; unix sockets are not listed (the network
   namespace is empty anyway).

DocuTraceX reads at most 512 MB of output from a run (past that the run is killed), checks that the
disposable copy is really unregistered, and warns when other WSL distros were running.

None of this limits the emulation: speakeasy fakes network, files and registry inside the emulator, and
Qiling's network syscalls simply fail. WSL is not a VM per sample, though: escaping would take a bug in the
emulator **and** a kernel exploit that gets past seccomp. For samples you suspect are targeted, use a real
throw-away VM.

## Process memory dump and Nested

Tick **process memory dump** before running: besides the trace, the run keeps `memdump.zip` with every memory
region of the sample's process — its image, what it allocates or writes (`VirtualAlloc`…, heaps), the stack and
the regions it writes in a process it injects into — and none of the emulator's own (decoy system DLLs, PEB /
TEB / GDT / LDR, argument and environment blocks). Each region is a file plus `index.json` (address, size,
permissions, origin, tag), scanned with the C2 extractors and YARA; its strings feed the IOCs, tagged *seen in
emulation (process memory dump)*. Limits: 256 MB per region, 2 GB raw, 200 MB compressed.

After a run that left dumps or memory regions, the case is **re-analysed**: they appear in **Nested** as
children (source `dynamic`, recipe = tool, image, run and where they came from — "process memory 0x50000
(allocation, rwx, api.VirtualAlloc…)" — the stack excepted) and get the whole static analysis: IOCs of their
whole content, deobfuscation, nested files, YARA, C2. `samples/windows-pe/sample_dynamic_unpack.exe` shows it.

## DLLs and .NET

After `DllMain` (and TLS callbacks) speakeasy runs the module's exported functions with placeholder arguments.
DocuTraceX decides which: with **export** set (name or `#ordinal`, like `rundll32 dll,Export`) only that one;
empty, the likely ones first (`DllRegisterServer`, `DllInstall`, `ServiceMain…`, `Start…`, `Run…`, `Init…`…)
then the rest in table order, up to 20. Forwarded and data exports are skipped. The trace's *Exports* section
lists what ran and how many did not (also a highlight), so a side-loading DLL with 100+ copied exports is not
silently cut. An unknown export fails the run with the list of exports.

A file with no runner (a document, archive, installer…) is not emulated as shellcode either:
the run ends as `not_supported` at once. Raw shellcode is recognised as such, or by naming it `.bin`.

A **Java archive** (`.jar`) runs on the JDK (installed by `prepare_dtx.sh`, with ASM) under DocuTraceX's agent
(`dynamic/DtxAgent.java`, compiled with `javac` at each run): every class the sample loads — its own and those it
defines from memory, which are kept as dumps — is rewritten as it loads, so `Runtime.exec` / `ProcessBuilder.start`,
`URL.openStream` / `openConnection`, file writes (`Files.write`, `FileOutputStream.write`), `Thread.sleep`,
`System.exit` and `defineClass` go to recorders: recorded, never done. `java.net.http.HttpClient.send` / `sendAsync` and `Files.copy` are recorded too, and a call made **by
reflection** (`Method.invoke`) of any of them goes through the same recorders. **Native code** never loads on Linux, so it is
answered by a model: `System.loadLibrary` / `System.load` are recorded (a DLL file it loads by path is kept); a
JNI `native` method gets a body that records its arguments (a `byte[]` it hands over is kept) and returns a default
value; **JNA** (`Native.load` / `loadLibrary` → a proxy of the interface, `Native.register` direct mappings) goes to a
small model of the Windows API like the .NET one — `VirtualAlloc` / `RtlMoveMemory` / `WriteProcessMemory` keep the
bytes, `CreateThread` / `CreateRemoteThread` / `QueueUserAPC` record the code they would run (kept, never run),
`CreateProcess` / `ShellExecute` / `WinExec` are launches, `URLDownloadToFile` a download. Sockets are refused by a socket
factory that records the address. An image without Java ends the run as `not_supported`.

A **.NET assembly** runs on **Mono** (installed by `prepare_dtx.sh`; speakeasy has no CLR and refuses .NET). Before
any of it runs, a small host (`dynamic/dtxnet.cs`, compiled with `mcs` at each run) rewrites its IL with Mono.Cecil:
every call to `Assembly.Load(byte[])` / `AppDomain.Load` / `LoadFile`, `Process.Start`, `WebClient` (download / upload),
`WebRequest.Create`, `File.WriteAllBytes` / `WriteAllText` / `Copy` / `Delete`, `RegistryKey.SetValue`,
`Thread.Sleep` and `Environment.Exit` goes to a recorder instead — recorded, never done; downloads return nothing
(there is no network), sleeps are skipped. An assembly it loads from memory is kept (a dump, then Nested), rewritten
the same way and run, so every stage of a crypter chain is seen.

**P/Invoke into Windows** (`[DllImport("kernel32.dll")]`, ntdll, user32, advapi32…) does not exist on Mono, so the
same rewrite gives every such `extern` a body that hands its arguments to DocuTraceX's model of the Windows API (in
`dtxnet.cs`, the same model as winmock's): `VirtualAlloc` / `VirtualAllocEx` / `HeapAlloc` get **real, non-executable
heap memory** (so `Marshal.Copy` into it works), `RtlMoveMemory` / `WriteProcessMemory` copy into it (writes into
another process are kept as dumps), `VirtualProtect` is recorded (*made executable*, in the model only),
`CreateThread` / `CreateRemoteThread` / `QueueUserAPC` / the `Enum*` callbacks and
`Marshal.GetDelegateForFunctionPointer` **never run anything**: the bytes they would run are kept as a dump
(*would run N bytes of code*), a pointer from `GetProcAddress` is named (*would run kernel32.LoadLibraryA in …: DLL
injection*). `CreateProcess` (with its `PROCESS_INFORMATION` filled), `OpenProcess`, `NtUnmapViewOfSection`,
`SetThreadContext`, `LoadLibrary`, `WinExec` / `ShellExecute`, `URLDownloadToFile` and `Sleep` are recorded; any
other Windows call is listed and answered 1. Out / ref arguments are written back. Externs into non-Windows
libraries still go to Mono (and are listed if they fail). A library with no entry point is loaded but not run. An image without Mono ends the run as `not_supported`
(run `prepare_dtx.sh` again and create a new image). `HttpClient` (`GetStringAsync`, `GetByteArrayAsync`, `GetStreamAsync`, `GetAsync`, `PostAsync`,
`SendAsync`) is recorded and answered empty. Calls made **by reflection** reach the recorders too: `MethodBase.Invoke`,
`Type.InvokeMember` and `Delegate.CreateDelegate` look the target up in the same table.

## MSI packages (Windows Installer)

msiexec is a Windows program and is not in the sandbox, so an `.msi` is read on the host, as the static analysis
reads it (`parsers.msidb` for the tables, olefile for the `Binary.*` and file streams, 7-Zip for files in a CAB), by
`dynamic/msirun.py`. Its **custom actions** — what an installer runs on purpose — are listed in the run
(`msi.actions`: name, type, what it runs, severity) and **one** runs with the runner it needs:

| custom action | runs on |
|---|---|
| VBScript / JScript: from the Binary table (5 / 6), installed with the product (21 / 22), inline (37 / 38), in a property (53 / 54) | the own VBScript / JScript evaluators (kind `msica`), with msiexec's `Session` standing in: `Session.Property("NAME")` answers from the Property table, what type-51 actions set and `CustomActionData` (the property named like the action); the entry function is called after the code, as msiexec does |
| EXE (2 / 18 / 50) and DLL (1 / 17, its entry point as the export) | speakeasy, with the package's other files next to it |
| command line (34) | recorded as the process msiexec starts, then on the batch evaluator (what it starts in turn) |

By default the riskiest runs (scripts and commands that look like what droppers do, then programs; the installer
builders' own DLLs last; ties in sequence order); to run another one, put its **name in Arguments**. Types 19, 35,
51 and nested installations (7 / 23 / 39) are listed, not run. What msiexec itself does — copy the files, write the
Registry table, services, shortcuts, the UI — does not happen (*Not covered*); the static analysis has it.

## macOS (Mach-O): evaluated, not run

Qiling 1.4.6 (the version in the image) was tried on Mach-O x86_64 with the rootfs commit `prepare_dtx.sh` pins
(`x8664_macos`):

- a **static** Mach-O (no `LC_LOAD_DYLINKER`, Qiling's own `x8664_hello_usercorn` test binary) runs: its BSD
  syscalls (`open`, `read`, `write`, `mmap`, `exit`) are traced;
- a **dynamically linked** one (`DYLDLINK`, Qiling's `x8664_hello`) stops before its first instruction: the loader
  needs `/usr/lib/dyld` and `libSystem.B.dylib`, which are Apple's and are not in the rootfs (they cannot be
  redistributed), so every call into the system libraries has nothing to land on.

Real macOS programs — and malware — are dynamically linked (macOS has no supported static linking; Go links
`libSystem` since 1.11), many are universal (fat) binaries or arm64 (Apple Silicon), which Qiling's macOS support
does not cover, and the interesting behaviour goes through Objective-C / Foundation / AppKit. A runner would only
work for test binaries and would give an empty trace for the samples that matter, which reads as "harmless". So
there is **no Mach-O kind**: a Mach-O (thin or universal, recognised by its header whatever its name) is not run —
before, one without an extension was emulated as raw shellcode — the run says why, the static analysis covers it,
and **Not covered** explains it. Scripts that target macOS (AppleScript, JXA,
shell, `.pkg` install scripts) still run on the own evaluators.

## Simulated network responses

The sample never reaches the network. A download normally gets the emulator's default data, so a loader that
fetches its next stage and checks it (an `MZ` header, a key, a decryption) gives up there. In **Run → Simulated
network responses** you add files from your PC and say which downloads each one answers:

- a part of the URL (`factura-sync.example.net/stage2`), the most specific choice;
- an extension (`.bin`): the URLs whose path ends in it;
- nothing: any URL. That one also answers raw sockets (winsock `recv`).

A part of the URL wins over an extension, and an extension over *any URL*. When none of your files answers a
download, **built-in inert answers by file type** do (on by default; the *built-in inert answers* box turns
them off):

| Download | Answer |
|---|---|
| `.exe`, `.scr`, `.com` | a PE32 that does nothing (its entry point returns 0) |
| `.dll`, `.ocx`, `.cpl` | a PE32 DLL whose `DllMain` returns TRUE |
| `.ps1`, `.js`, `.vbs`, `.bat`, `.hta` / `.html` | a harmless script of that language (a comment and one line) |
| `.zip` | a ZIP with a text file |
| `.png`, `.pdf` | a 1×1 PNG, an empty PDF |
| `.txt`, `.cfg`, `.ini`, `.json`, `.xml`, `.csv` | text, JSON, XML or CSV |
| `.py`, `.sh`, `.wsf`, `.psm1`, `.au3`, `.lua`, `.reg` | a harmless script of that language (a `.reg` with no keys) |
| `.docx` / `.docm`, `.xlsx` / `.xlsm`, `.rtf` | a Word document with one line, an empty workbook, an RTF with one line (no macros) |
| `.jar`, `.7z`, `.gz` / `.tgz`, `.tar` | a JAR with only its manifest, an empty 7z, a tar (gzip'd or not) with a text file |
| `.lnk`, `.url`, `.svg` | a shortcut with no target, an Internet shortcut to `about:blank`, an SVG with no script |
| `.cab`, `.rar` | a CAB with a text file (stored), an empty RAR5 |
| `.msi` / `.msp`, `.iso` / `.img` | **signature only**: the header a program checks (`D0 CF 11 E0…`, `CD001`) and nothing in it |

Each one carries the note *DocuTraceX simulated download: inert, made by the sandbox*. They let a loader go on
past "download, check it is a PE, write it, run it", so the rest of its behaviour shows. They are not what the
server sends, so a decision the sample takes on the content (a key, a configuration) can differ. The trace marks
them (*answered with a built-in inert file*), and files the sample writes with that content never go to Nested.
Other downloads (`.php`, `.bin`, no extension, GIF / JPG) get the emulator's usual answer. An MSI or ISO is opened by Windows programs the emulator does not run (`msiexec`, mounting the image), so the trace only shows that the sample launches them; the signature-only answers are for a sample that checks the file's header first. They answer WinInet and WinHTTP reads (`InternetReadFile`, `WinHttpReadData`) and
`URLDownloadToFile` / `URLDownloadToCacheFile`, which then write your file where the sample asked. What the
sample does next (it decodes the stage, writes it, loads it) shows in the trace, and the files it writes go to
**Nested**. The trace says which downloads were answered with which file (*download(s) answered with your
files*), or that none was asked for. Windows programs and shellcode only: box-js and box-ps only pretend their
downloads. API: `responses: [{"match", "name", "data_b64"}]` (or `"path"` of a case file) on
`POST /api/dynamic/runs`, and the same list as JSON in the `responses` field of `/upload`.

## What the emulator does not emulate

speakeasy answers 1 to an API it has neither a handler nor a declaration for, and on x86 pops four stack slots
as if it were stdcall. Windows APIs are mostly covered by its declarations (right argument count, a success
value); the C runtime is where it hurt: `feof` / `ferror` answering 1 right after `fopen` made every program that
reads a file in a loop give up at once (an interpreter reading its script said *cannot read*), and a cdecl call
handled as stdcall leaves the stack broken.

The runner adds, before the emulator starts, real handlers for the C runtime calls speakeasy lacks (a
newer speakeasy that has one keeps its own):

- files and streams: `feof`, `ferror`, `clearerr`, `rewind`, `_ftelli64`, `_filelengthi64`, `fgetwc`, `fgetws`,
  `_get_osfhandle`, `_dup`, `_dup2`, `_locking`, `_chsize_s`, `tmpfile`, `tmpnam`, `_tempnam`, `_wrename`,
  `_waccess_s`;
- directory, environment, processes: `_getcwd`, `_wgetcwd`, `_chdir`, `_wfullpath`, `_wgetenv`, `getenv_s`,
  `_putenv`, `_wsystem`, `_spawnl`, `_execl` (commands are shown, never run, and listed under *Processes*),
  `_kbhit`, `_getch`, `_getwch`;
- strings and numbers: `snprintf`, `vsnprintf`, `strtoll`, `wcstol`, `_i64toa`, `_ui64toa`, `_i64tow`, `_ultoa`,
  `strtok_s`, `wcstok_s`, `_strupr`, `_wcsupr`;
- time and runtime: `_ftime64`, `_mkgmtime64`, `ctime`, `_ctime64`, `asctime`, `_get_timezone`,
  `_set_abort_behavior`, `_fpreset`, `_resetstkoflw`;
- floating point computed with real doubles (xmm0–3 on x64, the stack on x86; the result in xmm0 / st(0)):
  `ldexp`, `frexp`, `modf`, `strtod`, `atof`, `sqrt`, `log`, `log10`, `exp`, `sin`, `cos`, `tan`, `atan`,
  `atan2` (LuaJIT parses every number literal of a script with `ldexp`: answered blindly, the script's constants
  were wrong); `pow`, `floor`, `ceil` and `fmod` come from speakeasy;
- other floating point (`strtof`, `difftime`, `_gcvt`…) and `bsearch`: the call returns with the stack intact but
  the result is not computed; they show as `≈name` in the highlight below.

Any other C runtime call without emulation still answers 1, but as cdecl (the caller cleans the stack). Every
API that fell back to a blind answer is recorded and highlighted in the trace (*N API(s) with no emulation
answered 1 blindly*), because what the sample did after them may not be what it does for real.

ntdll's `Nt*` / `Zw*` with no emulation answer `STATUS_NOT_IMPLEMENTED` instead of 1: a "success" with nothing
filled in sends callers round in loops, a failure is what they check for.

**Speed.** speakeasy's defaults hook every instruction three times (code coverage, memory access counts,
the instruction count): about 0.9 M instructions a second. The runs leave out the two the trace does not use and
count instructions a basic block at a time: about 7 M a second on the same code (measured on an x64 loop), with
the same counts and the dumps of code generated at run time kept. A sample that computes for a while (a decoder,
an interpreter running a script) gets about eight times further in the same time.

**Lua and Python scripts (extended mode: winmock).** A `.lua` or `.py` run as the main file goes to winmock: the
script runs with its own interpreter (LuaJIT 2.1 through lupa, or Python), at native speed, and every call it
makes into Windows through its native bridge (LuaJIT `ffi`, Python `ctypes`) is answered by one model of the
Windows API: memory (`VirtualAlloc`, copies, `VirtualProtect`), threads and callbacks (`CreateThread`,
`EnumSystemLocalesA`, a function-pointer cast — the code is **never run**: its bytes become a dump), processes
(`CreateProcess`, `VirtualAllocEx`, `WriteProcessMemory` — what is written into the other process becomes a dump,
`NtUnmapViewOfSection`, `ResumeThread`), the registry, files (written to the model, kept as dumps) and downloads
(recorded; there is no network). `os.execute` / `io.popen` / `subprocess` / `os.system` / sockets are recorded, not
done. A decoder that needs hours instruction by instruction in the emulator finishes in seconds. One model for
every language: a language adds an adapter for its bridge. Needs `prepare_dtx.sh` from this version (it installs
lupa in `/opt/dtx/winmock`) and a new image; the checks show *winmock installed*.

**What a script finds missing (winmock).** A script written for Windows stops at the first thing this Linux does not
have, and the trace would end there. For Python:

| It asks for | It gets |
|---|---|
| a module that is not installed (`psutil`, `pynput`, `PIL`, `discord`, `win32com`, `cv2`, `tkinter`…) | a stand-in that accepts everything: its calls are recorded, not done; a comparison such as *memory over 4 GB* is true, a list is empty |
| `Crypto`, `Cryptodome`, `cryptography` | real ciphers in Python (AES in every usual mode, ChaCha20, RC4, Fernet, PBKDF2, scrypt): what it decrypts is what it would decrypt on the victim's machine, and the key and the IV are in the trace. RSA, elliptic curves and DES are stand-ins |
| the network (`requests`, `urllib`, `http.client`, `socket`, `asyncio`, `smtplib`, `ftplib`, `imaplib`) | there is none: a request is answered *200, empty*, an address service answers `203.0.113.25`, a connection is accepted and closed. Requests with their body, mails and what is sent through a socket are recorded |
| a command that looks at the machine (`whoami`, `systeminfo`, `wmic`, `tasklist`, `ipconfig`…) | the answer of an ordinary office computer; nothing is started |
| the Windows API through `ctypes` | the same ordinary computer: screen, memory, user, folders; the mouse moves |
| paths, `os.environ`, `winreg`, DPAPI | a private drive C:, names without case, the usual registry values; DPAPI gives back what it was given (only the victim's Windows can open it) |

For PowerShell the script runs in the image's PowerShell 7, which on Linux has no drive C:, no registry, no WMI and
throws in every class that is only for Windows. It finds instead a Windows PowerShell 5.1:

| It asks for | It gets |
|---|---|
| `C:\…`, `HKCU:` / `HKLM:`, `$PSVersionTable`, `$env:…`, `[Text.Encoding]::Default` | a private drive and a registry with the usual values: what it writes can be read, copied and listed later. Names without case, 5.1 *Desktop*, the ANSI encoding |
| `[IO.File]`, `[IO.Path]`, `[Environment]`, `[Microsoft.Win32.Registry]`, `WindowsPrincipal`, `ProtectedData`… | the same names, answering as Windows does. It is told it runs as administrator, so what comes after that check is seen |
| `WebClient`, `WebRequest`, `HttpClient`, `TcpClient`, `Invoke-WebRequest`, BITS, `MSXML2.XMLHTTP` | *200, empty*, with the address, the headers and the body recorded; a download leaves an empty file, so the script goes on |
| `[Reflection.Assembly]::Load` | the program is kept as a dump and **not run**; its classes and methods exist, and calling them is recorded |
| `Get-WmiObject` / `Get-CimInstance`, services, tasks, Defender, COM objects, forms, screenshots | an ordinary office computer; what would change something is recorded |
| a program (`schtasks`, `reg`, `rundll32`…) or a cmdlet that is not here | recorded, with an answer when it only looks at the machine. A `powershell -enc …` or `-Command` it starts is run here too, as one more layer |
| jobs and runspaces | run in place, where they are recorded |

A `.js` of Windows Script Host is JScript, which is not quite JavaScript. What only JScript understands is rewritten
before it runs: `/*@cc_on … @*/` and `@if` (code that any other engine takes for a comment: a place to hide it), and
values given to a property with arguments (`http.Option(4) = 13056`). `VBArray`, named arguments, `SpecialFolders.Item`,
environment variables, usual registry values and the output of `whoami` and the like answer as on an ordinary computer.
The same model runs in the static analysis.

Lua gets the same drive, environment and commands, and LuaSocket / LuaSec answered in the same way. Two limits: what
the server would have sent is not known, so a script that runs it goes no further than recording the request; and a
script protected with PyArmor needs its own Windows DLL, so the trace says it is protected and nothing else.

**PowerShell on P/Invoke (extended mode: winmock).** A `.ps1` that declares `[DllImport]` externs through `Add-Type`
or calls through `Marshal.GetDelegateForFunctionPointer` goes to winmock's PowerShell adapter instead of box-ps: the
script runs in the image's PowerShell, `Add-Type` is shadowed so every extern becomes a method that asks the same
model over a pipe, allocations are real memory (so `Marshal.Copy` into them works) mirrored into the model before
each call, and a function pointer from `GetProcAddress` is a delegate that calls the model. What a thread would run
or a process would receive becomes a dump; commands, registry, files and downloads are events. Nothing native runs.
Scripts without P/Invoke keep going to box-ps.

**Node scripts on FFI (extended mode: winmock).** A `.js` that `require`s an FFI package (`koffi`, `ffi-napi`,
`node-ffi`) goes to winmock's Node adapter instead of box-js: it runs in the image's Node with those packages
replaced by stand-ins whose functions (`koffi.load(dll).func(…)`, `ffi.Library(dll, {…})`, function pointers) ask
the same model synchronously over a pipe. Addresses are the model's; buffers passed to a call are its bytes, so a
`RtlMoveMemory` of a payload and a `CreateThread` on it become a dump. Other `.js` keep going to box-js.

**A run that gets nowhere inside a script interpreter.** Malware often brings a legitimate interpreter (LuaJIT,
Python, AutoIt3, AutoHotkey, Node, PHP, Perl, Ruby, Tcl) and a script. When a run times out, or stops on a loop,
and the files run together hold such an interpreter (by file name, loaded module or `LoadLibrary`), its script —
the file the arguments name, else one with the interpreter's extension, else the biggest file that is not a
program — goes through the static evaluator (no execution). What it decodes becomes dumps of the run (YARA, C2,
Nested), and the trace says *the run ran out of time inside the Lua interpreter: its script … was resolved
statically instead*.

**Loops with no progress.** The same API called from the same place with the same arguments 2000 times, and no
new call in between, is a program going nowhere — usually an API the emulator answers wrong. If that API has no
real emulation (a blind answer, or speakeasy's answer from its signature: success, out buffers zeroed), its answer
becomes a failure (`FALSE`, `STATUS_NOT_IMPLEMENTED`, `NULL`) and the program usually moves on: the trace says so
(*went round X … answered 0x0 from then on*). Still going round, or round an API that is emulated, the run stops
right there (*run stopped: no progress — X called 2000 times …*) instead of waiting for the time limit, unless
real work happens between the calls (more than 5000 instructions a round).

`NtQueryVirtualMemory` / `ZwQueryVirtualMemory` (MemoryBasicInformation) are answered from the emulator's memory
map, as `VirtualQuery` is: a program that walks memory region by region (a loader looking for AMSI / ETW / EDR
code to patch, shellcode looking for a module) gets each region's base, size, state and protection and moves on.
Unanswered, it asked about address 0 until the run timed out.

Exception unwinding (`RtlUnwindEx`, `RtlVirtualUnwind`, `RtlLookupFunctionEntry`) is not emulated.
A program that raises an error and catches it (a C++ exception, or a Lua error in x64 LuaJIT through `pcall` /
`error`) goes wrong from that point. The trace says so in its own highlight. For a LuaJIT loader, the static
analysis of its Lua script follows the FFI calls (`ffi.C.VirtualAlloc`, `ffi.copy`, `CreateThread`) without
running it. That is also the way out when the script hides its payload behind a decoder written in Lua itself
(hundreds of KB decoded character by character): interpreted inside the emulator it can need more than the
run's time, while the static evaluator decodes it in well under a minute (big scripts get a bigger budget) and
gives the program it copies into memory (`ffi.copy (a PE image into memory)`) as a Nested child. Filler the
script never calls (decoy copies of a bytecode interpreter, say) costs nothing there, and is reported as
`<lang>_decoy_code` with its share of the script (JavaScript, VBScript, PowerShell, AutoIt and Python read it
from the text: functions nothing reachable names, even in a string).

Strings of the process memory dump feed the IOCs only when the run produced them: those already in the sample
or its files as they are on disk (a signed tool's own URLs, its PDB path) are left out, since static analysis
reports them, and a module image still byte-identical to how it was loaded is marked *(as loaded)*. YARA and the
C2 extractors still scan every region.

## An EXE with its DLLs and files

Some samples only work next to their files: a signed EXE that side-loads a malicious DLL, a loader that reads
its encrypted data file. Two ways to run them together:

- **Upload** an archive with **run together**: the file named in *main* (or the archive's only EXE) becomes the
  case, the rest is kept in the case's `companions/` folder;
- **A case**: pick the file to run and, in *with*, the other files of the case.

The runner puts them side by side in its private folder and the emulator's current directory
(`C:\Users\Public\Downloads`), so files opened by name are found there. Companion DLLs are mapped from those
files instead of speakeasy's stand-ins — for static imports and `LoadLibrary` alike, even for names speakeasy
has a decoy for (`version.dll`, `winmm.dll`…) — and their `DllMain` runs (*dependency_dll_entry*). The trace
lists the files and which DLLs were loaded (a *side-loading* highlight); the memory dump keeps their images.
Up to 64 files and 256 MB in all; only for Windows PE samples.

**Names.** A program finds its files by name, and dropped files often arrive under another one. Before the run,
a DLL whose name is clearly not its own (saved as `.exe`, or without `.dll`) takes the name in its export
directory; a DLL the main file imports that only carries a `1a2b3c4d_` hash prefix, or whose internal name is
that import, takes the imported name; a file named in the **arguments** that carries a hash prefix loses it. A
name that already fits is never changed (a side-loaded DLL can differ from its internal name on purpose). The
run warns about imports that neither the set nor Windows provides, and about Visual C++ runtimes
(`vcruntime140.dll`, `msvcp140.dll`…), which speakeasy only partly emulates: include the real ones when you have
them. Other files keep their names: take them from the dropper's static analysis (Nested, *wrote …*).

**Arguments.** The command line after the program, as the dropper launches it (`interpreter.exe script`, `/S`). The
emulated process gets `"C:\Users\Public\Downloads\<sample>" <arguments>` (GetCommandLine, argv) with that
folder as current directory, so a relative file name is found next to the sample.

**As the dropper runs it.** When the case is a dropper whose static analysis saw files written (Nested, *wrote
…*) and how they are started, picking the case in the Dynamic tab — or **▶ Run in Dynamic** at the top of the
case or in the script's resolution — shows the proposed run. The droppers it reads:

- **scripts**: JavaScript, VBScript, PowerShell, batch and the languages of the generic resolver (Python,
  AutoIt, AutoHotkey, Perl, PHP, Ruby, Lua, Tcl…), with what they launch (`WScript.Shell.Run`, `Exec`,
  `ShellExecute`, `Win32_Process.Create`, `Start-Process`, `subprocess` / `os.system`, AutoIt `Run`…);
- **Office macros**: resolved statically by DocuTraceX's VBA evaluator (what they write with `Open … Print #`,
  `ADODB.Stream`… and launch with `Shell` / `WScript.Shell.Run`), and by ViperMonkey where it runs;
- **shortcuts in a container** (ISO / IMG / ZIP…) that launch a file shipped next to them (`rundll32
  factlib.dll,Start`, `cmd /c start x.exe`): the files keep the names they have in the container.
- **installers** unpacked statically: Inno Setup's `[Run]` entries (`install_script.iss`) and
  NSIS's `Exec` / `ExecWait` / `ExecShell` / `nsExec::Exec` (`[NSIS].nsi` from 7-Zip), with the files the
  installer carries under their own names;
- **shell scripts** that write a Linux program and run it (`… > /tmp/.x; chmod +x /tmp/.x; /tmp/.x --id 7`): the
  ELF runs in Qiling with that command line as its arguments.

The proposed run is the
program it launches as main, the other files it wrote next to it under the names it gave them, and the rest of
the command line as the arguments (paths reduced to the file names, since everything sits in one folder).
`rundll32 x.dll,Export` and `regsvr32 x.dll` run the DLL with that export. Without a launch it proposes the only
program the script writes, and says the arguments were not seen. **Set up this run** fills the form; nothing
runs until you press Run. API: `GET /api/dynamic/plan/{case}`, then `POST /api/dynamic/runs` with its `names`.

**Not responding, and Stop.** While a run goes, the task shows its counters; when they do not move for 2 minutes
(no new API call, instruction count or phase) it adds *⚠ no progress … it may be stuck*, and the run keeps a note
of it. That is how a busy loop or a hung emulator looks. Stop reaches the emulator even inside its native loop (a
thread waits for the signal and calls unicorn's stop), so the run ends with everything seen so far. If the
emulator still does not come back within 30 s, the runner itself sends what it had (*Partial result*: report and
written files, no memory dump) and exits.
