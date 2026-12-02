# Dynamic analysis (WSL) — preparing the sandbox

Samples run only inside a disposable copy of a dedicated, hardened WSL 2 distro. DocuTraceX checks the distro
but never changes it; you prepare it once:

1. `wsl --install Ubuntu-24.04 --name dtx-sandbox` — a distro only for this.
2. Download `prepare_dtx.sh` (Dynamic tab, or `GET /api/dynamic/setup/script`) and read it.
3. `type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -s` from cmd in the folder you saved it to
   (needs network this once; on stdin, so it does not depend on `/mnt/c`). To run it again later, turn the
   network back on for one boot first: `wsl -d dtx-sandbox -u root --exec sed -i "s/^command/#command/" /etc/wsl.conf`,
   `wsl --terminate dtx-sandbox`, run it, `wsl --terminate dtx-sandbox`.
4. `wsl --terminate dtx-sandbox`.
5. Run the checks (`GET /api/dynamic/distros/dtx-sandbox/checks`); all must pass.

What the script leaves:

| | |
|---|---|
| `/etc/wsl.conf` | `[automount] enabled = false`, `[interop] enabled = false`, `[network] generateResolvConf = false`, `[boot] systemd = false` and runs `/opt/dtx/boot.sh` (every interface but `lo` down, DNS-tunnel address removed, `/mnt/wslg`, `/tmp/.X11-unix` and `/mnt/wsl` unmounted) |
| `/etc/resolv.conf` | no nameserver |
| user `dtx` | non-root, no login shell, in no privileged group and not in sudoers; the runs use it |
| `/opt/dtx/speakeasy` | venv with `speakeasy-emulator` (PE / shellcode) |
| `/opt/dtx/qiling` + `/opt/dtx/qiling-rootfs` | venv with `qiling` and its rootfs (ELF) — separate venvs because they need different unicorn versions |

`/opt/dtx` is owned by root and not writable by `dtx`.

## Crear imagen

Once the checks pass, **Crear imagen** (`POST /api/dynamic/images {"distro": "dtx-sandbox"}`) stops the distro,
runs `wsl --export` in the background and writes `dtx-sandbox-<UTC stamp>.tar` with a `.json` manifest
(SHA-256, size, tool versions, checks passed). A distro that fails any check is refused. Images go to
`data/dynamic/` unless you change it (`PUT /api/dynamic/images/dir {"path": "D:\\dtx-images"}`);
`GET /api/dynamic/images` lists them and the export in progress. Every run will start from a fresh copy of an
image whose hash still matches.

## A run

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

Runs appear in **Tasks** (`type: dynamic`), one at a time (the others wait as *queued*), with a live counter
(time · phase · API calls · instructions · last API). **Cancel** is Stop: what was seen is kept. Results:
`<case>/dynamic/<task id>/run.json` and `dropped.zip`; `GET /api/dynamic/runs/<case>` lists them.

## The Dynamic tab

Off by default (**Enabled** switch; `PUT /api/dynamic/enabled`): while off nothing can be run or exported.
It lists the WSL distros (WSL 1 cannot be picked), runs the hardening checks with the fix for each failure,
shows the preparation steps and script, creates the image (only for a distro that passed every check), and
runs a sample — uploaded there (password, unwrap, static analysis too, time limit) or a file of a case — with
the runs in progress (live counter, Stop) and the finished ones of the case (`run.json`, `dropped.zip`).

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
MCP server a `get_dynamic` tool. `samples/windows-pe/sample_dynamic_inert.exe` exercises it end to end.

## Hardening checks

Blocking (all must pass): Windows drives, Windows programs, interfaces / default route, WSLg, `/mnt/wsl`,
a real connection / DNS attempt (internet, the nameservers, `example.com`) that must fail, no DNS-tunnel
address on `lo`, nothing listening, no systemd, `dtx` without privileges, `/opt/dtx` root-owned and not
world-writable, speakeasy and Qiling installed.

Warnings (`%USERPROFILE%\.wslconfig`, global to every distro, so they do not block): mirrored networking,
WSLg, DNS tunnelling, no memory cap.

Every run, on top of that, starts the emulator in its **own empty network namespace** (`unshare --net`: no
interface at all), with limits (`prlimit`: 512 processes, 4096 files, 4 GB per file, no core dumps) and as `dtx`
with no capabilities and `no_new_privs` (`setpriv`). None of this limits the emulation itself: speakeasy fakes
network, files and registry inside the emulator; Qiling's network syscalls simply fail. A run warns when other
WSL distros were running (they share the WSL VM and kernel).
