# Getting started

## Requirements

Python **3.10 or newer, 64-bit**, with `pip`, on Windows, Linux or macOS (x86-64 or ARM64), and
Internet access the first time.

Only a light web service is installed on your Python (`fastapi`, `uvicorn`, `jinja2`,
`python-multipart`). Every analysis library runs on a separate **portable Python** that the
installer downloads into `tools/`, so your environment is never touched and its version never
limits the analysis. No compiler, Build Tools or Java needed.

## Install and run

```bash
python install.py             # once: sets everything up
python run.py                 # every time: checks for updates, then starts the app
```

Every `python run.py` first **checks GitHub for a new version** and asks
`Update X.Y.Z -> A.B.C? [y/N]`. On `y` it updates, re-provisions the toolchain
(new tools get installed) and starts; on `N` (or with no Internet) it simply starts.
Then open `https://127.0.0.1:8000`: the browser warns the first time, until it trusts DocuTraceX's
[certificate](https.md).

??? tip "Other ways to run it"
    ```bash
    python run.py --port 8001       # next to another local app
    python run.py --host 127.0.0.1  # this computer only (plain HTTP)
    python run.py --no-update       # skip the update check (offline, scripts)
    python run.py --update          # update without asking, then start
    ```
    By default it listens on every interface, so `https://<this machine's IP>:8000` works from
    another computer or a phone, always over [HTTPS](https.md). `DOCUTRACEX_HOST` /
    `DOCUTRACEX_PORT` environment variables work too.

    Prefer pip? `pip install -r requirements.txt` installs the web service, and `python run.py`
    heals the portable toolchain on start. `install.py --force` reprovisions it.

## Updating

`python run.py` already offers each new version when it starts (see above). To update without
starting the app — your cases, rules, settings and tools are kept:

```bash
python update.py            # check and update (asks first)
python update.py --check    # only check
python update.py --yes      # update without asking
```

Cloned with git? `git pull` works too.

**From the app.** When GitHub has a newer version, the version in the header lights up
(`v1.226.0 → v1.229.0`); click it to read what changes. To update, stop DocuTraceX and run
`python run.py` again — or, as admin, press **Update** next to it: DocuTraceX stops, runs
`python run.py --update` (updates without asking, re-provisions the toolchain) and starts again on
the same address; the page reloads by itself. On Windows the update shows in its own console
window; elsewhere it logs to `config/update.log`. After any update, the first page shows
**What's new** since the version you had ([CHANGELOG.md](https://github.com/G92MZ/DocuTraceX/blob/main/CHANGELOG.md)).

Click the version at any time to see when it last checked and to **Check now**. The automatic check asks GitHub at most every six hours and needs nothing configured; with no Internet the
version simply does not light up. `DOCUTRACEX_NO_UPDATE_CHECK=1` turns it off.

Once it runs, take five minutes for the [configuration](configuration.md): the proxy for network
checks, your own domains and brands, and, under **Detection rules**, your
[YARA rules](configuration.md#yara-rules) (folders on this machine or uploads, then **Recompile**).

## Your first case

1. **First start**: the app asks for the **setup code** printed on its console and the password of
   the **admin** user (see
   [Users, sign-in and audit](users.md)); then create accounts for your colleagues in **Users**.
2. Extract a sample from `samples/samples.zip` (password **`infected`**) — for example
   `email/sample.eml` — or run `python scripts/samplegen.py --extract`.
3. **New analysis** → drop the file. The original is copied, hashed and never modified; the
   analysis is queued and **Tasks** shows it step by step.
4. **Cases** → open it. **Components** has a tab per analysis: see the page for each
   [file type](file-types/email.md).

!!! note "The samples are inert"
    They tell one story — an invoice-fraud campaign against a supplier — with harmless indicators
    only: `*.example` domains, RFC 5737 IP addresses and stub binaries. The password keeps antivirus
    engines from flagging them.

## Reputation lookups (optional: VirusTotal, MalwareBazaar, AbuseIPDB)

The **Reputation** tab asks VirusTotal, MalwareBazaar and AbuseIPDB what they know about a case's hashes (the file and
each component), domains, IPs and URLs. Indicators are only **looked up, never uploaded**, directly from this machine to the services' APIs (tick the option
in Settings to go through the proxy instead). Set the keys once in
**Settings → Threat intelligence**:

- **VirusTotal**: your API key ([virustotal.com → API key](https://www.virustotal.com/gui/my-apikey)). A free key is
  paced below its quota (3 lookups a minute, 450 a day) and is for personal, non-commercial use; tick *Premium /
  enterprise key* for your organisation's key.
- **MalwareBazaar**: uses the free abuse.ch Auth-Key set under **Settings → Email intelligence**
  ([auth.abuse.ch](https://auth.abuse.ch/)), the same one as the URLhaus list.
- **AbuseIPDB**: your API key ([abuseipdb.com → API](https://www.abuseipdb.com/account/api)); IPs only.

Then go to **Reputation**, pick a case and press **Look up** (or tick *Look every new case up when its analysis ends*).
Tick **Add indicators of my own** to paste hashes, IPs, domains or URLs (one per line, defanged is fine): they are
looked up with the case, or on their own when no case is picked. Private and documentation IPs, reserved names,
trusted services and your organisation's domains are skipped; answers are cached for a day. Every service is queried
below its quota (a free VirusTotal key: 3 a minute, 450 a day), so a large case takes a while: the tab says how long.

## Dynamic analysis (optional, Windows + WSL 2)

The **Dynamic** tab runs samples in an emulator inside a disposable, isolated copy of a WSL 2 distro made only
for it. It is off by default and is set up once, on the Windows machine that runs DocuTraceX. The details,
and what each check means, are in [Dynamic analysis](dynamic.md).

1. **WSL up to date.** In PowerShell or cmd: `wsl --update`. The sandbox needs WSL 2.0 or newer, and the
   `--name` option below needs a recent one. If WSL is not installed yet, run `wsl --install` first and
   restart Windows.
2. **A distro only for the sandbox.** `wsl --install Ubuntu-24.04 --name dtx-sandbox`. When it asks for a
   user and password, give any; DocuTraceX does not use them. Then close that window.
3. **Turn the tab on.** **Dynamic** → **Enabled**. Everything below is in **1 · Sandbox**; the two scripts
   are under *How to prepare a sandbox distro*.
4. **WSL settings** (`%USERPROFILE%\.wslconfig`, shared by all your distros). Download `wslconfig_dtx.ps1`,
   read it, and run it from the folder you saved it to:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\wslconfig_dtx.ps1
   wsl --shutdown
   ```
   It turns off WSLg and DNS tunnelling and caps memory at 4 GB (`-Memory 8GB` for another cap). It keeps the
   rest of the file and a backup.
5. **Prepare the distro.** Download `prepare_dtx.sh`, read it, and run it from the folder you saved it to. It
   needs Internet this once, and takes a few minutes:
   ```powershell
   type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -c "tr -d '\r' | sh"
   wsl --terminate dtx-sandbox
   ```
   It installs the emulators (speakeasy for Windows programs and shellcode, Qiling for Linux ELF), box-js and
   box-ps for JavaScript / PowerShell, and then cuts the distro off: no network, no access to `C:`, no Windows
   programs, a user without privileges.
6. **Checks.** Pick `dtx-sandbox` in the list: the checks run. Every blocking one must pass (✓); warnings (⚠)
   do not block. Each failure shows how to fix it. Warnings about `.wslconfig` go away after step 4 and `wsl --shutdown`.
7. **Crear imagen** (enabled once every check passes). It exports the prepared distro to an image (in `data/dynamic/`, or the folder you
   choose). Every run starts from a fresh copy of it, which is deleted afterwards.
8. **First run.** **2 · Run** → upload `windows-pe/sample_dynamic_inert.exe` from `samples/samples.zip`
   (password `infected`) → **Run**. **3 · Results** shows the trace: the API calls, the files it wrote and
   the IOCs it touched.

From then on, a case shows **▶ Run in Dynamic** next to its name in **Components**.

!!! warning "Keep the sandbox distro for the sandbox"
    Do not use `dtx-sandbox` for anything else, and do not turn its network back on. When an update says
    *run prepare_dtx.sh again and create a new image* (the checks warn about it), repeat steps 5–7: the
    [Dynamic analysis](dynamic.md) page explains how to give it network for that one run. While the sandbox is
    running, the WSL kernel is hardened for every distro: rootless containers in your other distros stop
    working until the next `wsl --shutdown`, which DocuTraceX runs after each analysis.

## Where your data lives

| Folder | What |
|---|---|
| `cases/` | evidence, results, marks, task history, reports |
| `yara/` | the YARA rules you upload and the compiled set (folders you add are read in place) |
| `config/` | settings (proxy, AI endpoint, rule folders' paths) |
| `tools/` | the portable toolchain and reference data |
| `data/dynamic/` | the Dynamic sandbox images (another folder can be chosen in **1 · Sandbox**) |

All of them are git-ignored and kept across updates. **Diagnostics** shows every dependency and
tool, with a **Retry** button to reinstall what is missing; see
[Tools and licences](TOOLS.md).
