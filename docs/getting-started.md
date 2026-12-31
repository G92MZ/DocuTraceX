# Getting started

## Requirements

Python **3.10 or newer, 64-bit**, with `pip`, on Windows, Linux or macOS (x86-64 or ARM64), and
Internet access the first time.

Only a light web service is installed on your Python (`fastapi`, `uvicorn`, `jinja2`,
`python-multipart`). Every analysis library runs on a separate **portable Python** that the
installer downloads into `tools/`, so your environment is never touched and its version never
limits the analysis. No compiler, Build Tools or Java needed.

## Install and run

Get the code — `git clone https://github.com/G92MZ/DocuTraceX.git`, or **Code → Download ZIP** on
[GitHub](https://github.com/G92MZ/DocuTraceX) and extract it — and, in its folder:

```bash
python install.py             # once: sets everything up
python run.py                 # every time: checks for updates, then starts the app
```

Every `python run.py` first **checks GitHub for a new version** and asks
`Update X.Y.Z -> A.B.C? [y/N]`. On `y` it updates, re-provisions the toolchain
(new tools get installed) and starts; on `N` (or with no Internet) it simply starts.
Once it is up, **the app opens in your browser**, at `https://127.0.0.1:8000`.

### The first start

1. **The browser warns about the certificate**: DocuTraceX made it on this computer and nobody knows it yet. Trust it
   once, from the app's folder, in a console opened **as administrator** (Windows):
   ```bat
   certutil -addstore -f Root config\tls\ca.crt
   ```
   Then close the browser completely and open it again. Linux, macOS, Firefox and how to check the certificate first:
   [HTTPS and its certificate](https.md).
2. **Set the admin's password** (12 characters or more). The page asks for the **SETUP CODE** printed on the console
   where `run.py` runs, so that nobody else on the network can do it before you.
3. **From other computers**, the address is `https://<this machine's IP>:8000`; the console prints it. Copy
   `config/tls/ca.crt` to each one and trust it there too — **never `ca.key`**. If it does not load, let the port through
   the [Windows firewall](https.md).
4. In **Users**, create an account for each person, and turn on
   [two-step sign-in](users.md) for yours.

??? tip "Other ways to run it"
    ```bash
    python run.py --port 8001       # next to another local app
    python run.py --host 127.0.0.1  # this computer only (plain HTTP)
    python run.py --no-update       # skip the update check (offline, scripts)
    python run.py --update          # update without asking, then start
    python run.py --no-browser      # do not open the browser
    ```
    By default it listens on every interface, so `https://<this machine's IP>:8000` works from
    another computer or a phone, always over [HTTPS](https.md). `DOCUTRACEX_HOST` /
    `DOCUTRACEX_PORT` environment variables work too.

    The browser opens only when somebody starts the app at the computer: not as a service or a scheduled task, over
    SSH, or on a Linux without a desktop. `DOCUTRACEX_NO_BROWSER=1` turns it off for good.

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

## Installing again, or on another computer

To start from a clean folder without losing anything:

1. Stop DocuTraceX and **rename** its folder; do not delete it yet.
2. Download it again to a new folder and run `python install.py` there.
3. Before the first `python run.py`, copy from the old folder what you want to keep: `config/` (users, settings, API
   keys, certificate), `cases/` and `yara/`. Not `tools/`: the installer downloads it again and checks it.
4. Start it. When all is well, delete the old folder.

On **another computer**, or with another Windows account, do not copy `config/`: its keys are encrypted for the account that saved
them. Use the [backup of the configuration](configuration.md#backup-of-the-configuration) instead.

## Your first case

1. Extract a sample from `samples/samples.zip` (password **`infected`**) — for example
   `email/sample.eml` — or run `python scripts/samplegen.py --extract`.
2. **New analysis** → drop the file. The original is copied, hashed and never modified; the
   analysis is queued and **Tasks** shows it step by step.
3. **Cases** → open it. **Components** has a tab per analysis: see the page for each
   [file type](file-types/email.md).

### Paste a text instead of uploading a file

A command someone was told to paste in the Run box, a PowerShell line from an alert, the headers of a message or a block
of base64 do not need a file: open **Or paste a text** in **New analysis**, paste it and press **Analyze the text**. It is kept as a
file and analysed like any other; nothing is run.

- **Automatic** works out what it is (Windows command, PowerShell, VBScript, JavaScript, Python, Linux or macOS command, AppleScript, PHP, HTML,
  e-mail headers) and says so. If it is wrong, choose the kind and analyse it again.
- A **web address** (also written as `hxxps://facturas[.]example`) offers to check it: nothing visits it until you press the button.
- An `applescript:` link gives the script that it opens in the Script Editor of a Mac.
- A block of **base64** or **hexadecimal** is decoded first: the case is about what was inside.
- **Ctrl + V** anywhere in the page does the same. With a copied file or a **screenshot** (a QR code, for example) it fills the
  file box instead.

To try it, paste the content of `other/sample_encoded_block.txt`.

!!! note "The samples are inert"
    They tell one story — an invoice-fraud campaign against a supplier — with harmless indicators
    only: `*.example` domains, RFC 5737 IP addresses and stub binaries. The password keeps antivirus
    engines from flagging them.

## Reputation lookups (optional: VirusTotal, MalwareBazaar, AbuseIPDB)

The **Reputation** tab asks VirusTotal, MalwareBazaar and AbuseIPDB what they know about a case's hashes (the file and
each component), domains, IPs and URLs. Indicators are only **looked up, never uploaded**, directly from this machine to the services' APIs (tick the option
in Settings to go through the proxy instead). Set the keys once in
**Settings → [API keys](configuration.md#api-keys)**:

- **VirusTotal**: your API key ([virustotal.com → API key](https://www.virustotal.com/gui/my-apikey)). A free key is
  paced below its quota (3 lookups a minute, 450 a day) and is for personal, non-commercial use; tick *Premium /
  enterprise key* for your organisation's key.
- **MalwareBazaar**: the free **abuse.ch** key ([auth.abuse.ch](https://auth.abuse.ch/)), the same one as the URLhaus list.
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
| `config/` | users, settings, API keys, audit trail and the HTTPS certificate: keep it private |
| `tools/` | the portable toolchain and reference data |
| `data/dynamic/` | the Dynamic sandbox images (another folder can be chosen in **1 · Sandbox**) |

All of them are git-ignored and kept across updates. **Diagnostics** shows every dependency and
tool, with a **Retry** button to reinstall what is missing; see
[Tools and licences](TOOLS.md).
