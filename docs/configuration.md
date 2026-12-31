# Configuration

DocuTraceX works out of the box, but a few settings make it yours. Do them once after the first
start: they live in `config/` (`config/settings.json`, your rules in `config/rules/`, the users,
sessions, audit trail and MCP token) and survive updates.

Settings is one page in seven groups, each a set of cards, with an index at the top to jump
between them (nothing is folded away):

| Group | Cards |
|---|---|
| **Network** | proxy, free public proxy, without a proxy, how URLs are checked, AI endpoints on the internal network, HTTPS certificate, reference data (IP database, TLD list) |
| **API keys** | abuse.ch (MalwareBazaar and URLhaus), VirusTotal, AbuseIPDB, and when they are used |
| **Your organisation** | own domains, brands and look-alike distance; generic legitimate domains |
| **Email intelligence** | reputation lists, Microsoft 365 tenants, allowed countries |
| **Detection rules** | YARA rules |
| **Data** | old cases, backup of the configuration |
| **Isolation** | the analysis of every case in a Windows container |

!!! tip "Ready in five minutes"
    1. **First start**: set the admin password, then create your colleagues' accounts in **Users**
       ([Users, sign-in and audit](users.md)).
    2. **Settings → Network → Proxy**: the proxy for network checks (or a free public one).
    3. **Settings → Your organisation**: your own domains and brands, and the providers you use so
       they are not reported as look-alikes.
    4. **Settings → API keys**: optional, [the keys](#api-keys) of abuse.ch, VirusTotal and AbuseIPDB.
    5. **Settings → Detection rules**: your **YARA** rules.
    6. **New analysis**: how many analyses run at once.
    7. Optional: the **AI** endpoint or **MCP**, and a look at **Diagnostics**.

## Network checks: the proxy

Nothing goes out until you press **Check** on an IOC, and then it goes through this proxy. The
installer, the updater and the public catalogues DocuTraceX downloads — email reputation lists, LOLRMM, HijackLibs,
C2 family rules, RECmd batch files, the TLD list, the optional EMBER family model — never use it: they are downloaded
from this machine (a proxy set in Windows itself does apply).

![Settings: proxy](assets/shots/configuration/proxy.webp){ .shot }

- **Network — proxy**: tick *Use a proxy*, choose the type (HTTP, HTTPS, SOCKS4, SOCKS5 — Tor is
  SOCKS5 on `127.0.0.1:9050`), host, port and, if needed, user and password. **Test (show my
  public IP)** confirms where your checks will come from.
- **Network — free public proxy**: no proxy of your own? **Connect to free proxy** picks a working
  one from a public list (optionally from a country) and **Rotate** changes it. Free proxies are
  untrusted: checks through them never accept an invalid certificate and are labelled as such.
- **Without a proxy**, the first check asks once whether to go out from this machine's IP; **Ask
  again** (in this section) undoes that choice.

!!! note "Credentials"
    The proxy password and the API keys are kept in `config/settings.json`. On Windows they are encrypted (DPAPI) for the
    account that runs DocuTraceX: copied to another machine they are useless. On Linux the file can be read by that account only.

## What is on your internal network

The URLs you check are the attacker's, and they can redirect anywhere. DocuTraceX never asks for an
address of the internal network on their behalf (private, loopback, link-local, cloud metadata): neither
the URL itself, nor a redirect, nor an image of the live screenshot. The check says where it was being sent,
which also happens when your DNS answers a blocked domain with an internal *sinkhole* address.

- `DOCUTRACEX_ALLOW_INTERNAL`: what may be checked all the same, for a lab: networks, addresses or
  names separated by commas (`10.9.0.0/16, lab.corp`), or `*`.
- **Settings → Network → AI endpoints on the internal network**: where the AI tab may connect inside (your company's LiteLLM,
  Ollama or LM Studio, already listed on this machine). Public APIs need no listing.

## Deleting cases

**Cases → Delete**, at the end of each row, deletes that case and its folder on the disk: the file, the results, the marks
and comments, and the reports. **Only admins see it**, and the server refuses it to anybody else. It asks first and
cannot be undone. A case with a task waiting or running cannot be deleted, nor one with a file open in another program:
then nothing is lost. The audit trail keeps who deleted what, with the name of the file.

## Old cases

**Settings → Data → Old cases** deletes by themselves the cases where nothing has changed for the days you set: no new
analysis, mark or comment. It is **off (0) by default**. Before saving, it says how many would go today. A
case with a task running is never touched, a deleted one cannot be recovered, and each deletion is in the audit trail.

## Backup of the configuration

**Settings → Data → Backup** (admin) downloads one encrypted file with the users, settings, API keys, MCP tokens, own email rules, the audit
trail and the HTTPS certificate with its CA. It asks for your password again, and for another one that encrypts the file
(AES-256, 12 characters or more). **Nobody can open it without that password**: keep it somewhere else.

- **Not included**: the cases (copy the `cases` folder), the tools (`python install.py`) and the YARA rules.
- **Restoring** replaces all of it, closes every session and keeps what there was in `config/before-restore-<date>/`. Delete that
  folder once all is well: it holds keys too. Restart DocuTraceX to serve the restored certificate; computers that
  trusted its CA go on trusting it.
- It works on **another machine**: the keys are encrypted again for the account there.

On a new machine, or without the web page:

```
python -m docutracex.backup create  docutracex.dtxbackup
python -m docutracex.backup restore docutracex.dtxbackup
```

## API keys

**Settings → API keys** has them all together, each with a badge that says whether it is set. All are optional.

![Settings: API keys](assets/shots/configuration/api-keys.webp){ .shot }

| Key | What it gives | Where to get it |
|---|---|---|
| **abuse.ch** | **MalwareBazaar** in the Reputation tab, and the **URLhaus** list straight from abuse.ch instead of a mirror | [auth.abuse.ch](https://auth.abuse.ch/), free |
| **VirusTotal** | files, domains, IPs and URLs in the Reputation tab | [your API key](https://www.virustotal.com/gui/my-apikey) |
| **AbuseIPDB** | IPs in the Reputation tab | [your API key](https://www.abuseipdb.com/account/api) |

Paste a key and press **Save**; **Remove** deletes it. Once saved it is not shown again, only its last characters. A service without a key is not
asked, and **its column in Reputation says *no key***, so it is not taken for a service that knows nothing. The last card of the group chooses whether every new case is looked up by
itself, and whether the lookups go through the proxy.

The environment variables `DOCUTRACEX_ABUSECH_KEY`, `DOCUTRACEX_VT_KEY` and `DOCUTRACEX_ABUSEIPDB_KEY` work too and take priority. The key of
the AI is typed in the **AI** tab and stays in your browser.

## Your organisation: own domains and brands

What turns a generic phishing check into *"someone is imitating us"*: spoofing of your own
domains and look-alikes of them weigh the most in the email verdict, and every domain of every
case is compared with them ([look-alike domains](file-types/email.md)).

![Settings: email rules for your organisation](assets/shots/configuration/organisation.webp){ .shot }

- **Own domains** — one per line: every domain you send mail from or that customers know, with
  their country and group variants. There is no limit; thousands stay fast.
- **Brands** — names to protect besides the built-in ones (Microsoft, DocuSign, banks, couriers…):
  your trade names, product names, the names of key suppliers.
- **Trusted senders** — suppliers and clients that write to you, one per line: a domain (`supplier.example`, its
  subdomains included) or a whole address (`jane@client.example`). With them, their ordinary mail (an invoice, a link to
  their own site) can be *clean* instead of *inconclusive*.
    - They count **only when the message is authenticated**: DMARC passed, or DKIM did with a signature of their own domain.
      If it did not, the verdict says that somebody is using a name of your list.
    - They **silence nothing**: a change of bank details, a dangerous attachment, a look-alike or any other signal weighs the
      same. The account of a real supplier can be stolen, so these still leave it *inconclusive*: a bank account or a salary in the
      text (an invoice with its IBAN written in the message too), gift cards or crypto coins, a request to keep it quiet or not
      to call, a link to another site, a request for data with no link.
    - Free webmail (`gmail.com`), shared hosting (`onmicrosoft.com`) and endings (`co.uk`) are not taken as a whole: write the
      whole address or name.
- **Look-alike distance**: how many edits count as a look-alike, by name length (defaults: up to 5
  letters → 1 edit, up to 9 → 2, longer → 3; names under 4 letters are not compared). Raise it to
  catch more, lower it if short names produce noise.
- Your own **email rules** go in `config/rules/email/*.yml`: they add rules or override a built-in
  one by its id ([detection rules](detection-rules.md)).

## Generic legitimate domains

Providers that should never be reported as look-alikes of your domains or brands, without making
them your own (`outlook.office.com` is Microsoft's):

- **Services** — the whole domain belongs to the provider and is never compared;
- **Platforms** — anyone can pick the subdomain, so only that part is compared
  (`micros0ft-login.onmicrosoft.com` is still reported).

Add the SaaS and platforms your organisation uses; **Restore defaults** brings back the
built-in lists. Only the look-alike checks use them: every other rule still judges these domains.

## YARA rules

**Settings → Detection rules → YARA rules**: add **folders or files on this machine** (searched
recursively, read in place — a clone of a rule repository, your own rules) and / or **upload** rules
(`.yar`, `.zip`, `.tar.gz`). The card lists every source with a button to remove it, then press
**Recompile**: nothing compiles on its own. It shows the compiled rules (with a filter) and any
compile error per file.

You can point it to the root of a big collection: a file whose rules are all in others — a copy, or an index with only
`include` lines — is not loaded again, so each rule matches once. The card says how many were left out. Rules with the same
name and a different text are all loaded. What is in a folder called `quarantine` or `_quarantine` is not read.

Scans run from New analysis (*YARA only*, or as part of the full analysis) and are shown — or re-run on a case — in the [YARA](engines/yara.md) tab.
**Clear…** starts over: *Compiled rules* drops the compiled ruleset (Recompile builds it again from the
same sources); *Everything* also removes the uploads, the registered folders / files (only from
DocuTraceX — nothing on disk is deleted) and the enabled-rule marks. Scan results already in cases stay.

The **C2** analysis has its own family rules, separate from these: the CAPE and ditekSHen sets,
downloaded and refreshed weekly (C2 view → *Family YARA rules* → *Refresh now*); see
[C2 external parsers](c2-external-parsers.md).

## Email reputation lists and Microsoft 365

- **Email reputation lists** (free webmail, disposable domains, brands and their domains — sourced from
  [2FA Directory](https://2fa.directory/) by 2factorauth, MIT —, phishing domains and IPs, malware
  hosts) are compared locally — nothing is sent — and refreshed on start when older than a day. An
  optional, free [abuse.ch key](#api-keys) gets URLhaus directly.
- **Microsoft 365 tenants**: resolve the sender's tenant (`X-MS-Exchange-CrossTenant-Id`) with
  AZMap and Microsoft's public sign-in endpoints, and look the tenant up in tenant.fyi for every
  domain it has held. Only the tenant ID and the sender's domains are sent, never yours; answers
  are cached. Turn them off here if the analysis must stay fully offline.
- **Allowed countries** for sending servers (ISO codes, e.g. `ES PT FR`): a message whose
  connecting IP Microsoft 365 stamps with another country is flagged. Empty = no check.

## Analysis queue and time limits

- **New analysis → concurrency** (under the upload box): how many analyses run at once (1–8). More
  is faster on a big machine, but each analysis can start several tools.
- `DOCUTRACEX_TIMEOUT_FACTOR` (default **5**) multiplies every tool's time limit: on a slow machine
  or VM, a slow tool is better than a lost analysis.
- `DOCUTRACEX_ANALYSIS_MEM_MB`: memory of one analysis, all its tools together (default: three
  quarters of the machine's, at least **4096**; 0 = no limit). Lower it if you run several at once.
- `DOCUTRACEX_ANALYSIS_CPU_S`: CPU time of one analysis (default: twice its time limit; 0 = no limit).
  Over either, only that task fails, and it says which limit it was.
- **Cancel** in Tasks ends a running analysis at once, with every tool it had started.
- `DOCUTRACEX_MAX_UPLOAD_MB` (default **2048**; 0 = no limit): the largest file that can be
  uploaded. A file that would leave the disk with less than 512 MB free is refused too.

## Isolated analysis (Windows)

The analysis never runs the sample, but dozens of parsers read it, and a file made to exploit a flaw in one of them
would run code with your account. On Windows, every case is analysed in a container of its own (AppContainer, the one
Windows uses for its Store apps):

| Inside the container it can | and it cannot |
|---|---|
| read Windows, the installed programs and DocuTraceX's tools | read your files, the other cases, the users or the keys |
| read and write its own case, and a temporary folder that is deleted at the end | write anywhere else |
| start the analysis tools, which stay inside with it | use the network, touch other programs, or go on after the task |

There is nothing to install and no administrator rights are needed. The first start after installing or updating takes
a little longer: DocuTraceX adds to the permissions of its own folders an entry that lets the containers read them.

Four things cannot work in there, and DocuTraceX does them outside, on request and always in the same way:

- **the signature of a program**, which Windows checks against its catalogs and online;
- **the picture of an HTML page**, that Chromium draws in its own sandbox, with scripts off and no request allowed;
- **UPX** (only `upx -d`) and **the Kuna decompiler** (only two of its commands), with a memory limit.

While a case is analysed, a drive letter (`Y:` or the next free one) points to DocuTraceX's folder: PowerShell needs one to
start in the container. It goes away with the last analysis.

One thing is lost: installers made with Inno Setup before 5.4.2 need innoextract, which Windows does not start in a
container. The case says so: turn the isolation off to extract one, and analyse the case again.

**Settings → Isolation** says if it works on this computer (it starts a container and tries), and has three modes:

- **On** (default): a case that cannot be isolated is analysed as before, and the case says so.
- **Required**: a case that cannot be isolated is not analysed.
- **Off**.

`DOCUTRACEX_ISOLATION` (`on`, `required`, `off`) takes priority over the setting. `python scripts/isolation_compare.py`
analyses the samples of the repository with and without the container and lists any difference.

The container is also used for what the page needs at once from a file: identifying it when it is uploaded, opening an
archive with **Unwrap**, the structures and the decoding of the **Hex** tab, every query of the **Registry** tab, and what
the **Dynamic** tab takes out of a file before running it in its sandbox (the files of an ISO, a ZIP or an installer, the
macros of a document, the program inside a PyInstaller executable), and the code or the .NET methods you ask to decompile
from the page. YARA, FLOSS and capa run in it too, whether they are part of the analysis or started later. Each of these
takes about half a second more. Where there is no container they still are processes of their own.

Outside it stay the network checks, that need the network, your keys and a browser.

## Decryption by emulation

Some programs carry their code or their strings encrypted, with a routine of their own that no reader knows. **Settings →
Isolation → Decryption by emulation** (off by default) runs that routine, and nothing else, on an emulated CPU (Unicorn):

- the stretch that prepares a call to a routine with the shape of a decryption loop, and the routine; or a loader that
  writes over itself, up to the first byte it decrypted;
- the memory holds the program and an empty stack. There is no Windows in it: the first call to an API, an interrupt or a
  system call stops it, and so does a jump into what was decrypted, which is never run;
- it is a process of its own, with limits of time (4 s for each stretch, 40 s for each program), memory and writes, and on
  Windows it **only runs inside the container**: with the isolation off, or not working, nothing is emulated and the case
  says so.

**One exception: Formbook / XLoader.** The code that decrypts its servers is itself encrypted, function by function, so here
parts of what was decrypted **are** run: its first instructions, the small function that opens the others and the ones that
build its texts and keys, each on its own. The CPU is the same and as empty: a made-up process, one call that hands over
memory of the emulator, nothing else, and on Windows only inside the container. The keys are then tried in Python. It takes
about a minute (3 at most) and gives the real server and the list of decoys in the **C2** tab.

What was decrypted (a program, code or text) goes to **Nested** and is analysed like any other file. It is not a sandbox:
what needs an API to decrypt, or a key that comes from outside, does not come out this way.

## Memory-heavy tools

- FLOSS and capa build an analysis of the whole binary in memory (several GB on a large
  one). Their background runs — FLOSS / capa of a large binary, FLOSS tight on its priority
  functions, Deep FLOSS — run **one at a time**: the rest wait, *queued* in Tasks.
  `DOCUTRACEX_HEAVY_JOBS` (default **1**) sets how many run at once (0 = no limit). With
  `psutil` installed, a job also waits (up to 10 min) while less than
  `DOCUTRACEX_HEAVY_MIN_FREE_MB` (default **1500**) of RAM is free.

## HTTPS

The service uses HTTPS on the network with a certificate of its own: see
[HTTPS and its certificate](https.md). The variables, for services and scripts:

- `DOCUTRACEX_TLS`: `auto` (default), `on` (HTTPS also on `127.0.0.1`) or `off`.
- `DOCUTRACEX_TLS_CERT`, `DOCUTRACEX_TLS_KEY`: a certificate of yours and its key.
- `DOCUTRACEX_TRUSTED_PROXY`: address of a reverse proxy whose `X-Forwarded-*` headers count.

## Web service on Windows

- The service runs on asyncio's **Selector** loop on Windows: the default (Proactor) stops
  accepting connections after a client resets one while it is being accepted (`WinError 64`,
  a known Python bug). `DOCUTRACEX_EVENT_LOOP=proactor` brings the default back.

## AI and MCP

- **YARA**: the rules are managed in **Settings → Detection rules** ([above](#yara-rules)); the
  [YARA](engines/yara.md) tab runs them.
- **AI**: the endpoint, model and key of your OpenAI-compatible API (a company LiteLLM, a provider)
  or of a local model (Ollama, LM Studio). The key stays in your browser. An endpoint inside your
  network has to be [allowed by the admin](#what-is-on-your-internal-network) first.
- **MCP**: the **AI → MCP** tab has the configuration for Claude Desktop / Claude Code, and the
  command, URL and **token** to serve it over HTTP to other machines (OpenCode, Claude Code…):
  [MCP over HTTP and its token](engines/reports.md#mcp-over-http-and-its-token).

## Diagnostics

The **Diagnostics** tab checks every dependency, tool, database and the proxy.
A warning has a **Retry** button that reinstalls just that component; optional ones (the 459 MB
EMBER2024 family model, de4dot, ILSpy…) are installed only if you want them. See
[Tools and licences](TOOLS.md).
