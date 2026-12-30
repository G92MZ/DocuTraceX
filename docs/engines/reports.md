# Reports, AI and MCP

## Report

One self-contained HTML report of what you **confirmed**: file hashes, the findings you marked
true positive with their evidence, the IOCs and C2 configurations you marked (or every IOC),
their ATT&CK techniques, the nested tree and the Machine Learning results. Print it to PDF or attach it to a ticket.

![Report of sample.eml](../assets/shots/reports/report.webp){ .shot }

**Markdown (raw, for an LLM)** has one sub-tab per part of the analysis — summary, findings,
IOCs, ATT&CK techniques, stages, decrypted data, code, .NET, ML, YARA, C2 (with every extractor's raw output), network
checks, FLOSS, tool outputs, code files and every result file of the case — each with **Copy** and
**Download**: paste it into any model or a ticket. Nothing in it is cut, so an agent can point at
what a tool showed and no rule detected:

- **Tool outputs**: every external tool run on the case *and on each nested child* (olevba,
  oledump, peepdf, rtfobj, emldump…), with its command, exit code, time, stderr and its
  **whole** output — the tabs show the first 60,000 characters; the rest is kept in the case.
- **FLOSS**: every decoded, stack and tight string with the function that builds it, and of the
  static strings those worth reading (URLs, domains, IPs, paths, registry keys, commands, APIs of
  injection / network / crypto, credentials, long base64).
- **Resolution**: each script evaluated statically — stages with their recipe, downloads, calls
  not resolved and the trace.
- **Email**: every message (the case file and each attached one) read from its own bytes — the
  header block verbatim, in order, every text and HTML body whole, every link and attachment.
- **Complete content**: what a tab shows in part, whole — a Word / Excel / PowerPoint, PDF or
  RTF document's text (a PDF's every page), every PDF object's dictionary, a page's visible text.
- **Code files**: every recovered script, original and deobfuscated, whole.
- **Raw modules**: every result file, the nested children's own analyses and the code analysis.

YARA, C2 and the other modules run after the analysis are in it too: it is built when you open it.
**Download with every output (.zip)** adds each complete output as a file of its own — FLOSS's
every string included — and every recovered script.

## One page, for a ticket

**Reports → One page (for a ticket)**, or the link under *What happened here*, puts the case on one page: the file and its SHA-256, the
verdict, what happened, what could not be seen, the indicators the story names with the part each one plays, and the findings you
confirmed.

- **Copy for a ticket** keeps the format when pasted in Jira, ServiceNow, Outlook or Word; **Copy as Markdown** is text; **Open to print**
  gives a page to save as PDF.
- Addresses are written defanged (`hxxps://visor[.]example`) unless you untick it.
- The indicators are the ones named in the page and the ones you marked, not a list of what to block. The ones marked as a false positive
  do not come out. All of them are in the IOCs tab.

## Rule drafts

**Reports → Rule drafts → Make drafts** turns what the case does into drafts of rules that you finish:

- **Sigma**, with its **CrowdStrike** query (pySigma), for what it would do in the computer: who starts PowerShell and with which switches,
  a program or script left in a user folder, a Run key, a command pasted in the Run dialog, what a PowerShell script says.
- **YARA**, for what a file has inside: pages, scripts, macros (once extracted), RTF, PDF, shortcuts and programs.

**They are generic.** Every word of a rule comes from a fixed table of known switches and constructs, with the other usual ways of writing
each one; nothing is copied from the case. The author is the user who asks for them. The start of the title and the level are in
**Settings → Rule drafts**.

Under each draft, what it was tried with: whether it finds what the case does or the file, how many everyday command lines and clean files
of the app's own folder it also finds, and whether it converts to CrowdStrike. Nobody has tried it with the logs of your network: read it
before you use it. When nothing in the case is generic enough, there is no draft.

## AI and MCP

The **AI** tab answers questions about a case ("is this phishing? what would the macro do?")
with real data from it, through any **OpenAI-compatible endpoint** (your company's LiteLLM, a
provider), a **local model** (Ollama, LM Studio…), or an **MCP client** (Claude Desktop, Claude
Code) connected to `python -m docutracex.mcp_server`. The tab shows the exact configuration for
your installation.

### Connecting an MCP client

The **AI → MCP** tab shows every command below already filled in with your installation's paths
(the portable Python, the app folder and the cases folder), ready to copy.

=== "stdio (same machine)"

    The client starts the server itself. Claude Desktop: *Settings → Developer → Edit Config*
    and paste the `mcpServers` block from the tab. Claude Code:

    ```bash
    claude mcp add docutracex -e PYTHONPATH=<DocuTraceX> -e DOCUTRACEX_CASES_DIR=<DocuTraceX>/cases -- <python> -m docutracex.mcp_server
    ```

=== "HTTP (other machines, HTTP-only apps)"

    See [MCP over HTTP and its token](#mcp-over-http-and-its-token) below: start the server, then
    give the client the URL and the token.

### MCP over HTTP and its token

The server over HTTP answers at `https://<this machine>:8001/mcp` (MCP *streamable HTTP*) and
**every request needs a token** in the header `Authorization: Bearer <token>`; without it, or with an
old one, it answers **401**.

**1. Make your token** in **AI → MCP → Make my token**. Each user has their own; it is shown only
then (DocuTraceX keeps just its hash), so copy it. On the console of the machine:

```bash
python -m docutracex.users mcp-token NAME
```

**2. Start the server** and leave it running (the **AI → MCP** tab has this command with your
paths filled in):

```powershell
# Windows (PowerShell), from any folder
$env:PYTHONPATH="<DocuTraceX>"; $env:DOCUTRACEX_CASES_DIR="<DocuTraceX>\cases"
& "<DocuTraceX>\tools\python\python.exe" -m docutracex.mcp_server --http --host 0.0.0.0 --port 8001
```

```bash
# Linux / macOS
PYTHONPATH=<DocuTraceX> DOCUTRACEX_CASES_DIR=<DocuTraceX>/cases \
  <DocuTraceX>/tools/python/bin/python3 -m docutracex.mcp_server --http --host 0.0.0.0 --port 8001
```

`--host 0.0.0.0` listens on every interface and accepts connections by IP or host name;
`--host 127.0.0.1` (the default) keeps it on this machine, over plain `http://`. On start it prints the
URL and how to get a token. On the network it uses the web app's
[HTTPS certificate](../https.md#mcp-over-http), whose CA the client has to trust
([how to do it](../https.md#trust-the-ca)). To set up nothing on the client's computer, serve it
[without encryption](../https.md#mcp-without-encryption), only on a network you trust: the client's URL is then `http://`.

!!! warning "Use `--http`, not your own script"
    The token is checked by `python -m docutracex.mcp_server --http`. A hand-written script that
    starts the MCP server another way would serve it **without** the token: replace it with the
    command above.

**3. Configure the client** with the URL and the header — the **AI → MCP** tab shows these blocks
with your URL and token:

=== "OpenCode"

    In `opencode.json`:

    ```json
    {
      "mcp": {
        "docutracex": {
          "type": "remote",
          "url": "https://<this machine>:8001/mcp",
          "headers": { "Authorization": "Bearer <token>" },
          "enabled": true
        }
      }
    }
    ```

=== "Claude Code"

    ```bash
    claude mcp add --transport http docutracex https://<this machine>:8001/mcp --header "Authorization: Bearer <token>"
    ```

=== "Any other client"

    Add a *remote* / *HTTP* MCP server with the URL `https://<this machine>:8001/mcp` and the header
    `Authorization: Bearer <token>`.

**Make a new one** or **Revoke** it in the same tab when it may have leaked: the old one stops at once,
with no restart, and nobody else's changes. It also stops when the user is disabled or deleted.

!!! warning "Coming from a version before 1.434.0"
    The single token of the installation (`config/mcp_token.txt`) no longer works: each person makes
    theirs and puts it in their client.

All of them use the same **read-only** tools. None can modify a case or reach the network; the endpoint is
only called when you ask, and its key stays in your browser.

| To read | Tools |
|---|---|
| The case | `list_cases`, **`get_case_overview`** (start here: the essentials of every analysis in one short answer), **`get_email_triage`** (an email in one small answer, see [below](#an-email-in-one-small-answer)), `case_summary`, `get_findings` (with your marks), `get_iocs`, `list_modules` (everything the case has), `search_case` (a text in all of it: results, dynamic traces, code, scripts, tool outputs) |
| Results of the analyses | `get_module` (any module's result; `child` for a Nested child's own), `get_nested_tree`, `get_decrypted`, `get_ml`, `get_network_checks` |
| Binaries | `list_code_objects`, `get_code_overview` (imported APIs, strings, capabilities, crypto, Go types…), `list_functions`, `get_function`, `get_call_graph` (how it reaches its sensitive code), `get_program_source` (the whole program in C), `get_dotnet_source` (the C# of the methods you decompiled in the .NET tab) |
| Dynamic runs | `get_dynamic`: summary, highlights and API calls; `part` gives a long part of the trace whole (timeline, strings in memory, registry…) |
| Threat intelligence | `get_c2` (every configuration with all its fields), `get_c2_raw` (each extractor's raw output), `get_yara` (hits, matched strings, rule source), `list_yara_rules`, `get_reputation`, `get_own_reputation` (the indicators you looked up with no case) |
| Registry | `query_registry`: SQL, search, browse |
| Files | `read_case_text` (lists the files of the case and gives one whole: recovered scripts, complete tool outputs) and `read_case_bytes` (the Hex tab: bytes, search, decoding, structure) |

The files a client can read are the evidence and what was taken out of it; nothing outside the case.

### An email in one small answer

For a playbook or an agent that receives emails: `get_email_triage` over MCP, or `GET /api/cases/<case id>/triage` in the web
app's API (signed in, like the rest of it). The same JSON in both:

| Field | What it says |
|---|---|
| `can_close`, `why_not` | Whether it can be closed without anybody looking at it and, if not, everything that is left open |
| `verdict`, `score`, `doubts`, `raised`, `lowered` | The verdict of the message and its reasons |
| `case_verdict`, `case_why`, `case_unread` | The verdict of the whole case, attachments included, and what could not be read |
| `message` | Subject, sender, reply address, date, Message-ID, SPF / DKIM / DMARC, and the entry of your trusted senders it is under |
| `iocs` | Each indicator with its `role` (`link`, `reply_to`, `sender`, `other`). The recipient's own are left out and counted in `iocs_own_left_out` |
| `attachments`, `bad_reputation` | Name, SHA-256 and type of each attachment; indicators the reputation services know as bad |

**`can_close` is true only when all of this holds:** the analysis finished with no failed step, the message is *clean*, the case shows
no signs, it does not bring another message inside, no indicator has a bad reputation, no YARA hit is waiting for review and no analyst
marked a finding as real or suspicious. A case analysed with a version before 1.530.0 is never closable: analyse it again.

- `well_known: true` in an indicator means that its domain belongs to a well-known company or to free webmail: block the URL, not the domain.
- **A reported email comes inside another one.** When somebody forwards you a suspicious message, the one outside is from your
  colleague and is good. So a message that carries or forwards another one is *inconclusive*: take the original out and analyse it.
- Use the message as your mail server delivered it. The verdict trusts the `Authentication-Results` at its top, and in a file that
  somebody made by hand that header can say anything.

**To ask about a whole case**, `get_case_overview` is enough to begin with: the gravest findings grouped by
rule (without your false positives), C2, indicators, what the scripts download, stages, decrypted data, code,
dynamic runs, reputation, network checks, YARA, Machine Learning and registry. It also says **what has not been
run**, what failed and which tool gives each part whole. It never goes over some 20,000 characters: each list
says how many it leaves out (`…_not_shown`).

**Over MCP nothing else is cut.** Every answer comes whole — no text clipped, no list capped — in pages of
about 40,000 characters (MCP clients refuse larger tool results): when `next_offset` is not null the
client calls the same tool again with `offset=next_offset`. `get_module` returns the raw JSON of any
module as text slices to join. The AI chat keeps its short answers (they fill the model's context).
