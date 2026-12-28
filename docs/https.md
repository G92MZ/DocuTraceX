# HTTPS and its certificate

DocuTraceX can be used from other computers, and then it **always uses HTTPS**: passwords, the
session and the cases never cross the network unencrypted. There is nothing to configure:

```bash
python run.py
```

| How it starts | Where it listens | |
|---|---|---|
| `python run.py` | every address of the machine, `https://<its IP>:8000` | certificate of its own |
| `python run.py --host 127.0.0.1` | this computer only, `http://127.0.0.1:8000` | no certificate needed |
| `python run.py --cert app.pem --key app.key` | every address, HTTPS | a certificate of yours |
| `python run.py --http` | every address, **unencrypted** | only on a network you fully trust |

If a certificate cannot be made, DocuTraceX says so and stays on `127.0.0.1`: it does not open to
the network without HTTPS on its own.

!!! warning "Coming from a version before 1.430.0"
    The address changes from `http://` to **`https://`**: old bookmarks to `http://<IP>:8000` stop
    answering.

## First start

The first time, DocuTraceX makes a small certificate authority (**CA**) for this installation and,
with it, the certificate of the service, with every name and address of the machine. The console shows it:

```text
HTTPS: local CA made: trust C:\DocuTraceX\config\tls\ca.crt on the other computers
DocuTraceX: https://127.0.0.1:8000  (this computer)
DocuTraceX: https://192.168.1.50:8000  (other computers)
HTTPS: its SHA-256 fingerprint: 3F:9A:…:C2
```

Traffic is already encrypted, but browsers do not know this CA yet and warn (*Your connection is not
private*, `ERR_CERT_AUTHORITY_INVALID`). Trusting the CA **once on each computer** removes the
warning for good: renewals use the same one.

## Trust it on a computer

### 1. Copy `ca.crt`

Take `config/tls/ca.crt` from the machine that runs DocuTraceX — by USB, a shared folder — or, once signed
in, download it in **Settings → Network → HTTPS certificate**.

!!! danger "Only `ca.crt`"
    `ca.crt` is public. **`ca.key` never leaves the machine**: whoever has it can issue
    certificates that the computers trusting the CA accept.

### 2. Compare the fingerprint

Before trusting it, check that the file is the one DocuTraceX made: its SHA-256 must be the
one the console printed (also: `python -m docutracex.certs`, on that machine).

=== "Windows"

    ```bat
    certutil -dump ca.crt | findstr /i sha256
    ```

    The same digits, in lower case and without the colons.

=== "Linux / macOS"

    ```bash
    openssl x509 -in ca.crt -noout -fingerprint -sha256
    ```

If it is different, do not install it.

### 3. Install it

=== "Windows (Edge, Chrome)"

    In a console **as administrator**, for every user of the computer:

    ```bat
    certutil -addstore -f Root ca.crt
    ```

    Without administrator rights, only for your account (Windows asks to confirm):

    ```bat
    certutil -user -addstore Root ca.crt
    ```

    By hand: double-click `ca.crt` → **Install Certificate…** → *Place all certificates in the
    following store* → **Trusted Root Certification Authorities**.

=== "Firefox"

    On Windows and macOS, Firefox uses the system's certificates: installing it there is enough
    (if not, `about:config` → `security.enterprise_roots.enabled` → `true`). On Linux:
    **Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import…**,
    tick *Trust this CA to identify websites*.

=== "macOS"

    ```bash
    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt
    ```

=== "Linux"

    Debian / Ubuntu, for the system (curl, Python…):

    ```bash
    sudo cp ca.crt /usr/local/share/ca-certificates/docutracex.crt && sudo update-ca-certificates
    ```

    Chrome and Chromium keep their own list (package `libnss3-tools`):

    ```bash
    certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n DocuTraceX -i ca.crt
    ```

Close the browser completely and open `https://<IP>:8000` again: no warning.

### 4. Open the firewall

On the machine that runs DocuTraceX, Windows asks the first time: allow **private networks** only. To do
it by hand, limited to your own network (console as administrator):

```bat
netsh advfirewall firewall add rule name="DocuTraceX" dir=in action=allow protocol=TCP localport=8000 profile=private,domain remoteip=localsubnet
```

## Renewal

The certificate lasts 397 days. Each **start** renews it when it has less than 60 left, or when the
machine's name or IP address changed. The CA stays the same, so the other computers need nothing.
A DocuTraceX that stays running for a year needs a restart to renew.

A new CA — which has to be trusted again on every computer — is only made when:

- the CA itself is about to expire (ten years);
- the machine's **name** changed, or it now has a **public** IP address (see
  [what the CA can do](#what-the-ca-can-do));
- `config/tls/` was deleted, or you ask for it.

```bash
python -m docutracex.certs           # what is served and the fingerprint
python -m docutracex.certs renew     # a new certificate, same CA
python -m docutracex.certs new-ca    # a new CA
```

## If the key leaks

If `ca.key` may have been copied (a stolen disk, a backup in the wrong place):

1. On the DocuTraceX machine: `python -m docutracex.certs new-ca`, and restart it.
2. On **every** computer that trusted the old CA, [remove it](#remove-it) and install the new `ca.crt`.

If only `server.key` leaked, `python -m docutracex.certs renew` makes a new one; the old
certificate still works until it expires, so with any doubt make a new CA.

## Remove it

=== "Windows"

    `certlm.msc` (or `certmgr.msc` for your account only) → **Trusted Root Certification
    Authorities → Certificates** → *DocuTraceX local CA (…)* → Delete. Or, as administrator:

    ```bat
    certutil -delstore Root "DocuTraceX local CA (MACHINE-NAME)"
    ```

=== "Firefox"

    **View Certificates → Authorities** → *DocuTraceX* → **Delete or Distrust…**

=== "macOS"

    **Keychain Access → System → Certificates** → *DocuTraceX local CA (…)* → Delete.

=== "Linux"

    ```bash
    sudo rm /usr/local/share/ca-certificates/docutracex.crt && sudo update-ca-certificates --fresh
    certutil -d sql:$HOME/.pki/nssdb -D -n DocuTraceX
    ```

## What the CA can do

Trusting a CA is a serious thing, so this one is limited when it is made. It can only identify:

- the names of the machine (`MACHINE`, `MACHINE.local`, its full domain name, `localhost`);
- private addresses (`10.x`, `172.16–31.x`, `192.168.x`, `127.x`, link-local, CGNAT) and the
  machine's own public address, if it has one.

Current browsers reject anything else signed by it — a bank, a webmail — even if the key
were stolen. It cannot create other CAs either.

| File in `config/tls/` | |
|---|---|
| `ca.crt` | the CA, public: the one to install |
| `ca.key` | the CA's key, **secret** |
| `server.crt`, `server.key` | the certificate served and its key (**secret**) |
| `tls.json` | names, addresses and dates |

The keys are readable only by the account that runs DocuTraceX (on Windows also by administrators and
the system). Updates never touch `config/`.

## With a certificate of yours

```bash
python run.py --cert C:\certs\app.pem --key C:\certs\app.key
```

Both in PEM; the certificate followed by its intermediate ones. The key cannot have a password.
`DOCUTRACEX_TLS_CERT` and `DOCUTRACEX_TLS_KEY` do the same. If they cannot be used, DocuTraceX does not start
and says why.

## Behind a reverse proxy

With a domain name, [Caddy](https://caddyserver.com/) gets and renews a public certificate by
itself. DocuTraceX stays on `127.0.0.1` and trusts what the proxy says about the client:

```text title="Caddyfile"
docutracex.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

```bash
DOCUTRACEX_TRUSTED_PROXY=127.0.0.1 python run.py --host 127.0.0.1
```

`DOCUTRACEX_TRUSTED_PROXY` is the proxy's address. Without it, every client looks like
the proxy in the audit trail and the session cookie is not marked *Secure*. Set it only when there is
a proxy: whoever connects from that address can claim any other.

## MCP over HTTP

Three ways to serve it. **The client's URL has to start the same way as the server's**: on start, the console says
`Uvicorn running on https://…` or `http://…`.

| | Start the server with | URL in the client | To set up on the client's computer |
|---|---|---|---|
| Client on the same machine | `--host 127.0.0.1` | `http://127.0.0.1:8001/mcp` | nothing |
| Another machine, encrypted (default) | `--host 0.0.0.0` | `https://<IP>:8001/mcp` | trust the CA |
| Another machine, not encrypted | `DOCUTRACEX_TLS=off` and `--host 0.0.0.0` | `http://<IP>:8001/mcp` | nothing: [how, and what you give up](#mcp-without-encryption) |

`--http` in the command only means that it is served over the network: it does not turn HTTPS off.

### Trust the CA

With HTTPS it serves the same certificate as the web app, and the MCP client must trust its CA too: there is no warning
to accept, as in a browser. Installing it in the system is usually enough; for clients made with Node (Claude Code and
others), set `NODE_EXTRA_CA_CERTS` to the path of `ca.crt`.

### Clients made with Python

Many keep their own list of CAs and ignore the system's: they go on answering
`CERTIFICATE_VERIFY_FAILED: self-signed certificate in certificate chain` with the CA installed. Give them a list with
the public CAs **and** yours. It needs no administrator rights on the client's computer.

**1.** Download `docutracex-bundle.pem` in **Settings → Network → HTTPS certificate** (also in **AI → MCP**, under
*The client answers CERTIFICATE_VERIFY_FAILED*).

??? note "By hand, on the machine that runs DocuTraceX"
    === "Windows (PowerShell)"

        ```powershell
        $c = & .\tools\python\python.exe -c "import certifi; print(certifi.where())"
        cmd /c copy /b "$c"+"config\tls\ca.crt" docutracex-bundle.pem
        ```

    === "Linux / macOS"

        ```bash
        cat "$(tools/python/bin/python3 -c 'import certifi; print(certifi.where())')" config/tls/ca.crt > docutracex-bundle.pem
        ```

**2.** Copy `docutracex-bundle.pem` (it holds no key) to the client's computer and set the environment variable
`SSL_CERT_FILE` to its path; for clients that use `requests`, `REQUESTS_CA_BUNDLE`. Close the client completely and
open it again.

The variable applies to every Python program of that user. Do not point it to `ca.crt` alone: they would stop trusting
the public sites. The list of public CAs is the one of the day you download it, and a new CA of DocuTraceX is not in it:
download it again then. On a network whose proxy inspects HTTPS, those programs may need the company's CA in the file too.

### MCP without encryption

When the client cannot be made to trust the CA, or you do not want to set up anything on its computer, `DOCUTRACEX_TLS=off`
serves the MCP over plain `http://`. The **AI → MCP** tab has the command with your paths, under *The client answers
CERTIFICATE_VERIFY_FAILED*. Stop the server first if it is running (`Ctrl+C`).

=== "Windows (PowerShell)"

    ```powershell
    $env:DOCUTRACEX_TLS="off"
    $env:PYTHONPATH="<DocuTraceX>"; $env:DOCUTRACEX_CASES_DIR="<DocuTraceX>\cases"
    & "<DocuTraceX>\tools\python\python.exe" -m docutracex.mcp_server --http --host 0.0.0.0 --port 8001
    ```

=== "Linux / macOS"

    ```bash
    DOCUTRACEX_TLS=off PYTHONPATH=<DocuTraceX> DOCUTRACEX_CASES_DIR=<DocuTraceX>/cases \
      <DocuTraceX>/tools/python/bin/python3 -m docutracex.mcp_server --http --host 0.0.0.0 --port 8001
    ```

The console then says `Uvicorn running on http://0.0.0.0:8001`, and the client's URL is `http://<IP>:8001/mcp`, with the
same `Authorization` header.

**Use that console only for the MCP.** The variable lasts as long as the console: the web app stays on HTTPS when it is
started in another one, and would go without it from this one.

!!! warning "Only on a network you fully trust"
    The token and what the client reads of your cases cross the network unencrypted: whoever sees that traffic can copy
    the token and read every case (read only: the MCP changes and deletes nothing). Make a new token when you go back to
    HTTPS, and limit the port to the client's address. On Windows, in a console as administrator:

    ```bat
    netsh advfirewall firewall add rule name="DocuTraceX MCP" dir=in action=allow protocol=TCP localport=8001 remoteip=<client's IP>
    ```

    It only limits if no other rule already opens that port, or that `python.exe`, to everybody.

## Problems

| | |
|---|---|
| `ERR_CERT_AUTHORITY_INVALID` | the CA is not trusted on this computer, or the browser was not restarted |
| `ERR_CERT_COMMON_NAME_INVALID` | the address typed is not in the certificate (a new IP or name): restart DocuTraceX |
| `ERR_EMPTY_RESPONSE`, `ERR_CONNECTION_RESET` | the address says `http://`: use `https://` |
| An MCP client does not connect, with no certificate error | its URL says `http://` and the server `https://`, or the other way round: [they must match](#mcp-over-http). If it sent the token over `http://`, make a new one |
| `CERTIFICATE_VERIFY_FAILED` in an MCP client | it does not trust the CA: [how to do it](#trust-the-ca), or [without encryption](#mcp-without-encryption) |
| It does not answer from another computer | the [firewall](#4-open-the-firewall), or it started on `127.0.0.1` (the console says so) |
| *no HTTPS certificate … listening on this computer only* | the portable Python is missing: run `python install.py` |
