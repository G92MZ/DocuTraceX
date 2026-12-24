# Security

DocuTraceX opens files made by attackers: a flaw in it matters. Thank you for telling us about one.

## Reporting a vulnerability

**Please do not open a public issue.** Use GitHub's private form:
[**Report a vulnerability**](https://github.com/G92MZ/DocuTraceX/security/advisories/new).

Useful to include: the version (top left of the app), the operating system, what an attacker
achieves and how to reproduce it. If it takes a sample, describe it or build a harmless one that shows the
problem; do not attach live malware or a real case's evidence.

This is a free project kept by one person in their spare time. You can expect an answer within
about a week, and to be named in the notes of the version that fixes it if you wish.

## Versions

Only the latest version gets fixes. The app says when there is a new one; `python run.py` offers it.

## What counts

- Running code, reading files or reaching other cases' data by means of a **file being analysed** or a
  **URL being checked**.
- Anything a person on the network can do **without signing in**, or a user beyond their role.
- Getting the installer or the updater to install something else.

Known and by design:

- Every signed-in user sees every case.
- On Windows each case is analysed in a container of its own (AppContainer): no network, and nothing of the user's
  within reach but that case. A way out of it counts. Outside it, with the permissions of the account that starts
  DocuTraceX, still run: what an analysis asks for from its container (a program's signature, the picture of a page, UPX
  and the Kuna decompiler), opening an archive with **Unwrap**, YARA scans and searches asked for from the page, network
  checks, and everything on Linux and macOS. Use a machine or a virtual machine set aside for analysis.
- `--http`, `DOCUTRACEX_ALLOW_INTERNAL` and the variables that lift limits do what they say.

How to install it safely: [HTTPS](https://g92mz.github.io/DocuTraceX/https/) and
[users and sign-in](https://g92mz.github.io/DocuTraceX/users/).
