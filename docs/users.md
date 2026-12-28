# Users, sign-in and audit

DocuTraceX is always behind a sign-in. Everyone signed in sees the same cases, analyses, marks and
reports; the **admin** also changes what every user shares (settings, detection rules, tools), creates users, changes their passwords and reads the **audit trail**
of who did what.

## First start

The first time the app is opened it asks for the password of the **admin** user, and shows nothing
else until it is set. It also asks for the **setup code**: a one-time code printed on the console
where DocuTraceX was started (`SETUP CODE: XXXX-XXXX-XXXX`), so nobody else on the network can take
the admin account first. Each start prints a new one until the password is set.

![First start: set the admin password](assets/shots/access/first-start.webp){ .shot width="420" }

After that, every visit starts at the **Sign in** page. Your name and **Sign out** are at the top
right of the app.

!!! tip "Forgot the admin password?"
    On the console of the machine that runs DocuTraceX (no web access needed):

    ```bash
    python -m docutracex.users reset-admin     # asks for the new password twice
    ```

    It also closes the admin's open sessions. `python -m docutracex.users list` lists the users.

## The Users tab

Next to **Settings**. Every user can change their own password there; the admin also sees the user
list and the audit trail.

![Users tab, as admin](assets/shots/access/users.webp){ .shot }

| | admin | user |
|---|:-:|:-:|
| Upload, analyse, run any module, mark findings and IOCs, comment, report | ✓ | ✓ |
| Read the settings, the YARA rules and Diagnostics | ✓ | ✓ |
| Change them: Settings, API keys, YARA rules, Diagnostics reinstalls, the Dynamic switch and its images, updates | ✓ | |
| Delete cases | ✓ | |
| Change their own password | ✓ | ✓ |
| Create users, set their password, change their role, disable or delete them | ✓ | |
| Read and export the audit trail | ✓ | |
| Turn their own two-step sign-in on or off; make and revoke their own MCP token | ✓ | ✓ |
| Reset the two-step sign-in of who lost it | ✓ | |

- **Create user**: a name (letters, digits, `.` `-` `_` `@`), an initial password and the role.
- **Set password** / **Disable**: the user's open sessions are closed at once.
- **Delete** removes the account; the cases they uploaded and their marks stay.
- The `admin` account cannot be disabled, deleted or lose its role. More users can have the admin
  role.

## Two-step sign-in

Optional, for each user: besides the password, a six-digit code of an authenticator app (Aegis, Microsoft
or Google Authenticator, 1Password, Bitwarden…). **Recommended for the admin**: a stolen password is not enough.

1. **Users → Two-step sign-in**: write your password and press **Turn on…**.
2. Scan the QR with the app, or type the key, and write the code it shows.
3. Keep the eight **recovery codes** in a password manager or on paper. Each one replaces the phone
   once; they are not shown again.

From then on, signing in asks for the code after the password. Codes work once.

**Lost the phone?** Use a recovery code. Without them either, the admin turns it off for you (**Reset
two-step**). For the admin, on the console of the machine that runs DocuTraceX:

```bash
python -m docutracex.users reset-2fa admin
```

If right codes are refused, the clock of the phone or of the machine is wrong: set both automatically.

## Audit trail

Every action that changes something is recorded with the time, the user, the action in plain
words, the case, a short detail and the client address:

- **uploads** (with the file name) and quick analyses;
- **analyses and modules run on demand** — full re-analysis, YARA, ML, C2, FLOSS, decompiling —
  with the module and how many objects;
- **network checks** (the indicator checked);
- **marks** (TP / FP / Suspicious / Informational) and **comments**, manual findings;
- **settings** (which fields changed, never their values), YARA rule changes, Diagnostics
  reinstalls, cancelled tasks, AI questions;
- **users**: created, changed, deleted; **sign-ins**, failed sign-ins and sign-outs.

Reading pages is not recorded, and **passwords, API keys and proxy credentials never are**. Each
case also records who uploaded it.

Filter by user, action or case in the **Users** tab (a case id opens the case) and **Export CSV**
for a ticket or a spreadsheet. The trail is the file `config/audit.log` (one JSON object per line,
appended only); it rotates at 20 MB, keeping five old files. Failed sign-ins, which anybody on the
network can cause, go to their own `config/signin_failures.log`: they show in the same list but can
never push the users' history out.

## Sessions and safety

- A session lasts **12 hours without activity**, seven days at most, and survives restarts of the app.
  **Close all my sessions** signs you out of every browser; the admin can close **everybody's**.
- **New passwords** need at least **12 characters**, without the user name and not an obvious one
  (`Password12345`). Passwords set before keep working until they are changed.
- **Five wrong passwords** for a user from one address lock that user *from that address* for five
  minutes. A browser where the user signed in before counts apart, so somebody guessing from
  elsewhere cannot lock them out.
- Passwords are stored as salted **scrypt** hashes (`config/users.json`); sessions are stored by the
  hash of their token (`config/sessions.json`), so neither file signs anybody in.
- Every change sent to the app must come from its own page (a header the page adds, plus a
  SameSite cookie): another website cannot act with your session.
- These files live in `config/`, git-ignored and kept across updates.

## MCP over HTTP: the token

The MCP server over HTTP (for MCP clients on other machines, such as OpenCode or Claude Code)
requires its own **token** in every request: `Authorization: Bearer <token>`. How to get it, use it
and regenerate it: [Reports, AI and MCP](engines/reports.md#mcp-over-http-and-its-token).

The MCP server over **stdio** — started by a client on the same machine — needs no token.
