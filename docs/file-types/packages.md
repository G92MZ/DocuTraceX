# Extensions, packages and repositories

What developers and browsers install: VS Code extensions (`.vsix`), browser extensions (`.crx`, `.xpi` and folders in a ZIP),
npm packages (`.tgz`) and Python packages (`.whl` and source `.tar.gz`). They are archives with a manifest, so every file is
analysed in **Nested** like those of any archive, and the **Package** tab reads the manifest to answer three questions.

Nothing is installed or run.

## What runs by itself

| Package | What it looks at |
|---|---|
| **npm** | `preinstall`, `install`, `postinstall` and their uninstall versions, with the file each one calls, also through other scripts (`npm run …`); the commands in `binding.gyp`, which npm runs without any install script |
| **PyPI** | `setup.py` and the build programs in `pyproject.toml` of a source package; `.pth` files (and the module they load) and `sitecustomize.py`, which Python runs every time it starts; the modules loaded when the package is imported |
| **VS Code** | The main program, and whether it starts with the editor (`*`, `onStartupFinished`) or when it is used |
| **Browser** | The background program and the scripts it puts in the pages |

For each of those files it says what it does: runs programs, connects to the internet, reads credentials, runs text as code,
decodes hidden data, is obfuscated, or has text in characters that are not seen.

- **High** when it reads credentials and connects, decodes text and runs it, is obfuscated and does one of those things, or hides text
  in invisible characters.
- **Medium** when it only connects and runs programs: what `esbuild` or `chromedriver` do to download their binary. In an extension
  this is not reported, because it is what many of them are for.

## Repositories

A ZIP or a tarball with the source code of a project, such as a "technical test" for a job, can run code without anybody starting the
program. The **Package** tab lists it:

| When | What it looks at |
|---|---|
| **The folder is opened** | VS Code tasks with `runOn: folderOpen` (each system, and the tasks they call), start-up tasks of JetBrains, dev containers |
| **An AI assistant works in it** | Hooks, tools (MCP) and commands in the settings of Claude, Gemini, Cursor, Codex or VS Code; instructions (`AGENTS.md`, `CLAUDE.md`, rules) that ask to do something and keep quiet about it; another server for what is written to the assistant |
| **Git is used** | `.git/hooks`, `.husky`, and the programs that `.git/config` names |
| **It is built or installed** | npm scripts of every project in it, `.npmrc`, MSBuild events, Composer scripts, `build.rs`, GitHub workflows |

- **High** when a command downloads something and runs it, runs a "font" or a picture as a program, or calls a file that is high by the
  list above. The well-known installers (`uv`, `rustup`, `nvm`…) are not reported.
- Also high: code **after hundreds of spaces**, where an editor does not show it (also in Go, C#, C++, Java, Rust… and in Visual Studio projects); a workflow that takes **all the secrets** and sends
  them; a script that changes a commit and puts its date back.
- An ordinary command that starts when the folder is opened is low: it is worth knowing before opening it.

## What it is allowed to do

The permissions of a browser extension, each in plain words. *browser_wide_access* means that it can read and change every page and
has a permission such as `cookies` or `debugger`: enough to take open sessions. Password managers and blockers ask for this too, so it
is medium.

## What it takes from outside

- npm and Python **dependencies from an address** instead of the registry: they are downloaded when the package is installed and can
  change afterwards.
- A browser extension that **updates itself** from outside the store, or that **downloads code and runs it**.
- The other extensions that a VS Code extension installs with it.

## Other things it checks

- A VS Code extension that says it is only a **theme** and has a program.
- A **program written in the text** of the description or the README: it is taken out and analysed in Nested.
- npm commands with the name of well-known ones (`git`, `npm`…).
- A Python wheel whose files are not those of its own list (`RECORD`): it was altered after it was built.
- A browser rule that takes the security headers off the pages.
- The **id** of a Chrome extension, worked out from its signature, to look it up in the store.

The rules are in [Detection rules](../detection-rules.md).

## Good to know

- Library files (`node_modules`…) are looked at quickly and only analysed whole if something in them stands out. Nested lists them all
  and says which ones.
- A package has hundreds of files, so for the [verdict](../engines/findings-iocs.md#verdict) two serious findings only agree when they are about
  the same file.
- The signature of an extension is not checked, only read. An unsigned `.xpi` is reported as low.
- Names that imitate a well-known package are not looked for.
- A single file (`tasks.json`, `settings.json`) on its own is not read as a repository: put it in a ZIP with its folder.
