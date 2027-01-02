## 1.554.0 — 2027-01-02 (#689)

**Excel 4.0 macros: one reader, the app's own**

- XLMMacroDeobfuscator is no longer installed or run: on the same samples the app's own reader found everything it found and more, and there is one tool less to wait for.
- An Excel 5/95 workbook with a macro sheet says that its formulas could not be read, instead of staying silent.
- In cases analysed before, the macros are still there; the side by side comparison is no longer shown.

## 1.553.0 — 2027-01-02 (#688)

**More of what malware hides is read: Go 1.16, whole programs in AutoIt, padded programs and commands that other programs print**

- **Go**: programs built with Go 1.16 and 1.17 show their functions (their table was rejected), the texts that Garble encrypts come out without half-made copies, and a new finding says when one deletes the copies that would let files be restored.
- **Programs**: one with a few bytes in front of it is opened instead of being called "not a program", and a program written as text in an AutoIt script comes out entire (it was cut at half a megabyte without saying so).
- **Scripts**: shell commands printed by a loop, Python, Perl, PHP or Ruby are followed; PowerShell scripts that read their own file, and members of members (`$a.b.c`) in arguments; newer JavaScript and Ruby forms.
- **Packages and repositories**: the commands that run by themselves, and what they decode, are analysed in Nested. New finding for programs that look for their server in the TXT records of a domain.

## 1.552.0 — 2027-01-01 (#687)

**Loaders that keep the next program beside its key**

- A program under **RC4 with its key right before it**, or under AES with a password that is one of the texts the loader keeps as lists of numbers, is opened without running anything and analysed in Nested.
- .NET loaders: a program kept in a field of their settings (GZip, JSON, base64, bytes in reverse order) comes out, and the assembly that a program brings inside and hands over when Windows asks for it is read too.
- Large .NET loaders are analysed about three times faster, and reading their strings has a time limit for the whole program.

## 1.551.0 — 2027-01-01 (#686)

**Go malware: the texts that Garble encrypts, and the servers of Aurora, Titan and eCh0raix**

- Programs built with **recent versions of Garble** are read without running them: the function table is found although its mark was replaced, and the texts encrypted inside each function are rebuilt and listed in the Go tab with the function that uses them.
- New findings say what a Go program takes or does: browser data, wallets, Discord / Telegram / Steam sessions, swapped wallet addresses, a hidden desktop, checks for virtual machines and analysis tools.
- The C2 tab names **Aurora Stealer, Titan Stealer and eCh0raix** and gives their server (and the settings of Titan, and the proxy of eCh0raix), for Intel and ARM.
- Function names of programs built with old versions of Go (before 1.16) are read too.

## 1.550.0 — 2027-01-01 (#685)

**Excel 4.0 macros: the command is followed, and macros that load their own DLL**

- The command that an Excel 4.0 macro starts is read as `cmd` reads it: its carets go, its address reaches the indicators, and the PowerShell or the download in it is followed. It has its own entry in the Batch tab.
- A macro that loads a DLL of its own inside Office, without starting any program, is a high finding, with the name of the DLL.
- Indicators: a command cut in the middle by the carets of `cmd` is no longer listed.

## 1.549.0 — 2027-01-01 (#684)

**Ren'Py archives open, and more ways of asking a blockchain**

- The archive of a Ren'Py game (`.rpa`) opens like any other, alone or inside a ZIP: a program or a script hidden in it is analysed in Nested.
- Ren'Py scripts that start PowerShell, `mshta` and the like are found, and an honest game no longer gives a high finding for the updater that the engine puts in all of them.
- A page that reads a blockchain with a library (`ethers`, `web3`) or through a public service of Tron, Aptos or Solana, and runs the answer, is a finding too, with the contract.
- Pictures: programs compressed without a header also come out when they are written as Base64 between two marks.

## 1.548.0 — 2027-01-01 (#683)

**Loaders in pictures and games, pages that ask a blockchain, and code pushed out of sight**

- Pictures: programs compressed without a header come out, and the container of HijackLoader is recognised and opened, in a picture or in a file of any name.
- Ren'Py games used as loaders: the code of the game is read, and the file it opens comes out with the key that goes next to it.
- A page that asks a contract of a blockchain what to run is a finding, with the contract. So is a Mac script (JavaScript for Automation) that downloads and runs, also when it is compiled.
- Code after hundreds of spaces is now found in Go, C#, C++, Java, Rust and Visual Studio projects too.

## 1.547.0 — 2026-12-31 (#682)

**Calendar invitations, device codes in pages, and scripts hidden behind a PDF**

- Calendar invitations (`.ics`), alone or in a message, are read whole: links cut in several lines, the HTML version, QR codes, attached files and reminders that open a program. Also the ones broken on purpose.
- A page or an HTML attachment that sends the reader to type a code on the real sign-in page of Microsoft, Google or GitHub is a finding, as it already was in the text of a message.
- A program or a script after the end of a PDF, or in Base64 behind a mark, is taken out and analysed in Nested.

## 1.546.0 — 2026-12-31 (#680)

**Packages and repositories: what runs by itself, wherever it is hidden**

- npm packages without install scripts that run a command through `binding.gyp`, scripts that call other scripts, and programs that bring Bun or ask a blockchain what to do.
- Python packages whose `.pth` only loads a module, build programs in `pyproject.toml`, modules loaded on import, and programs written in the description of the package.
- Source code repositories: VS Code tasks that start when the folder is opened, hooks and tools of AI assistants (Claude, Gemini, Cursor, Codex), dev containers, Git hooks, builds, workflows that take the secrets, and code after hundreds of spaces.
- A "font" or a description that is really a program is analysed as the script it is.

## 1.545.0 — 2026-12-31 (#679)

**Files hidden in pictures, sounds and videos, and SVG and HTML pages that keep the trick in their own elements**

- Pictures, WAV, MP4 and MP3 files are searched for what a viewer skips: after the end, in the texts, comments and EXIF, in the extra blocks, and in Base64 or hexadecimal between two marks (also backwards or with a symbol in place of a letter). A script hidden there comes out too.
- The pixels are also read one channel at a time, icons at each size, and the low bits of a WAV. The key can come from the script next to the picture.
- A page or an SVG that keeps its address or its file in its own text and attributes is followed: elements, templates, `data:` addresses, an iframe with its page inside, and several scripts that work together.
- New finding for an SVG that behaves as a web page (goes to another address, or has a form or a page inside).

## 1.544.0 — 2026-12-31 (#678)

**Python, VBScript and batch followed to the end, and Node, Bun and Deno**

- **Python**: classes, generators, decorators, `match`, context managers, `dataclass`, `Enum`, `itertools` and threads are followed. A loader written that way was lost almost always.
- **VBScript** follows its classes and what a `RegExp` finds. **Batch** follows `findstr`, `find` and pipes inside `for /f`, and a PowerShell that takes its code out of the same `.bat`.
- **Node, Bun and Deno**: the code left in `NODE_OPTIONS`, the one given in the command line (`node -e`, `bun -e`, `deno eval`) and what `Bun` and `Deno` run or write go to **Nested**.
- Fewer false alarms: ordinary calls to a library in Python are no longer listed as calls that could not be resolved.

## 1.543.0 — 2026-12-31 (#677)

**ClickFix from its address, and more kinds of text to paste**

- **Check** on the address of a ClickFix page now gives the command it makes the reader paste, analysed in **Nested**, as when you upload the page.
- In **New analysis → paste a text**, a **web address** offers to check it with one button (nothing visits it before), also when it is written as `hxxps://facturas[.]example`.
- An `applescript:` link pasted as a text gives the script it carries, and an AppleScript is recognised as such.

## 1.542.0 — 2026-12-31 (#676)

**ClickFix in all its forms: FileFix, TerminalFix, macOS and ConsentFix**

- The command that a page gives the reader to paste is **worked out and analysed on its own in Nested**, even when the page builds it from pieces, and the case says why it is bad: hidden window, encoded text, the path of a false document at the end…
- **FileFix** (the address bar of the File Explorer), **TerminalFix** (Windows + X) and **ConsentFix** (it asks for the address of a real Microsoft sign-in) are named. The instructions are also read in French, German, Italian and Portuguese.
- On **macOS**, the links that open the Script Editor with a script already written were not seen at all: now the script comes out and is followed to what it downloads.
- Fewer false alarms: the documentation of a tool with a button to copy its installer no longer gives a high finding for that alone.

## 1.541.0 — 2026-12-31 (#675)

**Donut is opened, and what it carries is analysed**

- **Donut** turns any program into code that loads itself in memory, and many loaders of today use it. Now it is opened wherever it is: in a file of its own, inside a program or a script, or under a key. The program inside goes to **Nested**.
- Its settings are shown too: the class, method and arguments it starts, the address when it downloads the program, and whether it turns off AMSI, WLDP or ETW.
- Programs that keep a payload under **AES with the key right before it** are opened as well.
- Nothing is run for any of this: the keys are inside the files.

## 1.540.0 — 2026-12-31 (#674)

**The real server of Formbook, among its 64 decoys**

- A Formbook / XLoader out of its loaders now gives its **real server** in the C2 tab, with the 64 decoy names in a list of their own: they belong to others, so they are never counted as C2.
- It needs **Settings → Isolation → Decryption by emulation**, which is off by default. For this family only, parts of the code it decrypts are run too, piece by piece, on an emulated CPU with no Windows, files or network.
- It takes about a minute for each program (3 at most) and works with the versions seen since 2024. When a server is not read, the tab says why.

## 1.539.0 — 2026-12-31 (#673)

**PowerShell written today is followed to the end, and the C# inside it too**

- Scripts with **classes, enums, runspaces** (`[powershell]::Create()`), `switch -regex`, options passed as `@params`, `? :`, `??`, `ForEach-Object -Parallel`, pipeline functions or `trap` are now read. Before, one of these hid what came after it.
- The **C# that a script compiles with `Add-Type`** is followed: what it decrypts, downloads, starts or injects shows up like the rest of the script. Nothing is compiled or run.
- Fixed: `[Diagnostics.Process]::Start` was not reported, and a key and an IV taken from the same password came out wrong, so that payload stayed encrypted.
- Processes started through **WMI / CIM** (`Win32_Process.Create`) are reported with their command.

## 1.538.0 — 2026-12-31 (#672)

**.NET loaders opened to the program they carry**

- The crypters in front of **Formbook, DarkCloud or Agent Tesla** that hide the program in dozens of small pictures are opened to the end: the final program is in Nested, and its configuration in C2 if there is a reader for it.
- **Formbook / XLoader** is recognised once it is out of its loader. Its servers are not read yet: it decrypts them while it runs. **Umbral Stealer** is read: Discord webhook, version and mutex.
- A new finding says **how the crypter was set up**: Run key, file name, whether it looks for a virtual machine and how long it waits.
- Programs behind **.NET Reactor with NecroBit** get their methods back, so they can be decompiled; and the trial version of Reactor, which refuses to run after 14 days, is read too.

## 1.537.0 — 2026-12-31 (#669)

**JavaScript written today is followed to the end**

- Scripts with **modern JavaScript** (classes with private fields, `await`, generators, `?.`, `BigInt`, `import()`…) are now read. Before, a single one of these stopped the whole script.
- What a script hides with **AES-GCM, scrypt, PBKDF2 or the browser's own crypto** is decrypted, and so is what JScript and VBScript open with **.NET classes** (`RijndaelManaged`, `MemoryStream`).
- Code left for later is followed too: `onload`, a click, a message to an extension.
- Fewer false warnings: ordinary modern scripts no longer get "a call that could not be resolved".

## 1.536.0 — 2026-12-30 (#671)

**An email in one small answer, ready to automate**

- New `get_email_triage` in the MCP server and `/api/cases/<id>/triage` in the web app: the verdict with its reasons, the sender and its authentication, the indicators with the part each one plays, the attachments, and whether the message can be closed without anybody looking at it.
- `can_close` is true only when nothing is left open; `why_not` says what is.
- An email that brings another one inside, as when a colleague forwards you a phishing, is no longer clean: the verdict was of the message outside. Take the original out and analyse it.
- Analyse again the emails from before 1.530.0 if you want to close them this way.

## 1.535.0 — 2026-12-30 (#670)

**Trusted senders: fewer inconclusive emails from suppliers and clients**

- **Settings → Your organisation → Trusted senders**: write the domains or addresses of the suppliers and clients you know. Their ordinary mail (an invoice, a link to their own site) can now be clean.
- They count only when the message is authenticated (DMARC, or DKIM of their own domain). If it is not, the verdict says that somebody is using a name of your list.
- The list hides nothing: every signal weighs the same, and a bank account, a salary, gift cards, a request to keep it quiet or a link to another site still leaves the message inconclusive.

## 1.534.0 — 2026-12-30 (#668)

**Phone scams: a false charge and a number to call**

- A phone number at the end of a sentence ("call 900 000 000.") is now read, so these scams no longer slip through.
- An ordinary renewal or invoice that gives a help line is no longer taken for one: the charge has to be already made and the call be the way to stop it, or the message be about a product these scams always use.
- A real payment or signature service (PayPal, DocuSign…) that carries a note with a false charge and a phone number is flagged too.

## 1.531.0 — 2026-12-30 (#667)

**Java malware opened layer by layer**

- The strings that **Allatori** hides in a JAR are decrypted, and the program a Java loader carries under AES or DES is opened with the key found in the JAR itself. Both go to Nested.
- The settings of **STRRAT** and of **jRAT / Adwind / QRat** are read: servers, ports, campaign and names.
- A JAR with a serialized Java object inside no longer breaks its analysis.

## 1.530.1 — 2026-12-30 (#665)

**AutoIt loaders opened to the end, and DarkGate 6 read**

- Compiled **AutoIt** scripts that were not opened now are: the ones with a lot of filler before them, with made-up dates, or bigger than 10 MB.
- The program that **DarkGate** hides after its script is opened (Nested), and its settings are read: servers, port, campaign and key.
- An **Inno Setup** installer that carries an AutoIt script is opened as the installer it is, with all its files, and not only as the script.

## 1.530.0 — 2026-12-30 (#666)

**An email is clean only when there is proof of it**

- An email with nothing against it is **clean** only when its sender is verified and it asks for nothing that has to be checked. Otherwise it is **inconclusive**, and the verdict says why.
- If you close messages automatically, close only the clean ones. The verdict can now be `inconclusive`, with its reasons in `doubts`.
- Cases already analysed keep their verdict until you analyse them again.

## 1.529.0 — 2026-12-30 (#664)

**Fraud with words only: payroll, bank details, false executives, WhatsApp**

- Emails with no link and no attachment that ask to change where a salary or an invoice is paid, that ask if you are there and not to be called, that ask for your phone number, or that promise prizes, inheritances or crypto coins now raise the score, in several languages.
- An IBAN in the footer of an ordinary invoice is no longer taken for a change of bank details.
- Mail from your own domain that passes authentication does not set off these rules.

## 1.528.0 — 2026-12-30 (#663)

**Emails that pretend to be a brand or a public body**

- A sender called like a bank, a courier, a shop or a tax agency that writes from somebody else's domain is reported, also when it passes SPF, DKIM and DMARC, and also when the name has invisible marks or letters of other alphabets.
- New list in **Settings → Email reputation lists**: some 2,500 brands with their domains, from 2FA Directory.
- Senders on free hosting names (`*.onmicrosoft.com`, `*.firebaseapp.com`) and senders with no valid domain raise the score.

## 1.527.0 — 2026-12-30 (#662)

**A fixed set of emails to measure the email rules**

- 65 invented emails, deceptive and ordinary, say with every change of the rules what it gains and what it breaks. Nothing changes in the analysis yet: it is the base for the next versions.

## 1.525.0 — 2026-12-30 (#661)

**A script that hides what it runs no longer looks clean**

- When a script runs code that DocuTraceX could not work out, a finding says so with **the line** and what stopped the reading. If much of the script is packed text, the verdict is **Inconclusive** and no longer clean.
- The scripts of an **SVG** are read however they are written: in a CDATA section, with entities, in a `data:` address or in `onload`. Before, most of them were not followed.
- Modules of JavaScript (`.mjs` and `.cjs`) are analysed like any other script.

## 1.522.1 — 2026-12-30 (#660)

**The IP of every hop in the Received chain**

- Hops that write their address as `(2001:…)` or `(1.2.3.4)` (Microsoft 365), `[IPv6:…]` or `[::ffff:1.2.3.4]` now show it; they were left with no IP.
- The IP is always the one the server saw the message come from: not the one the sender claims in its HELO, nor the address of the server that receives it.
- A server that hands the message to itself (`::1`, `fe80::…`) no longer counts as a private IP after public hops.

## 1.522.0 — 2026-12-30 (#659)

**Four more packers opened without running them**

- A program under **Yoda's Crypter** 1.3 or packed with **EXE32Pack** 1.42, **Eronana Packer** or **eXPressor** 1.6 is opened by reading it, and what is inside is analysed in Nested, with its imports and its entry point.
- The steps of a PowerShell script show the arguments as they are written (`Add-MpPreference -ExclusionPath C:\Visor`), and not `<object object at …>`.

## 1.521.0 — 2026-12-30 (#658)

**What happened here, also for programs**

- A program, an installer, a package or an extension now has its story too: what it is, what it hides or carries, what it can do and the commands inside it.
- When its C2 configuration was read, the story says which family it is, where it talks to and what its own settings say: where it copies itself, how it stays, what it takes and by which way it sends it. Passwords and tokens are never in it.
- **What could not be seen** says once, for each program, that its code is hidden.

## 1.520.0 — 2026-12-30 (#657)

**From a sample to a rule: Sigma, CrowdStrike and YARA drafts**

- **Reports → Rule drafts** makes drafts of Sigma rules, each with its CrowdStrike query, and of YARA rules from what the case does. The author is your user; the start of the title and the level are in Settings.
- They are generic: nothing of the case goes into them, no domains, addresses, names or hashes.
- Each one says what it was tried with (the case itself, everyday commands, clean files) and whether it converts. They are drafts: read them before you use them.

## 1.519.0 — 2026-12-30 (#656)

**The case on one page, to paste in a ticket**

- **Reports → One page (for a ticket)** puts the case on one page: the file, the verdict, what happened, what could not be seen, the indicators it names (each with the part it plays) and what you confirmed.
- Copy it with its format, as Markdown, or print it. Addresses go defanged unless you untick it.

## 1.518.0 — 2026-12-30 (#655)

**What happened here: the case told in a few lines**

- A case of an e-mail, a document, a web page or a script now opens with **What happened here**: who it says it comes from, where its links lead, what each file downloads and runs. Every line opens the findings behind it, and what is deduced and not seen says so.
- **What could not be seen** puts together, in one place, what was missing (a second stage that is not in the case, a file without its password, a value only known when it runs) and what to do about it.
- Fixed rules, no AI. It changes when you mark findings, and it works in the cases you already have. Programs keep the list of steps for now.

## 1.517.0 — 2026-12-30 (#654)

**Findings in a few lines: what the file does**

- The Findings tab now opens **By behaviour**: one line for each thing the file does ("Downloads or runs programs or commands", "The sender is not who it says"…), with its files and, when you open it, the rules that saw it. The sample e-mail goes from 95 rows to 11 lines.
- No finding is hidden or changed, your marks stay, and it works in the cases you already have. *By source*, *By file* and *List* are still there.

## 1.516.0 — 2026-12-30 (#653)

**Decryption routines, run alone on an emulated CPU (off by default)**

- Settings → Isolation → **Decryption by emulation**: when a program carries its code or its strings under a cipher of its own, only the routine that decrypts them is run, on an emulated CPU without Windows, files or network, and always inside the isolated container.
- What it decrypts is never run: it goes to **Nested** and is analysed like any other file.
- Sample: `sample_emulated_decryption.exe`.

## 1.515.0 — 2026-12-30 (#652)

**Programs packed with JDPack are opened without running them**

- 32-bit programs packed with JDPack 1.01 are unpacked by reading them: the program inside, with its imports and its entry point, goes to **Nested** and is analysed like any other file.
- Sample: `sample_jdpack.exe`.

## 1.514.0 — 2026-12-30 (#651)

**Programs packed with BeRoEXEPacker are opened without running them**

- 32-bit programs packed with BeRoEXEPacker 1.00 are unpacked by reading them: the program inside, with its imports and its entry point, goes to **Nested** and is analysed like any other file.
- Samples: `sample_beroexepacker.exe` (now a packed program) and `sample_packer_named.exe`.

## 1.513.0 — 2026-12-30 (#650)

**Enigma Virtual Box: only our own reader**

- evbunpack is no longer installed: our reader gives the same files and restores the programs at least as well, so there is one tool less to download and keep up to date.
- A copy already installed is not used any more.

## 1.512.0 — 2026-12-30 (#649)

**More packers named, and two no longer mistaken**

- Eleven packers more are recognised in 32-bit programs, also with their sections renamed: Alienyze, Amber, BeRoEXEPacker, Eronana Packer, EXE32Pack, EXPressor, JDPack, MoleBox, NeoLite, tElock and Yoda's Crypter.
- BeRoEXEPacker is no longer called UPX, and Enigma Virtual Box is no longer called Enigma Protector too.
- Sample: `sample_beroexepacker.exe`.

## 1.511.1 — 2026-12-29 (#648)

**Bumblebee: arrays with a zero near their start are read whole**

- The first values of an array of numbers were lost when one of them was zero, and with them the start of what was hidden in it.

## 1.511.0 — 2026-12-29 (#647)

**Programs packed with WinUpack are opened without running them**

- 32-bit programs packed with WinUpack 0.39 (Upack) are unpacked by reading them: the program inside, with its imports and its entry point, goes to **Nested** and is analysed like any other file.
- Also those with the headers one over another, which many tools do not read.
- Sample: `sample_winupack.exe`.

## 1.510.0 — 2026-12-29 (#646)

**Programs packed with Packman are opened without running them**

- 32-bit programs packed with Packman 1.0 are unpacked by reading them: the program inside, with its imports and its entry point, goes to **Nested** and is analysed like any other file.
- Sample: `sample_packman.exe`.

## 1.509.0 — 2026-12-29 (#645)

**Programs packed with PEtite are opened without running them**

- For 32-bit programs, versions 2.x and 2.4: the program inside, its imports and its original entry point go to *Nested*. They were only named before.
- What follows a packed program (the files of an installer, for one) is kept with the program recovered, for all the packers opened this way.
- PEtite programs whose sections have no name are no longer also called Enigma Protector.

## 1.508.0 — 2026-12-29 (#644)

**Programs packed with NSPack are recognised and opened without running them**

- For 32-bit programs: the program inside, its imports and its original entry point go to *Nested*.

## 1.507.0 — 2026-12-29 (#643)

**Programs packed with RLPack are recognised and opened without running them**

- For 32-bit programs: the program inside and its original entry point go to *Nested*.
- RLPack hides the names of the functions a program uses behind hashes: they are put back from the lists of what Windows exports.

## 1.506.0 — 2026-12-29 (#642)

**Programs packed with PECompact are recognised and opened without running them**

- For 32-bit programs: the program inside, its imports and its original entry point go to *Nested*.
- They are recognised by their loader. Without Detect It Easy most of them were not even named.

## 1.505.0 — 2026-12-29 (#641)

**Programs packed with MEW are recognised and opened without running them**

- The program inside, its imports and its original entry point go to *Nested*.
- They are recognised by their stub. Without Detect It Easy most of them were not even named.

## 1.504.0 — 2026-12-29 (#640)

**Programs packed with ASPack are opened without running them**

- The program inside, its imports and its original entry point go to *Nested*. They were only named before.
- When a program was packed twice, both layers are opened.

## 1.503.0 — 2026-12-29 (#639)

**Programs packed with MPRESS are opened without running them**

- For 32-bit programs: the program inside, its imports and its original entry point go to *Nested*. They were only named before.
- 64-bit and .NET programs packed with MPRESS are still only named.

## 1.502.0 — 2026-12-29 (#638)

**Programs packed with FSG 1.0 are opened too**

- The program inside, its imports and its original entry point are recovered without running it, as with FSG 2.0, and go to *Nested*.
- A program packed with FSG whose sections have no name is no longer also called Enigma Protector.
- The program recovered from FSG is no longer named as packed with FSG again.

## 1.501.0 — 2026-12-29 (#637)

**Java classes are decompiled by Kuna; CFR and the Java runtime are no longer needed**

- Clearer Java source, and up to 120 suspicious classes per case instead of 40.
- About 45 MB less to download, and no Java version to keep up to date. The folders `tools/cfr` and `tools/jre` are no longer used: you can delete them.

## 1.500.0 — 2026-12-29 (#636)

**YARA: the matches of each file, apart**

- When a case has several files, the YARA tab shows each file with the rules that matched in it, and at the end the files with no matches. What was taken out of a file (decoded stages, copies of its scripts) is inside it. *By rule* goes back to the previous view.
- Marks set in the YARA tab are kept when changing the view.
- Scanning only some files of a case keeps the count and the source of the rules of the others, and no longer repeats the original file.
- To see the names of the files with no matches in a case already scanned, scan it again.

## 1.499.0 — 2026-12-29 (#635)

**Programs packed with FSG 2.0 are unpacked without running them**

- The program comes out with its code, strings, imports and original entry point, and is analysed in Nested. No extra tool is needed.
- For packers DocuTraceX cannot open, it now says that it has no unpacker for them, not that unpacking is impossible.

## 1.498.2 — 2026-12-28 (#634)

**Kuna 1.1025 for new installs**

- It finds a few more functions around the start of 32-bit programs, and no longer says that a function takes no arguments when it could not tell (`KUNA_ANY_ARGS`).
- If you have an older one, Diagnostics offers it as before.

## 1.498.1 — 2026-12-28 (#633)

**ent8: strings and functions that stayed closed in some files**

- In some files, about half of those tried with encrypted strings, the strings encrypted one by one were left closed without saying so; in a few, the hidden functions had no name. Both come out now, and what cannot be opened is always counted.
- Kernel drivers protected with ent8 are reported as rewritten code, not as encrypted (ent8 does not encrypt them), and capa and FLOSS run on them.
- Files already analysed show it after a Re-run.

## 1.498.0 — 2026-12-28 (#632)

**Programs protected with ent8 are opened without running them**

- The code, the strings and the hidden Windows functions of the program come out in clear, in 64 and 32 bits. The result is analysed in Nested, with its own strings, imports, capa, FLOSS and Code.
- The *Packer / unpack* tab lists the strings and the functions that were hidden.
- The functions that ent8 runs in its own virtual machine stay closed: Dynamic is still the way to see them. When a file cannot be opened, it says why and is reported as before.

## 1.497.0 — 2026-12-28 (#631)

**YARA: a rule that is in several files is loaded, and matches, once**

- With the root of a big collection registered, the index, the copies and the cloned repositories were all loaded, and each rule matched three or four times. Files whose rules are all in others are now left out, and the card says how many.
- Rules in a folder called `quarantine` or `_quarantine` are not read.
- MCP: `list_yara_rules` gives the file of each rule, the compile errors only with the first page and, with `duplicates_only`, the names that are in more than one file.
- The rules are compiled again on start; cases already scanned keep their matches until YARA is run on them again.

## 1.496.3 — 2026-12-28 (#630)

**MCP: the case overview counts YARA objects right and names the right tool**

- A YARA rule loaded from several rule files was counted once for each: `objects` could be more than the files scanned. It now counts different objects, and `rule_files` says in how many rule files the rule is.
- For the verdict, the overview pointed to `list_findings`, which does not exist: it is `get_findings`.

## 1.496.2 — 2026-12-28 (#629)

**Documentation: how to connect an MCP client, with or without a certificate**

- A table with the three ways to serve the MCP: what to start, the URL of the client and what has to be set up on its computer.
- The way without encryption, that needs nothing on the client's computer, says what you give up and how to limit it in the firewall.

## 1.496.1 — 2026-12-28 (#628)

**PowerShell sandbox: the addresses and paths are shown, not the names of their lists**

- "Seen in the sandbox" listed "network" and "file_system" as indicators in every script. It now lists the addresses and the file paths that box-ps found, and nothing when there are none.
- Cases already analysed show it after a Re-run.

## 1.496.0 — 2026-12-28 (#627)

**Dynamic: an ISO keeps its folders, and a UDF image is opened whatever its name**

- The files of an ISO, ZIP or disk image are placed in their own sub-folders, so a program that opens `datos\factura.cfg` finds it.
- An ISO shows each file with its folder, and Dynamic runs the file at the top before one hidden in a sub-folder.
- A UDF-only disk image without the `.iso` or `.img` extension is opened too, instead of being run as shellcode.

## 1.495.0 — 2026-12-28 (#626)

**Admins can delete a case from the Cases tab**

- Each row has a Delete button that removes the case and its folder from the disk, after asking. It cannot be undone.
- Only users with the admin role see it and can use it. The audit trail keeps who deleted what.
- A case being analysed cannot be deleted, nor one with a file open in another program: nothing is lost then.

## 1.494.0 — 2026-12-28 (#625)

**Programs installed on your computer are never used: Java comes with DocuTraceX too**

- Java files are decompiled with a Java runtime of DocuTraceX's own, also when your computer has one. If it is missing, the next start downloads it once (about 45 MB) and Diagnostics → Tool versions shows it.
- The emulation of JavaScript droppers (box-js) no longer falls back to a Node.js installed on your computer.
- If the download fails, Java classes are still read, without decompiling them with CFR; press Retry on CFR in Diagnostics.

## 1.493.0 — 2026-12-28 (#624)

**Programs protected with ent8 are recognised, also when its sections are renamed**

- The program is named as protected with ent8, with high severity. It is told by its section names, by the signature it leaves in the header or, when both are gone, by how the file is laid out ("by its layout").
- The C2 tab says that the program is encrypted and that this is why no configuration can be read; what it does is seen in Dynamic.
- Programs already analysed show the change after a Re-run.

## 1.492.1 — 2026-12-26 (#623)

**ViperMonkey works again on Windows for the .xlsm and .pptm macros it used to lose**

- On Windows the emulation of 2007+ workbooks and presentations could end with no result ("[Error 32] … being used by another process"). It now gives the same as on Linux.
- Long loops run many times faster on every system, so more scripts finish before the 5-minute limit.
- Analyse again the cases whose ViperMonkey step says "no emulation result".

## 1.492.0 — 2026-12-26 (#622)

**ILSpy 11.3, Java 21.0.13.1, PyPy 8.1.1, speakeasy 2.2.0 and lupa 2.9**

- ILSpy, its .NET runtime (now .NET 10), Java and PyPy are downloaded once on the next start; if one fails, the installed one stays. Java on Windows ARM waits for its new version.
- Dynamic analysis: speakeasy knows more Windows calls. Run `prepare_dtx.sh` again and create a new image to get it and lupa; the image you have keeps working, with a warning.
- The image check no longer warns about PowerShell 7.4.22, the version the script installs.

## 1.491.1 — 2026-12-26 (#620)

**The weekly list of tool updates says what each one changes**

- For the project only: a short summary of each tool's own release notes. Nothing changes in the app.

## 1.491.0 — 2026-12-25 (#619)

**FLOSS, capa, Java, PyPy and box-js are replaced too when DocuTraceX changes their version**

- The start now replaces these five as it did with the others; if the new one cannot be installed, the installed one stays. None changes in this version. capa and its rules always change together.
- Diagnostics → Tool versions shows them.
- In the project, updates of Node.js, PowerShell and 7-Zip are prepared by themselves every week, and still reviewed and tested before they reach you.

## 1.490.0 — 2026-12-25 (#617)

**Code: functions are scored with the Windows APIs of capa's rules, kept up to date by themselves**

- About 430 Windows APIs now say what a function is for, over 200 of them new. They come from the rules of capa (Mandiant), looked for every week; without Internet access the last copy is used.
- Four new categories: *credentials*, *capture* (keyboard, screen, clipboard, microphone), *privileges* and *antianalysis*. A function that dumps another process's memory or hooks the keyboard now goes to the top.
- APIs that ordinary programs call all the time are left out, so that normal functions do not go up.
- Programs already analysed show the change after a Re-run.

## 1.489.0 — 2026-12-25 (#616)

**Diagnostics shows the version of each downloaded tool; newer ones are looked for every week**

- **Diagnostics → Tool versions** says which version of each tool is installed and which one DocuTraceX uses now, with a Retry when they differ.
- UPX and Detect It Easy, which have no fixed version, warn when they were downloaded more than 30 days ago; Retry brings the newest.
- Newer versions of the tools are looked for every week in the project, and tested before they reach you with an update of DocuTraceX. Nothing changes by itself.
- New installs get Kuna 1.1024, which undoes part of VMProtect. If you have an older one, Diagnostics offers it as before.

## 1.488.0 — 2026-12-25 (#615)

**7-Zip, Node.js and PowerShell updated; tools are now replaced when DocuTraceX changes their version**

- 7-Zip 26.06, Node.js 22.24.0 (a security release) and PowerShell 7.4.22. They are downloaded once, on the next start.
- Until now a tool already installed stayed at its first version for ever. Now the start replaces it, and if the new one cannot be downloaded the installed one stays.
- The PowerShell of the Dynamic image is updated when you run `prepare_dtx.sh` again with the scripts part.

## 1.487.0 — 2026-12-25 (#614)

**Code: programs protected by VMProtect or Code Virtualizer list their real functions**

- The list holds the program's own functions: none swallowed by the protector's code, and no loose pieces of it. In a test program protected whole, 42 functions instead of 192 entries of which most were not functions.
- With a Kuna that devirtualises, the time goes only to those functions, the short ones first, so that more of them are tried.
- A protected function that Kuna could not rebuild says so and why, instead of showing pseudocode with no meaning. The ones it did not get to are left for *Decompile all*.
- Strings of a rebuilt function no longer appear twice, once without the first letter. The limits of the Code tab are all listed in the documentation.

## 1.486.0 — 2026-12-25 (#613)

**Macros are read from their compiled code too, and written back as source**

- Office keeps each macro twice: its source and its compiled code, which is what runs. DocuTraceX now reads the compiled one by itself and writes it back as VBA, declarations included, from Office 97 to today.
- When both are not the same (*VBA stomping*), the new finding `vba_stomping` says which lines are only in each side, and the compiled code is the one analysed: its URLs, its strings, and what runs in Dynamic.
- The finding for a macro whose source was removed did not appear when olevba added its own listing. It does now.
- Checked with 88 public documents (89,685 lines of macros): all but one line come back equal to their source. pcodedmp and pcode2code still run next to it, to compare.

## 1.485.0 — 2026-12-25 (#612)

**Code: in a protected program, the time to undo the protection goes to the program's own functions**

- With a Kuna that devirtualises, programs protected by VMProtect get their own functions tried first. In some of them the time went to the protector's code, and almost none of the program's functions was reached.
- The pseudocode of a protected function starts by saying whether Kuna rebuilt it whole, only in part, or not at all. The Windows APIs a rebuilt function calls now count in its score and in the APIs view.
- The protector's own code goes last in the list of functions.
- Programs already analysed show the change after a Re-run.

## 1.484.0 — 2026-12-25 (#611)

**In Rust programs, the author's code comes first**

- The code analysis now finds every function of a Rust program for 64-bit Windows or Linux and shows the author's first: `main`, then the rest of his code. Before, in a real program with well-known crates, a third of them were missing and `main` was in place 146.
- Checked with four programs built here with their symbols (nine builds): in the ones made like malware usually is, no function of the author's was hidden among those of the libraries.
- It is faster: a program with 7,000 functions takes one minute instead of a minute and a half, and no longer shows pieces of code that are not functions.
- Programs already analysed show the change after a Re-run. Recent Rust for Windows: the standard library's own files are no longer listed as the author's project.

## 1.483.0 — 2026-12-25 (#610)

**Code: small functions that were missing from 64-bit programs are listed; virtualised ones are marked**

- In 64-bit Windows programs, small functions that call no other (a password check, a hash, a table lookup) could be missing from the Code tab, and with them the strings only they use. The ones the program calls directly are now listed and decompiled.
- Functions protected by Code Virtualizer or VMProtect carry a *virtualised* mark, and their pseudocode starts by saying that it is the way into the protector's virtual machine, not what the function does.
- More of a program's virtualised functions are located, the small ones too.
- Programs already analysed show the change after a Re-run.

## 1.482.0 — 2026-12-25 (#609)

**Programs packed with the latest Nuitka are unpacked; nuitka-extractor retired**

- The latest Nuitka changed how a one-file program carries its files, and neither DocuTraceX nor nuitka-extractor could open it. Now its files are extracted and analysed like the rest.
- Checked on Windows and Linux with programs built with real Nuitka, from 1.9 to 4.4: every file extracted is the one Nuitka packed. Programs built with `--onefile-as-archive` or without compression on Windows, which were missed, are read too.
- One tool less to download and to run in each analysis.

## 1.481.0 — 2026-12-25 (#608)

**decode-vbe retired: encoded scripts are read by DocuTraceX alone**

- `.vbe`, `.jse` and the encoded scripts of a page are decoded by DocuTraceX's own decoder. Compared with decode-vbe on 5,000 encoded texts, it gave the same every time, and it also reads the second and later scripts of a page.
- One tool less to download and to run in each analysis.

## 1.480.0 — 2026-12-25 (#607)

**On Windows, macros that write a file are emulated to the end**

- The emulation of a VBA macro was lost on Windows as soon as the macro wrote a file ("no emulation result: [Error 123]"). Its actions, addresses and commands are shown again.
- The files the macro would have dropped are kept with the case and analysed, as on Linux.

## 1.479.0 — 2026-12-24 (#606)

**Fewer false warnings in the code of ordinary programs**

- Go programs for Windows no longer report "Dynamic API resolution" for the library that loads Windows' own DLLs.
- A table that only looks like text after a guessed XOR (in Qt, codecs and other ordinary libraries) is no longer shown as decoded data.

## 1.478.0 — 2026-12-24 (#605)

**Scripts hidden by the well-known obfuscators are read**

- JavaScript made only of symbols (JSFuck, JJEncode, AAEncode) and js-confuser's output give their URLs and commands.
- Every encoding and launcher of Invoke-Obfuscation is read, also when cmd hands the code to PowerShell in a variable, its input or the clipboard.
- Shell scripts from Bashfuscator (tables of characters, numbers in other bases, md5sum, here-strings) are read.
- Fewer false warnings: an installer's literal `sh -c '…'` is no longer reported.

## 1.477.0 — 2026-12-24 (#604)

**Installers and large .NET programs are analysed much faster**

- An installer that brings hundreds of programs no longer starts the Cobalt Strike tools and the signature reader again for each one: a real one went from 6 minutes to 40 seconds, with the same results.
- Large .NET programs do not wait any more for a method that never ends.
- Fewer false warnings: Windows' own `api-ms-win-…` files are not proxy DLLs or renamed programs, and a list of words is not read as a script.
- The signature of a program names who signed it, not the first certificate in it.

## 1.476.0 — 2026-12-24 (#603)

**Programs that an installer brings in pieces are put together and opened**

- A batch script that joins the files beside it (`copy /b a+b+c`, `findstr /V`, a cabinet) is followed: what it puts together appears in Nested, also when its commands are hidden among lines that run nothing.
- AutoIt loaders: the program they carry as encrypted text is opened with the key that the script has, and scripts that hide their strings behind `Call` and negative numbers are read.
- Files named as Office documents are analysed as what they are: a script, a piece of a program.
- Self-extracting 7-Zip and RAR files with a signature or other data at the end are opened too, and what they run is said.

## 1.475.0 — 2026-12-24 (#602)

**Loaders that looked like ordinary programs are recognised**

- A signed program that was rewritten after being signed is found, and so is one that says it is from Microsoft, NVIDIA and others but carries somebody else's signature.
- .NET: a program that decrypts or downloads another one and starts it in memory is reported as what it is, and payloads kept as base64 text are opened with the key beside them.
- Go: programs that load another one in memory by hand, and crypters with random function names.
- Programs filled with text without words, to look less packed, are reported. 64-bit .NET programs are no longer said to have no imports.

## 1.474.0 — 2026-12-24 (#601)

**Decompiling from the page, in the container too**

- On Windows, the code you ask for later runs in the isolated container of its case: one more function, its graph, Decompile all, and the .NET methods.
- Outside it stay only the network checks and the four things that do not work in there (a program's signature, the picture of a page, UPX and the Kuna decompiler).
- A graph asked for while functions were being decompiled could undo what had just been saved. It no longer does.

## 1.473.0 — 2026-12-24 (#600)

**The container also opens uploads, archives, the registry and what Dynamic runs**

- On Windows, more of what reads a file happens in its isolated container: identifying it when you upload it, opening an archive with Unwrap, the structures and decoding of the Hex tab, the queries of the Registry tab, and what Dynamic takes out of an ISO, an installer, a document or a packed Python program before running it.
- Each of those takes about half a second more. While one is running, the rest of the app no longer waits for it.
- Fixed, when DocuTraceX starts with a Python that has only what the web page needs (the usual installation): Dynamic could not read the macros of an Office document, an MSI package or an Excel 4.0 workbook, nor give a DLL its real name, and the Hex tab showed almost nothing of a program's structure.
- With the isolation set to Required, none of them is done without the container.

## 1.472.0 — 2026-12-24 (#578)

**Every analysis in its own Windows container**

- On Windows, the analysis of a case now runs isolated: no network, and nothing of your computer within its reach but that case. A file that took advantage of a flaw in a parser, or of the PowerShell sandbox, could not read your documents, your keys or other cases, nor send anything out. No administrator rights and nothing to install.
- Settings → Security → Isolation: on (the default), required (no container, no analysis) or off, and whether it works on this computer. Each case says how it was analysed.
- The first start after this update takes a little longer. While something is analysed you may see a drive letter that points to DocuTraceX's folder: it goes away on its own.
- FLOSS no longer loses its result, now and then, when two programs of a case are analysed at the same time.

## 1.471.0 — 2026-12-24 (#585)

**PowerShell with the sandbox (box-ps): analyses of minutes that take seconds, and none that never ends**

- A script run in the sandbox no longer appears again as a new stage inside itself, over and over: those cases took minutes, with hundreds of repeated findings and stages in Nested.
- On Windows, a script that never ends (one that waits for its server, for example) held the whole analysis until its own limit. The sandbox is now stopped on time, with all it started, and what it had seen until then is kept. The same for every other tool with a time limit.
- A pasted text or a file of unknown format that is not a script (a block of base64, for example) is no longer emulated as VBScript, which could take up to 50 minutes on Windows.
- What the script really runs in a second step is kept as one stage each, instead of all in one text.
- PowerShell no longer sends its usage statistics to Microsoft from the sandbox.

## 1.470.0 — 2026-12-24 (#599)

**Fewer warnings about ordinary things in network checks, .NET programs, Go and native code**

- Network checks: a password form is high only when it uses somebody else's brand, sends the password elsewhere or travels without encryption. Mobile versions and "Sign in with Google" are no longer warnings.
- .NET: loading an assembly from memory is told from loading it by name, merged libraries are not an obfuscator, and text that anyone can read is not reported as decrypted.
- Go and native code: connecting, running a program or reading the keyboard state is context; it weighs more when the text beside it says what for.
- That a script was deobfuscated, or has a call that could not be worked out, is said without raising the case.

## 1.469.0 — 2026-12-24 (#598)

**VS Code and browser extensions, npm and PyPI packages: what runs by itself and what they can do**

- `.vsix`, `.crx`, `.xpi`, npm `.tgz`, Python `.whl` and source packages get a **Package** tab: install scripts, code that starts by itself, permissions in plain words, and what is taken from outside the official stores.
- Text hidden in invisible characters is found, and so is a Python wheel altered after it was built.
- The scripts of an archive are analysed once, not twice: large ones finish sooner and findings are not repeated.
- Look-alike domains: ordinary words such as `finance` or `chromedriver` are no longer taken for copies of a brand.

## 1.468.0 — 2026-12-24 (#597)

**Your own exceptions: silence what you know, without losing it**

- "Silence…" beside a finding makes an exception: that rule stops counting when the file is signed by somebody, is one exact file, has a name, or the finding has a text.
- What is silenced stays in Findings, in grey, and says which exception did it.
- Settings → Detection rules → Exceptions lists them all: edit, turn off or remove. They apply to every case at once, also to those already analysed.

## 1.467.0 — 2026-12-24 (#596)

**Every case starts with a verdict: what it adds up to, why, and what the file does**

- Malicious, suspicious, inconclusive or no signs, with the findings that support it and what the file does, step by step.
- It also says what could not be read, so that silence is not taken for clean.
- Fixed rules, without AI. It changes when you mark a finding, and the list of cases has it in a column.
- It is in the report, in the Markdown export and in the overview that the AI chat and MCP read.

## 1.465.0 — 2026-12-24 (#595)

**Fewer false alarms, and a check that keeps them down**

- An Office file with a broken index no longer stops the analysis of the case.
- A script that only downloads a plain address, to read it or save it, is medium. It stays high when it runs, decodes or hides what it downloads, or asks a bare IP address.
- Scripts that install an MSI from an address through Windows Installer, and PowerShell that runs a file by its unquoted path, are now followed without the JavaScript sandbox.
- A domain two letters away from a short brand (`jmason` and `amazon`) is medium, not high. So is creating a COM object in the JavaScript sandbox.
- Every change to the app now goes through some 300 ordinary files before it is merged.

## 1.464.0 — 2026-12-24 (#594)

**The ATT&CK techniques of a case, by tactic**

- New ATT&CK tab: every technique under its tactic, coloured by severity. Click one to see the findings behind it.
- "Navigator layer" downloads them for ATT&CK Navigator.
- The report lists the techniques of what you confirmed, and the Markdown export has a section with all of them.

## 1.463.0 — 2026-12-24 (#593)

**Copy the IOCs of a case, or take them out as CSV or STIX**

- The IOCs tab has a bar to copy or download the ones shown, the ones you marked or all of them, as text, CSV or STIX 2.1.
- Marked and all include the hashes of the file and the servers of its C2 configurations. False positives never go out.
- Addresses are written defanged (`hxxps://visor[.]example`) unless you say otherwise.

## 1.462.0 — 2026-12-24 (#592)

**Paste a text instead of uploading a file**

- New analysis → **Or paste a text**: a command, a script, the headers of an e-mail or a block of base64 becomes a case. It works out what it is and says so; you can also choose it.
- A block of base64 or hexadecimal is decoded first.
- **Ctrl + V** in the page works too, also with a copied file or a screenshot of a QR code.

## 1.460.0 — 2026-12-24 (#591)

**ATT&CK technique numbers brought up to date**

- MITRE withdrew some of the numbers the findings used: turning the defences off (T1562 is now T1685 to T1689), clearing the logs (T1070.001 and .002 are T1685.005 and .006), DLL side-loading (T1574.002 is T1574.001) and impersonation (T1656 is T1684.001).
- What capa reports is shown with the current number too. Cases already analysed keep the old ones until they are run again.

## 1.459.0 — 2026-12-23 (#590)

**E-mail and web pages: fewer false alarms, and ClickFix, device codes and false browser windows are recognised**

- A message with a date without time zone in its headers was not analysed at all: now it is read whole (12 of 119 ordinary messages had it).
- New: pages that ask to paste a command (ClickFix), phishing with Microsoft's or Google's own page for devices, links that give an application access to the account, false browser windows, pages that take the logo of the victim's company, disguised password boxes, odd compressed formats and `.rdp` or `.msc` attachments.
- A brand is looked for as a word: `applecore` or `pineapple` are not Apple. A wrong clock is not a forged header, and a new person in a mailing list is not a hijacked thread.
- Pages of their own: a sign-in form or a script is no longer high just for being there. Of 214 ordinary pages, 13 had a high finding and now 1 does, which is a test of an attack.

## 1.458.0 — 2026-12-23 (#589)

**Office, RTF and OneNote: what loads by itself is told apart from an ordinary link**

- A document is no longer red for having hyperlinks, a linked workbook of the file server, a local template, a hidden sheet or an old equation. Of 200 ordinary documents, 21 had a high finding and now 9 do, some of them damaged on purpose.
- Fields are read whole: `DDEAUTO` cut in pieces or written as numbers is found, also in footnotes and comments.
- New: .NET add-ins (VSTO), documents pasted with altChunk, DDE in formulas and links, formulas that send cells to a website, data connections, ribbons that call a remote macro, actions when the mouse passes over a slide, links to programs or network shares, and the text that asks to enable the content.
- Equation Editor: a real equation and an exploit are told apart. A damaged part no longer hides what the others say. QR codes are judged by where they lead.

## 1.457.0 — 2026-12-23 (#588)

**PDF: the bait of today's PDFs is recognised, and ordinary documents are quiet**

- New: a link that covers the page, an address that opens by itself, links to programs, archives, network shares (they leak the Windows password hash), bare IP addresses or misleading ones, a sentence that asks to click with nothing else around, and an attached program.
- A QR code is judged by where it leads: the tax QR of an invoice is no longer an alarm.
- A scanned page, an embedded XML invoice, a font with a comma in its name or a form are not high findings any more. Of 130 ordinary PDFs, 24 had one and now 2 do.
- JavaScript written in hexadecimal is read correctly.

## 1.456.0 — 2026-12-23 (#587)

**Programs, installers and shortcuts: rules reviewed, and Remote Desktop files, Explorer libraries and others are now read**

- New files read as shortcuts: `.rdp`, `.library-ms`, `.searchConnector-ms`, `.settingcontent-ms`, `.scf`, `.theme`, `.appinstaller`, `.application`, `.iqy` and `desktop.ini`. A Remote Desktop file that hands your disks to an outside server, or a library that leaks the Windows credentials, is a high finding.
- Programs: the import rules work again (they were being lost) and say what the program can do; commands kept inside a program are found by the same rules as in a script; packers, code that only exists in memory, names that imitate a document and project paths that give the program away.
- Installers: what each action runs is judged by its command. New: a product installed and started from the temporary or user folder, and a real installer used as a decoy.
- Shortcuts: an ordinary console or a shortcut to a large program is no longer high. New: icon or target on another computer, a payload inside the shortcut itself, a false description.

## 1.455.0 — 2026-12-23 (#586)

**Script rules reviewed one by one, and 110 new ones for commands**

- Windows and Unix commands have their own rules (shadow copies deleted, LSASS dumped, hidden accounts, tasks from temporary folders, tunnels, exfiltration, miners, container escapes…), found the same in PowerShell, batch, VBScript, JavaScript, Python and any other script.
- The severity now means something: high is hardly ever legitimate, medium is what administrators do too, low is context. Ordinary scripts stop being red: of 1,678 public PowerShell scripts, 420 had a high finding and now 23 do; of 5,210 JavaScript files, 286 and now 11.
- New: ClickFix (a command copied for the user to paste), reverse shells, wallets, Telegram and Discord as a way out, web shells in Java, and an attack chain that names its steps.
- The full list, with ATT&CK and severity, is in the detection rules document and is written from the code.

## 1.453.0 — 2026-12-23 (#584)

**Three more loaders are opened, and the C2 behind them is read**

- Programs that a native loader keeps one half byte per byte, a program disguised as a certificate and one whose sections are encrypted come out in Nested, with the key and how each one was opened.
- .NET: a resource under AES or 3DES is opened when its key is written in base64 among the strings of the program.
- Programs under a repeating XOR key are looked for in the data sections too.

## 1.452.0 — 2026-12-23 (#583)

**PlugX: its servers are read from the DLL**

- C2: servers and ports, campaign, the decoy document it opens and the other names of its settings. New family card.

## 1.451.0 — 2026-12-23 (#582)

**GuLoader: the address it downloads from is read from its shellcode**

- C2: from the data file its installer leaves, the address, the user agent and the rest of its strings. The shellcode is only disassembled, never run.
- The key of the file it downloads is given too: with a copy of that file, the malware behind it can be decrypted.

## 1.450.0 — 2026-12-23 (#581)

**Bumblebee: one of its crypters is undone, and its servers are told from the decoys**

- A program kept as arrays of numbers in the data of another one is put back together and goes to Nested: the constant of each array and the key come out of the numbers themselves.
- C2: servers, port, botnet and RC4 key of Bumblebee. The addresses it mixes in and never uses are listed apart.

## 1.449.0 — 2026-12-23 (#580)

**Latrodectus: its installers are followed to the payload, and its servers are read**

- Programs hidden under a repeating XOR key are found in any resource, after the last section or in a data file next to the program: the key is read from their own padding. The payload goes to Nested, with the key.
- C2: the servers, the campaign, the RC4 key of the traffic and all the strings of Latrodectus, in both of its string formats (AES-256-CTR and XOR).

## 1.448.0 — 2026-12-23 (#579)

**.NET Reactor and Babel .NET are undone, and the address behind them is read**

- The .NET tab lists the strings they hide, and Nested has the hidden assemblies, the next stage and the program with its method bodies back in place. Nothing is run: their own routines are interpreted, up to 150 seconds per assembly.
- C2: the settings of PureLogs, PureHVNC and PureCrypter are read behind them, also in the builds that report over HTTP, with every port they try. New family: IceXLoader, often labelled XLoader.
- Resources stored backwards are opened.
- Nested keeps every stage of a loader; the ones in the middle disappeared when the next one came out.

## 1.447.0 — 2026-12-23 (#577)

**MCP clients that do not trust the certificate: the fix is in the app**

- Settings → Network has `docutracex-bundle.pem` to download: the public CAs and yours in one file, for clients made with Python (`SSL_CERT_FILE`).
- AI → MCP explains what to do when a client answers `CERTIFICATE_VERIFY_FAILED`, and has the command to serve the MCP without encryption, with your paths and its risks.
- When the web app itself runs without encryption, the MCP command shown there now matches its `http://` URL.

## 1.446.0 — 2026-12-23 (#576)

**Reputation: every service has its column, and says when it has no key**

- VirusTotal, MalwareBazaar (abuse.ch) and AbuseIPDB are always shown. One without a key says *no key*, with a link to Settings, instead of disappearing: not asked is not the same as nothing known.
- The report, the Markdown export and the AI chat / MCP say which services were asked and which were left out.

## 1.445.0 — 2026-12-23 (#575)

**One question for a whole case: `get_case_overview` in the AI chat and MCP**

- The essentials of every analysis in one short answer: gravest findings, C2, indicators, downloads, stages, code, dynamic runs, reputation, YARA and Machine Learning.
- It says what has not been run yet, what failed, and which tool gives each part whole. Your false positives are left out.
- It stays short however big the case is, so the model does not need a dozen calls to begin.

## 1.444.0 — 2026-12-23 (#574)

**The AI chat and MCP can read everything a case keeps**

- Six new read-only tools: a binary's APIs, strings and crypto; its call graph; the C# of the .NET tab; any file of the case as text or as hex; and the reputation of your own indicators.
- Dynamic runs come whole: the strings found in memory are included, and very long traces arrive in pages instead of one answer the client could refuse.
- Search also looks in dynamic traces, code, decompiled C#, complete tool outputs and recovered scripts.
- When a tool fails, the model is told why; and listing the YARA rules from the AI chat works again.

## 1.443.0 — 2026-12-23 (#573)

**JScript: code hidden in conditional comments is read, and fewer scripts stop half-way**

- Code inside `/*@cc_on … @*/`, which other engines skip as a comment, now runs in the sandbox (static and Dynamic).
- `x.Option(4) = …`, `VBArray`, named arguments, `SpecialFolders.Item`, environment variables and properties of unknown objects no longer end the script; `whoami` and the like answer something.
- A date written with the local format no longer closes the sandbox; scripts in UTF-16 or ANSI are read as Windows does.

## 1.442.0 — 2026-12-23 (#572)

**Dynamic: PowerShell scripts find a real Windows PowerShell**

- The drive C:, the registry, WMI, COM objects, scheduled tasks, services and the .NET classes that only exist on Windows answer as on an ordinary computer: scripts that stopped at the first of them now go on to their end.
- Programs loaded from memory are kept as dumps, without running them; the PowerShell commands a script starts (`-enc`, `-Command`) are followed as one more layer.
- The Processes, Registry, Files and Network tabs are filled for PowerShell too, and a script that stops says why and in which line. No new image needed.

## 1.441.0 — 2026-12-23 (#571)

**Dynamic: Python and Lua scripts no longer stop at what the sandbox lacks**

- Modules that are not installed (`psutil`, `requests`, `PIL`, `pynput`, `tkinter`, `discord`…) are replaced by stand-ins that record their calls, so the script goes on to its end.
- `Crypto` and `cryptography` work for real: settings and payloads are decrypted, with the key and the IV in the trace.
- Requests are answered "200, empty" instead of failing: their addresses and bodies, mails and what goes through sockets are recorded. Nothing leaves the sandbox.
- System questions (`whoami`, `systeminfo`, screen, memory, folders, registry) get the answers of an ordinary computer. No new image needed.

## 1.440.0 — 2026-12-23 (#570)

**macOS stealers: Atomic (AMOS) and MacSync are recognised, and their address is read**

- In the AppleScript ones, the C2 tab shows where what they take is sent, the trojanised wallets they download, the build, the version and the API key.
- In the C++ builds of Atomic, the address is in strings that only exist when the program runs: they are now rebuilt from its code, without running it.
- New family card, with what to look for on the Mac. Needs `capstone` (installed with the update; without it the family is still named).

## 1.439.1 — 2026-12-23 (#569)

**Bundles with many binaries and large installers finish, in a fraction of the time and memory**

- Cobalt Strike search: each clean DLL takes seconds instead of up to two minutes. The results are the same.
- An installer that brings its own Python no longer spends the C2 step on thousands of compiled Python files, icons and time-zone tables.
- Batch files whose variables name themselves no longer fill the memory: one 67 MB installer needed over 6 GB and now stays under 1 GB.

## 1.439.0 — 2026-12-23 (#568)

**PyInstaller programs run in Dynamic, and the files hidden in them are analysed**

- **Dynamic**: PyInstaller programs no longer stop at `sys._MEIPASS`. Python scripts find a drive C:, the environment, the registry and the files bundled in the executable; what they do with them is recorded. No new image needed.
- **Static**: the files the author bundled in a PyInstaller program (a second program, a decoy) are extracted and analysed in Nested.
- When a script stops with an error, the highlights say so, with the line.

## 1.438.0 — 2026-12-23 (#567)

**All the API keys in one place**

- **Settings → API keys** has abuse.ch (MalwareBazaar and URLhaus), VirusTotal and AbuseIPDB together, each saying whether it is set. The abuse.ch key was hidden under the reputation lists.
- A **Remove** button deletes a key; pressing Save with the box empty no longer does.

## 1.437.3 — 2026-12-23 (#566)

**No catalogue is downloaded through your proxy any more**

- LOLRMM, HijackLibs, the C2 family YARA rules, the RECmd batch files, the TLD list and the optional EMBER family model are downloaded from this machine, as the email reputation lists already were. The proxy of Settings → Network is only for your checks.

## 1.437.2 — 2026-12-23 (#565)

**The phishing lists download again, and never through your proxy**

- The project behind the phishing domains and IPs moved its files (HTTP 404): DocuTraceX reads them from the new place.
- The email reputation lists no longer use the proxy of Settings → Network, and the table says how each one was downloaded.

## 1.437.1 — 2026-12-23 (#563)

**Machine Learning: the EMBER signature features work again**

- The library that reads the signatures of Windows programs goes back to 0.7.1: the newer one lacks a function the models' features need. If you installed 1.437.0, run `python install.py` after updating.

## 1.437.0 — 2026-12-23 (#562)

**The app opens in your browser when it starts**

- `python run.py` opens the page once the app is ready. `--no-browser` or `DOCUTRACEX_NO_BROWSER=1` turns it off; it never opens as a service or over SSH.
- **Getting started** now covers the first start step by step (certificate, setup code, other computers) and how to install again without losing anything.

## 1.436.0 — 2026-12-23 (#559)

**Broken or hostile scripts and compressed data no longer hang an analysis**

- Some malformed shell and PowerShell scripts kept their analysis going until the time limit; now they end at once.
- Compressed data that expands without end, or asks for gigabytes of memory, is cut at a ceiling in every unpacker.
- `scripts/fuzz.py` feeds altered samples to the script evaluators and unpackers; it also runs on GitHub once a week.

## 1.435.0 — 2026-12-23 (#558)

**Backup of the configuration, old cases deleted by themselves, and encrypted API keys**

- **Settings → Data → Backup**: users, settings, keys and the HTTPS certificate in one file encrypted with a password, to restore here or on another machine.
- **Settings → Data → Old cases**: delete the cases with no change in the days you choose. Off by default.
- On Windows, the API keys and the proxy password are now encrypted in `config/settings.json`.

## 1.434.0 — 2026-12-23 (#557)

**Two-step sign-in, and an MCP token for each person**

- **Users → Two-step sign-in**: a code of an authenticator app besides the password. Optional, recommended for the admin, with recovery codes for a lost phone.
- **MCP over HTTP: the shared token no longer works.** Each user makes their own in AI → MCP and can revoke it; it also stops when the account is disabled.

## 1.433.0 — 2026-12-23 (#556)

**Sessions end: seven days at most, and a button to close them all**

- A session lasts seven days at most, even in use; after that the app asks for the password again.
- **Users → Close all my sessions** signs you out of every browser. The admin can close everybody's.
- How to report a security problem privately: [SECURITY.md](https://github.com/G92MZ/DocuTraceX/blob/main/SECURITY.md).

## 1.432.0 — 2026-12-23 (#555)

**Cancel really stops an analysis, and one file cannot take the whole machine**

- **Cancel** in Tasks now ends a running analysis or network check at once, with every tool it had started. Before, it kept working until it finished.
- Each analysis has a limit of memory and CPU time for all its tools together: a file made to exhaust the machine only fails its own task. `DOCUTRACEX_ANALYSIS_MEM_MB` and `DOCUTRACEX_ANALYSIS_CPU_S` change them.
- Analyses run at a lower priority, so the page keeps answering while they work.

## 1.431.0 — 2026-12-23 (#554)

**Checks stay out of your network; downloads are verified**

- Checking a URL never reaches an address of your internal network, whatever it redirects to; nor does the live screenshot. For a lab, `DOCUTRACEX_ALLOW_INTERNAL` lists what may be checked.
- **If you use an AI on your internal network** (a company LiteLLM), the admin has to add it once in Settings → Network → AI endpoints. Ollama and LM Studio on the same machine already work, and so do public APIs.
- Everything the installer downloads to run is checked against a known SHA-256, and Didier Stevens' scripts and box-ps are pinned to a version. What you have installed is not touched.
- Updates can now be signed by the author, so a stolen repository cannot send code to installations (not active until the first version is signed).

## 1.430.0 — 2026-12-23 (#553)

**HTTPS on the network, with nothing to configure**

- **The address changes**: from other computers DocuTraceX is now `https://<IP>:8000`; the old `http://` address no longer answers. `python run.py` makes its own certificate the first time and renews it.
- To remove the browser's warning, trust `config/tls/ca.crt` once on each computer: the new [HTTPS page](https://g92mz.github.io/DocuTraceX/https/) of the documentation explains it step by step.
- `--host 127.0.0.1` (this computer only) stays on plain HTTP. `--cert` / `--key` serve a certificate of yours; `--http` opens it unencrypted, only if you ask for it.
- MCP over HTTP uses the same certificate from other machines.

## 1.429.0 — 2026-12-23 (#552)

**Shared settings are the admin's; stronger sign-in; safer page and exports**

- **Changed for ordinary users**: settings, API keys, YARA rules, Diagnostics reinstalls and the Dynamic switch and images are now changed by the admin role only. Analysing, marking and reporting are still for everyone.
- New passwords need 12 characters and cannot be an obvious one; the ones already set keep working. Somebody guessing passwords can no longer lock out a user in the browser they normally use.
- The page only runs its own scripts and cannot be embedded by another site; the unused `/docs` page is gone.
- Text in CSV exports that a spreadsheet would run as a formula gets a leading apostrophe.

## 1.428.0 — 2026-12-23 (#551)

**Sturdier service: bounded analysis, protected first start, upload limit**

- **First start asks for a setup code** printed on the console where DocuTraceX was started: only who runs it can create the admin. Installations that already have an admin are not affected.
- Scripts whose arithmetic never ends no longer hold an analysis, and a file that runs out of time only fails its own task.
- Failed sign-ins are logged apart, so they can never push the users' history out of the audit trail.
- Uploads have a limit (2 GB; `DOCUTRACEX_MAX_UPLOAD_MB` changes it) and are refused when the disk is nearly full.

## 1.427.0 — 2026-12-23 (#550)

**webcrack retired: obfuscated JavaScript is unpacked by DocuTraceX alone**

- The own unpacker loses no string in the 516 obfuscator.io scripts where both were compared (webcrack does, mostly with older versions), nor in 12 webpack / browserify bundles. It used to run after webcrack and only see what that left.
- Large scripts no longer stall: 790 KB takes 3 seconds (it did not finish in 100) and 2.6 MB about 12.
- Fixed: scripts with a quote or a bracket inside a regular expression could come out with their strings shifted or half unpacked.
- Installation is shorter. An existing `tools/webcrack` folder is no longer used and can be deleted; Node stays, for box-js.

## 1.426.0 — 2026-12-23 (#549)

**pycdc retired: compiled Python is read by DocuTraceX alone**

- The own bytecode reader recovered 99.7 % of the calls on 1,190 real modules (Python 3.8 to 3.14); pycdc, 26 %.
- Installation is shorter: pycdc is no longer downloaded and compiled (no 100 MB toolchain on Windows). An existing `tools/pycdc` folder is no longer used and can be deleted.
- In Dynamic, bytecode of a Python version the image does not have is not run any more from pycdc's source, which was rarely complete: the run says which version it needs.

## 1.425.0 — 2026-12-23 (#548)

**Compiled Python: decorated, async and nested code no longer goes missing**

- The code of functions and classes with a decorator, `await` / `async with` / `async for`, comprehensions and lambdas is now shown and scanned; so are long config dictionaries, which came out empty in files from Python 3.10 or later.
- Checked on 1,190 standard-library modules compiled with Python 3.8 to 3.14: 99.7 % of the calls are recovered (94.6 % before).
- When pycdc stops half-way without saying so, its partial output is no longer shown on its own: the code read from the bytecode follows it.

## 1.424.0 — 2026-12-23 (#547)

**JavaScript from obfuscator.io comes back whole, whatever version made it**

- Measured against the real obfuscator (8 versions, 690 scripts): no string is lost any more and the recovered script is always valid JavaScript that does the same as the original.
- Fixed: part of the script dropped or left broken when the program shared a parenthesis with the string rotator, stray characters at the end of base64/RC4 strings, and scripts replaced by a lone `return this`.
- New: wrappers that keep their offsets and keys in objects, indexes written as text, wrappers declared as `var x = function`, and scripts with short names (`a`, `b`, `c`).
- If the string table cannot be put in order, the calls stay as they are instead of showing the wrong strings.

## 1.423.0 — 2026-12-23 (#546)

**`validate_samples.py` opens MalwareBazaar zips as they are downloaded**

- The batch validation script reads zips encrypted with WinZip AES; before, every one of them was skipped with an error.

## 1.422.0 — 2026-12-23 (#545)

**PowerShell loaders that hide the next URL written backwards are followed to it**

- The URL a loader hands to the assembly it downloads, written backwards (with or without its `https`), is reported as a download and as an IOC.
- When a script tries several mirrors, all of them are reported, and what it does with the download is followed.
- A script launched as `powershell "…"` by another one is read as it runs; before, nothing came out of it.

## 1.421.0 — 2026-12-23 (#544)

**.NET loaders that keep the key next to the payload are opened, and encrypted DarkCloud builds are read**

- A .NET loader whose payload is an encrypted static array is opened with the key it carries (AES, 3DES or RC4; a base64 key or a hashed password; GZip inside). The payload becomes a Nested child and its configuration shows in the C2 tab. It takes under a second, where it took minutes and often failed.
- DarkCloud: builds with all their strings encrypted now give the SMTP server and port, account, password and recipient, or the Telegram bot. They are recognised by the banner of their reports even with no version in them.

## 1.420.0 — 2026-12-23 (#543)

**C2: current Havoc builds, Kharon and Sliver under Garble; no more false Cobalt Strike on Windows DLLs**

- Havoc (Demon): the configuration of current builds is read, with its evasion options (sleep obfuscation, stack spoofing, syscalls…), and so are the first builds and the SMB ones. Until now only one layout in between was.
- New family: **Kharon** (AdaptixC2), often labelled as Brute Ratel: hosts, ports, end points, agent ID and pipe. Sliver is named even when built with Garble, and the Havoc teamserver is told apart from an implant.
- Fixed: Microsoft's own `api-ms-win-*.dll` and similar files could show as a Cobalt Strike beacon with high confidence and no C2.
- Disk images that are UDF only are opened (Windows mounts them like an ISO, and Bumblebee came in them).

## 1.419.0 — 2026-12-23 (#542)

**Script loaders that waste time are followed to their download**

- VBScript: loops of millions of rounds that only burn time are worked out at once, and loops that wait for the clock too. These scripts used up the time limit and stopped there; now they take under a second.
- A script handed to PowerShell through an environment variable (`echo %VAR% | powershell -`) is opened as a stage, with nothing written to disk.
- PowerShell: string decoders inside a `for (;;)` run to their end, short pieces of code run once per string instead of once, and `New-Object -Com` shows the URL it asks for. A wait that never ends here is skipped.
- Very large PowerShell files with nested parentheses are read in seconds instead of minutes.

## 1.418.0 — 2026-12-22 (#541)

**innounp retired: DocuTraceX's own Inno Setup extractor covers it**

- innounp is no longer downloaded or run, and Diagnostics no longer asks for it. The own extractor was checked on 24 real installers (Inno Setup, Git, Audacity, VSCodium), data versions 5.5.7 to 7.2: every file matches its hash.
- innoextract only runs for installers the own extractor cannot open (before Inno Setup 5.4.2, 2011): the others are no longer unpacked twice (Git for Windows: 7 s instead of 11).
- An installer with a damaged file keeps all the others, and says which one failed.
- You can delete the `tools/innounp/` folder. Older analyses still show their comparison.

## 1.417.0 — 2026-12-22 (#540)

**Inno Setup installers extracted with DocuTraceX's own code**

- From Inno Setup 5.4.2 to 7.2, the files come out without innoextract or innounp, each checked against its hash. When those are installed they are compared, file by file.
- The script is now complete: what it runs, the registry keys, the shortcuts and the tasks, shown in *Packer / unpack* and in `install_script.iss`, so "Run in Dynamic (as the dropper does)" works for every version.
- Password-protected installers and those split into `.bin` parts still need the tools.
- The version inside an Inno Setup 7 installer (`7.0.0.3`) is no longer listed as an IP address.

## 1.416.1 — 2026-12-22 (#539)

**Dynamic: Stop keeps what was seen**

- Pressing Stop could leave the run with an empty trace: the signal also ended the process above the emulator, and the connection closed before the result arrived. Now it only reaches the emulator, and the trace, the dumps and the memory dump are kept.
- The same applies when a run reaches its time limit without ending by itself.
- No new sandbox image is needed.

## 1.416.0 — 2026-12-22 (#538)

**Dynamic: files the sample reads from its set, and cleaner PowerShell commands**

- When files are run together, the trace says which ones the sample read ("factura.cfg read by the sample from its own folder"), not only which DLLs it loaded.
- C runtime calls get their category: `fopen` / `fread` are *file*, `system` / `_popen` are *process* (and highlighted). They were all under *other*.
- PowerShell runs no longer list as IOCs commands with unread variables (`-Uri $u`) or a line glued to its values. The URL, the path and the real command line are still there.

## 1.415.0 — 2026-12-22 (#537)

**RTFScan retired: DocuTraceX's own scan covers it**

- RTFScan is no longer downloaded or run, and Diagnostics no longer asks for it. On the RTF sample the own scan found everything it did, at the same offsets, plus an XOR-encoded executable the tool missed.
- The **Shellcode / embedded** tab now shows up in RTF files too, with the hits of each embedded object.
- You can delete the `tools/officemalscanner/` folder. Older analyses still show RTFScan's output.

## 1.414.0 — 2026-12-22 (#536)

**OfficeMalScanner retired: DocuTraceX's own scan covers it**

- OfficeMalScanner is no longer downloaded or run. On a document with every signature it knows, the own scan found all it did except one weak pattern, and an XOR-encoded executable the tool missed.
- New tab **Shellcode / embedded** in Office files: each hit with its offset and key. Before, these only showed as findings.
- RTFScan stays as an optional second opinion for RTF files. Older analyses still show their findings.

## 1.413.0 — 2026-12-22 (#535)

**OfficeMalScanner's results are read properly**

- With OfficeMalScanner installed, the comparison with DocuTraceX's own scan now recognises what the tool really prints: embedded and encrypted executables, API names, and all its shellcode patterns. Before, most of its hits were left out and looked as if only DocuTraceX had found them.
- ADD and ROL keys are matched too (the tool gives the key that decodes, DocuTraceX the one that encoded).
- `GetSystemDirectory` is added to the API names the own scan looks for.

## 1.412.0 — 2026-12-22 (#534)

**Dynamic: PowerShell runs read properly, and a slow start of the sandbox no longer fails the run**

- PowerShell: a URL shows as one request instead of one per letter, launched programs show their real path and arguments, and box-ps's own process is no longer reported as a possible escape attempt. DocuTraceX's own recorder now knows `%TEMP%` and the other Windows folders.
- If the network of the disposable copy is still on when it is checked, it is checked again (up to three times) before giving up; it never runs without passing. The error now says what failed and leaves the warnings out.
- A program stuck in a busy loop is noticed again after two minutes ("no new API call for …"), and the trace says so when it used up its time without a single API call.

## 1.411.0 — 2026-12-22 (#533)

**The comparison with box-js counts the same file as the same**

- Each tool invents its own Windows user name, so a script that wrote to `%TEMP%` looked as if box-js and DocuTraceX had seen different files. The user folder is now ignored when comparing (also with box-ps, and in the static analysis).
- The dumps of a JScript run no longer include box-js's own code (a `.js` of about 95 KB and a 3-byte one) as if the script had built it.

## 1.410.0 — 2026-12-22 (#532)

**Dynamic notices when a program rejects the arguments, and stops listing your own arguments as indicators**

- If a program prints its usage message again even though you gave it arguments, the run says it did not accept them and shows its own usage line.
- When the usage text describes a number, the suggested argument is a number instead of nothing.
- A URL or host that only appears in the arguments you supplied is no longer listed as an indicator; it stays if the program actually used it (a network call, for example).

## 1.409.0 — 2026-12-22 (#531)

**Dynamic stops shortly after the program exits**

- When the program calls ExitProcess, the threads still running (a protector's watchdog, for example) now get a few seconds and are cut, as Windows ends them with the process. An Enigma-protected program no longer keeps running for half an hour after it has finished, and its trace stops filling with thousands of timing-check calls.
- The trace says so in a note instead of reporting a time-limit error.

## 1.408.0 — 2026-12-22 (#530)

**A "needs arguments" chip on Dynamic runs that only ran a usage message**

- The runs list now shows a "needs arguments" badge next to the state, and the trace opens with a notice (the program's own usage line and a harmless value to try), instead of one more line among the highlights.

## 1.407.0 — 2026-12-22 (#529)

**Dynamic warns when a program only ran its usage message**

- If a program reads its command line, prints to the console and exits with an error after a handful of calls, the trace now says it probably wanted arguments, so what it really does is not in that run.
- When its own usage line names the argument (a URL, a file, an IP, a port), the warning suggests a harmless value to try.

## 1.406.0 — 2026-12-22 (#528)

**Dynamic can now run Enigma Protector programs past their loader**

- An Enigma-protected program no longer crashes in the emulator after four minutes at the point where the loader opens its own file: Dynamic reaches the program itself (and its own output) instead of the protector's noise.
- The sample for the Enigma loader now exercises that step too.

## 1.405.0 — 2026-12-21 (#527)

**Reports → Markdown: FLOSS strings no longer freeze the app**

- Building the FLOSS section on a binary with very long strings could take minutes and block the whole app; it now takes a fraction of a second.

## 1.404.0 — 2026-12-21 (#526)

**Reports → Markdown: raw outputs are generated only when you ask**

- FLOSS strings, Tool outputs, Complete content, Code files and Raw modules are no longer built when the tab opens: each shows a Generate button, so big cases stop stalling the app.
- "Download .md" now leaves those raw outputs out; "with raw outputs" and the .zip still include everything.

## 1.403.0 — 2026-12-21 (#525)

**Reports → Markdown: heavy sections are built one at a time**

- On big cases the five heaviest sections (FLOSS strings, Tool outputs, Complete content, Code files, Raw modules) are now requested one after another instead of together, so the app no longer chokes while building them.
- The server console logs when each section starts and finishes, to spot a slow one.

## 1.402.0 — 2026-12-21 (#524)

**Reports → Markdown shows each section as soon as it is ready**

- The tab opens at once and fills in section by section instead of waiting for the whole export; a slow section no longer blocks the others, and its time is shown on its tab when it takes 10 s or more.
- Sections are cached until the case changes, so reopening the tab is instant; "Regenerate" rebuilds them.
- A section that fails shows its error with a Retry button and the rest keep working.

## 1.401.0 — 2026-12-21 (#523)

**Enigma Protector (64-bit) programs are now unpacked by emulation**

- A program protected with Enigma Protector 8.x is no longer left as "no static unpacker": its loader runs in an emulator (about 17 s) until the program starts, and the program comes back as an analysable file in the Nested tab, with its real entry point and its imports.
- Needs speakeasy in the portable Python; without it the file is reported as before.
- Known limit: when the protector moves the first bytes of the program into its own code, those bytes are not recovered.

## 1.400.0 — 2026-12-20 (#522)

**YARA rules are recompiled every time the app starts**

- On startup the app recompiles all the rules from the configured paths and uploads in the background, so rules you edited on disk are in force without pressing Recompile.
- A scan running during the recompile keeps using the previous rules until the new ones are ready.
- To turn it off, set `DOCUTRACEX_YARA_RECOMPILE=0`.

## 1.399.0 — 2026-12-18 (#521)

**C2 tab: VMProtect, CodeVirtualizer and xVMP programs are now said to be protected**

- A program virtualised with VMProtect 3.x, CodeVirtualizer or an embedded interpreter (xVMP) is now reported in the C2 tab as protected, with how many functions are virtualised, instead of as a "probable final payload".
- The note says that the rest of the program (strings, imports) is readable and that what the virtualised functions do needs a dynamic analysis.

## 1.398.0 — 2026-12-18 (#520)

**VMProtect: virtualised functions, VM generation and redirected imports**

- VMProtect 3.x programs now list which of their functions were virtualised (at least that many: VMProtect mutates the start of some, so a few are missed). Before, the count was several times too high.
- The report says which generation of VMProtect's virtual machine it is (3.7 or 3.12), told from the VM's own code.
- Imports that VMProtect's import protection redirected into its VM are reported. Not yet checked against a real protected sample.

## 1.397.0 — 2026-12-18 (#519)

**Protectors: the virtualised functions are located, not only counted**

- CodeVirtualizer: the report now lists which functions of the program were virtualised (the ones whose start was replaced by a jump into the VM) and counts exactly those; before it also counted the VM's own internal entries and overstated them several times over.
- xVMP and other embedded-interpreter builds: each virtualised function is now listed with its address too.
- The finding in the triage shows the first addresses, so you know where to look in Code or Dynamic.

## 1.396.1 — 2026-12-18 (#518)

**Fewer false look-alike domains for short names**

- Names of 5 letters (Adobe, Apple, FedEx, Gmail, or your own) now count as look-alikes only one edit away: ordinary words such as `done`, `probe` or `tuple` in code are no longer reported as look-alikes of Adobe or Apple.
- Typos, swapped letters and look-alike characters are still caught (`adobbe`, `appel`, `ad0be`); longer names keep two edits.
- If you never changed the look-alike distance in Settings, the new default applies on its own; a value you chose stays.

## 1.396.0 — 2026-12-18 (#517)

**Fewer third-party tools: LnkParse3, pdfid and pdf-parser retired**

- Shortcuts (.lnk) are read only by DocuTraceX's own reader, and PDFs by its own object parser: on the real-sample corpus both found everything those tools did.
- PDF analyses are a little faster (no more pdfid / pdf-parser runs) and the PDF tools view no longer lists their raw output.
- Nothing to do on your side; existing analyses still open as before.

## 1.395.0 — 2026-12-18 (#516)

**Code: packed programs (Enigma Protector) show their own functions**

- When a protector's loader runs first and the program's own code is still in clear (Enigma Protector), Code now finds the program's functions by their prologues, so they are decompiled and their strings and URLs show up.
- The summary says when this happened ("the entry point is a loader's (packed?)").
- New sample `sample_enigma_style_packed.exe` to try it.

## 1.394.0 — 2026-12-18 (#515)

**Code: mixed boolean-arithmetic and opaque expressions simplified in the pseudocode**

- Obfuscators such as binprotect, OLLVM or Tigress turn `a - b` into things like `(a & ~b) - (~a & b)` and plant conditions that are always true or false. The pseudocode now shows the simple form (`a - b`, `x ^ 0x2497bca5`, `0`) — hundreds of expressions per function in a binprotect build.
- Each rewrite is checked to give the same value on about a hundred random and corner inputs, and is only made when the result is shorter; a first comment line says how many were simplified. String literals, comparisons, shifts and narrowing casts are never touched.

## 1.393.0 — 2026-12-18 (#514)

**Reputation in findings, reports and the AI; the code result can be downloaded**

- Indicators VirusTotal, MalwareBazaar or AbuseIPDB know as malicious become **high** findings (suspicious: medium) of the case, with what each service said and links, ready to mark like any other.
- The HTML report has a Reputation section (the malicious and suspicious ones, with the date of the lookup), and the Markdown export a Reputation section with every indicator.
- The AI tab (and the MCP server) can read the lookup: `get_reputation`.
- Code → Summary has a "Result file" line to download the whole code analysis (functions, pseudocode, strings, APIs) as JSON or open its folder.

## 1.392.2 — 2026-12-17 (#513)

**Reputation: a failed lookup says why; lookups go out directly**

- When a lookup fails, the Reputation tab shows the reason under "error" (proxy, untrusted certificate, no connection, time-out, or the service's answer) instead of hiding it.
- Lookups identify themselves to the services (some refuse requests with no client name).
- Lookups now go out directly from this machine instead of through the Network proxy: they only reach the services' APIs, never the sample's servers. A new option in Settings → Threat intelligence sends them through the proxy, for networks that need one.

## 1.392.1 — 2026-12-17 (#512)

**Reputation: indicators found after the last lookup show up**

- Every time you open the Reputation tab it reads the case's indicators again: those the C2 tab, Dynamic or a re-run found after the last lookup appear marked **New** (with their own filter), next to the answers already there.
- The C2 tab's servers (C2 hosts, ports and dead-drop URLs) and the IOCs seen in Dynamic are now looked up too.
- Look up again only asks about the new ones: the rest comes from the day's cache.

## 1.392.0 — 2026-12-17 (#511)

**Code: Kuna devirtualises the program's own functions, not the virtual machine's**

- On a program protected with VMProtect or Themida (and Kuna's devirtualisation on), the Code tab now hands Kuna the program's own functions, the entry point first, instead of the virtual machine's internals, which looked "interesting" but are not part of the program.
- Each gets more time (up to 150 s, 20 min in all): devirtualising is slow. The rest stays on demand from Functions.

## 1.391.1 — 2026-12-17 (#510)

**Code: the summary says which decompiler wrote the pseudocode**

- Code → Summary has a "Decompiler" line: the Kuna version (or rz-ghidra), and a green "deobfuscation on: devirtualize" badge when Kuna's devirtualisation is on.

## 1.391.0 — 2026-12-17 (#509)

**Reputation: what VirusTotal, MalwareBazaar and AbuseIPDB know about a case**

- New **Reputation** tab: the case's hashes (the file and every component), domains, IPs and URLs looked up in VirusTotal, MalwareBazaar and AbuseIPDB, with detections, family, abuse score and links, malicious first. Nothing is uploaded.
- Pick any case in the tab itself, and tick *Add indicators of my own* to paste hashes, IPs, domains or URLs (defanged is fine): looked up with the case, or alone with no case.
- Keys in **Settings → Threat intelligence** (MalwareBazaar uses the abuse.ch key you may already have). Every service is queried slowly, below its quota (a free VirusTotal key: 3 a minute, 450 a day), and waits a minute when it says "too many requests"; the tab says how long a case will take. Answers are cached for a day.
- Private and documentation IPs, reserved names, trusted services, your own domains and the stages DocuTraceX decoded are skipped and listed as such. On demand, or after every analysis if you tick that option.

## 1.390.0 — 2026-12-17 (#508)

**Code: Kuna's devirtualisation switched on (VMProtect, Themida)**

- Kuna 1.1022 and later can recover functions protected by a VM-based obfuscator (VMProtect, Themida, Tigress). DocuTraceX now detects it in the installed Kuna and turns it on for the Code tab and the AI tab's program source; the Code tab says "deobfuscation on: devirtualize".
- Update Kuna from Diagnostics (Kuna → Retry) to get it. A Kuna without it, or one that spells the option differently, keeps decompiling as before.

## 1.389.1 — 2026-12-17 (#507)

**Code / AI: cleaner pseudocode for es3n1n-protected code, deobfuscated code for the AI too**

- The pseudocode of code protected with es3n1n's obfuscator no longer carries dozens of empty `LOCK(); UNLOCK();` lines per function (left by the way it hides constants); the constants themselves were already shown in clear.
- The AI tab's whole-program source and on-demand functions now come from the same deobfuscated copy the Code tab analyses (Perses, Alcatraz), not from the protected original.

## 1.389.0 — 2026-12-17 (#506)

**Code: Alcatraz's flattened control flow undone**

- The control-flow flattening of code protected with Alcatraz is undone before the analysis: the decompiled functions read as loops and ifs again instead of a state machine.
- The program's strings and API calls appear as in the unprotected build (79 % vs 80 % on the test corpus, up from 69 %), and the analysis is faster (a 40-second case now takes 28 seconds).

## 1.388.0 — 2026-12-17 (#505)

**Code: Alcatraz's instruction mutation folded back**

- Code protected with Alcatraz is cleaned up before the analysis: string addresses hidden behind an extra subtraction, constants built from chains of arithmetic, and import calls hidden behind overlapping instructions are restored to the plain instruction (thousands per program).
- More of the program's strings and API calls appear again, and the analysis of such programs is several times faster (a 200-second case now takes 40 seconds).

## 1.387.1 — 2026-12-17 (#504)

**Code: the Perses call emulation runs in a process of its own**

- Working out the calls Perses hides behind `ret` now runs in a separate, resource-limited process, like the Go Garble string recovery: if the emulator crashes or runs out of memory or time on a hostile file, that file is simply analysed as it is and the analysis goes on.

## 1.387.0 — 2026-12-17 (#503)

**Code: programs protected with Perses, Alcatraz or es3n1n's obfuscator read like the original**

- Calls, imported-API calls and jumps that Perses hides behind `ret` are worked out by emulating them and restored before the analysis: the program's own functions, their strings and their API calls show up again (the code reads like the unprotected build).
- Functions these obfuscators move to a section of their own are followed from the jump left in their place, the entry point included.
- Strings and imported APIs that only the decompiler recovers (built from pieces in the obfuscated code) now count as the function's strings and API uses.
- The code is only worked out in an emulator, never run, and the pass is bounded (file and image size, one minute); past that the file is analysed as it is.

## 1.386.0 — 2026-12-17 (#502)

**AI: the whole program's source from Kuna, and any function on demand**

- New AI / MCP tool `get_program_source`: the whole native program decompiled by Kuna into one C file, with its types and globals followed by every function, read in pages. The LLM can see the program at once instead of function by function.
- `get_function` now writes the pseudocode of a function the automatic pass left out with Kuna on the spot, instead of answering "not decompiled".

## 1.385.0 — 2026-12-17 (#501)

**Code: Kuna as the decompiler, with a check for new releases**

- The Code tab now writes pseudocode with Kuna, an open-source decompiler. Its output is cleaner than rz-ghidra's: fewer gotos and more strings, and it handles code rz-ghidra gives up on. rz-ghidra still writes whatever Kuna cannot.
- Setup downloads Kuna 1.999 and checks its SHA-256. Diagnostics says when a newer release is out, and Retry installs it, checked against the SHA-256 GitHub publishes.
- When a Kuna release with deobfuscation comes out (VMProtect / Themida devirtualisation), it is used automatically.

## 1.384.0 — 2026-12-17 (#500)

**PE: compiler-level obfuscation recognised by the shape of the code (OLLVM, xVMP, binprotect)**

- Obfuscators that leave no section of their own are now recognised by the code itself:
  - control-flow flattening and opaque predicates, as OLLVM does;
  - a bytecode interpreter built into the program, as xVMP does;
  - a program rewritten after linking, as binprotect does.
- The finding says how many functions are affected. Strings and capabilities are still extracted.

## 1.383.1 — 2026-12-17 (#499)

**PE: which CodeVirtualizer VM (TIGER, FISH or DOLPHIN)**

- A program protected with Oreans CodeVirtualizer now says which of its virtual machines protects it: TIGER, FISH or DOLPHIN. The VM is recognised by its handler code.

## 1.383.0 — 2026-12-17 (#498)

**PE: VMProtect 3.x, CodeVirtualizer, Enigma Protector and code obfuscators are named**

- VMProtect 3.x (its random section name) and Oreans CodeVirtualizer are reported as code virtualisers: the protected functions are VM bytecode, their behaviour is seen in Dynamic. Strings and capabilities are still extracted, since nothing is packed.
- Enigma Protector 6–8 is recognised by its unnamed, writable and executable sections and its taggant, and is no longer mistaken for Enigma Virtual Box.
- The Alcatraz, Perses and es3n1n/obfuscator code obfuscators are named from the section they add.
- The finding says how many functions are protected, or that the whole program is.

## 1.382.0 — 2026-12-16 (#497)

**Code: every function of an x64 program, not just the entry point**

- The Code tab now finds the functions of x64 programs without symbols from the program's own function table (`.pdata`). Before, a stripped or protected binary showed only `entry0`, and the strings and APIs its other functions use were missing.
- x86 and ELF programs up to 32 MB also get the functions their calls reach.
- Large binaries analyse faster: the analysis is done once and reused by the later steps.
- Automatic decompilation gives each function 90 s at most and the whole pass 10 min. A program that looks virtualised or protected gets a short pass and a note pointing to Dynamic.

## 1.381.6 — 2026-12-16 (#496)

**Dynamic: cleaner traces and timelines**

- Files a Python, .NET or Java sample writes to its temp folder show as `%TEMP%\…`, not as the sandbox's `/tmp/dtx-…` path.
- `cmd /c start X` now records X as the new process, not an extra "start X" one. `cmd /c echo …` and other cmd built-ins no longer count as processes.
- `VirtualAllocEx` / `WriteProcessMemory` on the sample's own process stay in the trace but are no longer shown as injection (Sysmon 10) in the timeline.

## 1.381.5 — 2026-12-16 (#495)

**Dynamic: code a macro hands to MSScriptControl now runs**

- A macro that passes JScript or VBScript to MSScriptControl (`ExecuteStatement`, `AddCode`, `Eval`) now has that code run by the evaluator. Its launches, downloads and files appear in the trace.
- Objects the macro passes with `AddObject` (for example, a `WScript.Shell` named `oSh`) are available to that code, as they would be in Office.

## 1.381.4 — 2026-12-16 (#494)

**Diagnostics: the dependency check waits longer on the first start**

- The first start after an update could log "Could not run probe … timed out after 30 seconds" and check the wrong Python. The check now waits up to 2 minutes.

## 1.381.3 — 2026-12-16 (#493)

**Dynamic: JScript runs even when the app's own Python lacks esprima**

- JScript in WSF, HTA, MSC, MSI custom actions and VBA ScriptControl now runs even when the web service's Python has no esprima: it is taken from the portable Python, where Diagnostics checks it.
- Containers and frozen Python programs no longer warn that companion files are "only used with Windows PE samples" (they are placed next to what runs).

## 1.381.2 — 2026-12-16 (#492)

**Dynamic: ISO / CAB / TAR open with 7-Zip when their reader can't**

- If the usual reader fails on a container (for example, the ISO library is missing), 7-Zip opens it instead and the run goes ahead.
- If nothing can open it, the run says why instead of a generic "could not be opened".

## 1.381.1 — 2026-12-16 (#491)

**Dynamic: a run that could not start says why**

- A run that ends without a trace (a container that cannot be opened, a file Dynamic does not run…) now shows its reason instead of "'NoneType' object has no attribute 'get'".

## 1.381.0 — 2026-12-16 (#490)

**Dynamic: "unwrap" decides by itself**

- "unwrap" in Dynamic is now *auto* by default: a password-protected ZIP / 7z / RAR, or one holding only archives, is opened and each sample inside gets its own run.
- Anything else runs as it is: ISO / VHD / OneNote, `.jar`, frozen Python programs, documents and plain ZIPs.
- *always* / *never* force it; after the upload, the status line says which files were opened.

## 1.380.5 — 2026-12-16 (#489)

**Dynamic: .jar and frozen Python programs stay whole; no false "escape" from box-js's ping**

- With "unwrap" on, a `.jar` or a cx_Freeze / py2exe distribution in a ZIP is run as one program instead of being split into its classes or modules.
- box-js checking its own download helper (`nc 127.0.0.1 …`) is a log note, not a "possible escape".
- When the evaluator stops (for example, JScript it could not parse), the reason is a highlight instead of a hidden line.
- A run warns when esprima is missing from DocuTraceX's Python, since then JScript blocks are skipped.

## 1.380.4 — 2026-12-16 (#488)

**Dynamic: JScript runs again in the sandbox; no false "escape" from box-js**

- JScript blocks now run inside the sandbox: WSF, HTA, MSC (GrimResource), MSI custom actions and the ScriptControl of VBA macros used to skip them silently.
- `.js` files run under box-js again (its downloads helper needs the sandbox's loopback, which is now up; still no network). The helper's own socket is a log note, not a "possible escape".
- If box-js or the own WSH model can't start, the trace now says why instead of showing 0 calls.
- Fewer duplicate highlights: no extra "memory … would run" line per launch, no empty "http_request" line per download.

## 1.380.3 — 2026-12-16 (#487)

**Dynamic: upload several samples at once**

- "Upload a sample" in Dynamic takes several files: each one gets its own case and run, uploaded and queued one after another, with progress shown.

## 1.380.2 — 2026-12-16 (#486)

**Clearer sandbox preparation steps**

- "How to prepare a sandbox distro" now shows one numbered card per step, with the download buttons in plain sight and a Copy button on every command.
- Optional steps are marked, and "run it again" / "start from scratch" sit apart under Later. With no image yet, the steps open by themselves.

## 1.380.1 — 2026-12-16 (#485)

**7-Zip: Retry downloads it**

- The messages about a missing 7-Zip (Diagnostics, Dynamic VHD / CHM runs, MSI) now say that Retry downloads it (the pinned, SHA-256-verified release), instead of asking you to copy it by hand.

## 1.380.0 — 2026-12-16 (#484)

**Dynamic runs Python 2.7 bytecode**

- prepare_dtx.sh now builds CPython 2.7 too, so old PyInstaller / py2exe programs and 2.7 .pyc files run in Dynamic as they are, not only from decompiled source.
- They run under winmock's recorders written for Python 2: downloads, processes, files, and ctypes calls into Windows (the code a thread would run is kept, never run). Run prepare_dtx.sh again and create a new image.

## 1.379.0 — 2026-12-16 (#483)

**Dynamic Java: native code (JNI / JNA) answered by a Windows model**

- A .jar that loads native code no longer just fails: JNI native methods are recorded (the bytes they get are kept) and JNA calls into kernel32 go to a model of Windows, like .NET's P/Invoke.
- Memory a loader fills and the code it would start with CreateThread are kept for Nested, never run; WinExec / CreateProcess show as launches.

## 1.378.0 — 2026-12-16 (#482)

**Why Dynamic does not run macOS programs**

- macOS programs (Mach-O) were tried in the sandbox's emulator: only static test binaries run, real ones need Apple's own system libraries that cannot ship in it. The Not covered tab and the docs now explain this; macOS scripts (AppleScript, JXA, shell, .pkg scripts) still run.
- A Mach-O is no longer emulated as raw shellcode when it has no extension: the run says it is a macOS program and why it is not run.

## 1.377.0 — 2026-12-16 (#481)

**Dynamic runs the custom actions of MSI installers**

- An .msi in Dynamic now runs its custom actions: VBScript / JScript (with the installer's Session.Property answered from the package), EXE / DLL, and command lines. The riskiest runs by default; put another action's name in Arguments to run it.
- The run lists every custom action; what msiexec itself does (copying files, registry table, services) stays in Not covered.
- New inert sample: installers/sample_dynamic_msi_customaction.msi.

## 1.376.0 — 2026-12-16 (#480)

**Dynamic flags possible escape attempts from the sandbox**

- Each run now watches its own processes and network sockets: anything that is not one of the sandbox's own tools is shown as a highlight and a warning ("possible escape attempt / activity outside the emulator").
- New inert sample: python/sample_py_escape_attempt.py.

## 1.375.0 — 2026-12-16 (#479)

**Prepare a smaller sandbox: install only the parts you need**

- prepare_dtx.sh can install only some parts (base, scripts, dotnet, java, python), e.g. `… | sh -s -- base scripts`; with no part named it installs everything, as before.
- The checks warn about each missing part and say how to add it; a run of a type the image cannot run tells you which part to add.

## 1.374.0 — 2026-12-16 (#478)

**.NET programs that call Windows directly (P/Invoke) now run in Dynamic**

- Shellcode loaders written in .NET (VirtualAlloc, Marshal.Copy, VirtualProtect, CreateThread, WriteProcessMemory, CreateProcess, GetProcAddress…) no longer stop with "DLL not found": their calls go to DocuTraceX's Windows model.
- The code they would run is kept as a dump and highlighted ("would run N bytes of code"); it never runs. Bytes written into other processes are kept too.
- New inert sample: dotnet/sample_dotnet_pinvoke_loader.exe.

## 1.373.0 — 2026-12-16 (#477)

**Dynamic runs Python bytecode of any version from 3.8 to 3.14**

- The sandbox gets CPython 3.8–3.14 side by side: .pyc files, PyInstaller, py2exe and cx_Freeze programs now run on the Python they were built with, picked automatically (run prepare_dtx.sh again and create a new image).
- When the image lacks that Python the run says which one and what to do; a .pyc from a Python newer than DocuTraceX knows gets a note in the Python tab.
- The Sandbox tab warns when a new Python release is out that your image does not have yet.

## 1.372.0 — 2026-12-16 (#476)

**Dynamic runs the Python inside py2exe and cx_Freeze programs**

- py2exe executables and cx_Freeze distributions now run their Python code in Dynamic with winmock (on an image whose Python is the version they were built with), instead of only emulating the launcher.
- Python scripts in Dynamic now record urllib downloads and network connections too. Nuitka (compiled to C) is still emulated as a program; the Not covered tab says why.

## 1.371.0 — 2026-12-16 (#475)

**Dynamic .NET and Java see calls made by reflection and HttpClient**

- In .NET and Java runs, calls hidden behind reflection (MethodInfo.Invoke, InvokeMember, delegates, Method.invoke) now go through the recorders too, as obfuscated loaders do.
- HttpClient (.NET) and java.net.http requests, and Java's Files.copy, are recorded. Run prepare_dtx.sh again and create a new image (it adds Mono's HTTP library).

## 1.370.0 — 2026-12-16 (#474)

**Dynamic runs Java (.jar)**

- A .jar now runs in Dynamic on the JVM under DocuTraceX's agent: commands, downloads, connections, files and sleeps are recorded instead of done, and classes it builds in memory (its next stage) are kept for Nested.
- Run prepare_dtx.sh again (it installs the JDK) and create a new image to use it.

## 1.369.0 — 2026-12-16 (#473)

**Dynamic runs .NET assemblies**

- .NET programs now run in Dynamic on Mono: downloads, commands, files, registry writes and sleeps are recorded instead of done, and every assembly loaded from memory (a crypter's next stage) is kept for Nested and run the same way.
- Run prepare_dtx.sh again (it installs Mono) and create a new image to use it.

## 1.368.0 — 2026-12-16 (#472)

**Dynamic runs the Python inside PyInstaller executables**

- A PyInstaller executable (or a `.pyc`) now runs its Python in Dynamic with winmock instead of only emulating the loader: as bytecode when the image's Python is the same version, else from the decompiled source (pycdc).
- When neither is possible the run says which Python version the bytecode needs. Create a new image so it records its Python version.

## 1.367.0 — 2026-12-16 (#471)

**Dynamic runs Excel 4.0 (XLM) macros**

- An Excel workbook with Excel 4.0 macro sheets (XLS, XLSM, XLSB…) now runs them in Dynamic on DocuTraceX's own XLM evaluator: the downloads it calls, the commands it runs and the files it writes appear in the trace and the Timeline.

## 1.366.0 — 2026-12-16 (#470)

**Dynamic timeline ready for WinHound and Sigma**

- The downloaded timeline now names the sample in every event and carries the text of the PowerShell the run produced (script block 4104), so Sigma rules can match it.
- WinHound 1.7.0+ loads it next to a case's real EVTX.

## 1.365.0 — 2026-12-16 (#469)

**Dynamic opens VHD disks and runs CHM help files**

- A VHD / VHDX is opened like an ISO and the shortcut or program inside runs, with the rest next to it.
- A CHM runs its pages' scripts and the HTML Help "ShortCut" control attackers use to launch commands.
- Both need 7-Zip in tools/7zip (the run says so when it is missing).

## 1.364.0 — 2026-12-16 (#468)

**Dynamic opens ISO, archives and OneNote and runs what a victim would**

- Running an ISO / IMG, ZIP / 7z / RAR / CAB / TAR or OneNote file in Dynamic now opens it and runs the file a victim would double-click (a shortcut first, then a script, a program…), with the rest of the container next to it.
- The run says which file ran and lists the others; a container with nothing runnable ends as not supported.

## 1.363.0 — 2026-12-16 (#467)

**Dynamic runs many more file types**

- AutoIt, shell, PHP, Perl, Ruby, Tcl, AutoHotkey and AppleScript scripts now run in Dynamic on DocuTraceX's own evaluators.
- Windows "launcher" files show what Windows would do with them: `.reg` (registry writes), `.url` (the URL or remote file opened), `.wsh` (the script it runs), setup `.inf` (cmstp commands, scriptlets, registry) and `.msc` (the script hidden in a console file, GrimResource).
- Everything lands in the trace and the Timeline; new inert samples for `.inf`, `.msc` and `.wsh`.

## 1.362.0 — 2026-12-15 (#466)

**Timeline of a Dynamic run, as Sysmon events**

- Every Dynamic trace has a **Timeline**: what the sample did, in order, as the Windows events it stands for (Sysmon 1, 3, 7, 8/10, 11, 12/13, 22, 23; PowerShell 4104; scheduled task 4698; service 7045), with persistence and injection marked and a filter by EventID.
- **Download the timeline** as JSON lines with Sysmon's field names, to load it in Timesketch, a SIEM or next to a case's EVTX. Times are emulated: the order is what counts.

## 1.361.0 — 2026-12-15 (#465)

**Dynamic runs Office macros**

- Running a Word, Excel or PowerPoint file in Dynamic now runs its VBA macros on DocuTraceX's own evaluator, inside the isolated copy: AutoOpen / Document_Open / Workbook_Open… with the document's text, properties, variables, cells and form controls.
- Downloads, commands, registry writes and files the macros write show up in the trace and go to Nested; a file without macros ends as not supported.

## 1.360.0 — 2026-12-15 (#464)

**Dynamic runs HTA and WSF, and says what it cannot show**

- `.hta` and `.wsf` files run in Dynamic: each script block (VBScript or JScript) goes through DocuTraceX's own evaluators, with its commands, downloads, registry writes and files in the trace.
- New **Not covered** sub-tab in Dynamic: what the sandbox runs, what needs a real Windows or network (Office, browser engine, installers, kernel, child processes, user interaction, live C2), what often fails and what is planned.

## 1.359.0 — 2026-12-15 (#463)

**Dynamic runs VBScript, batch files and shortcuts**

- `.vbs` / `.vbe`, `.bat` / `.cmd` and `.lnk` files now run in Dynamic on DocuTraceX's own evaluators, inside the isolated copy with no network; any existing image works.
- The trace shows the commands they would start, downloads, registry writes (a Run key is flagged as persistence) and files written; code they build and files they drop go to Nested.
- A shortcut runs the command it holds, as Explorer would start it; padding, oversized fields and data appended after it are listed.

## 1.358.7 — 2026-12-15 (#462)

**box-js runs scripts again**

- Extended mode in Dynamic (and box-js in the JavaScript tab) failed on every script with `dynamicOnclickHandlers is not defined`; box-js now loads its Windows Script Host emulation and records downloads, files and commands as before.

## 1.358.6 — 2026-12-15 (#461)

**Dynamic no longer emulates documents and unknown scripts as shellcode**

- A file Dynamic has no runner for (VBScript, batch file, shortcut, Office document, archive, plain text…) used to be emulated as raw machine code, giving a meaningless trace; it now ends at once as **not_supported**. Raw shellcode is still run (name it `.bin` if it is not recognised).

## 1.358.5 — 2026-12-14 (#460)

**Fewer false C2 families on ordinary programs**

- Families recognised only by traces (Cobalt Strike, Brute Ratel, AsyncRAT, Raccoon, Snake Keylogger, RedLine, Warzone) now need at least one trace of the family itself; generic strings such as a timestamp format, `ReflectiveLoader`, Firefox's NSS DLL names, `SmtpClient` or `InstallFolder` are no longer enough.
- New script `scripts/benign_c2_check.py`: runs every C2 extractor on legitimate Windows binaries from PyPI / npm and lists any family reported (none today).
- New sample `windows-pe/sample_c2_generic_strings.dll`.

## 1.358.4 — 2026-12-14 (#459)

**No more "Lumma Stealer" on ordinary DLLs**

- Generic request fields such as `pid=` or `valid=` are no longer enough to call a file Lumma Stealer: a trace of the family itself (its request, user agent or name) is now required, and the fields must stand on their own (`valid=` no longer counts as `lid=`).
- New sample `windows-pe/sample_request_fields.dll`.

## 1.358.3 — 2026-12-14 (#458)

**.NET samples in Dynamic: "not supported" instead of a failed run**

- speakeasy cannot run .NET assemblies. Instead of importing a sandbox copy and failing with `NotSupportedError`, the run now ends at once as **not_supported**, saying the .NET tab and the C2 tab cover it statically.

## 1.358.2 — 2026-12-14 (#457)

**Nuitka-compiled modules no longer reported as "could not unpack"**

- A Nuitka-compiled program or extension module (a `.dll` / `.pyd` Detect It Easy names "Nuitka 3.x") has no onefile payload: it now gets an info finding ("Nuitka-compiled code: nothing to unpack") instead of a medium "could not unpack statically", and FLOSS / capa run on it.

## 1.358.1 — 2026-12-14 (#456)

**How to remove the sandbox distro and build it again**

- The Dynamic tab's preparation steps (and docs/dynamic.md) now say how to start from scratch: delete its images, `wsl --unregister dtx-sandbox`, `wsl --shutdown`, and install it again.

## 1.358.0 — 2026-12-10 (#455)

**No out-of-memory on big installers; signed PyInstaller unpacked**

- Rizin's output is now written to a temporary file and capped at 128 MB per run, instead of being held in memory: on an installer whose objects made Rizin print gigabytes, the whole analysis was killed by the system.
- The object then shows "output limit (128 MB)" as the reason its code analysis stopped.
- Signed PyInstaller executables are unpacked again: the archive is found from its cookie instead of the end of the file (the signature comes after it). New sample `windows-pe/sample_pyinstaller_signed.exe`.

## 1.357.0 — 2026-12-10 (#454)

**Fairer CFR comparison in the Java tab; faster on big installers**

- The "compared with CFR" note no longer counts as gaps of the own class reader what is only how CFR writes source: annotations, `new Outer.Inner(...)`, string concatenation through `StringBuilder`, anonymous classes.
- CFR also decompiles a class's inner classes; their calls now count on the own side too.
- A Nuitka-compiled program or module (no onefile payload) is no longer reported as a Nuitka onefile that "could not be unpacked". New sample `windows-pe/sample_nuitka_compiled.exe`.
- Big installers are analysed much faster: dissect.cobaltstrike (which timed out after 2 minutes on every PE over a few MB) is skipped above 4 MB; 1768.py and the carving of embedded beacons still read them.

## 1.356.0 — 2026-12-10 (#453)

**Much faster analysis of large scripts; javascriptobfuscator.com strings decoded**

- A large obfuscated JavaScript with a long encoded payload could keep the deobfuscator busy for more than half an hour; the same 2 MB dropper is now analysed in under a minute.
- Big Java archives are analysed much faster: classes no longer get the Cobalt Strike deep retries, and CFR decompiles at most 40 suspicious classes per case instead of starting a JVM for each one.
- Strings hidden by javascriptobfuscator.com's shuffle (`var _$_ab12=(_$af…)("…",seed)`) are now decoded and inlined, so URLs, hosts and commands of such loaders show up.
- New sample `javascript/sample_jsobf_shuffle.js`.

## 1.355.0 — 2026-12-10 (#452)

**Plain scripts named .vbe / .jse analysed; Houdini / WSH RAT C2 read**

- A `.vbe` or `.jse` that is not actually Script Encoder output (plain VBScript / JScript, common in malspam) used to get no script analysis at all; it is now read and analysed as plain script, with a note saying so.
- Houdini / WSH RAT scripts now get a C2 card: the URLs they POST to (`/is-ready`, `/is-sending`…), resolved by the script analysis, are read as the RAT's C2.
- The PDF structure now lists the objects carrying /OpenAction, /AA, /Names and /AcroForm, as peepdf does.
- New samples `vbscript/sample_plain_named.vbe`, `javascript/sample_plain_named.jse` and `c2/houdini/sample_houdini_script_rat.js`.

## 1.354.0 — 2026-12-10 (#451)

**.NET loaders with an undecrypted payload resource are flagged for dynamic analysis**

- A .NET loader whose payload is a managed resource disguised as media (`.wma`, `.mov`, `.png`…) or making up most of the file, and that could not be decrypted, now gets the "needs a dynamic analysis" note in the C2 tab instead of saying nothing.
- Extracted images and other resources no longer hide that note; a resource decrypted by the .NET analysis still does.
- New sample `dotnet/sample_dotnet_disguised_resource.exe`. The parity report no longer counts peepdf's guess of JavaScript in a PDF without any /JS or /JavaScript name.

## 1.353.0 — 2026-12-10 (#450)

**ConfuserEx control flow unflattened in many more methods; VenomRAT decrypted**

- Methods where a block is reached from several places (loops, merges), where an if / else shares the jump back to the dispatcher, or with branches before the dispatcher are now rebuilt too.
- Branches before the dispatcher now land on the right instruction, and a cut-short Cobalt Strike-like blob no longer stops the C2 scan with an error.
- AsyncRAT forks with their own salt (VenomRAT…) are now decrypted by the own decoder, XWorm / njRAT read by rat-king-parser are compared with the own decoder of that family, and Cobalt Strike stagers kept in a loader's code with their own API hashing are read.
- New samples `dotnet/sample_dotnet_confuser_branchy.dll`, `c2/asyncrat/sample_asyncrat_venom.exe` and `c2/cobaltstrike/sample_cs_stager_custom_hash.exe`.

## 1.352.0 — 2026-12-10 (#449)

**Equation Editor exploits found in obfuscated RTFs and in renamed Excel embeddings**

- RTF objects are now also decoded by DocuTraceX the way Word reads them, so Equation Editor objects hidden behind junk, skipped groups and a scrambled OLE header (which rtfobj cannot read) are found.
- Embedded objects in Office files are checked whatever their file name (droppers rename `oleObject1.bin`), and garbage is no longer reported as an OLE Package.
- New sample `word/sample_rtf_obfuscated_equation.rtf`.

## 1.351.0 — 2026-12-10 (#448)

**Office macros: payloads hidden in document variables and Byte() arrays now come out**

- Word 97–2003 `.doc` document variables are read, so macros that rebuild their payload from them (chunk after chunk) are resolved.
- The macro evaluator handles `Byte()` arrays, the byte order mark ADODB.Stream writes, and code handed to MSScriptControl (JScript / VBScript), which now appears as the next stage.
- New sample `word/sample_docvar_chunks.docm`.

## 1.350.0 — 2026-12-10 (#447)

**QuasarRAT / AsyncRAT configs: the settings rat-king-parser read and DocuTraceX missed**

- The own decoder now also reads the settings builders store as plain numbers and flags (reconnect delay, install / startup / hide flags, install folder), so Quasar cards show the install path, persistence and options again.
- rat-king-parser's result on clients with renamed settings now gives its C2 hosts, so both engines are compared properly instead of reported as different.

## 1.349.0 — 2026-12-09 (#446)

**Dynamic tab: PowerShell runs with DocuTraceX's own recorders**

- A `.ps1` in the Dynamic tab runs on PowerShell with DocuTraceX's recorders: downloads, processes, file writes (kept as dumps), Run keys, scheduled tasks, Defender exclusions, sleeps and every `Invoke-Expression` layer are logged instead of happening.
- box-ps, while it is still installed, runs next to it and both are compared.
- Fix: P/Invoke PowerShell loaders and Node FFI scripts now get the Windows model in the sandbox.

## 1.348.0 — 2026-12-09 (#445)

**Python 3.0 and 3.2–3.5 .pyc files read without pycdc**

- The own bytecode reader now also rebuilds .pyc files from CPython 3.0 and 3.2 to 3.5 (old PyInstaller / py2exe payloads); 3.1 is still left to pycdc.
- New sample `python/sample_pyc_py34_dropper.pyc`.

## 1.347.0 — 2026-12-09 (#444)

**Dynamic tab: JScript runs in DocuTraceX's own WSH model**

- A `.js` / `.jse` in the Dynamic tab now runs in DocuTraceX's own WScript / ActiveX model inside the sandbox; files it writes become dumps, commands and URLs go to the trace.
- box-js, while it is still installed, runs next to it and both are compared. Run `prepare_dtx.sh` again and create a new image to get the model.

## 1.346.0 — 2026-12-09 (#443)

**ConfuserEx control flow cleaned up in its Expression and x86 modes too**

- The .NET clean-up now also undoes ConfuserEx's flattening when the state is computed by an IL expression or by a native x86 method (run in an emulator), not only by an XOR key.
- New sample `dotnet/sample_dotnet_confuser_expr.dll`.

## 1.345.0 — 2026-12-09 (#442)

**Enigma Virtual Box: the packed program restored and older packages read without evbunpack**

- DocuTraceX now restores the program inside an Enigma Virtual Box executable itself (sections, imports, relocations, TLS and exception tables back as they were).
- Packages made with older Enigma Virtual Box versions (7.x) are read too.
- evbunpack, when installed, is still compared.

## 1.344.0 — 2026-12-09 (#441)

**Shellcode and hidden executables in Office / RTF found without OfficeMalScanner**

- Own scan of legacy Office files, OOXML binary parts and RTF objects: shellcode patterns, API names, and executables or OLE files in clear or encoded with a one-byte XOR / ADD / ROL key, on any platform.
- Encoded executables are decoded and analysed in Nested.
- OfficeMalScanner and RTFScan, when installed, are compared; new sample `word/sample_rtf_equation_xor_pe.rtf`.

## 1.343.0 — 2026-12-09 (#440)

**Shortcuts (.lnk) read by DocuTraceX itself, tricks that hide the command flagged**

- Own reader for every part of a .lnk (all ExtraData blocks, property store, long names, network shares), also for malformed shortcuts; LnkParse3, when installed, is compared.
- New rules: a text field longer than Windows reads hiding the real arguments, arguments padded with blanks, and data appended after the shortcut.
- New sample `shortcuts/sample_lnk_hidden_args.pdf.lnk`.

## 1.342.0 — 2026-12-09 (#439)

**Nuitka onefile executables unpacked without nuitka-extractor**

- DocuTraceX reads the Nuitka onefile payload itself (Windows resource, Linux appended, compressed or not, with or without checksums, archive mode, symlinks) and sends the files to Nested.
- nuitka-extractor, when installed, runs next to it and the files are compared; the parity report covers it.
- New sample `windows-pe/sample_nuitka_onefile.exe`.

## 1.341.0 — 2026-12-09 (#438)

**Enigma Virtual Box packages opened by DocuTraceX itself**

- The files an Enigma Virtual Box executable carries are now extracted by DocuTraceX's own reader (compressed ones included), with no extra tool; they go to Nested as before.
- evbunpack still runs next to it when installed: what both extract is compared, and the executable evbunpack restores is kept.
- New inert sample `windows-pe/sample_evb_packed.exe`.

## 1.340.0 — 2026-12-09 (#437)

**Encoded scripts (.vbe / .jse) decoded by DocuTraceX itself**

- Script Encoder files and `VBScript.Encode` / `JScript.Encode` blocks are decoded by the own decoder: every block of a page (not only the first), with its length and checksum checked.
- Didier Stevens' decode-vbe still runs next to it; the script's note says whether either decoded a line the other did not.
- New inert samples `vbscript/sample_encoded_dropper.vbe` and `javascript/sample_encoded_loader.jse`.

## 1.339.0 — 2026-12-09 (#436)

**Java classes read without a JVM**

- Every `.class` (loose or inside a `.jar` / `.war`) is now read by DocuTraceX's own class-file reader: pseudo-code with each call and its arguments, strings built in pieces put back together (URLs, command lines), lambdas and reflection chains.
- New finding *java_resolved_exec* when `Runtime.exec` / `ProcessBuilder` runs a command line that can be read from the bytecode.
- CFR still decompiles suspicious classes when a JVM is available; the *Code* view then says what only CFR or only the own reader found.
- New inert sample `java/sample_java_dropper.jar`.

## 1.338.0 — 2026-12-09 (#435)

**Parity report: does the own code find everything the third-party tool finds?**

- New `scripts/parity_report.py`: runs the analysis over the inert samples, a folder of your own samples (`--corpus`) or cases you already analysed (`--cases`), and lists for each tool what both found, what only the original found and what only DocuTraceX found.
- One verdict per tool: *ready to retire* only when the original found nothing extra on any sample; JSON and Markdown report in the output folder.
- Covers ViperMonkey, XLMMacroDeobfuscator, pyxlsb2, webcrack, box-js, peepdf, pdfid, pdf-parser, pycdc, innoextract, innounp, de4dot, 1768, dissect.cobaltstrike, GoReSym, rat-king-parser, oledump, zipdump, emldump and rtfdump; how to use it before retiring a tool is in the docs (*Parity report*).

## 1.337.0 — 2026-12-09 (#434)

**Excel 4.0 macro comparison test fixed**

- The test comparing the own XLM evaluator with XLMMacroDeobfuscator no longer assumes the original tool resolves the staged sample; it checks that nothing is found only by the original.

## 1.336.0 — 2026-12-09 (#433)

**ConfuserEx's flattened control flow cleaned up without de4dot**

- When a .NET sample is protected by ConfuserEx, *Decompile* now rebuilds its flattened methods in execution order (the `switch` dispatcher and state variable removed), on any platform, together with the readable names from 1.331.0.
- The status line says how many methods were unflattened.

## 1.335.0 — 2026-12-09 (#432)

**Stripped Rust binaries: the author's code apart from the standard library**

- In the Code analysis of a Rust binary without symbols, each function is labelled as the author's, the standard library's or a crate's (from the source paths rustc leaves for panics), and the summary counts them.
- The automatic decompilation now goes to the author's functions instead of the standard library, and Rizin finds the functions of stripped Rust binaries by following their calls.

## 1.334.0 — 2026-12-09 (#431)

**Sample that checks x64 exception unwinding in the Dynamic tab**

- New inert sample that unwinds like LuaJIT does on each Lua error (`RtlAddFunctionTable` → `RtlUnwindEx`): in the Dynamic tab it must print *recovered after the unwind* and exit with 0x187.
- Confirms the emulator resumes these programs where they ask, so LuaJIT-based loaders are not derailed on their first Lua error.

## 1.333.0 — 2026-12-09 (#430)

**Node scripts that call Windows through FFI now run under winmock**

- In the Dynamic tab (extended mode), a `.js` for Node that loads `koffi` or `ffi-napi` runs with its Windows calls answered by winmock: memory it would run becomes a dump, commands and registry writes become events.
- Other JavaScript still runs in box-js.

## 1.332.0 — 2026-12-09 (#429)

**PowerShell loaders that call Windows directly now run under winmock**

- In the Dynamic tab (extended mode), a PowerShell script that uses `Add-Type` / `DllImport` or function pointers runs with its Windows calls answered by winmock: the code it would run in memory becomes a dump and its commands, files and registry writes become events.
- Scripts without those calls still run in box-ps.

## 1.331.0 — 2026-12-09 (#428)

**Readable names for obfuscated .NET assemblies without de4dot (first step to replace it)**

- When a .NET sample is obfuscated, *Decompile* now gives types, methods and fields readable names (`Class0`, `method_3`, `field_1`…) on any platform, also where de4dot cannot run.
- While de4dot is installed, the decompile status compares how many obfuscated names each one leaves.

## 1.330.0 — 2026-12-09 (#427)

**WSH droppers emulated by DocuTraceX's own sandbox (first step to replace box-js)**

- The JavaScript sandbox now answers the ActiveX objects droppers use — HTTP requests, ADODB.Stream, WMI, Shell.Application, scheduled tasks, shortcuts, Scripting.Dictionary — so their downloads, commands and files show up without Node.
- New finding when a script sets up persistence (Run key, Startup shortcut or scheduled task).
- While box-js is installed, the script note compares what each one saw.

## 1.329.0 — 2026-12-09 (#426)

**Old Python .pyc files (2.7, 3.6, 3.7) read by DocuTraceX itself**

- Compiled Python 2.7, 3.6 and 3.7 files — common in older PyInstaller malware — now come back as readable pseudo-source without pycdc, like 3.8–3.14 already did.
- Python 2 `print` and `exec` statements are shown as such.

# Changelog

What changed in each version of DocuTraceX, newest first. After an update, the app shows
the entries between the version you had and the new one.

## 1.328.0 — 2026-12-09 (#425)

**Inno Setup installers read by DocuTraceX itself (first step to replace innounp)**

- Inno Setup 5.5 to 7.2 installers now show their setup header — application name, version, publisher, install folder, mutexes — and the paths, programs and URLs their entries name, under *Packer / unpack*.
- The compiled `[Code]` script is recovered and analysed even when innoextract and innounp are missing or cannot read the installer.
- Setups whose data is fully encrypted are reported as needing the password.
- While innoextract / innounp are installed, the pane compares the application name, version and `[Code]` with theirs.

## 1.327.0 — 2026-12-09 (#424)

**Excel 4.0 (XLM) macros run by DocuTraceX itself (first step to replace XLMMacroDeobfuscator)**

- XLM macro sheets in .xlsm, .xls and .xlsb workbooks are now executed by DocuTraceX's own evaluator: every executed cell is shown deobfuscated, including the stages a macro writes for itself with FORMULA and the strings it decodes in loops.
- What the macro does — commands, Windows API calls, downloads, files written, sandbox checks — is listed and raises its own findings (recorded, never performed).
- While XLMMacroDeobfuscator is installed, the Content tab compares the URLs and commands each one found.

## 1.326.0 — 2026-12-09 (#423)

**Python .pyc read by DocuTraceX itself, any version 3.8–3.14 (first step to replace pycdc)**

- Compiled Python files now come back as readable pseudo-source — imports, calls with their arguments, functions and classes — even without pycdc and whatever Python version made them.
- Bytecode from another Python version no longer falls back to bare strings.
- While pycdc is installed, the script note compares the calls each one recovered.

## 1.325.0 — 2026-12-09 (#422)

**Own PDF object parser (first step to replace peepdf, pdfid and pdf-parser)**

- PDF tools has a new *Structure* section: every object, decoded streams, each incremental update, keyword counts, triggers / actions / elements with known CVEs, and the objects behind each dangerous keyword.
- Actions and JavaScript hidden inside compressed object streams are now found (and the script goes to the JavaScript tab).
- While peepdf and pdfid are installed, the pane compares their results with the new parser.

## 1.324.0 — 2026-12-09 (#421)

**obfuscator.io JavaScript unpacked without Node (first step to replace webcrack)**

- Scripts obfuscated with obfuscator.io — encoded string arrays (base64 / RC4), wrappers, proxy objects, flattened control flow — now come out readable from DocuTraceX's own code, also inside nested files and without the portable Node.
- While webcrack is still installed, the script note compares what each one recovered.

## 1.323.0 — 2026-12-09 (#420)

**VBA macros resolved statically (first step to replace ViperMonkey)**

- Office macros are now followed by DocuTraceX's own evaluator: it runs the entry points Office calls (AutoOpen, Document_Open, Workbook_Open, control events) with the document's text, properties, variables, cells and form controls.
- What the macros download, write or launch appears in the VBScript tab as "VBA macros", and decoded stages go to Nested — without needing ViperMonkey.
- Where ViperMonkey also runs, the two are compared (URLs found by both, by only one).

## 1.322.0 — 2026-12-09 (#419)

**Dynamic: Lua and Python scripts run with a simulated Windows (winmock)**

- A `.lua` or `.py` file runs with its own interpreter, at full speed, while its calls into Windows (LuaJIT `ffi`, Python `ctypes`) are answered by a model: memory, threads, processes, registry, files and downloads are recorded in order.
- Code the script would run, and bytes it writes into other processes (hollowing, injection), become dumps instead of running.
- Needs `prepare_dtx.sh` from this version and a new image (the checks show *winmock installed*).

## 1.321.0 — 2026-12-09 (#418)

**Dynamic: the emulator runs about eight times faster**

- Runs leave out instruction hooks the trace does not use and count instructions by block: about 7 M instructions a second instead of 0.9 M, with the same counts and run-time code dumps.
- Samples that compute for a while (decoders, script interpreters) get much further before the time limit.

## 1.320.0 — 2026-12-09 (#417)

**Go: a GoReSym refusal is a note when DocuTraceX read the binary**

- When GoReSym rejects a pclntab that DocuTraceX's own parser read, the Go tab shows an information note (with the Go version and function count it found) instead of a "GoReSym failed" warning.

## 1.319.0 — 2026-12-09 (#416)

**Dynamic: scripts stuck in their interpreter are resolved statically**

- When a run times out or gets stuck inside a script interpreter the sample brings (LuaJIT, Python, AutoIt, AutoHotkey, Node, PHP, Perl, Ruby, Tcl), its script is analysed statically instead, without running it.
- What the script decodes appears as dumps of the run (with YARA and C2), and the trace explains it.

## 1.318.0 — 2026-12-09 (#415)

**Dynamic: loops that go nowhere are answered or stopped**

- A sample repeating the same call with the same arguments, with no progress, gets a failure from an API the emulator does not really implement, and usually moves on; the trace says so.
- If it is still stuck, the run stops there and names the loop, instead of waiting for the time limit.
- Native ntdll calls with no emulation now answer "not implemented" instead of a blind success.

## 1.317.0 — 2026-12-06 (#414)

**Dynamic: programs that walk memory no longer get stuck**

- `NtQueryVirtualMemory` now answers with the real memory layout of the emulated process. Loaders that scan memory for what to patch (AMSI, ETW, EDR hooks) used to loop on address 0 until the run timed out; now they move on and the trace shows what they do next.

## 1.316.0 — 2026-12-06 (#413)

**Lua loaders: payloads decoded by the script's own code come out statically**

- A Lua script that decodes its payload in plain Lua (string swaps, Base64 with the `bit` library, rotations) now gives the decoded program as a Nested child, also when it is put in memory with LuaJIT's `ffi.copy` to be injected.
- Big scripts (hundreds of KB of encoded data) get enough time to finish decoding.
- More of Lua is followed: block-scoped `local`, `0` and `""` as true, `s:sub()`, `...` / `select`, `pcall`, `require` aliases.
- New finding when most of a script is code that never runs (decoy functions, copies of a bytecode interpreter): filler that hides the few lines doing the work. Lua, PHP, Perl, Ruby, AutoHotkey, JavaScript, VBScript, PowerShell, AutoIt and Python.

## 1.315.0 — 2026-12-05 (#412)

**Dynamic: runs for installers and Linux droppers, and real floating-point answers**

- Inno Setup and NSIS installers unpacked by the analysis: the program their `[Run]` / `Exec` lines start, with the files they install and the command line.
- Shell scripts that write a Linux program and run it: the ELF runs in Qiling with the same arguments.
- Linux programs (ELF) now take arguments in Dynamic runs.
- Emulated programs get real answers from the C runtime's floating-point functions (`ldexp`, `strtod`, `sqrt`, `sin`…): scripting engines such as LuaJIT no longer read wrong numbers.

## 1.314.0 — 2026-12-05 (#411)

**Dynamic: "Run in Dynamic (as the dropper does)" for more droppers**

- The run is now proposed for droppers in Python, AutoIt, AutoHotkey, Perl, PHP, Ruby, Lua and Tcl, not only JavaScript, VBScript, PowerShell and batch: the program they write, its files under the names they gave them, and the command line.
- Shortcuts inside an ISO, IMG or ZIP that launch a file shipped next to them (`rundll32 x.dll,Start`, `cmd /c start x.exe`) are proposed too.
- Office macros: from what ViperMonkey saw the macro drop and run.
- Shortcuts whose target is only in their item list now show it (target and command were empty).
- New samples: `python/sample_py_drop_launch.py`, `other-scripts/sample_au3_drop_launch.au3`, `disk-images/sample_lnk_rundll32.iso`, `word/sample_macro_drop_launch.docm`.

## 1.313.6 — 2026-12-05 (#410)

**Dynamic: no duplicate host:port URL among the IOCs**

- For Windows programs, the extra `https://host:443/` URL rebuilt from the connection is no longer listed when the sample's real URL to that host is known (1.313.4 only covered scripts).

## 1.313.5 — 2026-12-05 (#409)

**Dynamic: earlier runs are never overwritten**

- After restarting DocuTraceX, a new run of a case could take the folder of an earlier run of the same case and replace its results. Each run now keeps its own.
- The runs of a case are listed in the order they finished.
- Two simulated responses for the same URLs (for example, two with "for URLs containing" empty) now give an error, instead of one of them being ignored without warning.

## 1.313.4 — 2026-12-05 (#408)

**Dynamic: fewer false IOCs from the emulator**

- The address the emulator invents when the sample resolves a domain (10.1.2.3) is no longer listed as an IOC.
- A connection's host and port are no longer listed as an extra URL when the sample's real URL to that host is already there.

## 1.313.3 — 2026-12-05 (#407)

**Dynamic: PowerShell scripts run again in extended mode**

- PowerShell samples (box-ps) ended in about a second with an empty trace: PowerShell was stopped by the sandbox's file-size limit before it could start. It now runs normally.
- If box-js or box-ps is ever stopped like that, the trace now shows it as an error instead of coming back empty.

## 1.313.2 — 2026-12-04 (#406)

**Getting started: how to set up the Dynamic sandbox**

- The Getting started page now walks through setting up dynamic analysis on Windows with WSL 2, step by step: the distro, the WSL settings, the preparation script, the checks, the image and a first run.

## 1.313.1 — 2026-12-03 (#405)

**Dynamic: big results are no longer cut off**

- A run that is stopped (or reaches its time limit) while sending a large result (a memory dump, many written files) now waits for it instead of being killed halfway.
- If a result ever arrives incomplete, the run says so clearly instead of showing a JSON error ("Unterminated string…").

## 1.313.0 — 2026-12-03 (#404)

**macOS: launchd persistence and suspicious apps found in archives**

- LaunchAgents and LaunchDaemons that start at login or boot are reported as persistence, with the command they run.
- Apps that hide from the Dock, or whose program is a script instead of a real Mac program, are flagged.
- Works for XML and binary property lists in any archive (ZIP, DMG, package).
- New sample `archives/sample_macos_app_launchagent.zip`.

## 1.312.0 — 2026-12-03 (#403)

**JXA (JavaScript for Automation) droppers for macOS are resolved**

- JavaScript run with `osascript -l JavaScript` is followed to what it runs and downloads: `doShellScript`, Terminal's `doScript`, and the Objective-C bridge (`NSTask`, `$.system`, `NSData` base64 decoding and downloads).
- A password asked for in a dialog shows as a value only known on the Mac.
- New sample `javascript/sample_jxa_dropper.js`.

## 1.311.0 — 2026-12-03 (#402)

**Dynamic: built-in answers for .cab, .rar, .msi and .iso downloads**

- `.cab` and `.rar` downloads now get a valid inert archive.
- `.msi` and `.iso` get a file with only the right signature, for samples that check the header before launching it.

## 1.310.0 — 2026-12-03 (#401)

**Dynamic: more built-in answers for downloads**

- Built-in inert answers now also cover Office documents (`.docx`, `.xlsx`, `.rtf`), archives (`.jar`, `.7z`, `.gz`, `.tar`), shortcuts (`.lnk`, `.url`), `.svg`, `.csv` and more scripts (`.py`, `.sh`, `.wsf`, `.au3`, `.lua`, `.reg`).
- Every one is a valid, harmless file of its type with the sandbox's note inside.

## 1.309.0 — 2026-12-03 (#400)

**Dynamic: built-in inert answers for downloads**

- Downloads that none of your files answer now get a harmless file of the right type: an EXE or DLL that does nothing, a short script, a ZIP, a PNG, a PDF, or text / JSON.
- A loader can now go past "download, check, write, run" without you preparing anything.
- The trace marks these answers as built-in, and they never go to Nested. A checkbox in Run turns them off.

## 1.308.0 — 2026-12-03 (#399)

**Memory and CPU limits on the tools that parse binaries**

- GoReSym, rizin and the Garble emulator now run with memory and CPU time limits that Windows (or Linux) enforces. A file crafted to exhaust memory or loop forever only stops that tool, not your PC.
- When a limit stops a tool, its result says which one (memory, CPU or time) instead of failing silently.
- The limits can be changed with `DOCUTRACEX_GO_MEM_MB`, `DOCUTRACEX_GO_CPU_S`, `DOCUTRACEX_EMU_MEM_MB` and `DOCUTRACEX_EMU_CPU_S`.

## 1.307.0 — 2026-12-03 (#398)

**LuaJIT FFI loaders resolved statically**

- Lua scripts that reach the Windows API through LuaJIT's FFI (`ffi.cdef`, `ffi.C`, `ffi.load`) are followed: memory from `VirtualAlloc` filled with `ffi.copy` or byte by byte, then run with `CreateThread`, a callback API or a cast to a function. The code they run comes out as a new stage in Nested.
- Downloads and commands made through FFI are reported like any other.
- Dynamic: the trace now says when exception unwinding was needed (for example a Lua error in 64-bit LuaJIT), because the emulator does not do it and the trace is not reliable after that point.
- New sample `other-scripts/sample_lua_ffi_loader.lua`.

## 1.306.0 — 2026-12-03 (#397)

**Dynamic: answer the sample's downloads with your own files**

- New **Simulated network responses** in Run: add files from your PC and say which downloads they answer (part of the URL, an extension, or any URL).
- A loader that downloads its next stage can now go on: what it does with your file (decode, write, load) shows in the trace, and the files it writes go to Nested.
- The trace and the report say which downloads were answered with which file.
- New sample `archives/sample_dynamic_net_fetch_set.zip`.

## 1.305.0 — 2026-12-03 (#396)

**Compiled AppleScript (.scpt) is read, and macOS packages are documented**

- Compiled AppleScript (`.scpt`, or any file with the `FasdUAS` header) is read without decompiling: its texts and the commands it uses are rebuilt as AppleScript and resolved like the source (downloads, `run script` stages).
- Run-only scripts, saved without their source, are flagged (*applescript_compiled*).
- The archives page now explains macOS `.pkg` installers.
- New sample `other-scripts/sample_applescript_compiled.scpt`.

## 1.304.0 — 2026-12-03 (#395)

**AppleScript is resolved statically: what macOS droppers hand to the shell**

- AppleScript files (`.applescript`, or recognised by their content) are evaluated without running them: concatenations, character codes, reversed text, text item delimiters, handlers and loops are followed to what reaches `do shell script` and `run script`.
- The shell commands go through the shell resolution (downloads, `| sh`, `base64 -D`…), and `run script` code becomes a new stage in **Nested**; `osascript -e` in a shell script does the same.
- New findings: fake password dialogs (*script_password_prompt*), commands run as root (*script_admin_shell*) and keychain reads (*script_keychain_access*).
- New sample `other-scripts/sample_applescript_dropper.applescript`.

## 1.303.0 — 2026-12-03 (#394)

**macOS installer packages (.pkg) are opened and their install scripts flagged**

- A `.pkg` (XAR) and the cpio archives inside it open in **Nested**, so its `preinstall` / `postinstall` scripts and payload are analysed like any other file.
- New findings: install-time scripts run as root (*pkg_install_scripts*), JavaScript in the `Distribution` file that runs commands (*pkg_distribution_script*, high) and the package identifier / install location (*pkg_info*).
- New sample `installers/sample_macos_pkg_install_scripts.pkg`.

## 1.302.0 — 2026-12-03 (#393)

**Scripts that read themselves, Lua hidden behind AutoIt, and runtimes in disguise**

- A JScript that reads its own source as UTF-8 to pull out its payloads now gets them whole; before, every non-ASCII character came back as `?` and the files it wrote were garbage.
- An AutoIt (or similar) script that opens a Lua DLL and runs a Lua script through it is flagged, naming the runtime and the script that carries the payload.
- A DLL named like a Windows or Visual C++ runtime whose export table names another library (a Lua runtime as `vcruntime140.dll`) is flagged as a masquerade.

## 1.301.0 — 2026-12-03 (#392)

**Dynamic analysis: many more C runtime functions emulated, and the trace says what was not**

- A program that reads a file with the C runtime (an interpreter reading its script) now gets its contents; before, the emulator told it the file was empty.
- About 60 more C runtime functions are emulated (files, environment, paths, number and string conversions, time), and commands started through the C runtime show under Processes.
- The trace highlights the APIs the emulator had no emulation for, since what follows them may not be real.
- IOCs from the memory dump leave out strings the sample's own files already carry (a signed tool's URLs, its PDB path).

## 1.300.0 — 2026-12-02 (#391)

**Dynamic tab: three tabs — Sandbox, Run, Results — and Run in Dynamic in plain sight**

- The tab is split in *1 · Sandbox* (distro, checks, images), *2 · Run* (upload or a case file, shared options) and *3 · Results* (runs in progress and finished, with their traces); starting a run takes you to Results.
- Every case shows **▶ Run in Dynamic** next to its name (*as the script does* for dropper scripts), opening the run ready to go.
- With *unwrap archives* ticked, a file that is not an archive is now run as it is.

## 1.299.0 — 2026-12-02 (#390)

**Dynamic analysis: extended mode for JScript and PowerShell**

- `.js` / `.jse` run in box-js and `.ps1` in box-ps, inside the isolated WSL copy: the trace lists the URLs, files, commands and registry the script used.
- Files the script writes, and every layer of code it builds, go to Nested under their names.
- Run `prepare_dtx.sh` again and create a new image to get the tools; PE and ELF runs work as before.

## 1.298.0 — 2026-12-02 (#389)

**Dynamic analysis: delete images from the tab**

- Each image has a **Delete** button (with confirmation): its disk, manifest and hash cache go.
- An image a run is using, or one being created, cannot be deleted; finished runs keep their results.

## 1.297.0 — 2026-12-02 (#388)

**Dynamic analysis: a stuck run says so, and Stop always keeps what was seen**

- The task shows *no progress … it may be stuck* when a run's counters do not move for 2 minutes, and the run keeps a note of it.
- Stop now reaches an emulator stuck inside a loop, and the run ends with its trace instead of being killed.
- If the emulator still does not let go, you get a partial result with what it had seen until then.

## 1.296.0 — 2026-12-02 (#387)

**Dynamic analysis: run what a dropper script writes, the way it runs it**

- Picking a dropper script's case in the Dynamic tab (or **Run in Dynamic…** in its resolution) proposes the run: the program it launches, the other files it wrote next to it under the names it gave them, and its command line.
- `rundll32 file.dll,Export` and `regsvr32 file.dll` run the DLL with that export.
- **Set up this run** fills the form; you check it and press Run.

## 1.295.0 — 2026-12-02 (#386)

**Dynamic analysis: run a program with its command line, and its files get back their names**

- New **arguments** field: the run starts the program with that command line, as the dropper would (`interpreter script`, switches).
- In a set, a DLL saved under another name (as `.exe`, with a hash prefix) is renamed to the name the program asks for; a file named in the arguments loses its hash prefix too. The trace lists every rename.
- The run warns when the program imports a DLL the set does not bring, or a Visual C++ runtime the emulator only partly covers.
- Step-by-step instructions in the Dynamic tab for programs that need their DLLs or files.

## 1.294.2 — 2026-12-02 (#385)

**Dynamic analysis: "Crear imagen" makes the virtual disk even right after the checks**

- Fixed: the `.vhdx` export failed with `ERROR_SHARING_VIOLATION`, because WSL kept the distro's disk busy for a few seconds after the checks. It now waits and retries; as a last resort it shuts WSL down, which closes every distro, before trying once more.

## 1.294.1 — 2026-12-02 (#384)

**Dynamic analysis: says why an image could not be a virtual disk**

- "Crear imagen" tries both ways WSL accepts to export a virtual disk (`--vhd` and `--format vhd`) before falling back to a `.tar`.
- If it falls back, the image panel and the image's details show WSL's error.

## 1.294.0 — 2026-12-02 (#383)

**Dynamic analysis: faster runs, visible preparation, Stop that works before the sample starts**

- The image's SHA-256 is no longer recomputed on every run. It is checked in full once and checked again only if the file changes.
- New images are virtual disks (`.vhdx`), so preparing each run means copying a file instead of unpacking a 2–3 GB tar. Press "Crear imagen" again to get one; `.tar` images still work.
- The task shows which preparation step it is on and how long it has taken (verifying the image, importing the copy, checking the copy…).
- Stop now works during the preparation too: the sample never runs.

## 1.293.0 — 2026-12-02 (#382)

**Dynamic analysis: run an EXE together with its DLLs and files**

- Upload an archive with "run together": its EXE (or the file you name in "main") runs with the other files next to it. From a case, pick the extra files in "with".
- DLLs that come with the sample are really loaded instead of the emulator's stand-ins, also for common names such as `version.dll`, so side-loading is reproduced.
- The trace shows the files that ran together and which DLLs were loaded from the sample's folder.
- New inert sample `archives/sample_dynamic_sideload_set.zip`.

## 1.292.0 — 2026-12-02 (#381)

**Dynamic analysis: choose which DLL export runs**

- New "export" field when running a sample: give a name or a `#ordinal` (like `rundll32 dll,Export`) and only that export runs, after DllMain.
- If you leave it empty, the likely exports run first (DllRegisterServer, DllInstall, ServiceMain, Start…), up to 20, and the trace shows how many were left out. DLLs built for side-loading copy many exports, and the one that matters is no longer missed.
- A .NET sample now gets a warning: the emulator does not run .NET code, so the static analysis is what covers it.
- New inert sample `windows-pe/sample_dynamic_sideload.dll`.

## 1.291.1 — 2026-12-02 (#380)

**Files written by scripts keep their real name, and no false "masquerade"**

- A file a script writes now appears in Nested with the name the script gave it (for example `…_vcruntime140.dll`), and a DLL is saved as `.dll`, not `.exe`.
- Fixed: `pe_masquerade` compared the PE's OriginalFilename with the name DocuTraceX makes up for recovered stages (`decrypted_js-drop_….exe`), a false positive. It now fires only on names an attacker chose.
- New inert sample `javascript/sample_js_drop_dll.js`: one honest DLL and one renamed for side-loading.

## 1.291.0 — 2026-12-02 (#379)

**Dynamic analysis: process memory dump, and dumps analysed in Nested**

- New "process memory dump" option when running a sample: it keeps every memory region of the sample's process, without the emulator's own, scans each one with the C2 extractors and YARA, and lets you download them as `memdump.zip`.
- Code unpacked in memory, PE images, written files and memory regions now appear in **Nested** with their recipe (run, image, region) and get the full static analysis. The case is re-analysed after the run.
- In-memory strings no longer include the emulator's fake environment (`speakeasy_user`…). The Markdown and PDF reports add the memory dump, memory events, strings and warnings, and the Markdown header says the case includes dynamic runs.
- New inert sample `windows-pe/sample_dynamic_unpack.exe`, which unpacks a fake config in memory.

## 1.290.2 — 2026-12-02 (#378)

**Dynamic analysis: fewer, correctly labelled warnings on runs**

- Runs no longer repeat warnings about things they are already isolated from (WSL interop registered for the whole VM, `/mnt/wsl`).
- The warnings that remain are global WSL settings or the WSL version, and are labelled "WSL (global)" instead of "Windows-side setting".

## 1.290.1 — 2026-12-02 (#377)

**Dynamic analysis: runs no longer fail while the image is being copied**

- Fixed: every run failed with "timed out after 30 seconds", because copying a multi-GB image (`wsl --import`) takes longer than that. Copying, deleting the copy and shutting WSL down now have no short time limit.
- Other WSL commands get 2 minutes instead of 30 seconds, because the first start of a fresh copy can be slow.

## 1.290.0 — 2026-12-02 (#376)

**Dynamic analysis: choose which sandbox a sample runs in**

- New "in the image of" selector in Run. With several sandbox distros, each with its own image, you pick which one to use; by default it is the newest.
- The newest image is now chosen by date, not by distro name.

## 1.289.1 — 2026-12-02 (#375)

**Dynamic analysis: runs cannot reach Windows through WSL interop**

- A run can no longer open the Hyper-V socket that WSL uses to talk to Windows, does not see WSL's interop sockets, and starts with an empty environment.
- "Windows programs cannot be started" no longer blocks when the sandbox disables interop but another distro, or WSL itself, has enabled it for the whole WSL VM. It shows a warning instead, because runs cannot use it.

## 1.289.0 — 2026-12-02 (#374)

**Dynamic analysis: a script for the Windows-side WSL settings**

- New optional setup step: download `wslconfig_dtx.ps1` and run it in PowerShell. It sets `guiApplications=false`, `dnsTunneling=false` and `memory=4GB` in your `.wslconfig`, which clears the ⚠ warnings.
- Everything else in your `.wslconfig` is kept, a backup is made, and a memory limit you already set is respected.
- These settings apply to every WSL distro; run `wsl --shutdown` afterwards.

## 1.288.1 — 2026-12-02 (#373)

**Dynamic analysis: WSL's DNS relay no longer blocks the checks**

- The listener on `10.255.255.254:53` is WSL's own DNS relay. It runs outside the distro, so its process could not be named, and the check blocked. It is now recognised and shown as a warning: runs cannot reach it, and `dnsTunneling=false` removes it.

## 1.288.0 — 2026-12-02 (#372)

**Dynamic analysis: the isolation is checked from inside a run, and tool versions are pinned**

- New check "Each run is isolated": a test run in the real sandbox must see no Windows or shared folders, no network, a read-only filesystem and no privileges.
- WSLg, `/mnt/wsl` and WSL's own DNS listener in the distro are now warnings, because each run detaches or cannot reach them. Symlinks in `/opt/dtx` no longer fail the tools check.
- `prepare_dtx.sh` installs the tested versions (speakeasy 2.1.0, Qiling 1.4.6, the Qiling rootfs at a fixed commit) instead of the latest; a different version is a warning.

## 1.287.1 — 2026-12-02 (#371)

**Dynamic analysis: the setup script also runs from PowerShell**

- Fixed: piping `prepare_dtx.sh` from PowerShell failed with `set: Illegal option -`, because PowerShell adds Windows line endings. The setup command now removes them: `type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -c "tr -d '\r' | sh"`. It works in cmd and in PowerShell.

## 1.287.0 — 2026-12-02 (#370)

**Dynamic analysis: much stronger sandbox**

- New checks before a distro can be used: no Windows desktop (WSLg) or shared `/mnt/wsl`, a real connection and DNS attempt that must fail, nothing listening, no systemd, `dtx` without privileges, tools protected, and the kernel hardened against privilege escalation.
- Every run gets its own empty network, processes and read-only filesystem, resource limits, no privileges, and a seccomp filter that blocks the system calls kernel exploits rely on; if any layer fails, nothing runs.
- Warnings for global `.wslconfig` settings (mirrored networking, WSLg, DNS tunnelling, no memory cap), old WSL versions and other open distros; while the sandbox is up, the other distros share its kernel settings until `wsl --shutdown`.
- Run `prepare_dtx.sh` again to get the new setup (see "To run it again later").

## 1.286.1 — 2026-12-02 (#369)

**Dynamic analysis: the hardening checks and the runs work on a real WSL**

- Fixed: speakeasy and Qiling were reported as missing although they were installed, and the Windows-programs and network checks could pass without really checking.
- Runs start the sample the same way, so they work too.
- The setup script is now run through stdin (`type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -s`), so it does not need `C:` mounted.
- New step in the setup instructions for running the script again later (for example, to update speakeasy or Qiling).

## 1.286.0 — 2026-12-02 (#368)

**Dynamic analysis results: the full trace, dumps and IOCs**

- **Trace** in the Dynamic tab: every API call with its arguments and return value, by category, with highlights (persistence, injection, network…), files, registry, network, processes and the APIs resolved at run time.
- Code unpacked in memory and files written by the sample are saved as dumps and checked with YARA and the C2 extractors.
- IOCs seen in emulation join the case IOCs, tagged as such. Everything is also in the Markdown and PDF reports and in the AI chat (`get_dynamic`).
- New inert sample `windows-pe/sample_dynamic_inert.exe` to try it end to end.

## 1.285.0 — 2026-12-02 (#367)

**Clearer "Script emulation" option in New analysis**

- Renamed from "Emulation (sandbox)", so it is not confused with the Dynamic tab.
- Its help now says that the sample is never executed on the machine: only script code is interpreted in an emulator where every API is faked.
- Techniques found this way are labelled "emulated" instead of "sandbox".

## 1.284.0 — 2026-12-02 (#366)

**New Dynamic tab (WSL sandbox)**

- Off by default: turn it on to list your WSL distros, run the hardening checks (each failure shows its fix) and follow the setup steps.
- "Crear imagen" exports a distro that passes every check; runs always start from a fresh copy of it.
- Upload a sample (or a password-protected archive) or pick a file of a case to run it; follow it live, stop it, and download `run.json` / `dropped.zip`.

## 1.283.0 — 2026-12-02 (#365)

**Dynamic analysis: runs from an upload or a case, queued in Tasks**

- Upload a sample (or a password-protected archive, one case per sample) to run it; its case is marked as dynamic.
- Or run any file of an existing case.
- Runs go one at a time through Tasks with a live counter (time, API calls, instructions, last API); Cancel stops a run and keeps what it saw.

## 1.282.0 — 2026-12-02 (#364)

**Dynamic analysis: the run engine**

- Each run starts from a fresh, hash-verified copy of the image; it is checked again before the sample goes in, and deleted afterwards.
- The sample runs as the non-root `dtx` user in speakeasy (PE / shellcode) or Qiling (ELF), with a 30-minute default limit (up to 2 h).
- Stopping a run keeps everything seen so far; leftover sandbox copies are removed when DocuTraceX starts.
- After each run WSL is shut down, which also closes any other WSL distro you have open.

## 1.281.0 — 2026-12-02 (#363)

**Dynamic analysis: "Crear imagen" of the hardened distro**

- Exports a distro that passes every check to a `.tar` in `data/dynamic/` (folder can be changed), in the background.
- Records its SHA-256, size and speakeasy / Qiling versions, so runs can verify they start from an untouched image.
- A distro that fails any check, or a failed export, leaves no image behind.

## 1.280.0 — 2026-12-02 (#362)

**Dynamic analysis: step-by-step setup of the sandbox distro**

- The steps to create a WSL distro only for dynamic analysis, and a `prepare_dtx.sh` script to download and run in it once.
- The script installs speakeasy and Qiling, creates the non-root `dtx` user and cuts the distro off from Windows drives, Windows programs and the network.
- The hardening checks now look for exactly what the script sets up; see `docs/dynamic.md`.

## 1.279.0 — 2026-12-02 (#361)

**Dynamic analysis: hardening checks of a WSL distro**

- New `/api/dynamic/distros/<name>/checks` checks that the distro has no Windows drives, cannot start Windows programs and has no network.
- It also checks for the non-root `dtx` user and for speakeasy and Qiling in `/opt/dtx/venv`, with their versions.
- Every failed check comes with the exact fix; DocuTraceX only checks and never changes the distro.

## 1.278.0 — 2026-12-02 (#360)

**First step of dynamic analysis: DocuTraceX can see your WSL distros**

- New `/api/dynamic/distros` lists the WSL distros on the machine, with their state and which one is the default.
- WSL 1 distros are listed but cannot be picked (they are not isolated from Windows), with the command to convert them.
- Nothing is changed or run yet: the Dynamic tab that uses this comes next.

## 1.277.0 — 2026-12-02 (#359)

**New analysis: unwrap archives that only carry the samples**
- New *unwrap* option next to *Analyze*: upload a password-protected ZIP / 7z / RAR (a MalwareBazaar
  download, a RAR of ZIPs) and every file inside opens its own case, as if uploaded on its own.
- Archives inside the archive are opened too; `infected` and the usual passwords are tried, or give yours.
- Handy to keep samples compressed so the antivirus does not remove them before you upload them.

## 1.276.0 — 2026-12-01 (#358)

**JS decoders are no longer cut as anti-emulation loops**
- A long JavaScript loop that decodes a payload into an array (a custom base85, for example) used to be
  stopped halfway as a "busy loop"; it now runs to the end, so the whole payload comes out. Found on a
  Snake Keylogger chain, whose configuration (Telegram) is now read.

## 1.275.0 — 2026-12-01 (#357)

**Perl array elements, and an AutoIt chain that reads its dropper**
- Perl scripts that build commands from array elements (`$l[1]`, `"wget $w[1]"`) are now followed.
- New inert samples: an AutoIt dropper whose stage reads it through `$CmdLine`, and the Perl case above.

## 1.274.0 — 2026-12-01 (#356)

**Every script language reads the file that started it**
- Python (`sys.argv`), shell (`$1`, `tail -n +N "$1"`), AutoIt (`$CmdLine` + `FileRead`), Perl, PHP,
  Ruby, Lua, Tcl and AutoHotkey stages started with the dropper's path now read it, so the payload
  hidden in the dropper comes out — as JS, VBS, PowerShell and batch already did.
- Shell scripts that cut their own file with `head` / `tail -n` / `cut -d -f` are followed too.

## 1.273.0 — 2026-12-01 (#355)

**Validation report: coverage per sample**
- `scripts/validate_samples.py` now says how far each sample was followed: configuration read, payload
  reached without configuration, loader still encrypted, or the layer where it stops — and why.
- The report ends with a Coverage table and a count per outcome, to decide what to work on next.

## 1.272.1 — 2026-12-01 (#354)

**MSAP: large payloads covered by tests**
- Payloads bigger than 64 KB inside MSAP containers are now checked by tests, so they keep coming
  out whole.

## 1.272.0 — 2026-12-01 (#353)

**PowerShell and batch stages read the file that started them**
- A PowerShell stage started with the dropper's path (`powershell -File x.ps1 "%~f0"`) now reads it
  through `$args`, `Get-Content` or `[IO.File]::ReadAll*`, so the payload hidden in the dropper comes out.
- A batch stage does the same with `%1` (`type "%~1" | powershell … $input[N..]`).

## 1.271.1 — 2026-11-26 (#352)

**Fix: some cases failed to open ("Circular reference detected")**
- A case whose results nest very deeply (long chains of script stages) opens again instead of
  failing with a server error.

## 1.271.0 — 2026-11-26 (#351)

**C2: one card per payload**
- When a payload's configuration is read, the other names it was identified by (a family YARA
  rule, a generic stealer) become an *Also identified as* line in its card instead of extra cards;
  VIPKeyLogger is shown as a Snake Keylogger variant.
- The "get the configuration with a dynamic analysis" banner no longer appears for a payload whose
  configuration was read.

## 1.270.0 — 2026-11-26 (#350)

**New analysis: "also its contents" only where it applies, and on by default**
- The *also its contents* option shows only for a single engine (*YARA only*, *C2 / Beacons only*…),
  not for *Full* or *Standard analysis*, which always look inside the file.
- It is ticked by default, so a single engine also sees what the file carries.

## 1.269.0 — 2026-11-26 (#349)

**Full analysis now runs every engine**
- *Full analysis (all engines)* runs the standard analysis plus YARA, Machine Learning and C2 /
  Beacons in one go.
- *Standard analysis* is the previous behaviour: those three stay on demand, run from their tabs.

## 1.268.0 — 2026-11-26 (#348)

**Every analysis starts from New analysis**
- Next to *Analyze*, choose *Full analysis* or a single engine: *YARA only*, *Machine Learning
  only*, *C2 / Beacons only* or *Hex only* (with *also its contents* if you want the full analysis
  first). A single engine opens a quick case and takes you to its tab.
- The YARA, Machine Learning, C2 / Beacons and Hex tabs no longer upload files: they show a case
  you pick, and can still re-run their engine on it.

## 1.267.0 — 2026-11-26 (#347)

**Script chains that hand the dropper's own file to the next stage**
- A stage started with the dropper's path as its argument (VBS → JScript reading `WScript.Arguments(0)`)
  now reads the sample above it, so the payload hidden in the dropper's comment lines comes out.
- A script saved under another language's extension (JScript named `.vbs`) is read as what it is.
- A stage written as base64 text of an EXE / archive is saved as that file; long MSAP payloads are
  decompressed whole.

## 1.266.0 — 2026-11-26 (#346)

**Snake Keylogger: the SMTP server of hosting builds, and fewer false alarms**
- Snake Keylogger builds that send mail through a shared-hosting server (not `smtp.` / `mail.`) now
  show that server as their C2.
- A stealer whose configuration was read with only a Telegram / SMTP account no longer gets the
  "needs a dynamic analysis" banner, and an empty RAT configuration no longer appears beside it.
- Long VBScript stages get more room before the analysis gives up (still capped in time).

## 1.265.0 — 2026-11-26 (#345)

**PowerShell loaders with hand-written ciphers are now followed to the payload**
- PowerShell that decrypts its payload with its own byte-shuffling code now comes out right, so the JS →
  PowerShell chains in front of XWorm / AsyncRAT yield the client and its C2.
- A PowerShell block built from text and run with arguments, and C# helpers compiled with `Add-Type`
  that load an assembly, are followed too.
- Long PowerShell stages get more room before the analysis gives up (still capped in time).

## 1.264.0 — 2026-11-26 (#344)

**XWorm: the configuration of string-less 7.x builds and of self-reading batch chains**
- XWorm clients that keep every string in an encrypted character pool (no readable strings at all) now
  show their C2, port, splitter, mutex and the other settings in the C2 tab.
- The .NET tab lists the strings those builds decode, and small numbers such as the start-up delay are
  no longer shown as C2 ports.
- Batch files that pipe themselves into PowerShell (`type "%~f0" | powershell … $input`) now show the
  PowerShell hidden at their end, followed even past its virtual-machine check.
- PowerShell stages that compile a C# loader with `Add-Type` (PBKDF2 + AES) now yield the payload it
  decrypts, so its C2 is read.

## 1.263.0 — 2026-11-26 (#343)

**C2 tab: a clear warning where static analysis stops**

- When the final payload of a family is reached but its configuration cannot be read statically, the C2 tab says so in a banner: this is the payload, get the C2 with a dynamic analysis.
- The same for loaders that still carry their payload encrypted, with the steps to follow in a sandbox (traffic, memory dump) and what to watch for: decoy domains, dead drops, VM checks.
- When the family is not recognised, the last executable the chain leads to is flagged as the probable final payload (or, for an interpreter such as LuaJIT, the script it runs).
- Each case also gets a `c2:dynamic_analysis` finding and a line in the report.
- URLs quoted with typographic quotes no longer show up twice in IOCs.

## 1.262.0 — 2026-11-26 (#342)

**.NET crypter stages followed to the payload they inject**

- A .NET stage that keeps its payload in an encrypted resource and hands it to a hollowing routine now gives that payload in Nested (AgentTesla chains of 2025), so its C2 is read.
- The CIL emulation understands more of the framework these stages use (`String.Split`, `Array.Resize`, `BitConverter.GetBytes`).

## 1.261.0 — 2026-11-25 (#341)

**Loaders of 2025 followed to their payload (Lumma, Formbook chains)**

- A loader dropped next to an encrypted "MSAP" data file: the key is read from the loader and the payload it injects shows up in Nested.
- .NET packers that keep the payload as a static array are unpacked (CIL emulation), and string decoders that take a key are run.
- PowerShell loaders that check an HMAC before decrypting, and WSH droppers that use VBScript.RegExp, now give their next stage.
- The CIL emulation runs about a third faster.

## 1.260.0 — 2026-11-25 (#340)

**Stealers and RATs of 2025: Vidar, StealC v2, Quasar forks, resource string tables**

- Vidar builds with their strings in clear now give their Telegram / Steam dead drops (finding marked high).
- StealC v2 is read: C2 (also written as one number), build ID and the tasks it accepts — even when its RC4 key is not stored as text.
- QuasarRAT is found when a merged library comes before its settings, and in forks that rename everything and hide the settings behind their own decoder.
- .NET assemblies that keep their strings in an encrypted resource table (.NET Reactor-like crypters) show them in the .NET tab.

## 1.259.0 — 2026-11-25 (#339)

**DarkCloud and ConfuserEx: variants of the samples seen so far**

- DarkCloud builds in another order or without a version string are still read: their settings are named by what they look like (account, password, SMTP host, port, FTP), at medium confidence.
- ConfuserEx strings reached only through proxies or delegates now come out too.
- A payload kept inside the ConfuserEx constants (base64, or 3DES / AES with a key and IV stored next to it) becomes a Nested child, ready for the next stage.

## 1.258.0 — 2026-11-25 (#338)

**DarkCloud's configuration and mutated ConfuserEx strings, read statically**

- DarkCloud (VB6 stealer): its Telegram bot and chat, SMTP, FTP and panel come out of the C2 tab, with the channels the buyer left off, the version, install path and persistence, and what it steals. Strings encrypted with RC4 per string are decrypted first.
- ConfuserEx builds that flatten their control flow no longer hide their strings: the module initializer and the getters are emulated (nothing runs on the machine) and the literals appear in the .NET tab and the IOCs.
- The assembly ConfuserEx loads at start becomes a Nested child, and the C2 tab no longer calls such an object a wall when its strings were recovered.

## 1.257.0 — 2026-11-25 (#337)

**box-js emulator for JScript droppers, and busy loops no longer stop static analysis**

- New emulator box-js, installed automatically like the others: it emulates the Windows Script Host objects of JScript droppers and shows the files they write, the commands, registry writes and URLs, next to what V8 saw. Files it sees written go to Nested.
- It follows the *Emulation (sandbox)* setting, like the other emulators.
- A loop that spins millions of times to compute a key no longer stops the static evaluation of JavaScript. It is listed as not resolved, and the rest of the script is still followed.

## 1.256.0 — 2026-11-25 (#336)

**Choose when the emulators run: always, only where static analysis stops, or never**

- New setting *Emulation (sandbox)* next to *Analyze at a time*: the V8, box-ps and ViperMonkey emulators run on every script, only where static evaluation reached nothing, or never (static analysis only: no script code runs).
- What an emulator saw now appears in the script's Resolution (*Seen in the sandbox*) and in the Markdown report, next to the static result.
- The layers box-ps deobfuscates go to Nested as a stage of their own.

## 1.255.0 — 2026-11-25 (#335)

**Hidden payloads found with the script's own keys, and evaluators that never hang**

- A payload the script decrypts with code it does not carry (an imported module, a native helper) is now tried with the script's own passwords and arrays: RC4, AES and 3DES, keys as written or hashed (MD5 / SHA-1 / SHA-256), compressed results included. The recipe says which key opened it.
- Base64 written backwards is read the other way.
- Endless loops, recursion, strings that double, huge arrays and decompression bombs stop every language's evaluator in seconds.
- The scripts documentation has a table of what each language resolves and where it stops.

## 1.254.0 — 2026-11-25 (#334)

**PHP, Perl, Ruby, Lua, Tcl, shell, AutoIt and AutoHotkey evaluated statically**

- Webshells and droppers in these languages are followed without running them: `eval(gzinflate(base64_decode(…)))`, `pack` / `unpack`, `load(string.char(…))`, `echo … | base64 -d | gunzip | sh`, `openssl enc -d`, `_Crypt_DecryptData`, XOR loops…
- What they write or load (an `.exe`, shellcode, a script) goes to **Nested** with its recipe; the commands they run are read like a shell (`curl … | sh`, `wget` + `chmod +x` + run, `/dev/tcp` reverse shells).
- What depends on the victim's machine or the web request (`RegRead`, `$_POST`, environment variables) is reported as a dynamic call not resolved, with why.

## 1.253.0 — 2026-11-25 (#333)

**JavaScript, VBScript and batch evaluated statically to what they drop**

- JScript / page scripts, VBScript and `.bat` droppers are followed without running them: `eval` / `Execute` layers, `this['ev'+'al']`, `Chr` / `StrReverse` / `%var:~n,1%` tricks, MSXML `bin.base64`, `ADODB.Stream`, CryptoJS, pako, `certutil -decode` of the script itself, XOR loops.
- Files they would write (an `.exe`, a `.vbs`, a `.ps1`) go to **Nested** with their recipe; the commands they chain are followed (`powershell -enc`, `echo … | powershell -`, `mshta`, `wscript x.vbs`, `certutil`, `bitsadmin`).
- Each script card shows its Resolution; downloads and calls that depend on the victim's machine (registry, environment) are reported with why.

## 1.252.0 — 2026-11-25 (#332)

**Python scripts evaluated statically to the binary they hide**

- Python droppers are followed without running them: exec layers, `getattr(__builtins__, 'ex'+'ec')`, base64 / zlib / lzma / marshal, AES and Fernet, XOR loops, down to what they run or load with `ctypes`.
- Hidden binaries go to **Nested** with their recipe; the Resolution tab shows Python scripts too.
- Downloads (`urllib`, `requests`) are reported, and calls that depend on the victim's machine are flagged with why.

## 1.251.0 — 2026-11-25 (#331)

**Resolution tab: how each hidden stage was reached**

- New **Resolution** tab: every script evaluated statically, with what it runs, loads or writes, each stage's recipe step by step (`here-string $P → base64 → aes-256-cbc(key $K, iv $V) → gzip`), its downloads, the calls that could not be resolved and the full trace.
- Each script card (PowerShell…) shows its own Resolution block; computed command names say how they were written (`Invoke-Expression (called as & ("Inv"+"oke-Ex"+"pression"))`).
- The Markdown report has a **Resolution** section with the same.

## 1.250.0 — 2026-11-25 (#330)

**PowerShell resolved statically, to the binaries it hides**

- PowerShell scripts are now **evaluated statically** (never run): variables, here-strings, the script's own functions, loops and .NET calls (base64, AES, GZip, MemoryStream, Assembly.Load…) are followed to what the script runs, loads or writes — each stage in Nested with its recipe, a second layer's binaries under it.
- Commands with computed names are resolved (`"Inv"+"oke-Expression"`, `$env:ComSpec[4,15,25]`, `gcm I*e-E*n`, aliases, backticks…).
- New findings: **downloads** (URL, method and what the script would do with it — to fetch it yourself) and **dynamic calls not resolved** (they depend on the victim's machine, with why), plus reflective loaders, watch loops and multi-layer loaders with integrity checks.

## 1.249.0 — 2026-11-25 (#329)

**Scripts in a .txt read by the right engine**

- A script with an extension that says nothing (`.txt`, `.dat`, none) is now recognised **by its content** — PowerShell, JavaScript, VBScript, batch, Python, Perl, PHP, Ruby, Lua, Tcl, shell, AutoIt, AutoHotkey — also inside archives and other files, and only that language's engine reads it: no VBScript or batch findings on PowerShell code.
- Scripts up to 64 MB are analysed whole (was 2 MB), and stages are named after the engine that found them.
- Fixed: a word inside a base64 blob ("vbox") no longer raises VM-detection findings, and a long Python preview no longer carves "ghost" PEs out of a cut array.

## 1.248.0 — 2026-11-25 (#328)

**Markdown report: the whole analysis, every tool's output in full**

- The Markdown export now has every tool's **complete** output (also of each nested child), with command, exit code and stderr: an agent can point at what a tool showed and no rule caught.
- New sections: **Email** (every header verbatim, bodies whole, also of attached messages), **FLOSS** (decoded, stack and tight strings, plus the static ones worth reading), **Complete content** (document, PDF and RTF text, every PDF object, a page's text), **Code files**, and the C2 extractors' raw output.
- **Download with every output (.zip)**: the report plus each complete output as its own file, FLOSS's every string included.
- Nothing capped any more in the results either: every capa capability, PE import / export, .NET string and type, script of a file, attachment and header of an email.

## 1.247.0 — 2026-11-25 (#327)

**Nested: every child analysed in depth, however many and however deep**

- No more *listed · not analysed in depth*: every file inside a case is analysed — an installer with hundreds of files, a PE's resources, ten or fifteen archives one inside another.
- Archives are bounded by size only (500 MB in all, 100 MB per file), not by how many files they hold.
- A file that contains itself is shown once and not opened again.
- For a slow machine, the old caps can still be set (`DOCUTRACEX_NESTED_MAX_CHILDREN`, `DOCUTRACEX_NESTED_MAX_NODES`, `DOCUTRACEX_ARCHIVE_MAX_ENTRIES`).

## 1.246.1 — 2026-11-25 (#326)

**Nested: every file opens, in the tree too**

- Every file in **Nested** now has **Open analysis ↗**, even one with nothing to show but the file itself (listed only, plain text, an opaque blob): its **File** tab gives type, size, hash, folder and Hex.
- The tree's details panel (and the Findings "By file" view) now have **📁 Folder**, **↓** and **Hex**, as the list does; folded groups (*listed only*, *clean files*) open each member too.

## 1.246.0 — 2026-11-21 (#325)

**ELF: capa and their strings**

- ELF binaries now get **capa** too (capabilities with ATT&CK), as Windows binaries do — in the background when they are large. An ELF that does not say which OS it is for is analysed as Linux.
- ELF and Mach-O binaries get a **Strings** tab, and their IOCs come from those strings even when the code analysis is not available (before, a Linux binary could end up with no IOCs at all).

## 1.245.0 — 2026-11-20 (#324)

**Rust on Linux too**

- Rust ELF binaries (Linux ransomware, bots…) get the same **Rust** tab: compiler, crates and what they are for, build machine user and project.
- A new finding flags crates for **encryption plus walking the file system**, the shape of a locker, on Windows and Linux alike.

## 1.244.0 — 2026-11-20 (#323)

**Rust binaries: compiler, crates and the build machine**

- A new **Rust** tab in the Binary view: the compiler version, every crate with its version and what it says the binary does (HTTP client, encryption, string obfuscation, reconnaissance, screen or keyboard capture…), git dependencies, and the project's own source paths.
- The **user of the build machine** and the **project name** come out of those paths — useful to relate samples built on the same machine.
- Findings for a Rust binary, for risky crates (obfuscation, capture, injection, browser data, chat C2) and for HTTP + encryption together.

## 1.243.0 — 2026-11-20 (#322)

**Rust binaries: their strings split apart again, and used**

- Rust keeps its strings back to back with no separator. FLOSS splits them apart, but that part needs a module that cannot be installed on Windows; DocuTraceX now ships the same algorithm in Python, so it works again.
- The split strings now reach the Binary tab, Code and IOCs (before, they were left out even with the old floss.exe), and the blob they form is no longer mined — a C2 URL comes out whole, not run into the next string.
- The FLOSS tab says when the binary is Rust (and its compiler version).

## 1.242.3 — 2026-11-20 (#321)

**Fix: tool bookkeeping no longer shows up as IOCs**

- The C2 tab's family-YARA rule sources (the CAPE and ditekSHen GitHub URLs) are no longer listed as IOCs.
- A PDF's trailer `/ID` and the PDF's own MD5 / SHA-1 / SHA-256 reported by peepdf are no longer hash IOCs; nor are the hashes of any file found inside the case (a PDF in a ZIP in the email). Real hashes and URLs in the same documents are still extracted.

## 1.242.2 — 2026-11-20 (#320)

**Fix: FLOSS on Windows no longer fails at the very end**

- On Windows, FLOSS could finish its work and then fail while cleaning up a temporary copy of the binary (still open), losing all its strings. The cleanup can no longer fail a finished run; leftovers are removed later.
- If the fast FLOSS run fails anyway, the complete analysis now takes its place in the Binary tab instead of only adding to it.

## 1.242.1 — 2026-11-20 (#319)

**Tasks: a queued background job says so in its step too**

- A FLOSS / capa job waiting for its turn now shows *queued* in its step as well (not *running*), with *waiting — …* and the time it has been waiting.

## 1.242.0 — 2026-11-20 (#318)

**Large binaries: FLOSS and capa results in minutes, completed in the background**

- On a large binary, FLOSS and capa first run on a **fast analysis** (about 10× faster: 3 minutes instead of 34 on a 6 MB 64-bit binary), so their strings and capabilities arrive much sooner.
- The **complete analysis** then runs in the background (Tasks) and **adds** whatever the fast one missed — strings and capabilities are merged, nothing is replaced. The Binary tab says which results you are looking at.
- `DOCUTRACEX_VIVISECT_FAST=0` turns it off (complete analysis only).

## 1.241.0 — 2026-11-20 (#317)

**FLOSS keeps what it found when it runs out of time, and shows its progress**

- If FLOSS hits its time limit, the strings it had already found (static, stack, decoded so far) are kept: they reach the Binary tab, Code → Strings, IOCs and Findings, marked **PARTIAL**. Before, a timeout lost everything. A partial run is not cached, so a re-analysis runs FLOSS again.
- Tasks and Deep FLOSS show what FLOSS and capa are doing: the phase and how many functions are done (e.g. *stack strings 1200/4800*, *matching rules*).

## 1.240.0 — 2026-11-20 (#316)

**FLOSS and capa as Python libraries: one analysis per binary, shared**

- FLOSS and capa no longer run as the standalone floss.exe / capa.exe: they are installed as Mandiant's Python libraries (same versions, same results) in the app's Python, and the old executables are removed.
- The analysis of a binary they both start with is saved and reused: capa after FLOSS, FLOSS tight, Deep FLOSS and re-analyses of the same binary load it instead of analysing it again — much faster on large binaries.
- After updating, the next start installs them (or press **Retry** for FLOSS / capa in the status page).

## 1.239.4 — 2026-11-20 (#315)

**Fix: FLOSS and capa no longer exhaust the RAM**

- FLOSS and capa use a lot of memory on large binaries. Their background runs (and Deep FLOSS) now go **one at a time**: the others show as *queued* in Tasks and start on their own; they can be cancelled while waiting.
- `DOCUTRACEX_HEAVY_JOBS` sets how many run at once (default 1).

## 1.239.3 — 2026-11-20 (#314)

**Fix: the app no longer stops answering on Windows after a dropped connection**

- On Windows, a browser or another computer dropping its connection at the wrong moment (`WinError 64`) could make the app stop answering until restarted. It now uses a different Windows network loop that doesn't have this problem.

## 1.239.2 — 2026-11-20 (#313)

**Tasks filter by state; background jobs cut by a restart show as interrupted**

- If the app restarts (an update, closing it) while FLOSS or capa runs in the background, the case no longer shows them as *running* forever: they show as *interrupted*, with a hint to re-run the analysis.
- Tasks: filter by state (queued, running, completed, failed…). Pick one or several; *All* shows everything, and your choice is remembered.

## 1.239.1 — 2026-11-19 (#312)

**Fix: background FLOSS and capa actually finish**

- With the portable Python (the usual install), the background FLOSS / capa of a large binary were lost when the analysis ended: they never finished and did not show in Tasks. They now run in the app itself, so they show in Tasks and their results reach the case.
- The same applies to the FLOSS tight strings on the code analysis' priority functions.
- In the Cases list, a finished case whose FLOSS or capa is still running shows *+ N in background* next to *completed*.

## 1.239.0 — 2026-11-19 (#311)

**capa of a large binary also runs in the background**

- On a large binary capa no longer holds the case: it runs as a background task (Tasks, with its time and Cancel) next to FLOSS.
- When it ends its capabilities and ATT&CK techniques are added to the Binary tab and to Findings; a cached result still runs inline.
- When it ends, Code → Capabilities is compared with capa again (capa column, *Only in capa*), and code findings that capa already covers are removed, so the same technique doesn't show up twice.

## 1.238.3 — 2026-11-19 (#310)

**Fix: background FLOSS starts before capa, not after**

- On a large binary the background FLOSS task was only started once capa had finished; it now starts first, so both run at the same time.

## 1.238.2 — 2026-11-19 (#309)

**Fix: evbunpack installs again (it left PyPI)**

- evbunpack (Enigma Virtual Box unpacker) is no longer on PyPI, so a fresh install reported it missing. The installer now falls back to its pinned source on GitHub (0.2.6); Diagnostics → Retry installs it.

## 1.238.1 — 2026-11-19 (#308)

**Tasks: "completed + N in background"**

- An analysis whose case still has background work (FLOSS of a large binary) shows *completed* plus a "+ 1 in background" badge and which task it is; the background job says which analysis started it, and the header counts them.
- The PE triage's per-tool rows say "5 tool(s)", not "5 object(s)".

## 1.238.0 — 2026-11-19 (#307)

**Code step: what it is doing, live; FLOSS tight on priority functions in the background**

- While native code is analysed, the task says the phase and its time: "code · a.exe · Rizin analysis · 4m 10s", "decompiling 40/120", "FLOSS tight strings on 120 priority function(s)".
- On the case's own large binary (> 2 MB), FLOSS tight strings on the priority functions run as a background task too: the case does not wait; they reach Code → Strings and the IOCs when it ends.

## 1.237.0 — 2026-11-19 (#306)

**FLOSS of a large binary in the background: the case does not wait for it**

- Above 2 MB, the case's own binary gets FLOSS as a background task: the analysis finishes with everything else and C2, YARA or ML can run meanwhile.
- The task shows in Tasks with how long it has been running and Cancel; the Binary tab says FLOSS is still running.
- When it ends, its strings are added to the Binary tab and to Code → Strings, and the IOCs and findings are recomputed — no re-analysis, marks kept.

## 1.236.2 — 2026-11-19 (#305)

**Tasks: which of FLOSS and capa is still running**

- While a binary's FLOSS and capa run, the task says which one has finished and which is still going: "capa running · 23m 42s (FLOSS done in 8m 10s)".

## 1.236.1 — 2026-11-19 (#304)

**Deep FLOSS: what it recovers reaches the IOCs at once**

- The strings Deep FLOSS recovers (tight strings) are added to the case's IOCs and findings when it ends, with the function they come from — no re-analysis needed.

## 1.236.0 — 2026-11-19 (#303)

**FLOSS without tight strings by default; Deep FLOSS with no time limit**

- The automatic FLOSS run skips *tight strings* on every file (they emulate every tight loop: minutes to hours on large binaries); decoded, stack and static strings stay, and the code analysis still runs tight strings on its priority functions.
- **Deep FLOSS…** in the Code view runs them on every function in the background with **no time limit**; it shows how long it has been running and can be cancelled.
- The Binary tab's FLOSS pane says when tight strings were skipped and where to run them.

## 1.235.0 — 2026-11-19 (#302)

**Tasks: what the PE triage is doing, tool by tool**

- While a binary is triaged, the task shows the tool running now and, for FLOSS and capa, for how long ("FLOSS + capa running · 3m 05s").
- Afterwards the step lists each tool as a sub-step with its time and status: LIEF, debloat, packer detection / unpacking, FLOSS, capa (timeout, cached, skipped and why).

## 1.234.0 — 2026-11-19 (#301)

**MCP: everything, never cut — and C2, YARA and raw-record tools**

- Over MCP no answer is clipped or capped any more: long ones come in pages (`offset` / `next_offset`); `get_module` gives any module's whole raw JSON in slices.
- New tools: `get_c2` (every configuration with all its fields, YARA names, provenance, marks, extractor status), `get_c2_raw` (each extractor's raw output per object), `get_yara` (hits, matched strings, rule source, marks), `list_yara_rules` and `list_modules`.
- The nested tree over MCP lists every node (path and depth), however deep.

## 1.233.0 — 2026-11-19 (#300)

**C2: the malware family named by CAPE and ditekSHen YARA rules; clear YARA rules from Settings**

- The C2 analysis runs the CAPE and ditekSHen family rules on every object (downloaded and refreshed weekly; *Refresh now* in the C2 view). A family no extractor reads (Formbook, GuLoader, Latrodectus…) is named; one an extractor reads gets the rule names as corroboration.
- Settings → YARA rules → **Clear…**: drop the compiled rules, or everything (uploads, registered folders, enabled marks — nothing on disk is deleted).

## 1.232.2 — 2026-11-19 (#299)

**A binary named like a script: its recovered code one click away**

- A compiled AutoIt blob called `.au3` (or any binary named like source code): the **File** tab now says so and what was carved out of it, with offset and size.
- The script recovered from it gets a direct tab (*AutoIt · script.au3*) with its decompiled code, decrypted strings and findings — before, it was only reachable three levels down in Nested.
- A re-analysis drops results an older version left behind (an `.au3` once painted as AutoIt code), so the export and the AI tools show only the current ones.

## 1.232.1 — 2026-11-19 (#298)

**Fix: the hidden-payload sweep no longer gives up on short trailing data**

- A stream shorter than a file signature (seen after an Inno Setup part) made the whole sweep stop with "index out of range", so files hidden in the case's other images and resources were not looked for. It is now skipped.

## 1.232.0 — 2026-11-19 (#297)

**DLL side-loading with the HijackLibs catalogue, kept up to date**

- The list of side-loadable DLLs is now [HijackLibs](https://hijacklibs.net) (~600 Windows and vendor DLLs), downloaded and refreshed weekly in the background; offline, the built-in list of ~100 names is used.
- Findings say where the DLL is expected and whether the program next to it is a *known host*; vendor DLLs (`libcurl.dll` next to its updater) are caught when the pair does not hold together.
- Runtimes apps ship next to themselves (`vcruntime140.dll`…) stay quiet unless the signatures do not match.
- The "What's new" panel shows *italics* properly.

## 1.231.0 — 2026-11-19 (#296)

**Check for updates now from the header**

- The version in the header is always clickable: "up to date · last checked HH:MM" and a **Check now** button that asks GitHub at once (it works even with the automatic check off).
- If a newer version turns up, the chip lights up and its changes and the **Update** button show straight away.

## 1.230.0 — 2026-11-19 (#295)

**DLL side-loading: a signed program next to a DLL with a system library's name**

- Archives and disk images: `version.dll`, `winhttp.dll`, `dbghelp.dll`… next to a program that imports it is *dll_sideloading* — high when the program is signed and the DLL is not, the DLL has another signer, or it is a proxy forwarding its exports to the real library.
- Installers: the same pair installed in one folder is *msi_dll_sideloading* (high when the installer runs the program).
- A Microsoft-signed redistributable copy (dbghelp, d3d…) stays low. Samples: ZIP, ISO and MSI.

## 1.229.0 — 2026-11-19 (#294)

**New version highlighted, one-click update, and what's new after updating**

- The version in the header lights up when a newer one is on GitHub; its changes can be read before updating.
- **Update** (admin) stops DocuTraceX, runs `run.py --update` (update without asking, re-provision) and starts it again; the page reloads by itself.
- After an update, the first page shows what changed since the version you had (this file).

## 1.228.0 — 2026-11-19 (#292)

**AutoIt: decrypt the strings obfuscated scripts hide behind their own decoders**

- A small AutoIt evaluator runs the script's own decoder functions on their constant arguments and puts the strings back in the code. It is limited to pure string and number work and never reaches the system.
- New rules on the decrypted code: process injection (hollowing), AMSI / ETW patching, ntdll unhooking, checks for security products.
- The AutoIt tab shows the decrypted code; its URLs and IPs become IOCs.

## 1.227.0 — 2026-11-19 (#293)

**Content before extension: binaries named like scripts are read as binaries**

- A file named like a script (.au3, .py, .pl, .ps1…) must be text to be read as code. Otherwise: disguised_binary, no script engine, and the binary path.
- Pieces embedded anywhere are carved as children: compiled AutoIt with junk in front, PEs, ZIP / 7z / CAB / OLE / PDF.
- AutoIt-Ripper now ships with DocuTraceX, so compiled AutoIt is always decompiled.

## 1.226.0 — 2026-11-19 (#291)

**AutoHotkey: compiled EXEs, scripts without extension, DllCall side-loading**

- the side-loading shape seen in the wild: a renamed AutoHotkey.exe, a script with no extension, and a DLL loaded with `DllCall("payload\Export")`.
- **unpack.** EXEs compiled with Ahk2Exe are recognised by their RCDATA resource `>AUTOHOTKEY SCRIPT<` / `>AHK WITH ICON<` (family `ahk`).
- **Test fix.** `test_findings_grouped_by_source` waits for the Findings pane's own Nested list. Since the tree view (#289), the Nested panel keeps a hidden list, so the old selector timed out; this test was failing on main.

## 1.225.0 — 2026-11-18 (#290)

**Nested tree: starts at the root, + / − per branch, Maximise, extension filter**

- **Starts at the root.** At first only the analysed file is shown, as its own box with the file count and "high inside". **+** on any box loads its children one level at a time, and **−** hides them.
- **⤢ Maximise**, first in the bar: the tree takes the whole window. **Esc** or **Restore** goes back.
- **Extensions filter.** Every extension in this case is listed with its count, computed once when the tree loads.

## 1.224.0 — 2026-11-18 (#289)

**Nested as a horizontal tree: open/close branches, pan and zoom in a large window**

- **Layout.** Each level is a column. Each edge takes the colour of the worst finding in its branch, so the dangerous chain stands out.
- **Opens itself.** Only the branches that lead to findings start open; **▸** opens or closes any other branch.
- **Large window.** The viewport is 68vh, or full screen. When the browser refuses full screen, a fixed overlay is used instead.

## 1.223.0 — 2026-11-18 (#288)

**Script tab for the generic engine; PEs in memory layout unmapped, resource padding stripped**

- AutoIt, AutoHotkey, Lua, Ruby, Perl, Tcl, shell and PHP scripts get their own code tab, named after the language.
- It works like the other languages: the lines the rules flagged (why, line, code, mark), metrics, the full code and the download link.
- Scripts found inside nested children show up there too.

## 1.222.0 — 2026-11-18 (#287)

**UI: long unbroken values wrap inside their box in every tab**

- monospace spans, links and plain `<pre>`.

## 1.221.0 — 2026-11-18 (#286)

**IOCs: pasted header blocks out of a page's visible text too**

- **`htmlpage`**: header blocks are stripped from the visible text *before* it is joined, whether the block comes line by line, in a `<pre>` or with `<br>`.
- **`ioc.strip_header_blocks`**: the Begin/End block is also recognised when it is flattened into one line. When `End` was cut off, everything up to the end of the text is removed.
- **Sample**: `sample_reported_phish.eml` now also has an HTML part with the block line by line.

## 1.220.0 — 2026-11-18 (#285)

**AutoIt without the EXE: standalone .a3x and scripts uploaded on their own**

- **Standalone `.a3x`** (`parsers/autoit.py`).
- **Renamed interpreters** (`interpreters.py`).

## 1.219.0 — 2026-11-18 (#284)

**Polyglots, portable interpreters, PEs carved out of shellcode**

- Finding `polyglot_html_<ext>`: high when the code decodes, runs or downloads; medium otherwise.
- The code around the page, with the page replaced by a placeholder, becomes a nested child analysed by its language. This happens at top level and in nested.
- Ordinary pages with scripts, Python that templates HTML and plain PHP templates are not reported.

## 1.218.0 — 2026-11-18 (#283)

**MSI: read the tables; embedded interpreter, decoy installer; less noise**

- Every custom action now says what it really runs: the EXE a property points at, its arguments with `[PROPERTY]` / `[#File]` expanded, and the `File` row with the stream it is stored in. All actions are kept in `item["custom_actions"]`.
- **`msi_embedded_interpreter` (high):** an interpreter the package ships, run on a file it also ships. For example: *embedded Python interpreter (pythonw.exe) shipped and run by the installer on 'InstallNotes.html' (stream Asset0)*. The…
- **`msi_decoy_installer` (high):** another MSI installed with msiexec while that payload runs.

## 1.217.0 — 2026-11-18 (#282)

**Registry: remote-access tools installed, portable, run, scheduled**

- **High** when the tool is portable (run from Downloads, Desktop, Temp, AppData, Public…), **renamed** or launched by a scheduled task. Renamed means Amcache keeps the original name, product or publisher of a file that is now called…
- **Medium** when the tool is installed normally.
- This replaces `reg_rmm_service` / `reg_rmm_installed`.

## 1.216.0 — 2026-11-18 (#281)

**RMM: hives skipped everywhere, match in the title; YARA: double context**

- **Bug from #279:** hives and `.reg` files were skipped only in the C2 path (`c2.scan_object`). The RMM step over the case's objects (`rmmintel.scan_objects`) calls `rmm.extract` directly, so hives were still read for product strings…
- **Test:** `test_finding_names_what_matched_and_hives_are_skipped_everywhere` covers the title, the evidence, a hive and a `.reg` file, and `rmmintel.scan_objects` on a hive.
- Hits now carry **six** hexdump lines (96 bytes) of context before and after the match, instead of three. This shows in the view and the CSV.

## 1.215.0 — 2026-11-17 (#280)

**Fix the four tests failing on main**

- The tests stubbed only webcrack and box-ps, so every other optional runtime ran its real installer (downloads, builds).
- One of those helpers calls `sys.exit` when the portable interpreter is missing. `SystemExit` is not an `Exception`, so it escaped `_ensure_optional`.
- Fix in the code: `_ensure_optional` also catches `SystemExit` and marks that runtime. A helper's exit must not stop the app's start.

## 1.214.0 — 2026-11-17 (#279)

**C2 / RMM: say what matched; no RMM from hives or generic signers**

- **Matched**: each indicator, with the text around its first occurrence and its offset. Example: `anydesk.exe — …Descargue [AnyDesk.exe] desde https://… (offset 1018)`. Shown one per line and not mined for IOCs.
- **Generic signers**: LOLRMM lists *Adobe Systems Incorporated* as Pcvisit's signer, so every machine with Acrobat came out as Pcvisit. Publishers that sign far more than remote-access tools (Adobe, Microsoft, Google, Symantec, Comodo,…
- **Hives and `.reg`**: they are not scanned for RMM product strings any more. The Registry rules (`reg_rmm_service`, `reg_rmm_installed`) read those traces and give the key and value.

## 1.213.0 — 2026-11-17 (#278)

**Registry: payloads in values analysed in Nested; fewer false ones**

- A re-run replaces them instead of listing them twice. A hive analysed on its own gets the same origin.
- In the Registry tab's table, each file name is a link that scrolls to its Nested card, opens any collapsed parent and flashes the card. The title now explains this.
- **Amcache** is not carved any more: it holds paths of what ran, never a payload. A shortcut to `Windows PowerShell (x86).lnk` was read as a command.

## 1.212.0 — 2026-11-17 (#277)

**Registry tab: readable entries table**

- The entries of a finding and of a *listed* rule use one table (`entryTable`) with **fixed columns**: Src, Key 36 %, Value 14 %, Data (the rest), Last write.
- The key wraps at its backslashes (`<wbr>`).
- A value over 300 characters scrolls inside its cell (about 7 lines), with its length shown.

## 1.211.0 — 2026-11-17 (#276)

**Email: no IOCs from headers or pasted header blocks**

- **Dropped:** the `X-Forefront-Antispam-Report` CIP / PTR / HELO and `X-Originating-IP` sources, the mail engine's header facts (`ms`, `auth`, `esp`) and the evidence of header rules (`ms_*`, `dkim_*`, `received_*`…). They stay in the…
- **No double counting:** emldump's `text/plain` and `text/html` outputs are not mined again when the body was not truncated.
- **Still mined:** the body, its links, the attachments and the chain's participants (From, Reply-To, To…).

## 1.210.0 — 2026-11-15 (#275)

**Registry: 30 more built-in rules**

- Run on the machine-sized synthetic hives: no new finding.
- `registry/sample_more_rules.reg`, `sample_more_SOFTWARE` (hidden task, AMSI provider deleted), `sample_more_BCD`, `sample_more_SAM`.
- Each trace sits next to the default that must stay quiet.

## 1.209.0 — 2026-11-15 (#274)

**Remove Sigma rules from the registry module**

- `docutracex/registry/sigma.py` and the hook in `registry.analyze`.
- The Settings card *Registry: Sigma rules*, `GET/PUT /api/settings/sigma` and `appsettings.sigma_settings`.
- The *Sigma hunting* section of the Registry tab.

## 1.208.0 — 2026-11-15 (#273)

**Sigma hunting: confirmable selections only, sorted and filterable**

- *Service binary in a suspicious folder*: its `Image` selection, with `Image` ignored, matched the `Start` of every service.
- A SolarMarker-style rule: with `Detail` and `Image` ignored, only a `TargetObject|re` matching any 14–19-letter name was left.
- Event metadata (`EventID`, `Channel`, `Provider_Name`…) is always dropped, option or not.

## 1.207.0 — 2026-11-15 (#272)

**Registry: stop flagging what a clean Windows ships**

## 1.206.0 — 2026-11-15 (#271)

**Registry: Sigma matches as hunting (no findings, no IOCs)**

- `sigma.run` now returns hits only (`hunting: true`): no case findings, no IOC sources.
- Registry tab: a **Sigma hunting** section (level badge, title, count, ATT&CK; opening it shows the rule metadata, the ignored fields and every entry, built on demand).
- IOCs come only from the entries behind the built-in findings.

## 1.205.0 — 2026-11-15 (#270)

**Registry: no cap on finding entries; Sigma rules with fields a hive lacks (1.205.0)**

- The registry rules keep **every entry behind a finding**. Before, each rule query stopped at 500 rows and each finding showed 40 ("40 of 500 shown — the rest in Search / SQL"). Sigma rules had the same caps; both are gone.
- The tab builds a finding's entries only when it is opened, and a listed rule's entries when its box opens. A large machine stays fast to open.
- Checked in a browser: findings open and show their entries, with no JavaScript errors.

## 1.204.0 — 2026-11-15 (#269)

**Registry: hives from a collection zip keep their path; logs paired per folder (1.204.0)**

- every hive showed up as **"NTUSER.DAT"**, so you could not tell which user it was.
- `parse.is_hive()` now also checks the base block's file type: `0` is a hive, `1` / `2` is a transaction log. Logs start with the same `regf` block, so before this they could be taken for hives.
- `analyze._registry_sources()` maps each extracted file back to its entry in the archive. The hive is labelled with that path (`archive › Users/ana/NTUSER.DAT`) and is given the `.LOG1` / `.LOG2` / `.LOG` from the same folder, whatever…

## 1.203.1 — 2026-11-15 (#268)

**Docs: where the registry hives are on a Windows machine (1.203.1)**

- How to collect the hives, which are locked while Windows runs: from an image, with a forensic collector (KAPE, FTK Imager, Velociraptor…), or as an administrator with `reg save`. Each hive should come with its transaction logs (`.LOG1`…
- Notes on `RegBack` (empty by default since Windows 10 1803) and on collecting every user's hives.

## 1.203.0 — 2026-11-14 (#267)

**C2: StealC, Vidar, Lumma, Brute Ratel, Havoc (Demon), Pure family; a card per family (1.203.0)**

- One engine fix: the RC4 key may itself look like base64 (real StealC keys usually do). It was skipped before and is now tried.
- New extractor `modern` (Lumma, Brute Ratel, Havoc, Pure). It runs only when no other extractor read a C2. `stealers` is now 1.2.
- Not included: GuLoader, Formbook / XLoader, Rhadamanthys and Latrodectus. Reading them faithfully needs real samples.

## 1.202.1 — 2026-11-14 (#266)

**Fix two failing tests: stego padding and the phishing lab's sample path (1.202.1)**

- **`test_stego::test_keyed_xor_and_trimmed_size`**: a real bug. The check that rejects a stream because of zero runs ("XOR-ed data with 64 zeros = wrong stream") also counted the image's own trailing padding. A keyed-XOR payload smaller…
- **`test_netcheck::test_url_check_submit_and_download`**: the phishing lab (`scripts/phish_lab.py`) looked for `sample.docm` at the root of `samples.zip`, but samples now sit in their type folder. It now reads `word/sample.docm` and…

## 1.202.0 — 2026-11-14 (#265)

**Settings: YARA rules under Detection rules, page in four groups of cards (1.202.0)**

- **Recompile** with progress, compile errors per file and the compiled rules with a filter.
- A sticky **index** at the top: Network · Your organisation · Email intelligence · Detection rules.
- Text inputs and links are styled consistently (some were white or default blue). On very wide screens the cards sit in two columns.

## 1.201.1 — 2026-11-14 (#264)

**Registry: Sigma rules from a folder set in Settings (1.201.0)**

- **Details** uses Sysmon's spelling: `DWORD (0x00000001)`, `QWORD (0x…-0x…)`, `Binary Data`, `(Empty)`.
- **EventType** is `SetValue` for a value and `CreateKey` for a key. Entries recovered from deleted cells are `DeleteValue` / `DeleteKey`, and they are the only rows `registry_delete` rules look at.
- Modifiers: `contains`, `startswith`, `endswith`, `all`, `re` (RE2), `cased`, `windash`.

## 1.200.0 — 2026-11-14 (#263)

**HTML section: offline preview, structure, phishing rules, victim, QR drawn in HTML (1.200.0)**

- PNG rendered by the network checks' Chromium in its `offline` mode: **JavaScript off, every request blocked**, in its own process. The page never tells its author it was opened; remote images, CSS and fonts show as gaps and are listed…
- **Loaders**: if the page is `document.write(atob(…))`, `unescape`, `String.fromCharCode` or escaped strings, the next layer is **decoded from its literals, never executed** (up to 4 layers). The preview shows the recovered page.
- **QR codes drawn with HTML / CSS / SVG** (table cells, `<div>`s, `<rect>`s, so there is no image to extract) are read from the preview. This completes the QR work from #261.

## 1.199.0 — 2026-11-14 (#262)

**Origin fingerprints per file: Word / Excel / VBA / PDF / LNK / PE (1.199.0)**

## 1.198.0 — 2026-11-14 (#261)

**QR codes in every image: standalone, Office / OneNote media, data: URIs, RTF pictures (1.198.0)**

- **Image case**: a new `qr` result (QR tab) with the codes and their findings.
- **Nested**: every image child is read — Office and OneNote media, images in PE resources, archive members. Icons under 40 px a side are skipped; at most 120 images a case. The tree shows a *QR →* badge.
- **Markup and RTF**: base64 `data:` images in HTML / SVG (and in the email's HTML body) and RTF `\pict` pictures (`pngblip` / `jpegblip`) become image children of their own, so they are read too and can be opened or downloaded.

## 1.197.0 — 2026-11-13 (#260)

**Registry: suspicious Windows commands in any value, two-tier (1.197.0)**

- **`reg_cmd_critical`** (high): one critical indicator is enough — encoded PowerShell, AMSI bypass, reflection, comsvcs MiniDump / ntdsutil / shadow-copy credential theft, `reg save` of SAM, squiblydoo, Follina, Kerberoasting / PtH,…
- **`reg_cmd_combination`**: two or more different medium indicators in the same value — medium, **high** when the value is in an autostart key (Run, services, Winlogon, Active Setup, IFEO…).
- **`reg_cmd_allowlisted`** (info): SCCM, MpCmdRun, Windows Update and management suites clear the value; the generic command rule does not repeat it.

## 1.196.0 — 2026-11-13 (#259)

**Quick analysis: several files at once in YARA, ML and C2 (1.196.0)**

- The **loose file** forms of **YARA, Machine Learning and C2** take several files (*Choose file(s)*): one quick case per file, uploaded one after another and run by the task queue **as many at a time as *Analyze at a time*** (New…
- **Task queue fix**: tasks of the same case now run one at a time, in order. With *also its contents* and several workers, a file's engine run could start while its own full analysis was still writing results (possible before with one…
- Docs: the quick-analysis paragraph in YARA.

## 1.195.4 — 2026-11-13 (#258)

**Markdown export: no limits in any section (1.195.4)**

## 1.195.3 — 2026-11-13 (#257)

**Registry: hives inside archives no longer flood the IOCs (1.195.3)**

## 1.195.2 — 2026-11-13 (#256)

**New analysis: Registry and Memory dumps tiles; README and docs (1.195.2)**

- **New analysis → Supported formats**: a **Registry** tile (REG: `.reg`, NTUSER.DAT, UsrClass.dat, SYSTEM, SOFTWARE, SAM, SECURITY, Amcache.hve, `.LOG1/2`) and the missing **Memory dumps** one (DMP: `.dmp`, `.mdmp`), each with its tooltip.
- **README**: the Registry bullet now covers recovery of deleted entries, the machine context, hiding rules, exports and the size it handles.
- **Docs site**: a Registry card on the home page (the file-type page was already updated with each registry PR); `TOOLS.md` credits regipy, DuckDB and the RECmd batch files.

## 1.195.1 — 2026-11-13 (#255)

**Registry: Recovered sub-tab (1.195.1)**

## 1.195.0 — 2026-11-13 (#254)

**Registry: machine-sized sample, fast hive walker, large-hive fixes (1.195.0)**

- **`fastregf`**: keys and values read with `struct` from the bytes (nk, lf/lh/li/ri, vk, db big data). Same rows as regipy (tested on several hives), ~20× faster; regipy takes over on a structure it does not understand.
- Bulk inserts through CSV (DuckDB `executemany` cost 50 s for the artifacts and catalogue).
- regipy plugins that only re-list keys already in the database are skipped (services, installed programs, classes installer: 48 s).

## 1.194.0 — 2026-11-13 (#253)

**Registry: deleted entries, machine context, anti-forensics, exports (1.194.0)**

- Browse → **Export .reg**: a key and its subtree, as regedit writes it (round-trip tested).
- Timeline → **Export bodyfile / CSV**: the whole timeline streamed in pages (mactime -b / Plaso).
- Both are audited (GET exports are now audited when listed).

## 1.193.1 — 2026-11-13 (#252)

**Registry findings: compact table with marks, entries on demand (1.193.1)**

## 1.193.0 — 2026-11-13 (#251)

**Registry: decoded artifacts (regipy plugins) and the RECmd catalogue (1.193.0)**

- Browse: **★ Bookmarks** select per source, grouped by category.
- New **Artifacts** sub-tab (plugins and catalogue categories per source → table) and **Timeline** (key last-writes + artifact timestamps).
- SQL examples for artifacts, catalogue, timeline and `json_extract`.

## 1.192.2 — 2026-11-13 (#250)

**Registry: read with the DuckDB that wrote the database (1.192.2)**

## 1.192.1 — 2026-11-13 (#249)

**Registry tab: show why it is missing instead of hiding it (1.192.1)**

## 1.192.0 — 2026-11-13 (#248)

**Registry: rules for the less common autostarts and tampering (1.192.0)**

- **Persistence**: Windows `Load` / `Run` (T1547.001), Active Setup `StubPath` with a suspicious command (T1547.014), `BootExecute` / `SetupExecute` beyond `autocheck autochk *` (T1547), AppCertDLLs (T1546.009), print monitors / print…
- **Services**: `ServiceDll` outside System32 / Program Files, names posing as Windows components (T1036.004), image paths in AppData / Desktop / Downloads / ProgramData / a drive root / pointing at a non-executable.
- **Evasion**: PowerShell script block / module logging or transcription off (T1562.002), AMSI off for WSH (T1562.001).

## 1.191.0 — 2026-11-13 (#247)

**Registry module: hives and .reg into a per-case DuckDB database (1.191.0)**

- **Persistent per-case database**: every key and value goes into `results/registry.duckdb` (`sources`, `keys`, `vals`) once; reopening the case reads it without re-parsing. Hives are mounted where Windows mounts them; transaction logs…
- **Rules** (27, SQL over the database, with ATT&CK): Run keys, Winlogon, services, IFEO / SilentProcessExit, AppInit, LSA, netsh helpers, per-user COM servers, logon scripts, Defender off / exclusions, UAC off / handler bypass, WDigest,…
- **Payloads in values** (PE, script, base64, encoded PowerShell) are carved and analysed as nested objects.

## 1.190.0 — 2026-11-13 (#246)

**Email: HTML surface rules and link facts (1.190.0)**

- `link_shortener`: links through a URL shortener.
- `link_deep_subdomain`: a trusted-looking name buried in a long subdomain chain.
- New lexicons: `refund`, `security_alert`, `cta`.

## 1.189.0 — 2026-11-13 (#245)

**Real-sample batch: Cobalt stagers, encoder stubs, loaders, padded installers, hidden Python, UPX ELF (1.189.0)**

- **1768.py 0.0.23**, the version `install.py` downloads, changed its stager report to `Found shellcode:`, `Identification: CS …` and `license-id:`.
- **Cobalt Strike vs Metasploit:**
- **Discord webhooks**: token grabbers' exfiltration channel (the webhook URL is the indicator).

## 1.188.0 — 2026-11-13 (#244)

**Sign-in, users, audit trail and a token for MCP over HTTP (1.188.0)**

- **First start**: the app asks for the **admin** password and shows nothing else until it is set. `run.py` also says so in the console.
- After that, pages redirect to `/login` and API calls answer 401. Static files and `/health` stay open.
- Every change must carry the `X-DTX` header that the page itself adds (CSRF protection), on top of a SameSite=Strict, HttpOnly cookie.

## 1.187.0 — 2026-11-13 (#243)

**docs: run.py update prompt and a Configuration page (1.187.0)**

- **Getting started / README**: every `python run.py` first checks GitHub and asks `Update X -> Y? [y/N]` before starting; it also lists `--no-update`, `--host` / `--port` and `update.py --yes`.
- Two screenshots of Settings filled with **invented** values (`grupoejemplo.example`, Tor on `127.0.0.1:9050`), taken by `scripts/docs_screenshots.py --only configuration`. Nothing is saved.

## 1.186.0 — 2026-11-13 (#242)

**Own domains without a cap; MCP server over HTTP (1.186.0)**

- Settings kept at most 200 domains and 200 brands; the cap is gone, and duplicates are dropped.
- 1,200 own domains × 300 case domains: 16 s → 1.7 s.
- `python -m docutracex.mcp_server --http [--host 0.0.0.0] [--port 8001]` serves streamable HTTP on `/mcp`, on mcp 2.x and 1.x. It replaces a hand-written `run_mcp_http.py`.

## 1.185.0 — 2026-11-12 (#241)

**Documentation site (MkDocs Material on GitHub Pages) and a lighter README (1.185.0)**

- **Screenshots**: `scripts/docs_screenshots.py` analyses the **inert samples** into a throw-away cases folder (lookups off) and serves the app. Engine views run their module first; YARA uses an inert rule. Each tab is taken with headless…
- **Publishing**: `.github/workflows/docs.yml` builds with `--strict` and deploys to GitHub Pages on every push to `main` that touches `docs/` or `mkdocs.yml`.
- **README**: cut to one screen with a link to the site. The hidden marks in the README are kept.

## 1.184.0 — 2026-11-12 (#240)

**Process memory dumps: carve PEs and executable memory from minidumps (1.184.0)**

- The carved files go to the nested tree and to the C2 tab.
- Findings: PEs that no module on disk backs (high, T1620), and private executable memory (medium if RWX).
- Bounded: 120 files, 64 MB per image, 8 GiB scanned.

## 1.183.0 — 2026-11-12 (#239)

**.NET crypters: inline RC4, hex keys, Bitmaps with empty pixels, XOR key recovery (1.183.0)**

- `strdec.decrypt_blob`: RC4 when a method has an inline RC4 shape (256-entry table, `& 255`, `xor`). Key strings that are hex text are also tried decoded.

## 1.182.0 — 2026-11-12 (#238)

**.NET loaders: decrypt the next stage hidden in .resources entries (1.182.0)**

- Many .NET loaders keep the next stage as an AES-encrypted `byte[]` entry of a `.resources` file, with the key string in the class' static constructor, not in the decrypting method. Those entries were extracted but stayed encrypted.
- `strdec.decrypt_blob` now looks for key material in three places, in order: the method, its class (`.cctor` / static fields), then the assembly's strings (max 300, first-block pre-check so it stays fast).
- High-entropy entries inside `.resources` go through it too. The decrypted stage is a nested child (recipe `decrypt: AES-…`), gets the finding `dotnet:resource_decrypted`, and the C2 extractors read it.

## 1.181.0 — 2026-11-12 (#237)

**Cobalt: Artifact Kit payloads XOR-ed with a 4-byte key; packers named (1.181.0)**

- `cobalt.xor4_payloads`: when the parsers find nothing in a PE, every section (up to 4 MB) is searched for the key that turns its bytes into a **block_api prologue** (x86 / x64) or a **reflective-loader head**.
- The card shows *Loader: payload XOR-ed with 4-byte key … at offset … (Artifact Kit layout)* and keeps the indicators.
- Checked on the real set: the Artifact Kit sample now gives its **stager with C2**, with no other hit across the 53 samples. The real beacon is unchanged.

## 1.180.0 — 2026-11-12 (#236)

**Metasploit: windows/exec payloads read with their command (1.180.0)**

- `WinExec`'s ROR13 hash (x86 `push`, x64 `mov r10d`) after block_api now marks a **single-stage exec payload**. The family is *Metasploit payload (exec)*, kind `payload`.
- The **command line** is read: the NUL-terminated string after the call that looks like a command (cmd, net, powershell, reg, schtasks…, or an `.exe` / `.bat` / `.ps1`).
- `net user … /add` is flagged as *adds a local user*.

## 1.179.0 — 2026-11-12 (#235)

**C2: protected objects named, with why there is no configuration (1.179.0)**

- **Detect It Easy's** protector / virtualizer / cryptor verdicts, when DIE ran on the object (read from the PE analysis).

## 1.178.0 — 2026-11-12 (#234)

**Unpack: WinRAR SFX with the archive after its comment (1.178.0)**

- A stub that carries **WinRAR** strings, with a **`Rar!\x1a\x07` header in the first 64 KB of the overlay**, is now a RAR SFX (evidence: *RAR archive inside the overlay of a WinRAR SFX stub*). It is extracted with 7-Zip as before.
- Without the WinRAR stub, the RAR bytes alone do not make an SFX.
- the DcRAT RAR SFX (already detected) unpacks to its loader plus VBE / BAT scripts.

## 1.177.0 — 2026-11-12 (#233)

**Go: identified by its runtime messages when pclntab is hidden (1.177.0)**

- With no readable pclntab, **5+ runtime messages** add `runtime_messages` (35) and the runtime evidence. The Sliver builds now come out **Likely**.
- Trait `garble`, with the reason: *Go runtime present but pclntab hidden and BuildInfo altered: garble or a modified toolchain — function names and config are not readable statically*.
- Binaries with a pclntab are unchanged (Merlin stays Confirmed).

## 1.176.0 — 2026-11-12 (#232)

**njRAT: custom-splitter builds recognised (1.176.0)**

- At least **5 command names plus a splitter** (`|…|`) now identify it, next to the host and port.
- The card shows the splitter and the commands.
- The classic path is unchanged. Command names alone, without a splitter, are not enough.

## 1.175.0 — 2026-11-12 (#231)

**Cobalt: dissect.cobaltstrike false finds discarded (1.175.0)**

- A found config is **discarded** when it has no strong evidence (a real C2 host or URI, POST URI, public key, watermark or known version) **and** fewer than `MIN_SETTINGS` = 10 recognised settings. A real beacon carries ~30–70. The view…
- Host values that are not a host or an IP (control characters) are dropped from kept configs.

## 1.174.0 — 2026-11-12 (#230)

**Chain: quoted senders without a display name; no incomplete-chain warning (1.174.0)**

- a display name equal to the address is dropped.

## 1.173.0 — 2026-11-12 (#229)

**Inno Setup [Code] read; no nested child left unread; installer noise (1.173.0)**

- **Strings** (ANSI and UTF-16 constants) are mined for IOCs: the URLs, hosts, paths and registry keys of a downloader.
- **Calls**: the Inno built-ins (`DownloadTemporaryFile`, `CreateDownloadPage`, `Exec`, `ShellExec`, `RegWriteStringValue`, `ExtractTemporaryFile`, `LoadDLL`…, plus the IDP / ITD download plug-ins) and DLL imports (`dll:urlmon.dll` +…
- The DLL / function names are excluded from the IOCs.

## 1.172.0 — 2026-11-12 (#228)

**ViperMonkey: the real reason when there is no result; 5-minute limit (1.172.0)**

- Otherwise only ViperMonkey's own log lines (`ERROR    …`), stderr first, or a Python traceback's last line count. Then the exit code, then "stopped without a result".

## 1.171.0 — 2026-11-12 (#227)

**ViperMonkey on Windows: /tmp paths to a real temp folder (1.171.0)**

- `export_all_excel_sheets.py`: `/tmp/sheet_…`.
- ViperMonkey now runs through `parsers/_vmonkey_launch.py`. It wraps the file functions ViperMonkey uses (`open`, `io.open`, `os.remove` / `exists` / `isfile` / `makedirs`…, `shutil.rmtree` / `copy`…) and maps **only those names** to the…
- The launcher is Python 2 / 3 compatible (PyPy 2.7). It is copied into the work folder and run from there, so no DocuTraceX module can shadow one of ViperMonkey's imports.

## 1.170.0 — 2026-11-12 (#226)

**XLM without distutils; ViperMonkey failures show their reason (1.170.0)**

- The file is now pre-filled with `{}`, so ViperMonkey finishes.
- When there are no results, the step says why: *no emulation result: no VBA macros found* or *…: \<ViperMonkey's last ERROR line>* (`emulation`: `no_vba` / `no_result`).

## 1.169.0 — 2026-11-12 (#225)

**Tasks: step notes say why a tool did not run (1.169.0)**

- `run()` in `analyze.py` appended its `note` ("not provisioned", the only value every caller passes) to **every** step, not only when the tool was missing. So didier / OfficeMalScanner showed *ok · not provisioned* after running, and a…

## 1.168.0 — 2026-11-12 (#224)

**Inno Setup 6.2+ with innounp; C2 dependency check on the analysis Python (1.168.0)**

- innoextract 1.9 (2020, the last release) reads Inno Setup up to 6.1. Newer installers fail with *"Unexpected setup loader revision: 2 … Setup loader checksum mismatch!"*: a format it does not know, not a corrupt or tampered file.
- `_unpack_inno` now tries innoextract first, then **innounp** (J. Rathlev's branch, 2.71.3: Inno Setup 2.0.7 – 7.1.1) when innoextract is missing or cannot read it. Command: `-x -m -b -y -q -h -o -d<out>`, which is static, never prompts,…
- `install_script.iss` (`[Run]`, `[Code]`) is kept as a recovered script, so the IOC sweep mines it.

## 1.167.0 — 2026-11-12 (#223)

**Tenant lookup: tenant.fyi too, on by default, kept for good (1.167.0)**

- **What it adds**: the tenant's names over time and every domain it has held — **former ones with first / last seen** (`/api/tenants/{id}?status=all`, paged).
- **Merged into the tenant card**: brand / name when AZMap has none, "also named", removed domains with their dates (tooltip), tenant.fyi status and link. If AZMap fails or is off, tenant.fyi alone fills the card.
- **Kept for good**: the raw answer is stored in the case (`mailrules.tenant.tenants[].fyi`), and `tools/mailintel/tenantfyi_cache.json` keeps the last good answer. When the site fails or no longer has the tenant, that answer is returned…

## 1.166.0 — 2026-11-12 (#222)

**C2: Raccoon Stealer v2 in depth (1.166.0)**

- Every C2 URL, the request fields (`machineId=` / `configId=`), the user agent, and a 32-hex **config ID** when present (marked as probable).
- Browser-DLL / wallet traces next to the config.
- Note: the real configuration (what to steal, DLLs to download, grabbers) comes from the C2 at check-in.

## 1.165.0 — 2026-11-12 (#221)

**C2: Warzone / AveMaria version, options and traces (1.165.0)**

- Version from `warzoneNNN` (e.g. 1.60).
- The builder options after the port shown **raw** (up to the zero padding): their layout changes between versions, so they are not named — [muestras reales].
- Family traces (Ave_Maria, UAC-bypass moniker, `_rptls` key, rdpwrap) next to the config, and alone when nothing decrypts.

## 1.164.0 — 2026-11-12 (#220)

**C2: RedLine / META settings by name (1.164.0)**

- **Named settings**: the settings class (`IP`, `ID`, `Message`, `Key`) read from the `.cctor` (dnfile + dncil) and interpreted by `familyspec`: panel host:port list, **build ID**, the **fake error message** shown to the victim, XOR key.
- XOR keys that look like base64 (a plain word such as `Pedestal`) are tried last instead of skipped.
- In the .NET stealer pass, a decrypted configuration wins over another family's traces.

## 1.163.0 — 2026-11-12 (#219)

**C2: Snake Keylogger exfiltration channel (1.163.0)**

- The decrypted strings (DES-ECB, key MD5(string)[:8]) go to **exfiltration roles** read by `familyspec`: SMTP server, port, sender, receiver and the **password by its position** after the sender (said so in a note); FTP URL, user and…
- Credentials are marked **sensitive**; channel list (SMTP / FTP / Telegram) and the banner.
- Key strings that look like base64 are now tried last instead of skipped.

## 1.162.0 — 2026-11-12 (#218)

**C2: XWorm settings by name (1.162.0)**

- **Named settings**: the settings class (`Hosts`, `Port`, `KEY`, `SPL`, `Sleep`, `Groub`, `USBNM`, `InstallDir`, `InstallStr`, `Mutex`, `LoggerPath`, `ChatID`, `Token`…) read from the `.cctor` (ldstr → stsfld, dnfile + dncil) and…
- Without readable names, the values are read by what they look like, as before (now with the version too).
- **Traces only** when nothing decrypts.

## 1.161.0 — 2026-11-12 (#217)

**C2: Remcos settings by field position (1.161.0)**

- **By field position** (Remcos 3.x / 4.x, ≥ 21 fields) through `familyspec`: C2 `host:port` with TLS flag, botnet (campaign), reconnect interval, install folder + name (hidden), persistence (HKCU / HKLM Run, Policies\Explorer\Run,…
- Named fields shown as `role (field N)`; positions not agreed by public parsers stay `field N`.
- **Older layouts** (fewer fields) keep the generic reading (C2, campaign, `Rmc-` mutex).

## 1.160.0 — 2026-11-12 (#216)

**C2: common family layer (1.160.0)**

- `interpret()` builds the card all families share, and `traces()` gives the *indicators only* result.
- **AsyncRAT / DcRAT and QuasarRAT** now go through it. Their output is identical to before, checked against a baseline of every sample. The renamed-fields fallback and the traces are unchanged.
- From here, each new family only needs to find and decrypt its configuration and fill in its `Spec`.

## 1.159.0 — 2026-11-12 (#215)

**.NET RATs: renamed settings fields fall back to reading the values (1.159.0)**

- When an obfuscator renames the settings fields (`\\^B`, `a`…), the names say nothing. #213 then found no hosts and dropped the whole configuration, which is worse than before.
- Unknown names now fall back to reading the values by what they look like, as before #213.
- A configuration that still gives no C2 reports the family's traces instead of nothing.

## 1.158.0 — 2026-11-12 (#214)

**QuasarRAT settings named by their field (1.158.0)**

- **Quasar builder defaults** are flagged: `Office04`, `Client.exe`, `Quasar Client Startup`, the `QSR_MUTEX_` pattern and the `Quasar Server CA` certificate.
- **Sample:** `c2/quasar/sample_quasar.exe` rebuilt with its `Settings` `.cctor`. The family card now reads *AsyncRAT / DcRAT / QuasarRAT*.
- Tests added; C2 suites pass.

## 1.157.0 — 2026-11-12 (#213)

**AsyncRAT / DcRAT in depth, C2 family cards, YARA + RMM in the Markdown export (1.157.0)**

- Settings are **named by their field**: `ldstr → stsfld` in the settings class `.cctor` (dnfile + dncil). Guessing from the values is now only a fallback, so the `Delay` value is no longer read as a port.
- The pinned **server certificate** is decoded: CN, issuer, validity, SHA-1 and serial. The SHA-1 now links clients of the same server across cases.
- **Pastebin dead drop:** the paste host is the IOC, not a C2 contact.

## 1.156.0 — 2026-11-12 (#212)

**PE overlay: the Authenticode signature is not an overlay (1.156.0)**

- **Bug:** pefile and LIEF count the certificate table, which sits after the sections, as overlay. So every signed PE showed a high-entropy overlay: `pe_overlay`, and `lief_overlay_encrypted` (medium) on the PKCS#7 blob itself.
- **Fix:** both now measure only what is around the signature. If nothing is left, there is no overlay.
- **New `pe_data_after_signature` (medium):** bytes appended after the signature, outside what it covers. This can be configuration stamped on a signed installer, or content added to a signed file.

## 1.155.0 — 2026-11-12 (#211)

**Less noise on signed installers: masquerade, severities, IOCs (1.155.0)**

- **Sample:** `windows-pe/sample_signed_bootstrapper.exe` plus tests. PE, IOC, .NET, stego, mail and C2 suites pass.

## 1.154.0 — 2026-11-12 (#210)

**README: new features, phone layout, screenshots (1.154.0)**

- **Screenshots** of the inert `sample.eml` case at the top: desktop overview, findings, and two on a phone (`docs/img/`, ~210 KB in total).
- **Short additions to the feature table:**
- Also: quick analysis of a loose file, `validate_samples.py`, and phone access in the Quickstart.

## 1.153.0 — 2026-11-12 (#209)

**Web UI: phone layout (1.153.0)**

- **Findings** become one card per finding: severity · source · rule, then detail, location and the review controls.
- **Heavy views** (hex, call graph, CFG, code) stay usable by scrolling.
- **Desktop** is unchanged: everything is inside the media query, and the only JS change is an optional class on the findings tables.

## 1.152.0 — 2026-11-12 (#208)

**RMM in IOCs and text: tags + rmm:mention findings (1.152.0)**

- **IOC tags:** domain, URL, file-path and command IOCs of an RMM product (LOLRMM plus the built-in list) get an *RMM: product* badge in the IOCs tab. It is context only: the IOC is not raised or scored.
- **Objects in every IOC extraction:** the original, extracted and nested objects go through the C2 RMM extractor in every IOC extraction (full analysis, module re-runs, quick cases) **without running C2**.
- **Noise control:** names that are ordinary words (Level, Remote PC, Remotely, Absolute…) and short single-word names are never matched. No false positives over `samples.zip`.

## 1.151.0 — 2026-11-12 (#207)

**RMM: product list from LOLRMM, refreshed weekly (1.151.0)**

- **LOLRMM** (magicsword-io, **Apache-2.0**) is the product list of the `rmm` extractor: about 360 RMM and remote-access tools.
- `rmm_tools.json` is downloaded on install and refreshed in the background when older than 7 days. Settings → C2 has *Refresh now*. It is fetched from lolrmm.io, with its GitHub copy as fallback.
- Only the catalogue is downloaded: nothing about a sample is sent.

## 1.150.0 — 2026-11-12 (#206)

**C2: RMM tools in installers + batch validation script (1.150.0)**

- **RMM / remote-access extractor (`rmm`):** names the product from ASCII and UTF-16 strings, also inside MSI and setup installers. It covers ScreenConnect, AnyDesk, TeamViewer, Atera, NetSupport, Splashtop, Remote Utilities, MeshCentral,…
- It also reads the instance the client is bound to: the ScreenConnect relay (`h=`/`p=`, session type), the Atera account, the NetSupport gateway, the MeshCentral server and the Tactical RMM API.
- These are legitimate products. A product with no instance is reported as *indicators* with a low finding; a product bound to an instance gives a medium finding `c2:rmm`.

## 1.149.0 — 2026-11-11 (#205)

**C2: rat-king-parser as second .NET RAT engine (1.149.0)**

- **rat-king-parser** (jeFF0Falltrades, MIT) is now the optional second engine of the AsyncRAT / DcRAT / Quasar extractor. It also covers VenomRAT, Xeno RAT and clones.
- It runs in a child process with a 60 s timeout and only reads files statically.
- Shown as one sub-tab per engine (own decoder / rat-king-parser), with the hosts compared: agree / partial / differ, and medium confidence when they differ.

## 1.148.0 — 2026-11-11 (#204)

**Cobalt Strike: shared watermarks / keys list, profile download (1.148.0)**

- **Shared watermarks and keys** (C2 view): your own list of watermarks and public-key SHA-256 known to be shared (leaked or cracked builds), one per line as `value note`. Listed values show their note on the card and never link cases. No…
- **Download .profile:** downloads the malleable C2 profile that dissect.cobaltstrike rebuilds.
- Already in place before this PR, so not changed: pipes and spawn-to are extracted as IOCs (named_pipe / filepath); the DNS channel, process injection, evasion (sleep mask, syscalls, Beacon Gate, cleanup), guardrails and kill date are…

## 1.147.0 — 2026-11-11 (#203)

**Go phases 2 and 5: source lines, build paths, func-value calls (1.147.0)**

- **Source lines (phase 2):** each function gets its `file:line` from the pclntab `_func` pcfile / pcln tables (Go 1.16+; declaration line on 1.20+). It is shown in Code and works without GoReSym. Checked against a real `go build` (test…
- **Build paths:** without `-trimpath`, the build account and the project directory are shown under Types → Source files, with an info finding `go:build_paths`. With `-trimpath` the UI says so.
- **Func values / closures (phase 5):** an indirect call through a funcval whose `fn` is a known function is resolved. It appears as a closure edge in the call graph and under *resolved targets* in Code. Interface itabs are unchanged.

## 1.146.0 — 2026-11-11 (#202)

**Cobalt Strike: faster with dissect, known watermarks, version guess labelled (1.146.0)**

- dissect.cobaltstrike runs first; if it already has the configuration, 1768.py runs once without the `-x` / `-e` retries (~11 s less per 4.10 sample).
- Known watermarks: `0` = trial / no licence, plus a few widely reported leaked / cracked ones. They get a meaning on the card and are **not** used to link cases. A watermark identifies a licence, never an actor, so no attribution.
- *Version (guess)* now says it is inferred from the configuration, not read from the beacon.

## 1.145.0 — 2026-11-11 (#201)

**Engines / AI sections, coloured duotone icons, quick analysis of a loose file**

- **Engines** groups YARA, Machine Learning, C2 / Beacons and Hex: the raw analysis tools.
- **AI** is a section of its own.
- **Icons:** every tab has its own colour.

## 1.144.0 — 2026-11-11 (#200)

**C2: extractor dependencies optional with a warning; licence review of third-party parsers**

- `registry.REQUIRES` declares each extractor's dependencies (kind, name, required or optional, and what it is for).
- **Missing required dependency:** only that extractor is switched off.
- **Missing optional dependency:** the extractor still runs with less, and its run is marked `degraded`. Example: Cobalt Strike without `1768.py` / `dissect.cobaltstrike` falls back to the built-in parser.

## 1.143.0 — 2026-11-11 (#199)

**Go phase 8: layered payloads, static key derivation, call-graph routes to crypto**

- `crypto.unwrap()`: a decrypted payload wrapped in gzip, zlib, xz, bzip2, zstd or Base64 is unwrapped, up to 3 layers.
- The chain is kept in the method name, for example "AES-GCM (authenticated) … → gzip", together with the size before and after.
- CBC, CTR and RC4 now also accept a plaintext that unwraps to text or to a PE / ELF. Compressed data is not printable before decompression, so before this change it was rejected.

## 1.142.0 — 2026-11-11 (#198)

**Go ↔ C2: Go implants in the C2 contract (framework + endpoints with provenance)**

- the Go version and the main module.
- A bare literal is never taken as a C2 on its own: with no framework and no link to config, decryption or a network call, nothing is reported.
- The extractor runs after the others, only when no configuration was recovered.

## 1.141.0 — 2026-11-11 (#197)

**Go phase 6: scripts / templates in string literals, standard-library and more notable modules**

- `resources.script_literals()` scans the read-only data (`.rdata`, `.rodata`, `__rodata`, `__const`, `__cstring`) for long text runs.
- A run is named by the language whose markers it matches, needing at least 2 distinct ones. Languages: PowerShell, batch, shell, VBScript, JScript, Python, AppleScript and Go `text/template` / `html/template`.
- Go keeps literals back to back, so a run can carry neighbouring strings. The run is kept whole, up to 256 KB, with its file offset.

## 1.140.0 — 2026-11-11 (#196)

**Tenant lookups cached 7 days (Microsoft too); the Verdict tab is not mined for IOCs**

- **Tenant lookups cached 7 days, Microsoft included.** Microsoft's domain → tenant answers (OpenID configuration + `getuserrealm`) are now cached for 7 days, like AZMap's. Failed lookups are retried after 10 minutes. The Settings text is…
- **The Verdict tab is not mined for IOCs.** `mailrules` `verdict/*` holds the raised / lowered signals and their "why". It only summarises signals whose values are already mined where they come from, so it no longer produces IOCs…

## 1.139.0 — 2026-11-11 (#195)

**Listen on all interfaces by default: reachable from other computers**

- **Default host:** `DOCUTRACEX_HOST` now defaults to `0.0.0.0`. It was `127.0.0.1`.
- **Startup log:** lists the addresses to use, `http://127.0.0.1:<port>` for this computer plus the machine's LAN IPs for other computers. The LAN IP is found from the default-route interface; no packet is sent.
- **Local only:** `python run.py --host 127.0.0.1` or `DOCUTRACEX_HOST=127.0.0.1` keeps it on this computer, as before.

## 1.138.0 — 2026-11-11 (#194)

**MCP tab: check mcp in the portable Python the client launches, as Diagnostics does**

- The MCP tab ran `importlib.metadata.version("mcp")` inside the web server's own process.
- The web app runs on the Python that launched it, but the MCP client (Claude Desktop / Code) runs `tools/python`, which is also the interpreter Diagnostics probes.
- When those are two different interpreters, the tab reported `mcp` missing even though it was installed where it is used.

## 1.137.0 — 2026-11-11 (#193)

**Replace case-derived values in tests and samples with invented ones; CLAUDE.md rule**

- **CLAUDE.md rule:** evidence the owner shares must never go into the repo, commits or PRs. Patterns are reproduced with invented values and cases are described generically.

## 1.136.0 — 2026-11-11 (#192)

**Email: Microsoft 365 tenant checks with AZMap + Microsoft's public endpoints (typosquats in throw-away tenants)**

- **AZMap** (tenant ID from `X-MS-Exchange-CrossTenant-Id`) gives the brand and the current domains.
- **Microsoft** (`login.microsoftonline.com`, no account or token) gets the sender's domains: From, Reply-To and Return-Path, never your own, at most 10.
- The email view has a new **"Sender domains → tenant (Microsoft)"** table: domain, tenant, type, brand, and whether it matches the header's tenant.
