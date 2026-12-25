# Parity report: before retiring a third-party tool

DocuTraceX is replacing several third-party tools with its own code (ViperMonkey,
XLMMacroDeobfuscator, peepdf, de4dot,
box-js…). Until a replacement is proven, **both run side by side** and every
analysis keeps what each one found. `scripts/parity_report.py` gathers those
comparisons over a whole set of samples and says, tool by tool, whether the
original still finds anything the own code misses.

No tool is removed because of the inert samples alone: they only prove the
report works. The decision is taken on **your real corpus**.

Retired so far (the real corpus found nothing the own code missed): **LnkParse3**
(own MS-SHLLINK reader), **pdfid / pdf-parser** (own PDF object parser), **innounp** (own
Inno Setup extractor; checked on 24 real installers, setup data 5.5.7 to 7.2: every file
matches its hash; innoextract stays only for what is older than 5.4.2), **pycdc** (own
bytecode reader; compared on 1,190 standard-library modules of Python 3.8 to 3.14: 99.7 % of
the calls against 26 %), **webcrack** (own obfuscator.io unpacker; compared on 516 scripts made
with the real tool, eight versions, and on 12 webpack / browserify bundles: it lost no string; webcrack
did, mostly in the versions before 2021), **decode-vbe** (own Script Encoder decoder; the same text in
5,000 encoded texts, and it reads every block of a page, not only the first), **nuitka-extractor**
(own Nuitka onefile reader; checked with programs built with real Nuitka, 1.9 to 4.4, on Windows and Linux: every
file is the one Nuitka packed; on Linux the tool gave none of them right, and it cannot open those of 4.4) and
**OfficeMalScanner / RTFScan** (own shellcode / embedded-file scan; compared on
`word/sample_shellcode_patterns.doc`, which carries every signature, and
`word/sample_rtf_equation_xor_pe.rtf`). Their
pairs stay in the report so analyses made before the retirement can still be read.

## Running it

```bash
# the inert samples shipped with the repository (samples/samples.zip)
python scripts/parity_report.py

# your real samples: a folder of files and/or password-protected zips (MalwareBazaar style)
python scripts/parity_report.py --corpus D:/corpus --password infected --out parity-corpus

# cases you already analysed in the app (nothing is re-run; read from the cases folder)
python scripts/parity_report.py --cases cases/ --out parity-cases

# narrow it down
python scripts/parity_report.py --corpus D:/corpus --only "*.xlsb" --tool pyxlsb2 --tool xlmdeobfuscator
```

Run it with the portable Python that `install.py` provisioned (the one the app
uses for its tools), so every original tool is available. Each sample gets the
normal static analysis in a throw-away case (C2 included) — exactly what the app
does, nothing in a sample is ever executed — and the cases are deleted at the
end (`--keep` keeps them, to open them in the app).

The output folder holds `parity.json` (everything) and `parity.md` (the tables).
Keep both next to the corpus: **never commit the corpus or the report** — they
carry real indicators.

## Reading it

For every pair *original ↔ own code* and every sample, each thing either tool
saw is one of:

| Column | Meaning |
| --- | --- |
| Both | both tools found it |
| Original only | only the third-party tool found it: the own code would lose it |
| Own only | only DocuTraceX found it (never blocks a retirement) |

What is compared depends on the tool: URLs and commands (ViperMonkey,
XLMMacroDeobfuscator, box-js), CVEs, triggers, actions and JavaScript
objects (peepdf, pdf-parser), keyword counts (pdfid), macro
formulas, sheets and names (pyxlsb2), setup header fields and compiled `[Code]`
(innoextract / innounp), obfuscated names left (de4dot), Go metadata (GoReSym),
C2 hosts and key settings (1768.py, dissect.cobaltstrike, rat-king-parser),
OLE streams and VBA macro streams (oledump), ZIP members (zipdump), MIME parts
(emldump) and embedded OLE objects (rtfdump).

The verdict per tool:

| Verdict | Meaning |
| --- | --- |
| **ready to retire** | compared on at least one sample, and nothing was *original only* on any of them |
| **keep (original finds more)** | at least one sample has something only the original found — look at those rows |
| **no data** | the original never ran on this corpus (not provisioned, or no sample of its kind) |
| **no own code yet** | the replacement has not been written yet |

A single *original only* item anywhere in the corpus keeps the tool. Check the
row: it may be a real gap in the own code (fix it, add an inert sample that
reproduces it, run again) or a normalisation difference (fix the comparison).

## Retiring a tool

1. Gather a corpus with samples of that tool's kind (the *Corpus real* list in
   the pending-work notes says what to look for and how hard each kind is).
2. Run the report on it with the portable Python. The tool must say
   **ready to retire**, with a reasonable number of samples compared.
3. The owner reviews the report and approves the retirement.
4. Remove the tool everywhere it is installed or checked:
   `scripts/setup_portable_python.py`, `docutracex/dynamic/prepare_dtx.sh`,
   `pyproject.toml`, [Tools and licences](TOOLS.md) and the Diagnostics checks
   (`docutracex/deps.py`, `docutracex/diag_retry.py`) — then the code that runs
   it and its comparison.

## For developers: storing a comparison

A module that runs an original tool next to its own code stores what each found
as

```json
{"both": ["…"], "only_<tool>": ["…"], "only_docutracex": ["…"]}
```

anywhere in its result (a `calls_both` / `both_count` integer may replace the
`both` list). The report finds these on its own, under the tool name `<tool>`,
so a new replacement is covered without touching the script. Comparisons with
a shape of their own get an extractor in `scripts/parity_report.py` and a pair
in its `PAIRS` list.
