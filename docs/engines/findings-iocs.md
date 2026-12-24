# Findings, IOCs and marks

Every case, whatever the file type, has the same backbone.

## Verdict

The top of every case says what its findings add up to, and the list of cases has it in a column.

| Verdict | When |
|---|---|
| **Malicious** | The configuration of a known malware family was read or the family was recognised with certainty, you confirmed a finding of high severity, the e-mail rules say malicious, or two different high findings agree and at least one is about what the file **does** |
| **Suspicious** | One high finding alone, several that are only about how the file looks, or at least three medium ones about different things. Installers and administration scripts can end up here |
| **Inconclusive** | None of that, and part of the file could not be read: encrypted, protected, or a step failed |
| **No signs** | None of that. It is not proof that the file is clean |

Below it: **why** (up to five findings), **what it does** in the order it usually happens (runs, hides, downloads, stays, talks
to its server…) and **what could not be read**.

It is worked out with fixed rules, without AI or a score, so each line comes from a finding you can open. It changes as you
mark: a false positive or an informational mark stops counting. YARA and Machine Learning results count once you mark them.
A nested file opened on its own has its own verdict.

## Findings

What every analyser found — the file type's own analysis, the rules and every tool that looked
at a nested object — with its severity, evidence and location (and a **↗ view** jump to it).
Group them **by source**, **by file** or as a **list**, filter by severity, source or mark.

![Findings of sample.eml](../assets/shots/email/findings.webp){ .shot }

### Exceptions

A finding that you know and that needs no attention here (a rule that a tool of your company always sets off, say) can be
silenced with **Silence…** beside it, or in *Settings → Detection rules → Exceptions*. An exception is a rule and **when it does
not matter**:

| When | What it looks at |
|---|---|
| The file is signed by | The publisher (CN or O) of a signature that Windows found **valid**. A broken or copied signature does not count |
| The file is this one | Its SHA-256, or that of the file that contains it |
| The file is called | Its name, with `*` for anything |
| The finding says | A text in the finding or its evidence, such as a domain |
| Always | Every time. Not allowed for every rule at once |

`*` in the rule stands for anything: `js_*` are all the JavaScript rules.

- **Nothing disappears.** The finding stays in the list, in grey, with the exception that silenced it, and can be filtered. It
  stops counting in the verdict, in ATT&CK and in the totals.
- They apply when a case is read, so adding, turning off or removing one changes every case, also those already analysed.
- What you mark in a case wins: a finding marked *True positive*, *Suspicious* or *Informational* is not silenced.
- If the same name belongs to several files, all of them must meet the condition.
- They do not change the score of the e-mail rules, which is worked out during the analysis.

## IOCs

URLs, domains, IPs, email addresses, file paths, registry keys, named pipes, mutexes, commands
and hashes, from the content of every analysis, each with its **provenance** (which part of
which file). They are **filtered for noise**: what the tools print about themselves, OIDs,
library names that look like domains, the analysis' own paths. IOCs that belong to an RMM tool
carry a badge.

![IOCs of sample.eml](../assets/shots/email/iocs.webp){ .shot }

**Take them out** with the bar above the list: the rows **shown** (with the type and the filter you chose), the ones you
**marked**, or **all**. *Marked* and *all* also carry the hashes of the file and the servers of its C2 configurations; an IOC
marked as a false positive never goes out.

| Button | What you get |
|---|---|
| **Copy** | One value per line, in the clipboard |
| **Text** | The same, in a file |
| **CSV** | Type, value, count, where it was found, your mark and comment |
| **STIX 2.1** | A bundle of indicators for MISP, OpenCTI or a SIEM. Only what you marked *True positive* is called malicious; the rest is *unknown* |

**Defanged** (on by default) writes `hxxps://visor[.]example`, so that nobody opens it by accident. STIX always keeps the real
address, because a machine reads it. File paths go to STIX by their file name, and named pipes are left out: the standard has
no object for them.

**Check** visits one through your proxy ([network checks](network-checks.md)); **VT** and
**urlscan** open a search in your browser — nothing is sent from the server.

## ATT&CK

The **ATT&CK** tab puts the techniques of the case under their tactic, coloured by the highest severity of the findings behind
each one. Click a technique to read those findings; the link beside it opens its page at attack.mitre.org.

- They come from the findings that name a technique and, in executables, from the capabilities that capa recognised (those
  count as context, not as a finding).
- A finding you mark as a false positive stops counting. A YARA hit counts once you mark it.
- A technique with several tactics is in each of them, as in MITRE's own matrix.
- A file opened from **Nested** has its own ATT&CK tab, with only what was found in it.

**Navigator layer** downloads a file for [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (*Open Existing
Layer → Upload from local*). Its comments quote the findings, so look at them before you share it.

Being on the list means that the file *has* something that technique uses. It does not mean that it ran.

## Nested

Everything a file carries — attachments, archive entries, embedded objects, unpacked binaries,
decrypted stages, files hidden in images, objects carved from memory — is analysed **in turn**,
**every one in depth**, however many there are and however deep they sit (fifteen archives one
inside another are opened all the way down), each with the **recipe** that produced it (`base64 → xor(0x23) → gzip`…).
Files dropped together are read together: a loader written next to its encrypted data file (an
**MSAP container**) gives the key from its own code, and the payload it would inject becomes a child.
**Open analysis ↗** opens any child like a case of its own, with all its tabs — every child,
in the tree and in the list alike, even one with nothing more than the file (a file only listed,
plain text, an opaque blob): its **File** tab then shows the type, size, hash, folder and Hex.
**📁 Folder**, **↓** and **Hex** are on every box's details as well.

Nested opens as a **tree that grows to the right**. At first only the analysed file is shown;
**+** on any box shows its children, one level at a time, and **−** hides them again. Each line
takes the colour of the worst finding in its branch, so the dangerous path stands out. **Branches
with findings** opens straight to every finding. Long runs of noise each fold into one grey box
that opens with **+**:

- the MSI's own tables;
- files that were only listed (a Python standard library);
- clean resources and icons.

**Extensions** lists every file type in this case, with how many files have each one. Untick one
(`.png`, say) and its boxes stay in place but are switched off (dimmed and grey), so the types
you are looking at stand out.

The tree sits in a large window. **Maximise** gives it the whole window (**Esc** to go back), and
**Full screen** uses the whole screen. Drag or use the wheel to move it, **Ctrl + wheel** (or a
pinch) to zoom, and **Fit** / **1:1** to change how much of it you see. Clicking a box shows its
findings, origin and recipe beside the tree. **List** brings back the classic list, which has the
marks and the file actions.

## Marks

Mark any finding **TP / FP / Suspicious / Informational** with a comment, and any IOC or item
with **+ mark**. Marks survive re-analysis, and the [report](reports.md) is built from what you
confirmed.
