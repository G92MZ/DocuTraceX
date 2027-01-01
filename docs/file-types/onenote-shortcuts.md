# OneNote and shortcuts

## OneNote

`.one` and `.onepkg`. The "double-click to view the document" lure: a OneNote section with
files embedded behind a fake button. DocuTraceX carves every embedded file
(`FileDataStoreObject`) and analyses it in **Nested** — HTA, VBScript, batch, executables.

![OneNote tab of sample_notes.one](../assets/shots/onenote/onenote.webp){ .shot }

## Shortcuts

`.lnk`, `.url` and `.website`. A shortcut runs a command or opens a location the moment it is
double-clicked, often disguised with a double extension (`factura.pdf.lnk`).

The **Shortcut** tab shows the target, arguments, working directory, show mode (a **hidden
window**), icon (a PDF icon on a `.lnk`), and the metadata the creating machine left
(machine ID, MAC address, volume, timestamps). The **origin fingerprints** read the MAC address
and the time inside the tracker's UUIDv1 object IDs, flag a hypervisor's MAC (the shortcut was
made on a virtual machine: VMware, VirtualBox, Hyper-V, QEMU…), say when the target was moved
after it was first tracked, and give the volume serial and label. The launched command goes through the
[scripting engine](scripts.md); `.url` files with remote targets or UNC icon paths (NTLM hash
theft) are flagged.

`.lnk` files are read by DocuTraceX's own MS-SHLLINK reader (every ExtraData block, the
property store, long names of the shell items, network shares). It also reads malformed shortcuts as far as they go and flags the tricks that hide
the command: a text field declared longer than the 260 characters Windows reads (the real
arguments are behind it), arguments padded with blanks, and data appended after the last block.

![Shortcut tab of sample_shortcut.pdf.lnk](../assets/shots/shortcuts/shortcut.webp){ .shot }

## Calendar invitations

`.ics` and `.vcs`, also the ones that come inside a message as its invitation, and the ones without their extension. The **Invitation**
tab shows the title, the organiser, the place, the times and every link, with the lines that the format cuts put together again.

- The **HTML version** that Outlook shows, the **pictures** (with their QR codes) and the **attached files** go to **Nested**.
- A link that is not the meeting (Teams, Zoom, Meet, Webex…) is low; medium when the text next to it asks to sign in, scan or verify;
  high when it leads to a program or hides its site.
- Medium: rubbish before the start or among the lines, which makes a strict reader give up while the calendar still opens it.
- High: an attached program, a reminder that opens one, or a **code to type** on a real sign-in page.
