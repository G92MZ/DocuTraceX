# Network checks

Checking an indicator means contacting the attacker's infrastructure, so it only happens when
you press **Check**, and always through your proxy (HTTP, HTTPS, SOCKS — Tor works — or a free
public proxy picked and rotated for you).

- **URLs** are visited like a real victim would: desktop and mobile (to catch cloaking), with a
  **fake identity** replacing the victim's address in the link. You get redirects, certificate,
  forms, the impersonated brand, a screenshot and a safe preview rendered offline; served files
  are analysed, and **Send fake credentials** shows the next stage of a phishing kit.
- **Domains**: DNS, registration age, certificates and their website.
- **IPs** are never contacted: owner, ASN, country, reverse DNS and Tor come from public
  registries and a local database.

**What the severity of a page means.** Any site with accounts asks for a password, so a password form alone is medium. It is
high when the page uses the name of a brand on somebody else's domain, sends the password to another site or sends it without
encryption. "Sign in with Google" on a shop is not taken for a copy of Google, and a mobile version is not taken for cloaking.
A file served by the address is judged by its own analysis. The rules are listed in
[Detection rules](../detection-rules.md).

**ClickFix by its address.** What a page gives the reader to paste, or opens in the Script Editor of a Mac, is worked out from its
code and analysed in **Nested**, as with a page that you upload. When the command is in a script of another address, that script is
not downloaded and the command does not come out: the instructions of the page are still recognised.

The page's scripts never run, and nothing else is downloaded.

!!! tip "Practise safely"
    `python scripts/phish_lab.py` starts a local phishing-kit simulator; analyse
    `email/phish_lab.eml` from the samples and press **Check** on its link. Paste `http://127.0.0.1:8808/share/` for a FileFix.
