"""What the texts of a Go program say that it does: browsers, wallets, messengers, virtual machines, analysis tools.

One text proves nothing (a browser tool names ``Login Data`` too): each sign asks for several different ones, and only
the texts that the author's own functions use are read."""

from __future__ import annotations

import re
from typing import Any

# rule, severity, technique, what it does, the texts, how many different ones
_SIGNS: tuple[tuple[str, str, str, str, str, int], ...] = (
    ("go:takes_browser_data", "high", "T1555.003", "takes the passwords, cookies or cards that the browsers keep",
     r"\b(?:Login Data|Web Data|Local State|key[34]\.db|logins\.json|cookies\.sqlite\b|formhistory\.sqlite|encrypted_key|password_value|encrypted_value|"
     r"credit_cards|moz_cookies|moz_logins|nssPrivate|NSS_Init|PK11SDR_Decrypt)\b", 4),
    ("go:takes_wallets", "high", "T1005", "takes cryptocurrency wallets",
     r"(?i)wallet\.dat|Ethereum[\\/]+keystore|atomic[\\/]+Local Storage|Exodus[\\/]+exodus\.wallet|Electrum[\\/]+wallets|Coinomi|Local Extension Settings[\\/]+[a-p]{32}|"
     r"\b[a-p]{32}\b|Bytecoin|Armory|\bMetaMask\b|Ronin ?Wallet|Trust ?Wallet", 3),
    ("go:takes_messengers", "high", "T1528", "takes the sessions of Discord, Telegram or Steam",
     r"(?i)[\\/]discord(?:canary|ptb|development)?[\\/]+(?:Local|Cookies|Network)|discord\.com/api/v\d+/users/@me|Telegram Desktop[\\/]+tdata|\btdata\b|loginusers\.vdf|\bssfn\d*|"
     r"(?:mfa\\\.|\[\\w-\]\{2[46]\})", 2),
    ("go:swaps_wallets", "high", "T1565.002", "knows the address of each cryptocurrency: it swaps the one that is copied for its own",
     r"^(?=[\^(\\]|bc1|addr1|0x\[).*(?:a-fA-F0-9\]\{40\}|a-km-zA-HJ-NP-Z1-9|bitcoincash|bc1\[?|addr1\[|\[LM3\]|T\[1-9A-HJ|G\[0-9a-zA-Z\]\{55\}|ltc1)", 3),
    ("go:hidden_desktop", "high", "T1564.003", "controls the computer from a desktop that its user does not see (hVNC)",
     r"(?i)\bhvnc\b|hidden ?desktop", 1),
    ("go:ransomware", "high", "T1490", "deletes the copies that would let the files be restored, as ransomware does",
     r"(?i)vssadmin(?:\.exe)? +delete +shadows|shadowcopy +delete|recoveryenabled +no\b|bootstatuspolicy +ignoreallfailures|wbadmin(?:\.exe)? +delete|wevtutil(?:\.exe)? +cl +\w+|"
     r"install Tor Browser|your files (?:have been|are|were) encrypted", 2),
    ("go:detects_sandbox", "medium", "T1497.001", "looks for virtual machines and sandboxes before doing anything",
     r"(?i)VBox(?:Guest|Mouse|SF|Video|Service|Tray)\b|vmware(?:tray|user|service)|vmtoolsd|vmhgfs|vmmouse|qemu-ga|prl_(?:cc|tools)|xenservice|SbieDll|cuckoo|joebox(?:server|control)|"
     r"[\\/]{2,}\.[\\/]+(?:vmci|HGFS)|(?:KVM|QEMU|VirtualBox|VMware|Hyper-?V|VM|Sandbox) detected", 3),
    ("go:detects_analysis", "medium", "T1518.001", "looks for the tools of an analyst",
     r"(?i)x(?:32|64)dbg|ollydbg|process ?hacker|httpdebugger|http ?analyzer|fiddler|wireshark|dumpcap|mitmproxy|\bida(?:64|q|q64)?\.exe|dnspy|de4dot|megadumper|ksdumper|immunitydebugger|"
     r"pestudio|protection_id|exeinfope|simpleassemblyexplorer|proxifier", 4),
)
SIGNS = tuple((rule, sev, attack, what, re.compile(rx), least) for rule, sev, attack, what, rx, least in _SIGNS)
WANTED = re.compile("(?s).{0,80}(?:" + "|".join(f"(?:{rx.replace('(?i)', '').lstrip('^') if rule == 'go:swaps_wallets' else rx.replace('(?i)', '')})"
                                                  for rule, _s, _a, _w, rx, _n in _SIGNS) + ").{0,80}", re.I)


def read(texts: list[dict[str, Any]], location: str) -> list[dict[str, Any]]:
    """Findings of [{text, function}]."""
    out = []
    for rule, sev, attack, what, rx, least in SIGNS:
        hits: dict[str, tuple[str, str]] = {}
        for t in texts:
            m = rx.search(t["text"][:600])
            if m:
                hits.setdefault(m[0].lower(), (t["text"][:80], t["function"]))
        if len(hits) >= least:
            shown = list(hits.values())
            out.append({"tool": "golang", "rule": rule, "severity": sev, "attack": attack, "location": location,
                        "detail": f"Go program that {what}: " + ", ".join(dict.fromkeys(s for s, _f in shown[:5])),
                        "evidence": "; ".join(f"{s} — in {f}" for s, f in shown[:20])[:1500]})
    return out
