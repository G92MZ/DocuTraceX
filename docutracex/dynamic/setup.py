"""What the Dynamic tab shows to prepare a sandbox distro: the steps and the preparation script."""

from __future__ import annotations

from pathlib import Path

SCRIPT = Path(__file__).with_name("prepare_dtx.sh")
DISTRO = "dtx-sandbox"

STEPS = [
    {"title": "Create a distro only for this",
     "text": "In PowerShell. Do not use the distro you work in: it will lose its network and Windows drives.",
     "command": f"wsl --install Ubuntu-24.04 --name {DISTRO}"},
    {"title": "Download the preparation script",
     "text": "It installs speakeasy and Qiling, creates the non-root user dtx and writes /etc/wsl.conf "
             "(no Windows drives, no Windows programs, no network after the restart). Read it before running it.",
     "download": "/api/dynamic/setup/script"},
    {"title": "Run it once as root, while the distro still has network",
     "text": "Adjust the path to where you saved it.",
     "command": f"wsl -d {DISTRO} -u root -- sh /mnt/c/Users/<you>/Downloads/prepare_dtx.sh"},
    {"title": "Restart the distro", "text": "The new /etc/wsl.conf only applies after a restart.",
     "command": f"wsl --terminate {DISTRO}"},
    {"title": "Run the checks", "text": "Pick the distro in the list and run the hardening checks; every check must pass."},
]


def steps() -> dict:
    return {"distro": DISTRO, "steps": STEPS}


def script() -> str:
    return SCRIPT.read_text(encoding="utf-8")
