"""What the Dynamic tab shows to prepare a sandbox distro: the steps and the preparation script."""

from __future__ import annotations

from pathlib import Path

SCRIPT = Path(__file__).with_name("prepare_dtx.sh")
WSLCONFIG = Path(__file__).with_name("wslconfig_dtx.ps1")
DISTRO = "dtx-sandbox"

STEPS = [
    {"title": "Create a distro only for this",
     "text": "In PowerShell. Do not use the distro you work in: it will lose its network and Windows drives.",
     "command": f"wsl --install Ubuntu-24.04 --name {DISTRO}"},
    {"title": "Download the preparation script",
     "text": "It installs speakeasy and Qiling (plus the script tools, Mono, the JDK and CPython 2.7 and 3.8–3.14 for "
             "Python bytecode), creates the non-root user dtx and writes /etc/wsl.conf "
             "(no Windows drives, no Windows programs, no network after the restart). Read it before running it.",
     "download": "/api/dynamic/setup/script"},
    {"title": "Run it once as root, while the distro still has network",
     "text": "From cmd or PowerShell, in the folder where you saved it. The script goes in on stdin (tr drops the "
             "CRs PowerShell adds), so it does not depend on the Windows drives being mounted.",
     "command": f"type prepare_dtx.sh | wsl -d {DISTRO} -u root --exec sh -c \"tr -d '\\r' | sh\""},
    {"title": "Only some parts", "kind": "optional",
     "text": "By default it installs every part. To keep the distro smaller, name the parts you want after sh -s -- "
             "(base: speakeasy + Qiling for Windows programs, shellcode and ELF; scripts: JScript, PowerShell, Lua, "
             "Python and the evaluators' tools; dotnet: Mono; java: the JDK; python: CPython 2.7 and 3.8-3.14 for bytecode). "
             "The checks then warn about what is missing, and a run of a type the image cannot run says which part "
             "adds it. Running it again with another part adds that part.",
     "command": f"type prepare_dtx.sh | wsl -d {DISTRO} -u root --exec sh -c \"tr -d '\\r' | sh -s -- base scripts\""},
    {"title": "Restart the distro", "text": "The new /etc/wsl.conf only applies after a restart.",
     "command": f"wsl --terminate {DISTRO}"},
    {"title": "The Windows-side settings (clears the ⚠)", "kind": "optional",
     "text": "Sets guiApplications=false, dnsTunneling=false and memory=4GB in %USERPROFILE%\\.wslconfig, keeping "
             "everything else (and a backup). They apply to EVERY WSL distro: no Linux GUI apps, classic DNS. "
             "prepare_dtx.sh cannot do it: the sandbox has no access to C:.",
     "download": "/api/dynamic/setup/wslconfig", "download_name": "wslconfig_dtx.ps1",
     "command": "powershell -ExecutionPolicy Bypass -File .\\wslconfig_dtx.ps1\nwsl --shutdown"},
    {"title": "Run the checks", "text": "Pick the distro in the list and run the hardening checks; every check must pass."},
    {"title": "Run it again (update the tools or add a part)", "kind": "later",
     "text": "Once prepared the distro has no network, no DNS and no Windows drives. Turn network and DNS back on for one boot, "
             "run the script (it writes /etc/wsl.conf again, network off included) and restart. To add only one part, "
             "end the third line with sh -s -- <part> instead of sh. Then run the checks and create a new image.",
     "command": f"wsl -d {DISTRO} -u root --exec sed -i -e \"s/^command/#command/\" "
                f"-e \"s/^generateResolvConf = false/generateResolvConf = true/\" /etc/wsl.conf\n"
                f"wsl --terminate {DISTRO}\n"
                f"type prepare_dtx.sh | wsl -d {DISTRO} -u root --exec sh -c \"tr -d '\\r' | sh\"\n"
                f"wsl --terminate {DISTRO}"},
    {"title": "Start from scratch (remove the distro and build it again)", "kind": "later",
     "text": "When the distro is broken or you want a clean one. First delete its images here (Delete next to each "
             "image; runs already done keep their results), then remove the distro: unregister deletes it and its "
             "virtual disk for good. The --shutdown closes every WSL distro you have open. Then start again from step 1.",
     "command": f"wsl --list --verbose\n"
                f"wsl --terminate {DISTRO}\n"
                f"wsl --unregister {DISTRO}\n"
                f"wsl --shutdown\n"
                f"wsl --install Ubuntu-24.04 --name {DISTRO}"},
]


def steps() -> dict:
    return {"distro": DISTRO, "steps": STEPS}


def script() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def wslconfig_script() -> str:
    return WSLCONFIG.read_text(encoding="utf-8")
