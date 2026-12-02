# Dynamic analysis (WSL) — preparing the sandbox

Samples run only inside a disposable copy of a dedicated, hardened WSL 2 distro. DocuTraceX checks the distro
but never changes it; you prepare it once:

1. `wsl --install Ubuntu-24.04 --name dtx-sandbox` — a distro only for this.
2. Download `prepare_dtx.sh` (Dynamic tab, or `GET /api/dynamic/setup/script`) and read it.
3. `wsl -d dtx-sandbox -u root -- sh /mnt/c/Users/<you>/Downloads/prepare_dtx.sh` (needs network this once).
4. `wsl --terminate dtx-sandbox`.
5. Run the checks (`GET /api/dynamic/distros/dtx-sandbox/checks`); all must pass.

What the script leaves:

| | |
|---|---|
| `/etc/wsl.conf` | `[automount] enabled = false`, `[interop] enabled = false`, `[boot]` runs `/opt/dtx/netoff.sh` (every interface but `lo` down) |
| user `dtx` | non-root, no login shell; the runs use it |
| `/opt/dtx/speakeasy` | venv with `speakeasy-emulator` (PE / shellcode) |
| `/opt/dtx/qiling` + `/opt/dtx/qiling-rootfs` | venv with `qiling` and its rootfs (ELF) — separate venvs because they need different unicorn versions |

`/opt/dtx` is owned by root and not writable by `dtx`.
