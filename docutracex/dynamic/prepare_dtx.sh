#!/bin/sh
# DocuTraceX — prepare a WSL 2 distro for dynamic analysis. Run ONCE, as root, while it still has network:
#   type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -s      (cmd, in the folder you saved it to)
# Then restart it (wsl --terminate dtx-sandbox): from then on it has no Windows drives, no Windows programs
# and no network. Use a distro only for this; do not prepare the one you work in.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run it as root: type prepare_dtx.sh | wsl -d <distro> -u root --exec sh -s"; exit 1; }

echo "[1/5] packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-dev build-essential git iproute2 >/dev/null

echo "[2/5] worker user dtx (non-root, no login shell)"
id -u dtx >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin dtx

echo "[3/5] speakeasy and Qiling, each in its own venv (they need different unicorn versions)"
mkdir -p /opt/dtx
[ -x /opt/dtx/speakeasy/bin/python ] || python3 -m venv /opt/dtx/speakeasy
/opt/dtx/speakeasy/bin/pip install -q --upgrade pip speakeasy-emulator
[ -x /opt/dtx/qiling/bin/python ] || python3 -m venv /opt/dtx/qiling
/opt/dtx/qiling/bin/pip install -q --upgrade pip qiling

echo "[4/5] Qiling rootfs"
[ -d /opt/dtx/qiling-rootfs/.git ] || git clone -q --depth 1 https://github.com/qilingframework/rootfs /opt/dtx/qiling-rootfs
chown -R root:root /opt/dtx && chmod -R go-w /opt/dtx

echo "[5/5] /etc/wsl.conf (takes effect after a restart)"
cat > /opt/dtx/netoff.sh <<'NET'
#!/bin/sh
for i in /sys/class/net/*; do n=${i##*/}; [ "$n" = lo ] || ip link set "$n" down; done
NET
chmod 755 /opt/dtx/netoff.sh
[ -f /etc/wsl.conf ] && cp /etc/wsl.conf "/etc/wsl.conf.bak-$(date +%Y%m%d%H%M%S)"
cat > /etc/wsl.conf <<'CONF'
# Written by DocuTraceX prepare_dtx.sh — dynamic analysis sandbox
[automount]
enabled = false
mountFsTab = false

[interop]
enabled = false
appendWindowsPath = false

[boot]
command = "/bin/sh /opt/dtx/netoff.sh"
CONF

echo
echo "Done. Now, from Windows:  wsl --terminate ${WSL_DISTRO_NAME:-<distro>}"
echo "and run the checks again in the Dynamic tab of DocuTraceX."
