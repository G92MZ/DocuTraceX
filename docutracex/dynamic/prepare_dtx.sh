#!/bin/sh
# DocuTraceX - prepare a WSL 2 distro for dynamic analysis. Run ONCE, as root, while it still has network:
#   type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -c "tr -d '\r' | sh"      (cmd or PowerShell, in its folder)
# Then restart it (wsl --terminate dtx-sandbox): from then on it has no Windows drives, no Windows programs
# and no network. Use a distro only for this; do not prepare the one you work in.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run it as root (wsl -d <distro> -u root ...), see the Dynamic tab setup steps.'; exit 1; }

echo "[1/5] packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-dev build-essential git iproute2 >/dev/null

echo "[2/5] worker user dtx (non-root, no login shell, no privileged group, not in sudoers)"
id -u dtx >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin dtx
for g in sudo adm wheel admin docker lxd lxc disk shadow; do gpasswd -d dtx "$g" >/dev/null 2>&1 || true; done
grep -rlsE '(^|[^#[:alnum:]_])dtx([^[:alnum:]_]|$)' /etc/sudoers.d | xargs -r rm -f

# Tested versions, pinned so every sandbox behaves the same (DocuTraceX checks them). Update them together
# with DocuTraceX, not on their own.
SPEAKEASY=2.1.0
SPEAKEASY_UNICORN=2.1.4
QILING=1.4.6
ROOTFS_COMMIT=df3fa4dfc0b9d4164f8678699d8923df847eb3d2

echo "[3/5] speakeasy $SPEAKEASY and Qiling $QILING, each in its own venv"
mkdir -p /opt/dtx
[ -x /opt/dtx/speakeasy/bin/python ] || python3 -m venv /opt/dtx/speakeasy
/opt/dtx/speakeasy/bin/pip install -q --upgrade pip
/opt/dtx/speakeasy/bin/pip install -q "speakeasy-emulator==$SPEAKEASY" "unicorn==$SPEAKEASY_UNICORN"
[ -x /opt/dtx/qiling/bin/python ] || python3 -m venv /opt/dtx/qiling
/opt/dtx/qiling/bin/pip install -q --upgrade pip
/opt/dtx/qiling/bin/pip install -q "qiling==$QILING"

echo "[4/5] Qiling rootfs at commit $ROOTFS_COMMIT"
if [ "$(git -C /opt/dtx/qiling-rootfs rev-parse HEAD 2>/dev/null)" != "$ROOTFS_COMMIT" ]; then
  rm -rf /opt/dtx/qiling-rootfs
  git init -q /opt/dtx/qiling-rootfs
  git -C /opt/dtx/qiling-rootfs fetch -q --depth 1 https://github.com/qilingframework/rootfs "$ROOTFS_COMMIT"
  git -C /opt/dtx/qiling-rootfs checkout -q FETCH_HEAD
fi
chown -R root:root /opt/dtx && chmod -R go-w /opt/dtx

echo "[5/5] /etc/wsl.conf and /opt/dtx/boot.sh (take effect after a restart)"
cat > /opt/dtx/boot.sh <<'BOOT'
#!/bin/sh
# DocuTraceX sandbox, run at every boot ([boot] command): no network, no DNS tunnel, no shared mounts.
for i in /sys/class/net/*; do n=${i##*/}; [ "$n" = lo ] || ip link set "$n" down; done
ip addr del 10.255.255.254/32 dev lo 2>/dev/null
awk '$2 ~ "^(/mnt/wslg|/tmp/.X11-unix|/mnt/wsl)(/|$)" {print $2}' /proc/mounts | sort -r | while read -r m; do umount -l "$m" 2>/dev/null; done
# Kernel hardening against privilege escalation. The WSL 2 kernel is shared by every distro until the next
# wsl --shutdown (DocuTraceX runs one after each analysis): other open distros get these settings too.
for kv in user.max_user_namespaces=0 kernel.unprivileged_bpf_disabled=1 kernel.io_uring_disabled=2 \
          kernel.kptr_restrict=2 kernel.dmesg_restrict=1 kernel.perf_event_paranoid=3 fs.suid_dumpable=0 \
          fs.protected_symlinks=1 fs.protected_hardlinks=1 fs.protected_fifos=2 fs.protected_regular=2 \
          kernel.yama.ptrace_scope=2 kernel.sysrq=0 kernel.kexec_load_disabled=1; do
  k=${kv%%=*}; [ -e "/proc/sys/$(echo "$k" | tr . /)" ] && sysctl -q -w "$kv" 2>/dev/null
done
exit 0
BOOT
chmod 755 /opt/dtx/boot.sh
rm -f /opt/dtx/netoff.sh
chown -R root:root /opt/dtx && chmod -R go-w /opt/dtx
[ -f /etc/wsl.conf ] && cp /etc/wsl.conf "/etc/wsl.conf.bak-$(date +%Y%m%d%H%M%S)"
cat > /etc/wsl.conf <<'CONF'
# Written by DocuTraceX prepare_dtx.sh - dynamic analysis sandbox
[automount]
enabled = false
mountFsTab = false

[interop]
enabled = false
appendWindowsPath = false

[network]
generateResolvConf = false

[boot]
systemd = false
command = "/bin/sh /opt/dtx/boot.sh"
CONF
# no nameserver: written last, the installs above still needed DNS
rm -f /etc/resolv.conf && echo "# DocuTraceX sandbox: no DNS" > /etc/resolv.conf

echo
echo "Done. Now, from Windows:  wsl --terminate ${WSL_DISTRO_NAME:-<distro>}"
echo "and run the checks again in the Dynamic tab of DocuTraceX."
