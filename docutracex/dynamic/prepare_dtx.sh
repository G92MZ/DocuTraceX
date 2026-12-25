#!/bin/sh
# DocuTraceX - prepare a WSL 2 distro for dynamic analysis. Run ONCE, as root, while it still has network:
#   type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -c "tr -d '\r' | sh"      (cmd or PowerShell, in its folder)
# Then restart it (wsl --terminate dtx-sandbox): from then on it has no Windows drives, no Windows programs
# and no network. Use a distro only for this; do not prepare the one you work in.
#
# Parts (default: all of them). To install only some, name them after "sh -s --" (or in DTX_PARTS, comma-separated):
#   type prepare_dtx.sh | wsl -d dtx-sandbox -u root --exec sh -c "tr -d '\r' | sh -s -- base dotnet"
#   base     speakeasy + Qiling and its rootfs: Windows programs (PE), shellcode, Linux ELF
#   scripts  box-js, the WSH model (STPyV8), PowerShell + box-ps, winmock (Lua / Python): scripts and the evaluators' tools
#   dotnet   Mono, mcs, Mono.Cecil: .NET assemblies
#   java     OpenJDK 21 + ASM: .jar files
#   python   CPython 3.8-3.14 in /opt/dtx/py: Python bytecode (.pyc, PyInstaller, py2exe, cx_Freeze) of each version
# Running it again with other parts adds them (nothing installed before is removed). The hardening (user, wsl.conf,
# no network) is always done.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run it as root (wsl -d <distro> -u root ...), see the Dynamic tab setup steps.'; exit 1; }
ALL_PARTS="base scripts dotnet java python"
PARTS=$(echo "${*:-${DTX_PARTS:-all}}" | tr ',' ' ' | tr 'A-Z' 'a-z')
[ "$(echo $PARTS)" = all ] && PARTS=$ALL_PARTS
for p in $PARTS; do
  case " $ALL_PARTS " in *" $p "*) ;; *) echo "Unknown part '$p'. Parts: $ALL_PARTS (or all)."; exit 1 ;; esac
done
want() { case " $(echo $PARTS) " in *" $1 "*) return 0 ;; esac; return 1; }
skip() { echo "  (part '$1' not chosen: skipped)"; }
echo "Parts: $(echo $PARTS)"

echo "[1/7] packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-dev build-essential git iproute2 curl ca-certificates >/dev/null
# scripts: Node for box-js, ICU for PowerShell
if want scripts; then apt-get install -y -qq nodejs npm libicu-dev >/dev/null; fi
# .NET assemblies: Mono runs them, Mono.Cecil rewrites their calls to DocuTraceX's recorders (dtxnet.cs, compiled
# with mcs at each run). From Ubuntu's own repository.
if want dotnet; then
  apt-get install -y -qq mono-runtime mono-mcs libmono-cecil-cil libmono-system-core4.0-cil libmono-system4.0-cil \
    libmono-system-net-http4.0-cil >/dev/null
fi
# Java (.jar): the JDK runs them with DocuTraceX's agent (DtxAgent.java, compiled at each run), which rewrites their
# calls with ASM. From Ubuntu's own repository.
if want java; then apt-get install -y -qq openjdk-21-jdk-headless libasm-java >/dev/null; fi

echo "[2/7] worker user dtx (non-root, no login shell, no privileged group, not in sudoers)"
id -u dtx >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin dtx
for g in sudo adm wheel admin docker lxd lxc disk shadow; do gpasswd -d dtx "$g" >/dev/null 2>&1 || true; done
grep -rlsE '(^|[^#[:alnum:]_])dtx([^[:alnum:]_]|$)' /etc/sudoers.d | xargs -r rm -f

# Tested versions, pinned so every sandbox behaves the same (DocuTraceX checks them). Update them together
# with DocuTraceX, not on their own.
SPEAKEASY=2.1.0
SPEAKEASY_UNICORN=2.1.4
QILING=1.4.6
ROOTFS_COMMIT=df3fa4dfc0b9d4164f8678699d8923df847eb3d2
# Extended mode (scripts): box-js for JScript, PowerShell + box-ps for PowerShell.
BOXJS=1.9.29
STPYV8=13.1.201.22
PWSH=7.4.22
PWSH_SHA256_X64=9de443bef974f219c98a33b0f4096aace7f30b42188f37a1b14c5da7e82c8a6a
PWSH_SHA256_ARM64=ef95973facf60cf735f6d8caef3383394b9e8200cbd078d6068f7e14ca6b9078
BOXPS_COMMIT=f9d9498b98976b026e7ba13ec3e8404fa0e19557
# Extended mode (scripts with their own interpreter): winmock runs Lua (LuaJIT, through lupa) and Python scripts
# with their calls into Windows answered by a model.
LUPA=2.8
# Python bytecode: one CPython per version (python-build-standalone), minor:version:release:sha256 x86_64:sha256 aarch64
PYTHONS="
3.8:3.8.20:20241002:a3a75094545912d4e9413673441b3f0d2e58ce9b264477f910800148801ccf11:75a187ebfab81096e3f3d91d70c1349e64defbdfb0e8a067cb5233d017655e31
3.9:3.9.25:20251031:fe04e8b27bd69ca2144fc542428f8b9b5287b6a2e45516a4acfe2c2bc3102773:2f17406709afd0f07674dd3ce92a4b23c6adf8baac3f402555d192e0f3333bef
3.10:3.10.20:20260718:3d71c71aad818dab1776dca94f76667d88126e06623d916a21371117d17d21e7:7590cad6d464d9cfc7f30ec15a6ab919113fa0d265406882f8605a79d3a43bfa
3.11:3.11.15:20260718:23ccae6f1ff73e8aa8378436f869da003b8eb7d6c95f2bc706f494115ba1447d:d42df045860a70cc94b2752e98874876190198f24f3e16f83f3ec5ad2d696d31
3.12:3.12.13:20260718:5854aa6ec71cad00334d5065633c210b2e7feb40956767a59a91791cadcf0b79:f226576b91491ffa5739aa85726521e9031f4d87f80627d64ed348ac77cb31e9
3.13:3.13.14:20260718:571a710c62520b26dbadbd16e8850e24565c01dea94440223bc16caa21614021:8d5ac68458a4df9bc3c349d607da2674d8390ad26162482b17215563e45aca83
3.14:3.14.6:20260718:86bf107f65fc30b56f2b263b26797fcbb1661f5315910cdbf27f733eb8738b74:c2a2caa03aa9beb77a5bbb5a009c8fe77b96a56925da2dba18095237e30faf04
"
# Python 2.7 has no standalone build: compiled from python.org's source (old PyInstaller / py2exe programs, .pyc)
PY27=2.7.18
PY27_SHA256=da3080e3b488f648a3d7a4560ddee895284c3380b11d6de75edb986526b9a814

echo "[3/7] base: speakeasy $SPEAKEASY and Qiling $QILING, each in its own venv"
mkdir -p /opt/dtx
if want base; then
  [ -x /opt/dtx/speakeasy/bin/python ] || python3 -m venv /opt/dtx/speakeasy
  /opt/dtx/speakeasy/bin/pip install -q --upgrade pip
  /opt/dtx/speakeasy/bin/pip install -q "speakeasy-emulator==$SPEAKEASY" "unicorn==$SPEAKEASY_UNICORN"
  [ -x /opt/dtx/qiling/bin/python ] || python3 -m venv /opt/dtx/qiling
  /opt/dtx/qiling/bin/pip install -q --upgrade pip
  /opt/dtx/qiling/bin/pip install -q "qiling==$QILING"
else skip base; fi

echo "[4/7] scripts: box-js $BOXJS, PowerShell $PWSH, box-ps and winmock (lupa $LUPA) (scripts run inside the sandbox)"
if want scripts; then
  [ -x /opt/dtx/winmock/bin/python ] || python3 -m venv /opt/dtx/winmock
  /opt/dtx/winmock/bin/pip install -q --upgrade pip
  /opt/dtx/winmock/bin/pip install -q "lupa==$LUPA"
  # the own WSH / ActiveX model for JScript (js_sandbox, shipped with each run) runs on STPyV8
  /opt/dtx/winmock/bin/pip install -q "stpyv8==$STPYV8"
  mkdir -p /opt/dtx/box-js
  npm install -q --prefix /opt/dtx/box-js --no-audit --no-fund --no-update-notifier "box-js@$BOXJS" >/dev/null
  case "$(uname -m)" in
    x86_64) PWSH_ARCH=x64; PWSH_SHA256=$PWSH_SHA256_X64 ;;
    aarch64) PWSH_ARCH=arm64; PWSH_SHA256=$PWSH_SHA256_ARM64 ;;
    *) PWSH_ARCH=; echo "  PowerShell: no build for $(uname -m), PowerShell scripts will not run" ;;
  esac
  if [ -n "$PWSH_ARCH" ] && [ "$(/opt/dtx/pwsh/pwsh --version 2>/dev/null)" != "PowerShell $PWSH" ]; then
    curl -fsSL -o /tmp/dtx-pwsh.tgz "https://github.com/PowerShell/PowerShell/releases/download/v$PWSH/powershell-$PWSH-linux-$PWSH_ARCH.tar.gz"
    echo "$PWSH_SHA256  /tmp/dtx-pwsh.tgz" | sha256sum -c - >/dev/null || { echo "PowerShell download: SHA-256 mismatch"; rm -f /tmp/dtx-pwsh.tgz; exit 1; }
    rm -rf /opt/dtx/pwsh && mkdir -p /opt/dtx/pwsh && tar xzf /tmp/dtx-pwsh.tgz -C /opt/dtx/pwsh && chmod 755 /opt/dtx/pwsh/pwsh
    rm -f /tmp/dtx-pwsh.tgz
  fi
  if [ "$(git -C /opt/dtx/box-ps rev-parse HEAD 2>/dev/null)" != "$BOXPS_COMMIT" ]; then
    rm -rf /opt/dtx/box-ps
    git init -q /opt/dtx/box-ps
    git -C /opt/dtx/box-ps fetch -q --depth 1 https://github.com/ConnorShride/box-ps "$BOXPS_COMMIT"
    git -C /opt/dtx/box-ps checkout -q FETCH_HEAD
  fi
else skip scripts; fi

echo "[5/7] python: CPython 2.7 and 3.8-3.14 in /opt/dtx/py (Python bytecode runs on its own version)"
if want python; then
  # python-build-standalone builds (install_only_stripped), pinned by version and SHA-256. A .pyc / PyInstaller /
  # py2exe / cx_Freeze program's bytecode only runs on the Python that compiled it: DocuTraceX picks one by its magic.
  case "$(uname -m)" in x86_64) PYARCH=x86_64 ;; aarch64) PYARCH=aarch64 ;; *) PYARCH= ;; esac
  mkdir -p /opt/dtx/py
  for spec in $PYTHONS; do
    minor=${spec%%:*}; rest=${spec#*:}; full=${rest%%:*}; rest=${rest#*:}; rel=${rest%%:*}; rest=${rest#*:}
    sha_x64=${rest%%:*}; sha_arm=${rest#*:}
    [ -n "$PYARCH" ] || { echo "  no CPython build for $(uname -m): Python bytecode only runs on winmock's Python"; break; }
    [ "$PYARCH" = x86_64 ] && sha=$sha_x64 || sha=$sha_arm
    if [ "$(/opt/dtx/py/$minor/bin/python3 -I -c 'import platform; print(platform.python_version())' 2>/dev/null)" = "$full" ]; then
      continue
    fi
    f="cpython-$full+$rel-$PYARCH-unknown-linux-gnu-install_only_stripped.tar.gz"
    curl -fsSL -o /tmp/dtx-py.tgz "https://github.com/astral-sh/python-build-standalone/releases/download/$rel/$(echo "$f" | sed 's/+/%2B/')"
    echo "$sha  /tmp/dtx-py.tgz" | sha256sum -c - >/dev/null || { echo "CPython $full download: SHA-256 mismatch"; rm -f /tmp/dtx-py.tgz; exit 1; }
    rm -rf "/opt/dtx/py/$minor" && mkdir -p "/opt/dtx/py/$minor"
    tar xzf /tmp/dtx-py.tgz -C "/opt/dtx/py/$minor" --strip-components=1 && rm -f /tmp/dtx-py.tgz
    echo "  CPython $full"
  done
  if [ "$(/opt/dtx/py/2.7/bin/python2.7 -E -s -c 'import platform; print(platform.python_version())' 2>/dev/null)" != "$PY27" ]; then
    apt-get install -y -qq zlib1g-dev libbz2-dev >/dev/null
    curl -fsSL -o /tmp/dtx-py27.tgz "https://www.python.org/ftp/python/$PY27/Python-$PY27.tgz"
    echo "$PY27_SHA256  /tmp/dtx-py27.tgz" | sha256sum -c - >/dev/null || { echo "CPython $PY27 download: SHA-256 mismatch"; rm -f /tmp/dtx-py27.tgz; exit 1; }
    rm -rf /tmp/dtx-py27 && mkdir -p /tmp/dtx-py27 && tar xzf /tmp/dtx-py27.tgz -C /tmp/dtx-py27 --strip-components=1
    ( cd /tmp/dtx-py27 && ./configure -q --prefix=/opt/dtx/py/2.7 --without-ensurepip >/dev/null \
      && make -s -j"$(nproc)" >/dev/null 2>&1 && make -s altinstall >/dev/null 2>&1 ) \
      || { echo "CPython $PY27: the build failed"; exit 1; }
    rm -rf /tmp/dtx-py27 /tmp/dtx-py27.tgz
    echo "  CPython $PY27 (built from source)"
  fi
else skip python; fi

echo "[6/7] Qiling rootfs (base) at commit $ROOTFS_COMMIT"
if want base; then
  if [ "$(git -C /opt/dtx/qiling-rootfs rev-parse HEAD 2>/dev/null)" != "$ROOTFS_COMMIT" ]; then
    rm -rf /opt/dtx/qiling-rootfs
    git init -q /opt/dtx/qiling-rootfs
    git -C /opt/dtx/qiling-rootfs fetch -q --depth 1 https://github.com/qilingframework/rootfs "$ROOTFS_COMMIT"
    git -C /opt/dtx/qiling-rootfs checkout -q FETCH_HEAD
  fi
else skip base; fi
chown -R root:root /opt/dtx && chmod -R go-w /opt/dtx

echo "[7/7] /etc/wsl.conf and /opt/dtx/boot.sh (take effect after a restart)"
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
echo "Parts installed this time: $(echo $PARTS)"
echo "Done. Now, from Windows:  wsl --terminate ${WSL_DISTRO_NAME:-<distro>}"
echo "and run the checks again in the Dynamic tab of DocuTraceX."
