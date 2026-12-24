#!/usr/bin/env bash
# install-linux.sh
# Configures BPF LSM and installs persistent Sysbox services on Ubuntu.
# Idempotent — safe to run multiple times.
# Usage: bash install-linux.sh

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# -------------------------------------------------------
# Helpers
# -------------------------------------------------------
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

info() { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
error() {
    echo -e "${RED}[✗]${NC} $*" >&2
    exit 1
}

# Sysbox 0.7.1 needs FUSE mounts outside Ubuntu's default fusermount3
# destinations. See https://github.com/nestybox/sysbox/issues/947.
configure_sysbox_apparmor() (
    local profile=/etc/apparmor.d/fusermount3 override=/etc/apparmor.d/local/fusermount3
    [[ ${MEMBRANE_COLIMA:-0} != 1 && -f $profile && -r /sys/module/apparmor/parameters/enabled ]] || return 0
    grep -qx Y /sys/module/apparmor/parameters/enabled || return 0
    local profiles
    profiles=$(sudo cat /sys/kernel/security/apparmor/profiles) || error "Cannot check loaded AppArmor profiles. Check securityfs."
    grep -Fxq 'fusermount3 (enforce)' <<<"$profiles" || return 0

    local mount='mount fstype=fuse options=(rw,nosuid,nodev) sysboxfs -> /var/lib/sysboxfs/*/,'
    local umount='umount /var/lib/sysboxfs/*/,'
    local rules missing=() tmp
    rules=$(sudo apparmor_parser -p -K "$profile" | sed 's/^[[:space:]]*//; s/[[:space:]]*#.*//; s/[[:space:]]*$//') ||
        error "Cannot inspect $profile. Check apparmor_parser and the local policy."
    # Also recognize the broader rules suggested in the upstream issue.
    grep -Fxq -e "$mount" -e 'mount fstype=@{fuse_types} options=(nosuid,nodev,rw) -> /var/lib/sysboxfs/**/,' <<<"$rules" || missing+=("$mount")
    grep -Fxq -e "$umount" -e 'umount /var/lib/sysboxfs/**/,' <<<"$rules" || missing+=("$umount")
    ((${#missing[@]})) || return 0

    grep -Eq '^[[:space:]]*#?include[[:space:]]+(if exists )?<local/fusermount3>' "$profile" ||
        error "No local/fusermount3 include in $profile. Configure Sysbox FUSE access manually."
    [[ -d ${override%/*} && -x ${override%/*} && ! -L ${override%/*} && ! -L $override ]] ||
        error "Expected a regular local override under /etc/apparmor.d/local. Inspect $override."
    tmp=$(sudo mktemp "$override.XXXXXXXX")
    trap 'sudo rm -f "$tmp"' EXIT
    if [[ -e $override ]]; then
        [[ -f $override ]] || error "Expected a regular file at $override."
        sudo cp -p "$override" "$tmp"
    else
        sudo chmod 0644 "$tmp"
    fi
    printf '%s\n' '' '# Membrane: Sysbox FUSE mounts' "${missing[@]}" | sudo tee -a "$tmp" >/dev/null
    if [[ -e $override ]]; then sudo ln "$override" "$tmp.old"; fi
    sudo mv -T "$tmp" "$override"
    # The parser validates the entire profile before replacing it in the kernel.
    if ! sudo apparmor_parser -r -K "$profile"; then
        if [[ -e $tmp.old ]]; then sudo mv -T "$tmp.old" "$override"; else sudo rm -f "$override"; fi
        error "Failed to load $profile. Restored the previous local configuration."
    fi
    sudo rm -f "$tmp.old"
    info "Authorized Sysbox FUSE mounts in $override."
)

enable_sysbox() {
    # Sysbox CE 0.7.1 supplies these three enableable units. The wrapper binds
    # both components and is WantedBy=multi-user.target; components are
    # WantedBy=sysbox.service. Inspect the installed units, never guess a fallback.
    local unit state
    for unit in sysbox.service sysbox-mgr.service sysbox-fs.service; do
        systemctl cat "$unit" >/dev/null 2>&1 || error "Sysbox package unit $unit is missing; reinstall the supported Sysbox package."
    done
    for unit in sysbox-mgr.service sysbox-fs.service sysbox.service; do
        state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
        case "$state" in
        enabled) sudo systemctl start "$unit" ;;
        disabled | enabled-runtime | linked | linked-runtime) sudo systemctl enable --now "$unit" ;;
        *) error "Cannot persist $unit (state: $state); inspect the installed package's systemd units." ;;
        esac
        systemctl is-active --quiet "$unit" || error "sysbox-runc is installed but its backing service $unit is not active."
        [[ "$(systemctl is-enabled "$unit")" == enabled ]] || error "$unit is not enabled across reboot."
        info "$unit: active and enabled"
    done
}

configure_colima_sysbox() {
    [[ "${MEMBRANE_COLIMA:-0}" == 1 ]] || return 0
    # Colima starts Docker after VM provisioning. Pull Sysbox into that start
    # transaction even when the earlier multi-user boot did not start it.
    local dropin=/etc/systemd/system/docker.service.d/membrane-sysbox.conf
    local settings='[Unit]
Wants=sysbox.service
After=sysbox.service'
    systemctl cat --no-pager docker.service >/dev/null 2>&1 || error "Docker's systemd unit is missing."
    if ! sudo cmp -s "$dropin" - <<<"$settings"; then
        sudo test ! -e "$dropin" || error "$dropin has different contents; inspect it before running setup."
        sudo mkdir -p /etc/systemd/system/docker.service.d
        sudo tee "$dropin" >/dev/null <<<"$settings"
        sudo systemctl daemon-reload
    fi
    info "Colima Docker startup pulls in Sysbox before starting containers."
}

# Run in a subshell so the EXIT trap covers only this installation.
install_cgroup_sudoers() (
    [[ "${MEMBRANE_COLIMA:-0}" != 1 ]] || return 0
    local uid=$UID login=()
    if ((uid == 0)); then
        uid=${SUDO_UID:-0}
        [[ "$uid" =~ ^[0-9]+$ ]] || error "Invalid SUDO_UID."
        [[ "$uid" != 0 ]] || return 0
        login=(sudo -u "#$uid" --)
    fi
    local helper=/usr/libexec/membrane-cgroup dest=/etc/sudoers.d/membrane-$uid
    local marker="# Managed by Membrane for UID $uid" dir mode
    for dir in / /usr /usr/libexec /etc /etc/sudoers.d; do
        [[ -d $dir && ! -L $dir && $(stat -c %u "$dir") == 0 ]] || error "Expected a root-owned directory at $dir."
        mode=$(stat -c %a "$dir")
        (((8#$mode & 022) == 0)) || error "Unsafe write permissions on $dir."
    done
    if sudo test -e "$helper" || sudo test -L "$helper"; then
        ! sudo test -L "$helper" && sudo test -f "$helper" && [[ $(sudo sed -n '2p' "$helper") == '# Membrane cgroup control' ]] ||
            error "Refusing to replace unmanaged $helper."
    fi
    if sudo test -e "$dest" || sudo test -L "$dest"; then
        ! sudo test -L "$dest" && sudo test -f "$dest" && [[ $(sudo head -n1 "$dest") == "$marker" ]] ||
            error "Refusing to replace unmanaged $dest."
    fi

    # Stage on each destination filesystem. Keep the previous files until
    # both drivers have worked under the intended account.
    local tmp grant="" cleanup=() published=() file backup
    tmp=$(sudo mktemp /usr/libexec/.membrane-XXXXXXXX)
    trap '
        if ((${#cleanup[@]})); then sudo "${cleanup[@]}" || warn "Check verification cgroup $name."; fi
        for file in "${published[@]}"; do
            if [[ $file == "$dest" ]]; then backup=$grant.old; else backup=$tmp.old; fi
            if sudo test -e "$backup"; then sudo mv -fT "$backup" "$file"; else sudo rm -f "$file"; fi
        done
        sudo rm -f "$tmp" "$tmp.old"
        if [[ -n $grant ]]; then sudo rm -f "$grant" "$grant.old"; fi
    ' EXIT
    grant=$(sudo mktemp "/etc/sudoers.d/.membrane-$uid.XXXXXXXX")
    sudo install -o root -g root -m 0755 "$SCRIPT_DIR/membrane-cgroup" "$tmp"
    sudo tee "$grant" >/dev/null <<RULE
$marker
#$uid ALL=(root:root) NOPASSWD: NOSETENV: $helper
RULE
    sudo chown root:root "$grant"
    sudo chmod 0440 "$grant"
    sudo visudo -c -f "$grant" || error "Invalid Membrane sudoers rule."
    if sudo test -f "$helper"; then sudo ln "$helper" "$tmp.old"; fi
    if sudo test -f "$dest"; then sudo ln "$dest" "$grant.old"; fi
    published=("$helper")
    sudo mv -fT "$tmp" "$helper"
    published=("$dest" "$helper")
    sudo mv -fT "$grant" "$dest"
    sudo visudo -c >/dev/null || error "Check sudoers configuration and include order."

    local id name driver as_root=("${login[@]}" /usr/bin/sudo -kn -- "$helper")
    id=$(od -An -N8 -tx1 /dev/urandom | tr -d ' ')
    name="membraneu${uid}s$id"
    for driver in cgroupfs systemd; do
        "${as_root[@]}" "$driver" start "$id" || error "Cannot start $driver cgroup. Check sudoers authorization for UID $uid."
        if [[ $driver == systemd ]]; then
            cleanup=(/usr/bin/systemctl stop "$name.slice")
        else
            cleanup=(/usr/bin/rmdir "/sys/fs/cgroup/$name")
        fi
        "${as_root[@]}" "$driver" kill "$id" || error "Cannot terminate $driver cgroup."
        "${as_root[@]}" "$driver" stop "$id" || error "Cannot remove $driver cgroup."
        cleanup=()
    done
    published=()
    info "Verified noninteractive cgroup authorization in $dest."
)

# Allow the setup helpers to be exercised against fixture commands without
# running package installation or smoke tests.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return; fi

# -------------------------------------------------------
# Platform check
# -------------------------------------------------------
[[ "$(uname)" == "Linux" ]] || error "This script is Linux only."
command -v apt-get &>/dev/null || error "apt-get not found — Ubuntu/Debian required."
command -v docker &>/dev/null || error "Docker not found. Install Docker first."
command -v systemctl &>/dev/null || error "systemd is required on the Docker host."
[[ -d /run/systemd/system ]] || error "systemd must be running on the Docker host."
command -v python3 &>/dev/null || error "python3 is required for kernel/boot configuration checks."

ARCH=$(dpkg --print-architecture) # amd64 or arm64

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install_cgroup_sudoers
sudo env MEMBRANE_CONFIGURE_BPF_LSM="${MEMBRANE_CONFIGURE_BPF_LSM:-0}" \
    python3 "$SCRIPT_DIR/setup-bpf-lsm.py"

# -------------------------------------------------------
# Helpers
# -------------------------------------------------------
wait_for_docker() {
    local timeout="${1:-30}"
    local elapsed=0
    until docker info &>/dev/null; do
        sleep 2
        elapsed=$((elapsed + 2))
        [[ $elapsed -lt $timeout ]] || error "Docker did not become ready after ${timeout}s."
    done
}

runtime_registered() {
    docker info --format '{{json .Runtimes}}' 2>/dev/null |
        python3 -c "import sys,json; d=json.load(sys.stdin); exit(0 if '$1' in d else 1)" 2>/dev/null
}

# -------------------------------------------------------
# Sysbox
# -------------------------------------------------------
SYSBOX_VER=0.7.1
sysbox_adequate=0
if [ -x /usr/bin/sysbox-runc ]; then
    installed_version=$(/usr/bin/sysbox-runc --version) || error "Cannot determine installed Sysbox version."
    installed_version=$(awk '$1 == "version:" {print $2}' <<<"$installed_version")
    [[ "$installed_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || error "Cannot determine installed Sysbox version; inspect sysbox-runc --version before retrying."
    if dpkg --compare-versions "$installed_version" ge "$SYSBOX_VER"; then
        sysbox_adequate=1
    fi
fi
if [[ "$sysbox_adequate" == 1 ]] && runtime_registered "sysbox-runc"; then
    info "Sysbox already installed and registered — skipping install."
elif [[ "$sysbox_adequate" == 1 ]]; then
    info "Sysbox binary present but not registered with Docker — merging /etc/docker/daemon.json..."

    command -v jq &>/dev/null || sudo apt-get install -y -qq jq

    tmp=$(mktemp)
    if ! (sudo test -f /etc/docker/daemon.json && sudo cat /etc/docker/daemon.json || echo '{}') |
        jq '.runtimes["sysbox-runc"].path = "/usr/bin/sysbox-runc"' >"$tmp"; then
        rm -f "$tmp"
        error "Failed to merge sysbox-runc runtime into /etc/docker/daemon.json."
    fi

    sudo mv "$tmp" /etc/docker/daemon.json
    sudo chmod 644 /etc/docker/daemon.json

    info "Reloading Docker daemon..."
    sudo systemctl reload docker || error "Failed to reload Docker daemon."

    runtime_registered "sysbox-runc" || error "Sysbox binary present but not registered with Docker after daemon.json merge."
    info "Sysbox registered: $(sysbox-runc --version 2>&1 | head -1)"
else
    warn "Installing Sysbox $SYSBOX_VER requires stopping Docker and interrupts running containers."
    info "Updating apt cache..."
    sudo apt-get update -qq

    info "Installing Sysbox prerequisites..."
    sudo apt-get install -y -qq jq rsync wget

    SYSBOX_URL="https://github.com/nestybox/sysbox/releases/download/v${SYSBOX_VER}/sysbox-ce_${SYSBOX_VER}.linux_${ARCH}.deb"

    info "Downloading Sysbox..."
    wget -q -O /tmp/sysbox.deb "$SYSBOX_URL"

    # Sysbox requires Docker to be stopped before installation
    info "Stopping Docker..."
    sudo systemctl stop docker docker.socket containerd 2>/dev/null || true

    info "Installing Sysbox..."
    sudo apt-get install -y /tmp/sysbox.deb
    rm -f /tmp/sysbox.deb

    enable_sysbox

    info "Starting Docker..."
    sudo systemctl start docker
    wait_for_docker 30

    runtime_registered "sysbox-runc" || error "Sysbox installed but not registered with Docker."
    info "Sysbox installed: $(sysbox-runc --version 2>&1 | head -1)"
fi

# -------------------------------------------------------
# Smoke tests
# -------------------------------------------------------
# An already installed Sysbox still needs its services after a VM restart.
enable_sysbox
configure_colima_sysbox
configure_sysbox_apparmor
runtime_registered "sysbox-runc" || error "Sysbox services are active but sysbox-runc is not registered with Docker."
info "Running smoke tests..."

# Test 1: basic startup
info "Test 1: basic startup..."
if KERNEL=$(docker run --rm --runtime=sysbox-runc alpine:3.21 uname -r 2>&1); then
    info "  kernel: $KERNEL — OK"
else
    warn "  basic startup FAILED: $KERNEL"
    sudo systemctl status --no-pager sysbox.service sysbox-mgr.service sysbox-fs.service >&2 || true
    warn "  Runtime registration alone is insufficient; check the backing Sysbox daemons and their sockets above."
    exit 1
fi

# Test 2: user namespace isolation — check uid_map directly.
# Sysbox maps container UID 0 → host UID 100000+ via user namespaces.
# Note: bind-mounted directories bypass UID remapping (intentional Sysbox behavior),
# so we check /proc/self/uid_map instead of file ownership on a mount.
info "Test 2: user namespace isolation..."
UID_MAP=$(docker run --rm --runtime=sysbox-runc alpine:3.21 cat /proc/self/uid_map 2>&1)
HOST_UID=$(echo "$UID_MAP" | awk '{print $2}')
if [[ -z "$HOST_UID" || "$HOST_UID" -eq 0 ]]; then
    warn "  userns: uid_map shows no remapping — isolation may not be working"
    warn "  uid_map: $UID_MAP"
else
    info "  userns: container UID 0 maps to host UID $HOST_UID — isolated OK"
fi

# Test 3: nftables egress filtering (membrane relies on this)
info "Test 3: nftables egress filtering..."
if docker run --rm --runtime=sysbox-runc --cap-add NET_ADMIN alpine:3.21 sh -c '
    if ! ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; then
        echo "SKIP: 1.1.1.1 not reachable (no internet?)"
        exit 0
    fi
    apk add --quiet nftables 2>/dev/null
    nft add table ip membrane
    nft add chain ip membrane output { type filter hook output priority 0 \; policy accept \; }
    nft add rule ip membrane output ip daddr 1.1.1.1 drop
    if ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; then
        echo "FAIL: ping succeeded despite drop rule"
        exit 1
    fi
    nft delete table ip membrane
    if ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; then
        echo "OK"
    else
        echo "FAIL: ping failed after removing rule"
        exit 1
    fi
'; then
    info "  nftables: OK"
else
    warn "  nftables: FAILED"
fi

echo ""
info "Done. Sysbox is ready."
