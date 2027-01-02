#!/usr/bin/env bash
# install-linux.sh
# Configures BPF LSM and registers Membrane's pinned gVisor runtime on Ubuntu.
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

# Run in a subshell so the EXIT trap covers only this installation.
install_cgroup_sudoers() (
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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install_cgroup_sudoers
sudo env MEMBRANE_CONFIGURE_BPF_LSM="${MEMBRANE_CONFIGURE_BPF_LSM:-0}" \
    python3 "$SCRIPT_DIR/setup-bpf-lsm.py"

sudo python3 -I "$SCRIPT_DIR/install-runsc.py" linux
