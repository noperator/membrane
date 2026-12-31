#!/bin/bash
set -e

# Template-supplied tools in the workload's PATH must not intercept setup.
WORKLOAD_PATH=$PATH
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Set default route through handler gateway
ip route replace default via "$MEMBRANE_GATEWAY" 2>/dev/null || true

# Point DNS at handler gateway (dns-proxy runs there)
echo "nameserver $MEMBRANE_GATEWAY" >/etc/resolv.conf

# Fix MTU
ip link set dev eth0 mtu 1200 2>/dev/null || true

# Disable IPv6
sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true

# Install handler CA cert (must be present — handler signals ready only after writing it)
[ -f /membrane-ca/ca.crt ] || {
    echo "ERROR: CA cert not found"
    exit 1
}
cp /membrane-ca/ca.crt /usr/local/share/ca-certificates/membrane-ca.crt
update-ca-certificates >/dev/null 2>&1

# A Linux caller may need different IDs for bind mounts. Even changing only
# the primary group can make usermod walk the home. Keep live mounts outside
# its root and reuse an existing group when the requested GID is taken.
if [[ $MEMBRANE_AGENT_ID && $MEMBRANE_AGENT_ID != 1000:1000 ]]; then
    IFS=: read -r uid gid <<<"$MEMBRANE_AGENT_ID"
    accounts=/usr/local/share/membrane/accounts
    if ! getent group "$gid" >/dev/null; then
        groupmod -R "$accounts" -g "$gid" agent
    fi
    usermod -R "$accounts" -u "$uid" -g "$gid" agent
    cp "$accounts"/etc/{passwd,group} /etc/

    # Copy-in already assigned the template IDs. Only useradd's home and
    # skeleton files remain. Skip binds at these fixed paths or their parents.
    declare -A mounted
    while read -r _ _ _ _ target _; do
        mounted["$target"]=1
    done </proc/self/mountinfo
    if [[ ! ${mounted["/home"]} && ! ${mounted["/home/agent"]} ]]; then
        private=(/home/agent)
        for file in /home/agent/{.bashrc,.profile,.bash_logout}; do
            if [[ ! ${mounted[$file]} && -e $file ]]; then
                private+=("$file")
            fi
        done
        chown -h "$uid:$gid" "${private[@]}"
    fi
fi
unset MEMBRANE_AGENT_ID

# Start Docker daemon if running in Sysbox
if [ "$MEMBRANE_DIND" = "1" ] && command -v dockerd >/dev/null 2>&1; then
    dockerd --add-runtime=crun=/usr/bin/crun --default-runtime=crun \
        >/var/log/dockerd.log 2>&1 &
    for _ in $(seq 1 300); do
        [ -S /var/run/docker.sock ] && break
        sleep 0.1
    done
    [ -S /var/run/docker.sock ] || echo "Warning: Docker daemon failed to start" >&2
fi

if [ -n "$MEMBRANE_TITLE" ]; then
    { echo -ne "\e]2;${MEMBRANE_TITLE}\007" >/dev/tty; } 2>/dev/null || true
fi

export PATH=$WORKLOAD_PATH
# shellcheck disable=SC2016
exec /usr/sbin/capsh --drop=cap_net_admin,cap_net_raw,cap_setpcap,cap_setfcap \
    -- -c 'exec /usr/sbin/gosu agent "${@:-bash}"' -- "$@"
