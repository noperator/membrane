#!/bin/bash
set -e

# Template-supplied tools in the workload's PATH must not intercept setup.
WORKLOAD_PATH=$PATH
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Only the trusted handler can release startup after host runtime checks.
for _ in {1..300}; do
    [[ -f /membrane-session/runtime-ready ]] && break
    sleep .1
done
[[ -f /membrane-session/runtime-ready ]] || {
    echo "Runtime verification timed out" >&2
    exit 1
}

ip route replace default via "$MEMBRANE_GATEWAY"

# Point DNS at handler gateway (dns-proxy runs there)
echo "nameserver $MEMBRANE_GATEWAY" >/etc/resolv.conf

# Fix MTU
ip link set dev eth0 mtu 1200 2>/dev/null || true

# Disable IPv6
sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true

# Install handler CA cert (must be present — handler signals ready only after writing it)
[ -f /membrane-session/ca.crt ] || {
    echo "ERROR: CA cert not found"
    exit 1
}
cp /membrane-session/ca.crt /usr/local/share/ca-certificates/membrane-ca.crt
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

# gVisor supports this limited SNAT inside the sandbox. The external
# handler remains responsible for every policy decision.
read -r _ _ _ address _ < <(ip -o -4 addr show dev eth0)
echo 1 >/proc/sys/net/ipv4/ip_forward
for proto in tcp udp; do
    iptables-legacy -t nat -A POSTROUTING -o eth0 -p "$proto" -j SNAT --to-source "${address%/*}"
done
dockerd --iptables=false --ip6tables=false --mtu=1200 --feature containerd-snapshotter=false \
    --default-runtime=runc >/var/log/dockerd.log 2>&1 &
daemon=$!
for _ in {1..300}; do
    docker info >/dev/null 2>&1 && break
    kill -0 "$daemon" 2>/dev/null || break
    sleep .1
done
docker info >/dev/null 2>&1 || {
    cat /var/log/dockerd.log >&2
    exit 1
}

if [ -n "$MEMBRANE_TITLE" ]; then
    { echo -ne "\e]2;${MEMBRANE_TITLE}\007" >/dev/tty; } 2>/dev/null || true
fi

export PATH=$WORKLOAD_PATH
drop=cap_net_admin,cap_net_raw,cap_setpcap,cap_setfcap
if [[ ${MEMBRANE_MACOS_DOCKER_DESKTOP:-} == 1 ]]; then
    # Desktop reports the Gofer's IDs on shared files. Keep the workload
    # non-root and carry just these guest capabilities across ordinary exec.
    caps=cap_dac_override,cap_fowner
    # capsh --user changes credentials but inherits root's HOME.
    export HOME=/home/agent
    exec /usr/sbin/capsh --inh="$caps" --drop="$drop" --keep=1 --user=agent --addamb="$caps" \
        -- -c 'exec "$@"' -- "${@:-bash}"
fi
exec /usr/sbin/capsh --drop="$drop" -- -c 'exec /usr/sbin/gosu agent "$@"' -- "${@:-bash}"
