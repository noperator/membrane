#!/usr/bin/env bash
# Docker Desktop stores the unmodified runtime and its sidecars in a local
# volume. Only the named runtime is added to the user's engine configuration.
set -euo pipefail
[[ $(uname) == Darwin && $UID != 0 ]] || {
    echo 'Run as the Desktop login user on macOS.' >&2
    exit 1
}
unset DOCKER_HOST
export DOCKER_CONTEXT=desktop-linux
umask 077
exec python3 -I "$(dirname "$0")/install-runsc.py" darwin
