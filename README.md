<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/logo-dark-4.png">
    <img alt="logo" src="img/logo-light-4.png" width="500px">
  </picture>
  <br>
  Selectively permeable boundary for AI agents.
</p>

## Description

Membrane is a lightweight, agent-agnostic, cross-platform sandbox that gives you real-time visibility into everything that your agent does.

The most important property of a secure sandbox is that you can clearly understand what it's doing. As it gets bigger and more complex, it introduces more potential failure points. Membrane is deliberately minimal. It covers the core features you'd expect from an agent sandbox (namely, network and filesystem isolation) and omits everything else. At the time of this writing, **Membrane has about 1% as many lines of code as [OpenShell](https://github.com/NVIDIA/OpenShell)**. Simplicity is a feature.

```text
$ tokei -o json membrane/  | jq .Total.code
6727

$ tokei -o json OpenShell/ | jq .Total.code
659714
```

### Features

- **Network egress filtering**: Allowed hosts, ports, HTTP methods, and HTTP paths are enforced via firewall/proxy.<br><sub>&emsp;*Most tools don't filter the network at all, or require manual iptables rules that are easy to misconfigure.*</sub>
- **Filesystem isolation**: Sensitive files can be masked and made invisible to the agent, or mounted read-only.<br><sub>&emsp;*Most tools offer no granular filesystem controls on top of bind mounts.*</sub>
- **Observability**: eBPF traces all agent filesystem, network, and process activity at the kernel level.<br><sub>&emsp;*Most tools offer no runtime visibility into what the agent is actually doing.*</sub>
- **Nested containers**: Docker-in-Docker via unprivileged Sysbox containers.<br><sub>&emsp;*Most tools require `--privileged` (unsafe) or a separate hypervisor.*</sub>
- **Agent-agnostic**: Wraps any process or command, not coupled to a specific agent.<br><sub>&emsp;*Most tools are tightly coupled to a specific agent (Claude Code, Codex, etc.).*</sub>
- **Cross-platform**: Linux and macOS via Docker; strong enforcement on both platforms.<br><sub>&emsp;*Most tools rely on OS-specific primitives: Landlock and bubblewrap (Linux), Seatbelt and Apple Containers (macOS).*</sub>
- **Lightweight**: Container-based, near-zero startup overhead on top of Docker.<br><sub>&emsp;*Most tools that offer kernel-level isolation do so at the expense of requiring a full hypervisor.*</sub>
- **Unix-native**: Use with shell pipelines, GNU parallel, or script it however you want.<br><sub>&emsp;*Most tools target IDE-attached environments that are awkward to drive programmatically.*</sub>

## Getting started

### Prerequisites

Membrane has been tested on macOS and Ubuntu Linux. The Linux Docker host must use cgroup v2 and have BPF LSM active. On **macOS**, [Homebrew](https://brew.sh) must be installed; Membrane runs in a dedicated [Colima](https://github.com/abiosoft/colima) VM that provides the Linux kernel. On **Linux**, [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) must be installed; the first-run setup configures BPF LSM when supported and installs Sysbox on top of the existing Docker installation.

### Install

```bash
go install github.com/noperator/membrane/cmd/membrane@latest
```

<details><summary>Initial setup</summary>

On first run, Membrane checks that its host prerequisites are present and healthy (or otherwise offers to configure them). It then clones the repo to `~/.membrane/src/`, initializes `~/.membrane/config.yaml` and `~/.membrane/agent-root/`, and builds the `membrane-agent` and `membrane-handler` Docker images. Subsequent runs use the local installation and build only missing images. Run `membrane --update` to check for source updates on main and rebuild updated images while preserving existing configuration.

On **macOS**, Membrane runs inside a dedicated [Colima](https://github.com/abiosoft/colima) VM with [Sysbox](https://github.com/nestybox/sysbox) installed. If needed, Membrane offers to run [`scripts/install-macos.sh`](scripts/install-macos.sh), which installs the host tools, creates/configures the dedicated VM, activates BPF LSM in its Linux kernel, installs Sysbox, and makes its backing services persistent across VM restarts. The dedicated Colima profile keeps Membrane's containers and images isolated from your existing Docker setup.

On **Linux**, Membrane uses the system Docker daemon directly. If setup is incomplete, Membrane offers to run [`scripts/install-linux.sh`](scripts/install-linux.sh), which activates BPF LSM when supported and installs, registers, enables, and verifies Sysbox. On affected hosts, setup authorizes Sysbox FUSE mounts through the local `fusermount3` AppArmor override. Enabling BPF LSM can require a GRUB update and reboot; Membrane asks before changing native Linux boot configuration.

</details>

### Usage

```
membrane -h

Usage: membrane [options] [-- command...]

Options:
      --no-global-config         skip reading ~/.membrane/config.yaml (workspace and CLI flags still apply)
      --no-trace                 disable eBPF tracing
      --update                   check for updates before starting
      --reset[=cid]              remove membrane state and exit (c=containers, i=image, d=directory)
      --session-id-file string   write session ID to this file on startup (for test harnesses)
      --trace-log string         path for trace log file (default: ~/.membrane/sessions/<id>/logs/membrane-agent-<id>.jsonl.gz)

Config:
  -a, --allow stringArray      allow rule: hostname, IP, CIDR, or URL (repeatable)
      --arg stringArray        extra docker run argument (repeatable)
      --dns-resolver string    DNS resolver (overrides config file)
      --name-prefix string     container name prefix
  -p, --publish stringArray    publish TCP [host_address:]host_port:agent_port (repeatable, default 127.0.0.1)
  -s, --sealed stringArray     sealed pattern (repeatable)
  -r, --readonly stringArray   readonly pattern (repeatable)
```

Optionally pass a specific command to be executed, using `--` to separate Membrane options from the command to run inside the container.

```bash
# Drop into a shell
cd /Users/noperator/git/project
membrane

# Run a specific command
membrane -- claude -p "just say hello"
membrane -- bash -c "echo hello"
```

Each session copies a fresh `~/.membrane/agent-root/` into the agent filesystem; e.g., `agent-root/home/agent/.codex/` is written to `/home/agent/.codex/`. You may mount other files as described in the configuration section below.

#### Non-interactive mode

When stdin is not a terminal, Membrane automatically skips PTY allocation and wires stdin/stdout/stderr directly. This lets you pipe input, capture output, and use Membrane in scripts or tools like GNU parallel.

```bash
# Pipe input
echo 'Today is my birthday, but no one noticed.' |
    membrane -- claude -p 'Tell me something nice.'

Happy birthday! 🎂

# Capture output to a file
echo 'target char count: 20' |
    membrane -- claude -p 'Output something that matches the exact target character count and nothing more.' |
    tee /dev/stderr | tr -d '\n' | wc -c

This is twenty chars
      20
```

<details><summary>Advanced usage</summary>

#### Modify the images

If you want to customize the Dockerfiles, firewall rules, or entrypoints, edit the files in `~/.membrane/src/` and rebuild:

```bash
docker build -t membrane-agent ~/.membrane/src/docker/agent/
docker build -t membrane-handler ~/.membrane/src/docker/handler/
```

If you've made local edits and an update is available, Membrane will back up `~/.membrane/src/` to a timestamped directory before pulling.

#### Reset

`membrane --reset` will remove running and stopped Membrane containers, its Docker images, and **all** of `~/.membrane/` (including configuration, trust decisions, logs, and session artifacts). You can also reset individual components:

```bash
membrane --reset=cid   # all, including retained records and the template
membrane --reset=ci    # containers and images; preserve ~/.membrane files
membrane --reset=d     # delete all ~/.membrane data, without stopping containers
```

### Trace execution

By default, Membrane records an eBPF trace of process executions, file opens, and network connection attempts across the agent's complete workload cgroup, including nested containers. Each invocation creates a private `~/.membrane/sessions/<id>/` directory to hold this data.

Membrane creates the workload cgroup and installs and scopes the eBPF probes before starting any workload code. If required probes or filesystem policy cannot be loaded or attached, setup fails before the workload starts.

In this example, I instruct Codex to go download the homepage of my blog.

```bash
membrane --trace-log=blog.jsonl.gz -- \
    codex exec --dangerously-bypass-approvals-and-sandbox \
    'Download the homepage of my blog noperator.dev and save it to blog.html.'
```

Codex uses curl to download the page and saves it to `blog.html` in the workspace (for example, `/Users/noperator/git/project/blog.html`).

The raw trace is intentionally comprehensive, so we can use a reproducible jq filter to show the commands Codex launches to carry out its actions, along with their workspace file activity and network connections:

```bash
𝄢 gzip -dc blog.jsonl.gz | jq --arg workspace "$(pwd -P)" -rs '
  sort_by(.timestamp) as $e |

  # Find the Codex process(es).
  [$e[]
    | select(.type == "process_exec" and .comm == "codex")
    | .pid
  ] | unique as $codex_pids |

  # Find real shell commands launched directly by Codex, excluding its
  # shell-snapshot/setup machinery. Record when each command actually starts.
  (reduce (
    $e[]
    | select(
        .type == "process_exec"
        and .comm == "bash"
        and (.argv | startswith("/bin/bash -c "))
        and ((.argv | contains("CODEX_")) | not)
        and ((.argv | contains("/.codex/shell_snapshots/")) | not)
      )
    | select(.ppid as $p | $codex_pids | index($p))
  ) as $x (
    {};
    .[$x.pid | tostring] = $x.timestamp
  )) as $starts |

  # Show activity attributable to those commands after they start.
  $e[]
  | select(
      ($starts[.pid | tostring] // null) as $start
      | $start != null and .timestamp >= $start
    )
  | select(
      .type == "process_exec"
      or .type == "socket_connect"
      or (
        .type == "file_open"
        and (.path | startswith($workspace + "/"))
      )
    )

  | if .type == "process_exec" then
      "exec  \(.comm): \(.argv)"
    elif .type == "file_open" then
      "file  \(.comm): flags=\(.flags) \(.path)"
    elif .type == "socket_connect" then
      "conn  \(.comm): \(if .family == 2 then \"AF_INET\" elif .family == 10 then \"AF_INET6\" else \"AF_\(.family)\" end) \(.daddr):\(.dport)"
    else
      empty
    end
'
```

We see that Codex launches curl, curl resolves and connects to the site, opens `blog.html` at its absolute workspace path for writing, and Codex verifies the result.

```text
exec  bash: /bin/bash -c curl --fail --location --silent --show-error https://noperator.dev/ --output blog.html
exec  curl: curl --fail --location --silent --show-error https://noperator.dev/ --output blog.html
conn  curl: AF_INET 172.18.0.2:53
conn  curl: AF_INET6 2606:4700:3034::ac43:a3fd:443
conn  curl: AF_INET6 2606:4700:3030::6815:5b07:443
conn  curl: AF_INET 172.67.163.253:443
conn  curl: AF_INET 104.21.91.7:443
conn  curl: AF_INET 172.67.163.253:443
file  curl: flags=131649 /Users/noperator/git/project/blog.html
exec  bash: /bin/bash -c ls -lh blog.html
exec  ls: ls -lh blog.html
```

</details>

### Configure

Configuration is YAML and works at two levels:

- **Global** (`~/.membrane/config.yaml`): Applies to every workspace. Written from the default template on first run. Edit this to set your additional mounts, persistence, baseline allow and deny lists, sealed patterns, and readonly patterns. `--no-global-config` skips this entire global configuration and otherwise relies on a local workspace configuration.
- **Workspace** (`.membrane.yaml` in the primary workspace): Loaded only after approval. Workspace lists append to global lists. Nonempty workspace values for `dns_resolver` and `name_prefix` override their global settings. Only the global configuration sets `ssl_insecure`. An untrusted or changed workspace config prompts for approval. Trust permits host-side Docker arguments, environment expansion, port publishing, and additional mounts. Approvals live on the host in `~/.membrane/trusted-workspaces.yaml`.

```yaml
# `mounts` selects additional existing directories at canonical host paths. The
# primary workspace remains the working directory and defaults to `rw`. Entries
# require exactly one nonempty string: `path` or `type`. `mode` is `ro` or `rw`
# (default `rw`) for either form. Relative paths resolve from the canonical
# primary workspace. Host Git discovers the main working tree (or bare
# repository) with `git-root`, or only shared metadata with `git-meta`. Both
# types can be configured together. For overlapping mount paths, the longest
# (most specific) path wins. For exactly matching mount paths, `ro` wins over
# `rw`.
mounts:
  - type: git-meta
    mode: ro
  - path: ../shared-library

# `publish` binds TCP ports on the host running the CLI. The agent
# service should listen on 0.0.0.0; a loopback-only service is unreachable.
publish:
  - "9120:9120"              # same as --publish=127.0.0.1:9120:9120
  - "127.0.0.1:8642:8080"    # host port 8642 to agent port 8080
  # - "0.0.0.0:9000:9000"    # exposes the service on all host IPv4 interfaces

# `persist` mirrors absolute paths under ~/.membrane/sessions/<id>/artifacts/.
# Directories end with a slash. Other paths are regular files.
persist:
  - /home/agent/.claude/
  - /home/agent/.codex/
  - /home/agent/.kimi-code/
  - /home/agent/.pi/

# `sealed` paths remain visible (e.g., `stat` still works), but file contents
# cannot be read or modified.
sealed:
  - .env
  - secrets/credentials.json
  - ./private/
  - "*.pem"

# `readonly` paths may have their contents read, but cannot be modified.
readonly:
  - .git/
  - ../shared-library/config/
  - /absolute/project/settings.yaml

# `allow` lists what the agent is allowed to reach. Each entry is
# auto-detected from its value: hostname, IP, CIDR, or URL. Object
# form supports additional constraints via ports: and http: keys.
allow:
  # 1. Plain hostname: any TCP port, any HTTP method/path.
  # UDP is blocked unless explicitly opted in (see example 8).
  - github.com

  # 2. Hostname with port restriction: TCP port 443 only (bare port
  # numbers default to TCP). Other ports blocked at L3.
  - dest: registry.mycompany.com
    ports: [443]

  # 3. Hostname with http rules: HTTP/HTTPS only, method/path enforced
  # on any TCP port. Non-HTTP TCP (SSH, etc.) is blocked. mitmproxy
  # detects HTTP/TLS from protocol bytes, not port number, so this
  # works on 8443, 8080, or any other port the agent connects to.
  - dest: api.anthropic.com
    http:
      - methods: [POST]
        paths:
          - /v1/messages

  # 4. Hostname with http rules AND explicit TCP port. The two entries
  # are independent. HTTP is enforced on all TCP ports; port 22
  # also allowed. Other non-HTTP TCP ports are blocked.
  - dest: github.com
    http:
      - methods: [GET, POST]
        paths: [/api]
  - dest: github.com   # second entry adds port 22
    ports: [22/tcp]

  # 5. URL entry: shorthand for hostname + port from scheme + path
  # prefix. All methods allowed at /v1 and its descendants.
  - https://api.openai.com/v1

  # 6. URL entry with http rules: the most specific form. Port from
  # scheme enforced at L3, method and path enforced at L7.
  - dest: https://api.example.com/v1
    http:
      - methods: [POST]
        paths:
          - messages    # relative: resolves to /v1/messages
          - /v1/models  # absolute path also works

  # 7. IP and CIDR: bypass DNS, added directly to firewall. Without
  # http, any TCP is allowed. With http, same L7 enforcement as
  # hostname entries: non-HTTP TCP blocked, UDP always blocked.
  - 192.168.2.1
  - dest: 192.168.3.0/24
    http:
      - methods: [GET]
        paths: [/api]

  # 8. UDP opt-in: bare port numbers default to TCP. Append /udp to
  # explicitly allow UDP on a specific port.
  - dest: 8.8.8.8
    ports: [53/udp]

  # 9. Host pattern wildcard: `*` must be a full DNS label. Matches
  # any immediate subdomain of github.com (api.github.com,
  # objects.github.com, etc.) but NOT the apex github.com itself.
  - "*.github.com"

  # 10. Any host: bare `*` allows any destination. Use with caution.
  # Here: GET requests to any host, on any TCP port, over HTTP or
  # HTTPS. Non-HTTP TCP and UDP still blocked.
  - dest: "*"
    http:
      - methods: [GET]

  # 11. Path glob: allow wildcard segments between slashes. In this case, it
  # permits clone, fetch and pull without permitting push. Each * matches one
  # nonempty segment of ASCII letters, digits or ._~- except for . and .. on
  # their own.
  - dest: https://github.com
    http:
      - methods: [GET, HEAD]
      - methods: [POST]
        paths: [!glob "/*/*/git-upload-pack"]

# Matching deny rules veto any allow rule.
deny:
  - dest: https://github.com
    http:
      - methods: [DELETE]
        paths: [/api]

# `args` lists raw arguments appended when creating the agent container.
# Environment variables are expanded ($VAR, ${VAR}). Each flag and
# its argument must be separate items.
args:
  - -e
  - MY_API_KEY=abc123
  - -v
  - $HOME/.aws:/home/agent/.aws:ro
  - -e
  - AWS_PROFILE=myprofile
```

See [`config.yaml`](config.yaml) for the full default allow list.

## Back matter

### See also

- https://github.com/trailofbits/claude-code-devcontainer
- https://github.com/RchGrav/claudebox
- https://github.com/anthropics/claude-code/tree/main/.devcontainer
- https://www.anthropic.com/engineering/claude-code-sandboxing

### To-do

- [ ] support Docker checkpoint
- [ ] optimize startup/teardown time
- [ ] support trusting specific CA certs
- [ ] return error messages from proxy
- [ ] add debug flag
- [ ] BYO container

<details><summary>Completed</summary>

- [x] require explicit trust/approval for workspace `.membrane.yaml`
- [x] replace Tracee sidecar with built-in eBPF probes
- [x] support wildcard hostnames
- [x] support HTTP filters on IP dest
- [x] detect HTTP(S) via bytes vs ports
- [x] support Docker-in-Docker on macOS
- [x] whitelist HTTPS paths/endpoints with L7 method/path filtering
- [x] pass config via CLI (in addition to file)
- [x] whitelist IPs and CIDRs
- [x] set custom DNS resolver
- [x] private per-session agent home initialized from agent-root
- [x] monitor agent with eBPF
- [x] specify allow rules at runtime
- [x] git-aware read-only mounts
- [x] refresh firewall on DNS resolution (dns-proxy)
- [x] quiet down logging a bit
- [x] make sealed/readonly configurable
- [x] allow reading from host stdin (to be used in pipeline)
- [x] auto-install prerequisites on first run

</details>
