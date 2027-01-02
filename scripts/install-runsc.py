"""Install and verify the pinned distribution before registering the named runtime."""

import bz2
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time


def docker(*args, **kwargs):
    return subprocess.check_output(["docker", *args], **kwargs).decode().strip()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def install_linux(directory, archive, hashes):
    # Install alongside previous versions. Never repair an unexpected tree
    # in place or execute a pre-existing binary before verifying it.
    if not directory.exists() and not directory.is_symlink():
        with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
            stage = Path(tmp) / directory.name
            (stage / "gvisor-bin").mkdir(parents=True)
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                for member in tar:
                    if member.isfile():
                        (stage / member.name).write_bytes(tar.extractfile(member).read())
            for path in [stage, *stage.rglob("*")]:
                path.chmod(0o755)
            stage.rename(directory)

    require(not directory.is_symlink() and directory.is_dir(), f"Unsafe runtime directory {directory}")
    paths = {str(p.relative_to(directory)) for p in directory.rglob("*")}
    require(paths == {*hashes, "gvisor-bin"}, f"Unexpected files in {directory}")
    for name in [".", *paths]:
        path = directory / name
        info = path.lstat()
        kind = stat.S_IFREG if name in hashes else stat.S_IFDIR
        require(info.st_uid == info.st_gid == 0 and info.st_mode == kind | 0o755,
                f"Unexpected type, ownership or permissions on {path}")
        if name in hashes:
            require(hashlib.sha256(path.read_bytes()).hexdigest() == hashes[name], f"Checksum mismatch for {path}")
    return subprocess.check_output([directory / "runsc", "--version"], text=True)


def install_desktop(directory, archive, hashes):
    volume = directory.parent.name
    native = ["run", "--rm", "--runtime=runc", "--network=none", "--read-only", "--cap-drop=ALL",
              "--security-opt=no-new-privileges"]
    docker(*native, "--mount", "type=bind,src=/sys/kernel/security/lsm,dst=/lsm,readonly", image,
           "sh", "-ec", "test -r /sys/kernel/btf/vmlinux && grep -qw bpf /lsm")
    mount = f"type=volume,src={volume},dst=/runtime,volume-nocopy"
    created = volume not in docker("volume", "ls", "-q").splitlines()
    if created:
        docker("volume", "create", "--label", "membrane.runsc="+version, volume)
    data = json.loads(docker("volume", "inspect", volume))[0]
    require(data["Driver"] == "local" and not data.get("Options") and data["Mountpoint"] == str(directory)
            and (data.get("Labels") or {}).get("membrane.runsc") == version, "Unexpected Docker runtime volume.")
    try:
        if created:
            docker(*native, "-i", "--mount", mount, "-w", "/runtime", image, "sh", "-ec",
                   'test -z "$(ls -A)"; tar -xof -; chmod 755 . runsc containerd-shim-runsc-v1 gvisor-bin gvisor-bin/*',
                   input=archive)
        check = [*native, "--mount", mount+",readonly", "-w", "/runtime", image]
        listing = docker(*check, "sh", "-ec",
                         r'find . -exec stat -c "%u:%g:%a %n" {} \;').splitlines()
        expected = [".", "./gvisor-bin", *("./"+path for path in hashes)]
        require(sorted(listing) == sorted("0:0:755 "+p for p in expected),
                "Unexpected volume files, ownership or permissions.")
        manifest = "".join(f"{digest}  {path}\n" for path, digest in hashes.items())
        print(docker(*native, "-i", "--mount", mount+",readonly", "-w", "/runtime", image,
                     "sha256sum", "-c", "-", input=manifest.encode()))
        return docker(*check, "./runsc", "--version")
    except BaseException:
        if created:
            docker("volume", "rm", volume)
        raise


desktop = sys.argv[1] == "darwin"
pin = json.loads((Path(__file__).resolve().parents[1] / "pkg/membrane/runsc.json").read_bytes())
version = pin["version"]
template = pin["paths"][sys.argv[1]]
name = "membrane-runsc"
entry = dict(path=template.format(version=version), runtimeArgs=pin["runtimeArgs"])
image = "busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
if desktop:
    require("admin" in subprocess.check_output(["id", "-Gn"]).decode().split(), "A Mac administrator must install the runtime.")
    require(docker("context", "inspect", "desktop-linux", "-f", "{{.Endpoints.docker.Host}}").startswith("unix://"),
            "Expected a local Docker Desktop socket.")
config = Path.home() / ".docker/daemon.json" if desktop else Path("/etc/docker/daemon.json")
info = json.loads(docker("info", "--format", "{{json .}}"))
if desktop:
    require(info["OperatingSystem"] == "Docker Desktop" and info["CgroupDriver"] == "cgroupfs",
            "Docker Desktop with cgroupfs is required.")
require(str(info["CgroupVersion"]) == "2", "Docker must use cgroup v2.")
arch = info["Architecture"]
require(arch in pin["sha256"], f"Unsupported architecture {arch}")
config.parent.mkdir(exist_ok=True)
for path in (config.parent, config):
    require(not path.is_symlink(), f"Refusing symlink {path}")
    if path.exists():
        require(path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o022, f"Unsafe permissions on {path}")
original = config.read_bytes() if config.exists() else None
settings = json.loads(original if original is not None else b"{}")
runtimes = settings.setdefault("runtimes", {})
require(info["DefaultRuntime"] != name and settings.get("default-runtime") != name,
        "Membrane cannot be the default runtime.")
require(name not in info["Runtimes"] or name in runtimes, "Runtime already registered outside daemon.json.")
if name in runtimes and runtimes[name] != entry:
    # Allow upgrades only from the exact versioned layout we manage.
    pattern = re.escape(template).replace(re.escape("{version}"), r"([0-9]{8}\.[0-9]+)")
    previous = re.fullmatch(pattern, runtimes[name].get("path", ""))
    require(previous and previous[1] != version and set(runtimes[name]) == {"path", "runtimeArgs"},
            "Refusing to replace a conflicting runtime configuration.")

url = f"https://github.com/gvisor/gvisor/releases/download/release-{version}/gvisor-{arch}.tar.bz2"
bundle = subprocess.check_output(["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL", url])
require(hashlib.sha256(bundle).hexdigest() == pin["sha256"][arch], "Unexpected gVisor archive checksum.")
archive = bz2.decompress(bundle)
hashes = {}
with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
    for member in tar:
        if member.isdir():
            continue
        path = Path(member.name)
        require(member.isfile() and path.parent in (Path("."), Path("gvisor-bin")) and ".." not in path.parts,
                f"Unexpected archive member {member.name}")
        hashes[str(path)] = hashlib.sha256(tar.extractfile(member).read()).hexdigest()
install = install_desktop if desktop else install_linux
output = install(Path(entry["path"]).parent, archive, hashes)
require("runsc version release-"+version in output.splitlines(), "Unexpected runtime version.")

if runtimes.get(name) != entry:
    runtimes[name] = entry
    with tempfile.TemporaryDirectory(dir=config.parent) as tmp:
        new = Path(tmp) / "daemon.json"
        new.write_text(json.dumps(settings, indent=2) + "\n")
        if original is not None:
            new.chmod(stat.S_IMODE(config.stat().st_mode))
        if not desktop:
            subprocess.run(["dockerd", "--validate", "--config-file", new], check=True)
        require((config.read_bytes() if config.exists() else None) == original, "daemon.json changed during setup.")
        os.replace(new, config)

fmt = '{{with index .Runtimes "membrane-runsc"}}{{.Path}} {{json .Args}}{{end}}'
expected = entry["path"] + " " + json.dumps(entry["runtimeArgs"], separators=(",", ":"))
if docker("info", "--format", fmt) != expected:
    if desktop:
        print("Registration saved. Restart Docker Desktop when safe, then rerun Membrane.")
        sys.exit(0)
    subprocess.run(["systemctl", "reload", "docker"], check=True)
    for _ in range(30):
        if docker("info", "--format", fmt) == expected:
            break
        time.sleep(.2)
    else:
        sys.exit("Docker did not register membrane-runsc.")
docker("run", "--rm", "--network=none", "--runtime="+name, image, "true")
print("Membrane gVisor runtime ready.")
