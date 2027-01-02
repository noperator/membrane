package membrane

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// verifyRuntime runs while the entrypoint waits on the read-only session volume.
// Only the Docker host can see the real sandbox and Gofer processes.
func verifyRuntime(ctx context.Context, s sessionNames) error {
	var pids []string
	for {
		out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Status}} {{.State.Pid}}", s.agentContainer, s.handlerContainer).Output()
		if err != nil {
			return err
		}
		pids = strings.Fields(string(out))
		if len(pids) != 4 || pids[2] != "running" || (pids[0] != "created" && pids[0] != "running") {
			return fmt.Errorf("unexpected container states: %s", out)
		}
		if pids[0] == "running" && pids[1] != "0" {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}

	// Read the cgroup's process list rather than collecting command lines
	// for unrelated workloads. The handler must be outside the session.
	args := []string{"/usr/bin/python3", "-I", "-", sessionCgroupPath(s), pids[1], pids[3]}
	if runtime.GOOS == "darwin" {
		args = append([]string{"docker", "run", "--rm", "--runtime=runc", "--network=none", "--read-only",
			"--pid=host", "--cgroupns=host", "--cap-drop=ALL", "--security-opt=no-new-privileges",
			"--mount", "type=bind,src=/sys/fs/cgroup,dst=/sys/fs/cgroup,readonly", "-i",
			"--entrypoint", args[0], handlerImageName}, args[1:]...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(`
from pathlib import Path
import sys
root, sandbox, handler = sys.argv[1:]
def program(pid):
    return Path('/proc', pid, 'cmdline').read_bytes().split(b'\0', 1)[0].split(b' ', 1)[0].split(b'/')[-1]
if program(handler) != b'bash':
    sys.exit('expected native handler')
# Linux capability numbers in the pinned runtime's host allowlists.
CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID = range(5)
SYS_CHROOT, SYS_PTRACE = 18, 19
directfs = sum(1 << cap for cap in (CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID))
limits = {b'runsc-gofer': directfs | (1 << SYS_CHROOT),
          b'runsc-sandbox': directfs | (1 << SYS_PTRACE)}
found = set()
for procs in Path(root).rglob('cgroup.procs'):
    for pid in procs.read_text().split():
        if pid == handler:
            sys.exit('handler shares workload cgroup')
        try:
            name = program(pid)
            if name not in limits:
                continue
            if name == b'runsc-sandbox' and pid != sandbox:
                sys.exit('unexpected sandbox PID')
            status = dict(line.split(':', 1) for line in Path('/proc', pid, 'status').read_text().splitlines())
            if any(int(status[key], 16) & ~limits[name] for key in ('CapEff', 'CapPrm', 'CapBnd')):
                sys.exit('unexpected host capabilities for PID ' + pid)
            if status['Seccomp'].strip() != '2':
                sys.exit('missing host seccomp filter for PID ' + pid)
            found.add(name)
        except (FileNotFoundError, ProcessLookupError):
            continue
if found != limits.keys():
    sys.exit('cannot confirm sandbox and Gofer under ' + root)
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("host process inspection: %s: %w", out, err)
	}
	if out, err := exec.CommandContext(ctx, "docker", "exec", s.handlerContainer, "touch", "/membrane-session/runtime-ready").CombinedOutput(); err != nil {
		return fmt.Errorf("release agent: %s: %w", out, err)
	}
	return nil
}
