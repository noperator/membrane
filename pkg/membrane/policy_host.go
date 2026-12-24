package membrane

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func dockerHostCommand(ctx context.Context, args ...string) *exec.Cmd {
	if runtime.GOOS == "darwin" {
		return exec.CommandContext(ctx, "colima", append([]string{"ssh", "--profile", "membrane", "--", "sudo", "-n", "--"}, args...)...)
	}
	if os.Geteuid() == 0 {
		return exec.CommandContext(ctx, args[0], args[1:]...)
	}
	// Let sudo authenticate via the controlling terminal. Stdin may carry a host script.
	return exec.CommandContext(ctx, "sudo", append([]string{"--"}, args...)...)
}

func sessionCgroupPath(s sessionNames) string {
	return "/sys/fs/cgroup/" + strings.TrimPrefix(s.cgroupParent, "/")
}

// Send scripts over stdin: Colima/SSH command forwarding need not preserve a
// multi-line shell program as one argument. Session paths are positional data.
func dockerHostScript(ctx context.Context, script string, args ...string) *exec.Cmd {
	cmd := dockerHostCommand(ctx, append([]string{"sh", "-seu", "--"}, args...)...)
	cmd.Stdin = strings.NewReader(script)
	return cmd
}

// An empty parent alone is insufficient: kill and drain the entire subtree.
func stopWorkload(s sessionNames) error {
	if s.cgroupParent == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const script = `
test -d "$1"
echo 1 > "$1/cgroup.kill"
while grep -q '^populated 1$' "$1/cgroup.events"; do sleep 0.05; done
grep -q '^populated 0$' "$1/cgroup.events"
`
	if out, err := dockerHostScript(ctx, script, sessionCgroupPath(s)).CombinedOutput(); err != nil {
		return fmt.Errorf("kill and drain workload subtree: %s: %w", out, err)
	}
	return nil
}

func writePolicyFile(dir string, entries []filesystemPolicyEntry) (string, error) {
	f, err := os.CreateTemp(dir, "membrane-policy-*.json")
	if err != nil {
		return "", err
	}
	err = json.NewEncoder(f).Encode(entries)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
