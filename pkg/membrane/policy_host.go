package membrane

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	cgroupRoot = "/sys/fs/cgroup"
	cgroupExec = exec.CommandContext
)

func sessionCgroupPath(s sessionNames) string {
	return cgroupRoot + "/" + strings.TrimPrefix(s.cgroupParent, "/")
}

const cgroupHelper = "/usr/libexec/membrane-cgroup"

// Desktop has no host shell. A one-shot native helper manages only the
// generated session cgroup. It has no network, host PIDs or user mounts.
func desktopCgroup(args ...string) []string {
	return append([]string{"run", "--rm", "--runtime=runc", "--network=none", "--cgroupns=host",
		"--read-only", "--cap-drop=ALL", "--cap-add=DAC_OVERRIDE", "--cap-add=SYS_ADMIN",
		"--mount", "type=bind,src=/sys/fs/cgroup,dst=/sys/fs/cgroup",
		"--entrypoint", args[0], handlerImageName}, args[1:]...)
}

func runCgroupCommand(ctx context.Context, s sessionNames, op string) error {
	driver := "cgroupfs"
	if strings.HasSuffix(s.cgroupParent, ".slice") {
		driver = "systemd"
	}
	var cmd *exec.Cmd
	hint := ""
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		// Ignore cached credentials so missing authorization fails immediately.
		cmd = cgroupExec(ctx, "/usr/bin/sudo", "-kn", "--", cgroupHelper, driver, op, s.id)
		hint = " (check sudoers authorization with bash ~/.membrane/src/scripts/install-linux.sh)"
	} else {
		// Direct root and the Desktop VM need no installed helper.
		var args []string
		switch {
		case op == "kill":
			args = []string{"/usr/bin/tee", sessionCgroupPath(s) + "/cgroup.kill"}
		case driver == "systemd":
			args = []string{"/usr/bin/systemctl", op, s.cgroupParent}
		case op == "start":
			args = []string{"/usr/bin/mkdir", sessionCgroupPath(s)}
		case runtime.GOOS == "darwin":
			// A Desktop restart can remove cgroups before reset runs.
			args = []string{"sh", "-ec", `test ! -d "$1" || rmdir "$1"`, "stop", sessionCgroupPath(s)}
		default:
			args = []string{"/usr/bin/rmdir", sessionCgroupPath(s)}
		}
		if runtime.GOOS == "darwin" {
			args = append([]string{"docker"}, desktopCgroup(args...)...)
		}
		cmd = cgroupExec(ctx, args[0], args[1:]...)
		if op == "kill" {
			cmd.Stdin = strings.NewReader("1\n")
		}
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w%s", strings.TrimSpace(string(out)), err, hint)
	}
	return nil
}

// Only a valid populated field proves the entire subtree is empty.
func workloadEmpty(path string) (bool, error) {
	data, err := os.ReadFile(path + "/cgroup.events")
	if err != nil {
		return false, err
	}
	var populated string
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return false, fmt.Errorf("malformed %s/cgroup.events entry: %q", path, line)
		}
		key, value := fields[0], fields[1]
		if (key == "populated" || key == "frozen") && value != "0" && value != "1" {
			return false, fmt.Errorf("invalid %s flag in %s/cgroup.events: %q", key, path, value)
		}
		if key == "populated" {
			if populated != "" {
				return false, fmt.Errorf("duplicate populated entry in %s/cgroup.events", path)
			}
			populated = value
		} else if _, err := strconv.ParseUint(value, 10, 64); err != nil {
			return false, fmt.Errorf("malformed %s/cgroup.events entry: %q", path, line)
		}
	}
	if populated == "" {
		return false, fmt.Errorf("missing populated entry in %s/cgroup.events", path)
	}
	return populated == "0", nil
}

func stopWorkload(s sessionNames) error {
	if s.cgroupParent == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := sessionCgroupPath(s)
	if runtime.GOOS == "darwin" {
		// Drain even if the handler has already died.
		const script = `
test -d "$1"
echo 1 > "$1/cgroup.kill"
while grep -q '^populated 1$' "$1/cgroup.events"; do sleep 0.05; done
grep -q '^populated 0$' "$1/cgroup.events"
`
		cmd := exec.CommandContext(ctx, "docker", desktopCgroup("sh", "-euc", script, "drain", path)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("kill and drain workload subtree: %s: %w", out, err)
		}
		return nil
	}

	// Even if the first read failed, attempt recovery independently of Docker
	// and the handler. Never release enforcement without confirming the drain.
	if empty, _ := workloadEmpty(path); empty {
		return nil
	}
	if err := runCgroupCommand(ctx, s, "kill"); err != nil {
		return fmt.Errorf("kill workload subtree: %w", err)
	}
	for {
		empty, err := workloadEmpty(path)
		if err != nil || empty {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("drain workload subtree: %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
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
