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

func runCgroupCommand(ctx context.Context, input string, args ...string) error {
	hint := ""
	if runtime.GOOS == "darwin" {
		args = append([]string{"colima", "ssh", "--profile", "membrane", "--", "sudo", "-n", "--"}, args...)
	} else {
		args[0] = "/usr/bin/" + args[0]
		if os.Geteuid() != 0 {
			// Ignore cached credentials so missing authorization always fails immediately.
			args = append([]string{"/usr/bin/sudo", "-kn", "--"}, args...)
			hint = " (check sudoers authorization with bash ~/.membrane/src/scripts/install-linux.sh)"
		}
	}
	cmd := cgroupExec(ctx, args[0], args[1:]...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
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
		// Send the script over stdin to preserve quoting across Colima SSH.
		const script = `
test -d "$1"
echo 1 > "$1/cgroup.kill"
while grep -q '^populated 1$' "$1/cgroup.events"; do sleep 0.05; done
grep -q '^populated 0$' "$1/cgroup.events"
`
		if err := runCgroupCommand(ctx, script, "sh", "-seu", "--", path); err != nil {
			return fmt.Errorf("kill and drain workload subtree: %w", err)
		}
		return nil
	}

	// Even if the first read failed, attempt recovery independently of Docker
	// and the handler. Never release enforcement without confirming the drain.
	if empty, _ := workloadEmpty(path); empty {
		return nil
	}
	if err := runCgroupCommand(ctx, "1\n", "tee", path+"/cgroup.kill"); err != nil {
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
