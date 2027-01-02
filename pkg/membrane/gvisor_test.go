//go:build gvisor

package membrane

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Host LSM hooks can miss guest-only operations. Exercise real inode policy
// and the handler boundary including a privileged nested workload.
func TestSandboxIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if runtime.GOOS == "darwin" {
		t.Setenv("DOCKER_CONTEXT", "desktop-linux")
	}
	if err := checkRunsc(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0755); err != nil {
		t.Fatal(err)
	}
	before := make(map[string]os.FileInfo)
	for _, name := range []string{"sealed", "readonly", "ordinary"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
		before[name], err = os.Stat(filepath.Join(work, name))
		if err != nil {
			t.Fatal(err)
		}
	}
	build := exec.CommandContext(ctx, "go", "build", "-o", filepath.Join(work, "probe"), "../../scripts/testdata/gvisor-probe.go")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v\n%s", err, out)
	}
	s.directoryMounts = []directoryMount{{Path: work, Mode: "rw"}}
	s.policyRoots = map[int]string{0: work}
	policy, err := writePolicyFile(s.runtimeDir, []filesystemPolicyEntry{
		{Path: "sealed", Mode: policySealed}, {Path: "readonly", Mode: policyReadonly},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config{Allow: []NetworkRule{{Type: "cidr", CIDR: "0.0.0.0/0", Ports: []portRule{{Port: 31001, Proto: "udp"}}}}}
	// Repeat after teardown to catch writeback delayed past guest exit.
	checkHost := func(stage string) {
		t.Helper()
		for _, name := range []string{"sealed", "readonly"} {
			want := name
			path := filepath.Join(work, name)
			if data, err := os.ReadFile(path); err != nil || string(data) != want {
				t.Errorf("host %s after %s: got %q, %v, want %q", name, stage, data, err, want)
			}
			after, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			initial := before[name]
			old, now := initial.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
			if !os.SameFile(initial, after) || initial.Size() != after.Size() || initial.Mode() != after.Mode() ||
				!initial.ModTime().Equal(after.ModTime()) || old.Uid != now.Uid || old.Gid != now.Gid {
				t.Errorf("host %s metadata changed after %s", name, stage)
			}
			if name == "readonly" {
				f, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				fresh, err := syscall.Mmap(int(f.Fd()), 0, len(want), syscall.PROT_READ, syscall.MAP_SHARED)
				f.Close()
				if err != nil || string(fresh) != want {
					t.Fatalf("host mapping after %s: %q, %v", stage, fresh, err)
				}
				if err := syscall.Munmap(fresh); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	cleanup, err := startSession(ctx, &s, cfg, policy)
	defer func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
		checkHost("teardown")
	}()
	if err != nil {
		t.Fatal(err)
	}
	args, err := prepareAgent(ctx, work, &config{}, []string{"sh", "-ec", "test $(id -u) -ne 0; ./probe agent; touch /tmp/agent-ready; exec sleep 180"}, s)
	if err != nil {
		t.Fatal(err)
	}
	docker(args...)
	docker("start", s.agentContainer)
	if err := verifyRuntime(ctx, s); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if exec.CommandContext(ctx, "docker", "exec", s.agentContainer, "test", "-f", "/tmp/agent-ready").Run() == nil {
			break
		}
		if i >= 200 || docker("inspect", "-f", "{{.State.Running}}", s.agentContainer) != "true" {
			t.Fatalf("agent initialization failed: %s", docker("logs", s.agentContainer))
		}
		time.Sleep(100 * time.Millisecond)
	}

	checkHost("non-root agent")
	if data, err := os.ReadFile(filepath.Join(work, "ordinary")); err != nil || string(data) != "agent" {
		t.Fatalf("non-root write: %q %v", data, err)
	}
	if t.Failed() {
		return
	}

	// A peer on the external bridge records delivery even if a reply is lost.
	peer := docker("run", "-d", "--network", s.externalNetwork, "--entrypoint=python3", handlerImageName, "-u", "-c", `
import select, socket
icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
sockets = [icmp]
for port in (31001, 31002, 53):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('', port))
    sockets.append(s)
while True:
    for s in select.select(sockets, [], [])[0]:
        data, addr = s.recvfrom(128)
        if s is icmp:
            print("unexpected ICMP", addr)
            continue
        print(s.getsockname()[1], data)
        s.sendto(b'pong', addr)
`)
	defer func() {
		if out, err := exec.Command("docker", "rm", "-f", peer).CombinedOutput(); err != nil {
			t.Errorf("remove UDP peer: %v %s", err, out)
		}
	}()
	ip := docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", peer)
	// Guest root may rearrange its own routes, but the only connected
	// peer must still be the handler. The witness also catches lost replies.
	docker("exec", s.agentContainer, "ip", "route", "replace", ip+"/32", "via", linkGateway, "dev", "eth0")
	// Inner host networking must still use the outer sandbox's network.
	var deliveries string
	for _, stage := range []string{"outer", "bridge", "host"} {
		args := []string{"exec", s.agentContainer, "./probe", stage, ip}
		if stage != "outer" {
			args = []string{"exec", s.agentContainer, "bash", "-euc", `
if [ "$2" = bridge ]; then
dockerd --version
runc --version
docker info --format 'storage={{.Driver}} runtime={{.DefaultRuntime}}' || { cat /var/log/dockerd.log; exit 1; }
tar cf - probe | docker import - probe
fi
docker run --rm --runtime=runc --privileged --network="$2" -v "$PWD:/work" -w /work probe /probe "$2" "$1"
`, "probe", ip, stage}
		}
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		t.Logf("%s: %s", stage, out)
		if err != nil {
			t.Errorf("%s: %v", stage, err)
		}
		checkHost(stage)
		deliveries += "31001 b'" + stage + "'\n"
		if logs := docker("logs", peer); logs != strings.TrimSpace(deliveries) {
			t.Errorf("unexpected external delivery after %s: %s", stage, logs)
		}
		if data, err := os.ReadFile(filepath.Join(work, "ordinary")); err != nil || string(data) != stage {
			t.Errorf("host ordinary: got %q, %v, want %q", data, err, stage)
		}
		if t.Failed() {
			return
		}
	}

	// Change only the disposable guest. A missing reply alone cannot prove
	// that the handler rejected a forged source on an otherwise allowed port.
	docker("exec", s.agentContainer, "sh", "-ec", `
ip addr add 192.0.2.10/32 dev eth0
iptables-legacy -t nat -F POSTROUTING
python3 - "$1" <<'PYTHON'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.0.2.10", 0))
s.sendto(b"wrong-source", (sys.argv[1], 31001))
PYTHON
`, "probe", ip)
	docker("exec", s.handlerContainer, "sh", "-ec", `
timeout 5 sh -ec 'until nft list chain ip membrane verify-peer | grep -Eq "counter packets [1-9]"; do sleep .1; done'
`)
	if logs := docker("logs", peer); logs != strings.TrimSpace(deliveries) {
		t.Errorf("unexpected external delivery after changing guest address: %s", logs)
	}
}
