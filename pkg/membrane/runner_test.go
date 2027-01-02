package membrane

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAgentDockerArguments(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	workspace := filepath.Join(t.TempDir(), "workspace with spaces")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	workspace, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config{Args: []string{"--cgroup-parent=/configured-parent", "--rm"}}
	// A merged readonly workspace must reach Docker without losing its workdir
	// or adding a second bind for the same destination.
	for _, test := range []struct{ parent, mode string }{{"/membrane-test", "rw"}, {"/membrane-test", "ro"}, {"", "rw"}} {
		parent := test.parent
		mounts, _, err := resolveMountsWithWarnings(t, workspace, []directoryMount{{Path: ".", Mode: test.mode}})
		if err != nil {
			t.Fatal(err)
		}
		mounts = append(mounts, directoryMount{Path: "/extra with spaces", Mode: "ro"})
		args, err := prepareAgent(context.Background(), workspace, cfg, nil,
			sessionNames{cgroupParent: parent, directoryMounts: mounts})
		if parent == "" {
			if err == nil {
				t.Fatal("accepted a workload without a session cgroup")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "empty-file") || strings.Contains(joined, "empty-dir") {
			t.Fatalf("per-path filesystem policy mount returned: %v", args)
		}
		mount := slices.Index(args, "--mount")
		workdir := slices.Index(args, "--workdir")
		wantBind := "type=bind,src=" + workspace + ",dst=" + workspace
		if test.mode == "ro" {
			wantBind += ",readonly"
		}
		if mount < 0 || args[mount+1] != wantBind || strings.Count(joined, "dst="+workspace) != 1 || workdir < 0 || args[workdir+1] != workspace {
			t.Fatalf("workspace mount and working directory must preserve the host path: %v", args)
		}
		if !slices.Contains(args, "type=bind,src=/extra with spaces,dst=/extra with spaces,readonly") {
			t.Fatalf("missing readonly additional mount argument: %v", args)
		}
		if args[0] != "create" || !slices.Contains(args, "--runtime=membrane-runsc") || !strings.Contains(joined, "--cgroup-parent="+parent) {
			t.Fatalf("missing sandbox create/parent: %v", args)
		}
		if strings.LastIndex(joined, "--cgroup-parent=") != strings.Index(joined, "--cgroup-parent="+parent) {
			t.Fatalf("configuration overrode session parent: %v", args)
		}
		// Private state must survive workload exit until owned cleanup runs;
		// a legacy home bind would also silently restore previous agent writes.
		if strings.Contains(joined, ":/home/agent") || slices.Index(args, "--rm=false") < slices.Index(args, "--rm") {
			t.Fatalf("private home or explicit removal was overridden: %v", args)
		}
	}
}

// Copy-in can outlast handler readiness. Required-service death must interrupt
// preparation and retain the actual failure, never launch an unprotected agent.
func TestHandlerFailureDuringAgentPreparation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TEST_ROOT", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	hostFixtureCommand(t, dir, "docker", `
case "$1" in
  logs) echo "dns-proxy exited unexpectedly" ;;
  create) exit 0 ;;
  inspect) touch "$TEST_ROOT/copying"; exec sleep 30 ;;
  wait) while [ ! -e "$TEST_ROOT/copying" ]; do sleep .01; done; echo 137 ;;
  start) touch "$TEST_ROOT/started" ;;
esac`)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := runAgent(ctx, sessionNames{handlerContainer: "handler", agentContainer: "agent"}, []string{"create"})
	if err == nil || !strings.Contains(err.Error(), "handler exited during session: 137") || !strings.Contains(err.Error(), "dns-proxy exited unexpectedly") || ctx.Err() != nil {
		t.Fatalf("handler failure did not interrupt copy-in: %v (context %v)", err, ctx.Err())
	}
	if _, err := os.Stat(filepath.Join(dir, "started")); !os.IsNotExist(err) {
		t.Fatal("workload started after handler failure")
	}
}

// Handler death can race with workload exit. Preserve both the workload status
// and service diagnostics regardless of which waiter completes first.
func TestHandlerFailurePreservesWorkloadExit(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	hostFixtureCommand(t, dir, "docker", `
case "$1" in
  inspect) echo false ;;
  kill) exit 0 ;;
  *) exit 92 ;;
esac`)
	agent, handler := make(chan error, 1), make(chan error, 1)
	agent <- &ExitError{Code: 37}
	handler <- errors.New("handler exited during session")
	err, serviceErr := waitForAgent(context.Background(), sessionNames{agentContainer: "agent", handlerContainer: "handler"}, agent, handler)
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 37 || serviceErr == nil {
		t.Fatalf("lost workload or service failure: %v, %v", err, serviceErr)
	}
}

// An old or damaged image must fail with a rebuild command before user code can
// run. Exercise the launcher, including cancellation of its handler watcher.
func TestAgentRequiresStartupManifest(t *testing.T) {
	for _, mode := range []string{"missing", "invalid-tar", "symlink", "incomplete", "invalid-path"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TEST_ROOT", dir)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			if mode != "missing" {
				f, err := os.Create(filepath.Join(dir, "manifest.tar"))
				if err != nil {
					t.Fatal(err)
				}
				if mode == "invalid-tar" {
					_, err = f.WriteString("not an archive")
				} else {
					data := "/usr/local/share/membrane/startup-paths\n/usr/local/bin/entrypoint.sh\n"
					if mode == "invalid-path" {
						data += "/usr/local/share/membrane/accounts\n/usr/sbin/iptables-legacy\n../outside\n"
					}
					header := &tar.Header{Name: "startup-paths", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(data))}
					if mode == "symlink" {
						header.Typeflag, header.Linkname, header.Size, data = tar.TypeSymlink, "/untrusted", 0, ""
					}
					tw := tar.NewWriter(f)
					if err = tw.WriteHeader(header); err == nil {
						_, err = tw.Write([]byte(data))
					}
					if closeErr := tw.Close(); err == nil {
						err = closeErr
					}
				}
				if closeErr := f.Close(); err == nil {
					err = closeErr
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			hostFixtureCommand(t, dir, "docker", `
case "$1" in
  create) exit 0 ;;
  inspect) echo '[{"ID":"agent","State":{"Status":"created"}}]' ;;
  cp) test "$2" = 'agent:/usr/local/share/membrane/startup-paths' || exit 99
      cat "$TEST_ROOT/manifest.tar" ;;
  wait) exec sleep 30 ;;
  start) touch "$TEST_ROOT/started" ;;
  *) exit 99 ;;
esac`)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := runAgent(ctx, sessionNames{handlerContainer: "handler", agentContainer: "agent"}, []string{"create"})
			if err == nil || !strings.Contains(err.Error(), "startup path") || !strings.Contains(err.Error(), "docker build -t membrane-agent docker/agent") || ctx.Err() != nil {
				t.Fatalf("missing actionable manifest failure: %v (context %v)", err, ctx.Err())
			}
			if _, err := os.Stat(filepath.Join(dir, "started")); !os.IsNotExist(err) {
				t.Fatal("workload started without a valid startup manifest")
			}
		})
	}
}

// Exercise startup arguments and teardown through fixture Docker/host commands.
// No real cgroup, network, container, or sudo operation is performed.
func TestSessionScopeAndTeardown(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native host command fixtures")
	}
	for _, mode := range []string{"network-only", "policy", "link-failure", "old-addon", "kill-failure", "drain-failure", "rm-failure", "unauthorized"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("HOME", dir)
			t.Setenv("TEST_ROOT", dir)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("MODE", mode)
			driver := "cgroupfs"
			name := fmt.Sprintf("membraneu%ds0123456789abcdef", os.Getuid())
			if mode == "policy" {
				driver = "systemd"
				name += ".slice"
			}
			t.Setenv("DRIVER", driver)
			path := filepath.Join(dir, name)
			t.Setenv("TEST_CGROUP", path)
			root, command := cgroupRoot, cgroupExec
			t.Cleanup(func() { cgroupRoot, cgroupExec = root, command })
			cgroupRoot = dir
			cgroupExec = func(ctx context.Context, program string, args ...string) *exec.Cmd {
				if os.Geteuid() != 0 {
					if program != "/usr/bin/sudo" || len(args) != 6 || !slices.Equal(args[:4], []string{"-kn", "--", "/usr/libexec/membrane-cgroup", driver}) || args[5] != "0123456789abcdef" {
						t.Fatalf("unexpected privileged invocation: %s %q", program, args)
					}
					program, args = args[4], nil
				}
				return exec.CommandContext(ctx, "host", append([]string{program}, args...)...)
			}
			hostFixtureCommand(t, dir, "host", `
set -eu
if [ "$MODE" = unauthorized ]; then echo denied >&2; exit 1; fi
case "$*" in
  start|"/usr/bin/mkdir $TEST_CGROUP"|"/usr/bin/systemctl start ${TEST_CGROUP##*/}")
    mkdir "$TEST_CGROUP"
    echo 'populated 0' > "$TEST_CGROUP/cgroup.events" ;;
  stop|"/usr/bin/rmdir $TEST_CGROUP"|"/usr/bin/systemctl stop ${TEST_CGROUP##*/}")
    echo remove-cgroup >> "$TEST_ROOT/calls" ;;
  kill|"/usr/bin/tee $TEST_CGROUP/cgroup.kill")
    if [ "$1" != kill ]; then read -r value && [ "$value" = 1 ] || exit 98; fi
    echo kill-and-drain >> "$TEST_ROOT/calls"
    if [ "$MODE" = kill-failure ]; then exit 1; fi
    if [ "$MODE" = drain-failure ]; then echo invalid; else echo 'populated 0'; fi > "$TEST_CGROUP/cgroup.events" ;;
  *) exit 99 ;;
esac`)
			hostFixtureCommand(t, dir, "docker", `
echo "docker $*" >> "$TEST_ROOT/calls"
case "$1 $2" in
  'info --format') echo "2 $DRIVER" ;;
  'rm -f') if [ "$MODE" = rm-failure ]; then exit 1; fi ;;
  'container ls') if [ "$MODE" = rm-failure ]; then echo agent; fi ;;
  'run -d') case "$*" in *--network=none*) printf '%064d\n' 1; exit ;; esac; printf '%s\n' "$@" > "$TEST_ROOT/handler-args" ;;
  'run --rm') if [ "$MODE" = link-failure ]; then exit 1; fi ;;
  'exec handler') if [ "$MODE" = old-addon ] && [ "$3" = grep ]; then exit 1; fi ;;
  'logs -f') exec sleep 300 ;;
  'inspect -f') echo 172.20.0.2 ;;
esac`)
			s, err := newSession(filepath.Join(dir, ".membrane"), "")
			if err != nil {
				t.Fatal(err)
			}
			s.id, s.agentContainer, s.handlerContainer = "0123456789abcdef", "agent", "handler"
			s.linkContainer, s.externalNetwork, s.sessionVolume = "internal", "external", "session"
			s.policyRoots = map[int]string{0: dir, 2: "/extra with spaces"}
			policy := ""
			if mode == "policy" {
				policy = filepath.Join(dir, "policy.json")
			}
			cfg := &config{}
			// An already-installed handler may ignore glob denies even after reporting ready.
			if mode == "old-addon" {
				cfg, err = parseConfig("fixture", []byte(`deny: [{dest: example.org, http: [{paths: [!glob "/private/*"]}]}]`))
				if err != nil {
					t.Fatal(err)
				}
			}
			cleanup, err := startSession(context.Background(), &s, cfg, policy)
			// Interrupted link setup must tear down its holder without creating an agent.
			if mode == "link-failure" {
				cleanupErr := cleanup()
				calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
				if cleanupErr != nil || err == nil || !strings.Contains(err.Error(), "create private veth") ||
					!strings.Contains(string(calls), "docker rm -f internal") || strings.Contains(string(calls), "docker create") {
					t.Fatalf("unsafe link failure: %v %v %s", err, cleanupErr, calls)
				}
				return
			}
			if mode == "old-addon" {
				if cleanupErr := cleanup(); cleanupErr != nil || err == nil || !strings.Contains(err.Error(), "rebuild membrane-handler") {
					t.Fatalf("unsafe legacy handler startup: %v (cleanup %v)", err, cleanupErr)
				}
				return
			}
			if mode == "unauthorized" {
				if err == nil || !strings.Contains(err.Error(), "denied") || (os.Geteuid() != 0 && !strings.Contains(err.Error(), "install-linux.sh")) {
					t.Fatalf("missing setup diagnostic: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			args, err := os.ReadFile(filepath.Join(dir, "handler-args"))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"--runtime=runc", "--cgroupns=private", "type=bind,src=" + path + ",dst=/workload-cgroup", "MEMBRANE_TARGET_CGROUP=/workload-cgroup"} {
				if !strings.Contains(string(args), want) {
					t.Errorf("missing scoped mount setting %q: %s", want, args)
				}
			}
			for _, forbidden := range []string{"/policy-pins", "/sys/fs/bpf", "MEMBRANE_POLICY_PINS", ":/sys/fs/cgroup"} {
				if strings.Contains(string(args), forbidden) {
					t.Errorf("unexpected handler setting %q: %s", forbidden, args)
				}
			}
			if strings.Contains(string(args), "--cap-add=BPF") != (mode == "policy") {
				t.Errorf("BPF capabilities do not match requested features: %s", args)
			}
			if mode == "policy" {
				for _, want := range []string{"type=bind,src=" + dir + ",dst=/policy-roots/0,readonly", "type=bind,src=/extra with spaces,dst=/policy-roots/2,readonly", "MEMBRANE_POLICY_ROOTS=/policy-roots"} {
					if !strings.Contains(string(args), want) {
						t.Errorf("missing trusted root %q: %s", want, args)
					}
				}
			}
			if mode != "network-only" {
				if err := os.WriteFile(filepath.Join(path, "cgroup.events"), []byte("populated 1\nfrozen 0\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err = cleanup()
			calls, readErr := os.ReadFile(filepath.Join(dir, "calls"))
			if readErr != nil {
				t.Fatal(readErr)
			}
			// A second teardown must neither touch released resources nor try to
			// recompress an already retained log. Failed teardown stays fail-closed.
			again := cleanup()
			after, readErr := os.ReadFile(filepath.Join(dir, "calls"))
			if readErr != nil || again != err || string(after) != string(calls) {
				t.Fatalf("repeated cleanup changed resources/result: first=%v second=%v read=%v\n%s", err, again, readErr, after)
			}
			if strings.Contains(string(calls), "kill-and-drain") != (mode != "network-only") {
				t.Fatalf("unexpected conditional kill: %s", calls)
			}
			if mode == "kill-failure" || mode == "drain-failure" || mode == "rm-failure" {
				if err == nil || strings.Contains(string(calls), "docker stop") || strings.Contains(string(calls), "remove-cgroup") {
					t.Fatalf("released security resources without draining: %v\n%s", err, calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			last := -1
			for _, step := range []string{"docker rm -f agent", "kill-and-drain", "docker stop -t 10 handler", "docker rm handler", "remove-cgroup", "docker rm -f internal", "docker network rm external", "docker volume rm session"} {
				if step == "kill-and-drain" && mode == "network-only" {
					continue
				}
				next := strings.Index(string(calls), step)
				if next <= last {
					t.Fatalf("teardown step %q missing/out of order:\n%s", step, calls)
				}
				last = next
			}
		})
	}
}

// Session inputs can contain credentials. Distinct private directories must
// survive another session's runtime cleanup without losing retained outputs.
func TestSessionFilesIsolation(t *testing.T) {
	dir := t.TempDir()
	first, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := newSession(dir, "app.1")
	if err != nil {
		t.Fatal(err)
	}
	// Prefixes identify containers only. Session resources keep their stable names.
	if first.agentContainer != "membrane-agent-"+first.id || first.handlerContainer != "membrane-handler-"+first.id ||
		second.agentContainer != "app.1-membrane-agent-"+second.id || second.handlerContainer != "app.1-membrane-handler-"+second.id ||
		second.linkContainer != "membrane-link-"+second.id || filepath.Base(second.dir) != second.id {
		t.Fatal("unexpected session names")
	}
	for _, prefix := range []string{"-bad", "a/b", "a b", ".bad", "x$"} {
		if _, err := newSession(dir, prefix); err == nil {
			t.Errorf("accepted prefix %q", prefix)
		}
	}
	if first.id == second.id || first.dir == second.dir {
		t.Fatal("sessions share an identity or directory")
	}
	for _, s := range []sessionNames{first, second} {
		for _, path := range []string{s.dir, s.logsDir, s.runtimeDir} {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0700 {
				t.Fatalf("session directory is not private: %s (%v)", path, err)
			}
		}
		network, err := writeNetworkRulesFile(s.runtimeDir, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := writePolicyFile(s.runtimeDir, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{network, policy} {
			info, err := os.Stat(path)
			if err != nil || filepath.Dir(path) != s.runtimeDir || info.Mode().Perm() != 0600 {
				t.Fatalf("generated input is not private session data: %s (%v)", path, err)
			}
		}
		log := filepath.Join(s.logsDir, "handler.log")
		if err := os.WriteFile(log, []byte(s.id), 0600); err != nil {
			t.Fatal(err)
		}
		if err := gzipFile(log + ".gz"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(first.runtimeDir); err != nil {
		t.Fatal(err)
	}
	for _, s := range []sessionNames{first, second} {
		log := filepath.Join(s.logsDir, "handler.log.gz")
		info, err := os.Stat(log)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("retained log is not private: %s (%v)", log, err)
		}
		f, err := os.Open(log)
		if err != nil {
			t.Fatal(err)
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		data, err := io.ReadAll(gz)
		gz.Close()
		f.Close()
		if err != nil || string(data) != s.id {
			t.Fatalf("retained log damaged or overwritten: %q (%v)", data, err)
		}
	}
	entries, err := os.ReadDir(second.runtimeDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("cleanup affected the other session: %v (%v)", entries, err)
	}
}

// A partial bind failure must release previous listeners. An idle client
// must not keep teardown waiting for stdin or outlive the handler session.
func TestPublishedConnectionLifecycle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	hostFixtureCommand(t, dir, "docker", `
case "$*" in
  'exec -i app-membrane-handler-test /usr/local/bin/membrane-forward 198.18.0.2:8080')
    while read -r line; do printf '%x\r\n%s\r\n' "${#line}" "$line"; done ;;
  *) exit 99 ;;
esac`)
	s := sessionNames{agentContainer: "app-membrane-agent-test", handlerContainer: "app-membrane-handler-test"}
	probe, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	m := publication{host: probe.Addr().(*net.TCPAddr).AddrPort(), port: 8080}
	probe.Close()
	if closeAll, err := publishPorts(context.Background(), s, []publication{m, m}); err == nil {
		closeAll()
		t.Fatal("conflicting publications succeeded")
	}
	closeAll, err := publishPorts(context.Background(), s, []publication{m})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll()
	c, err := net.DialTimeout("tcp4", m.host.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{"first", "second"} {
		if _, err := io.WriteString(c, payload+"\n"); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != payload {
			t.Fatalf("echo: %q (%v)", got, err)
		}
	}
	closeAll()
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("client not closed: %v", err)
	}
	if c, err := net.DialTimeout("tcp4", m.host.String(), time.Second); err == nil {
		c.Close()
		t.Fatal("listener survived teardown")
	}
}
