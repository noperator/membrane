package membrane

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty/v2"
	"golang.org/x/term"
)

// writeNetworkRulesFile serialises allow and deny rules to a temp file and returns its path.
// The caller is responsible for removing the file when done.
func writeNetworkRulesFile(dir string, allow, deny []NetworkRule) (string, error) {
	f, err := os.CreateTemp(dir, "membrane-network-rules-*.json")
	if err != nil {
		return "", fmt.Errorf("create network rules file: %w", err)
	}
	if allow == nil {
		allow = []NetworkRule{}
	}
	if deny == nil {
		deny = []NetworkRule{}
	}
	err = json.NewEncoder(f).Encode(map[string][]NetworkRule{"allow": allow, "deny": deny})
	err = errors.Join(err, f.Close())
	if err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("write network rules file: %w", err)
	}
	return f.Name(), nil
}

type sessionNames struct {
	id               string
	agentContainer   string
	cgroupParent     string
	handlerContainer string
	linkContainer    string
	agentNetwork     string
	externalNetwork  string
	sessionVolume    string
	dir              string
	logsDir          string
	runtimeDir       string

	agentUID        int
	agentGID        int
	agentFileMounts []agentFileMount
	directoryMounts []directoryMount
	policyRoots     map[int]string
}

type agentFileMount struct{ source, destination string }

// --mount refuses missing bind sources, unlike -v which can create them. CSV
// encoding preserves source and destination paths as individual fields.
func directoryBind(source, destination string, readonly bool) string {
	fields := []string{"type=bind", "src=" + source, "dst=" + destination}
	if readonly {
		fields = append(fields, "readonly")
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(fields)
	w.Flush()
	return strings.TrimSuffix(b.String(), "\n")
}

// A reset must also find stopped sessions after an image rebuild, without
// touching other containers based on either image.
func sessionLabel(role string) string {
	return "io.membrane." + role + "=" + strconv.Itoa(os.Getuid())
}

func selectSessionCgroup(ctx context.Context, s *sessionNames) error {
	out, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.CgroupVersion}} {{.CgroupDriver}}").Output()
	if err != nil {
		return fmt.Errorf("inspect Docker cgroups: %w", err)
	}
	layout := strings.Fields(string(out))
	if len(layout) != 2 {
		return fmt.Errorf("unexpected Docker cgroup configuration: %q", out)
	}
	name := fmt.Sprintf("membraneu%ds%s", os.Getuid(), s.id)
	if runtime.GOOS == "darwin" {
		name = "membrane" + s.id
		if layout[1] == "cgroupfs" {
			name = "membrane-" + s.id
		}
	}
	switch layout[0] + " " + layout[1] {
	case "2 cgroupfs":
		s.cgroupParent = "/" + name
	case "2 systemd":
		// A systemd slice without hyphens is at the root.
		s.cgroupParent = name + ".slice"
	default:
		return fmt.Errorf("Membrane requires cgroup v2 with cgroupfs or systemd; Docker reports %q", layout[0]+" "+layout[1])
	}
	return nil
}

// createSessionCgroup establishes the scope before any container workload can
// run. The handler receives only this workload subtree for scoping and kill.
func createSessionCgroup(ctx context.Context, s *sessionNames) (func() error, error) {
	cleanup := func() error { return nil }
	if err := selectSessionCgroup(ctx, s); err != nil {
		return cleanup, err
	}
	cleanup = func() error {
		if err := runCgroupCommand(context.Background(), *s, "stop"); err != nil {
			return fmt.Errorf("remove session cgroup %s: %w", s.cgroupParent, err)
		}
		return nil
	}
	if err := runCgroupCommand(ctx, *s, "start"); err != nil {
		if ctx.Err() == nil {
			// A failed mkdir may mean the path already belongs to someone else.
			cleanup = func() error { return nil }
		}
		return cleanup, fmt.Errorf("pre-create session cgroup %s: %w", s.cgroupParent, err)
	}
	return cleanup, nil
}

func newSession(membraneDir, prefix string) (sessionNames, error) {
	if prefix != "" {
		if ok, _ := regexp.MatchString(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`, prefix); !ok {
			return sessionNames{}, fmt.Errorf("invalid container name prefix %q", prefix)
		}
		prefix += "-"
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return sessionNames{}, fmt.Errorf("generate session ID: %w", err)
	}
	id := hex.EncodeToString(b[:])
	s := sessionNames{
		id:               id,
		agentContainer:   prefix + "membrane-agent-" + id,
		handlerContainer: prefix + "membrane-handler-" + id,
		linkContainer:    "membrane-link-" + id,
		externalNetwork:  "membrane-external-" + id,
		sessionVolume:    "membrane-session-" + id,
		agentUID:         1000,
		agentGID:         1000,
	}
	// Native Linux binds need the caller's IDs. Desktop uses the image user.
	if runtime.GOOS == "linux" && os.Getuid() != 0 {
		s.agentUID = os.Getuid()
	}
	if runtime.GOOS == "linux" && os.Getgid() != 0 {
		s.agentGID = os.Getgid()
	}
	parent := filepath.Join(membraneDir, "sessions")
	if err := os.MkdirAll(parent, 0700); err != nil {
		return s, fmt.Errorf("create sessions directory: %w", err)
	}
	s.dir = filepath.Join(parent, id)
	s.logsDir = filepath.Join(s.dir, "logs")
	s.runtimeDir = filepath.Join(s.dir, "runtime")
	// Exclusive creation establishes ownership: never reuse an existing session.
	if err := os.Mkdir(s.dir, 0700); err != nil {
		return s, fmt.Errorf("create session directory: %w", err)
	}
	for _, dir := range []string{s.logsDir, s.runtimeDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			return s, fmt.Errorf("create session subdirectory: %w", err)
		}
	}
	return s, nil
}

// Each pair lives entirely in two private namespaces. Reusing this /30
// requires no host routes, IP forwarding rules or shared address allocator.
const (
	linkGateway = "198.18.0.1"
	linkAgent   = "198.18.0.2"
)

// runsc imports interfaces at startup. A networkless native container
// holds the namespace until the agent can join it. Only the short-lived
// setup process has NET_ADMIN there. PID 1 in its PID namespace belongs
// to the native handler, never to the host.
func connectAgent(ctx context.Context, s *sessionNames) error {
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--runtime=runc",
		"--name", s.linkContainer, "--label", sessionLabel("link"), "--network=none", "--read-only", "--cap-drop=ALL",
		"--security-opt=no-new-privileges", "--entrypoint=sleep", handlerImageName, "infinity").CombinedOutput()
	if err != nil {
		return fmt.Errorf("start network namespace holder: %s: %w", out, err)
	}
	id := strings.TrimSpace(string(out))
	if len(id) != 64 {
		return fmt.Errorf("unexpected namespace holder ID %q", id)
	}
	s.agentNetwork = "container:" + id
	out, err = exec.CommandContext(ctx, "docker", "run", "--rm", "--runtime=runc", "--read-only",
		"--cap-drop=ALL", "--cap-add=NET_ADMIN", "--security-opt=no-new-privileges",
		"--network="+s.agentNetwork, "--pid=container:"+s.handlerContainer,
		"--entrypoint=sh", handlerImageName, "-ec", `
        test -z "$(ip -o link show up | grep -v ': lo:')"
        test -z "$(ip route)"
        ip link add eth0 type veth peer name eth1
        ip link set eth1 netns 1
        ip link set eth0 mtu 1200 up
        ip addr add "$1/30" dev eth0
        `, "link", linkAgent).CombinedOutput()
	if err != nil {
		return fmt.Errorf("create private veth: %s: %w", out, err)
	}
	out, err = exec.CommandContext(ctx, "docker", "exec", s.handlerContainer, "sh", "-ec", `
        test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
        ip route get "$2" | grep -q ' via '
        ip link set eth1 mtu 1200 up
        ip addr add "$1/30" dev eth1
        ip route get "$2" | grep -q ' dev eth1 '
        `, "link", linkGateway, linkAgent).CombinedOutput()
	if err != nil {
		return fmt.Errorf("configure handler veth: %s: %w", out, err)
	}
	return nil
}

func startSession(ctx context.Context, s *sessionNames, cfg *config, policyFile string) (cleanup func() error, retErr error) {
	// Teardown owns processes, mounts and an open log. Repeated calls return the
	// original result without acting on released resources or recompressing logs.
	defer func() { cleanup = sync.OnceValue(cleanup) }()
	cleanupCgroup, cgroupErr := createSessionCgroup(ctx, s)
	cleanup = func() error {
		// Remove all workload processes before detaching BPF, including DinD.
		_ = exec.Command("docker", "rm", "-f", s.agentContainer).Run()
		if err := stopWorkload(*s); err != nil {
			return err
		}
		// Prevent a created container from starting after enforcement is released.
		out, err := exec.Command("docker", "container", "ls", "-aq", "--filter", "name=^/"+regexp.QuoteMeta(s.agentContainer)+"$").CombinedOutput()
		if err != nil || len(strings.TrimSpace(string(out))) != 0 {
			return fmt.Errorf("cannot confirm agent removal: %s (%v)", out, err)
		}
		_ = exec.Command("docker", "stop", "-t", "10", s.handlerContainer).Run()
		_ = exec.Command("docker", "rm", s.handlerContainer).Run()
		cgroupErr := cleanupCgroup()
		if out, err := exec.Command("docker", "rm", "-f", s.linkContainer).CombinedOutput(); err != nil && s.agentNetwork != "" {
			cgroupErr = errors.Join(cgroupErr, fmt.Errorf("remove network namespace holder: %s: %w", out, err))
		}
		_ = exec.Command("docker", "network", "rm", s.externalNetwork).Run()
		_ = exec.Command("docker", "volume", "rm", s.sessionVolume).Run()
		return cgroupErr
	}

	if cgroupErr != nil {
		return cleanupCgroup, cgroupErr
	}

	if out, err := exec.CommandContext(ctx, "docker", "volume", "create", "--label", sessionLabel("session"),
		s.sessionVolume).CombinedOutput(); err != nil {
		return cleanup, fmt.Errorf("create session volume %s: %s: %w",
			s.sessionVolume, out, err)
	}

	if out, err := exec.CommandContext(ctx, "docker", "network", "create", "--label", sessionLabel("external"),
		s.externalNetwork).CombinedOutput(); err != nil {
		return cleanup, fmt.Errorf("create network %s: %s: %w",
			s.externalNetwork, out, err)
	}

	networkRulesFile, err := writeNetworkRulesFile(s.runtimeDir, cfg.Allow, cfg.Deny)
	if err != nil {
		return cleanup, fmt.Errorf("write network rules file: %w", err)
	}
	prevCleanup := cleanup
	cleanup = func() error {
		err := prevCleanup()
		os.Remove(networkRulesFile)
		return err
	}

	handlerArgs := []string{
		"run", "-d", "--runtime=runc",
		"--name", s.handlerContainer, "--label", sessionLabel("handler"),
		"--cgroupns=private",
		"--network", s.externalNetwork,
		"--cap-add=NET_ADMIN",
		"--sysctl", "net.ipv4.ip_forward=1",
		"-v", s.sessionVolume + ":/membrane-session",
		"-v", networkRulesFile + ":/etc/membrane/network-rules.json:ro",
		"-e", "MEMBRANE_DNS_RESOLVER=" + cfg.dnsResolver(),
		"-e", "MEMBRANE_LINK_AGENT=" + linkAgent,
		"-e", fmt.Sprintf("MEMBRANE_SSL_INSECURE=%v", cfg.SSLInsecure),
	}

	handlerArgs = append(handlerArgs,
		"--mount", "type=bind,src="+sessionCgroupPath(*s)+",dst=/workload-cgroup",
		"-e", "MEMBRANE_TARGET_CGROUP=/workload-cgroup")
	readyTest := "-f"
	if policyFile != "" {
		// Older handlers touch an empty marker without checking the active LSMs.
		readyTest = "-s"
		handlerArgs = append(handlerArgs, "--cap-add=BPF", "--cap-add=PERFMON")
		roots := make([]int, 0, len(s.policyRoots))
		for root := range s.policyRoots {
			roots = append(roots, root)
		}
		sort.Ints(roots)
		for _, root := range roots {
			handlerArgs = append(handlerArgs, "--mount", directoryBind(s.policyRoots[root], "/policy-roots/"+strconv.Itoa(root), true))
		}
		handlerArgs = append(handlerArgs,
			"--mount", "type=bind,src=/sys/kernel/security/lsm,dst=/active-lsms,readonly",
			"-v", policyFile+":/etc/membrane/policy.json:ro",
			"-e", "MEMBRANE_POLICY_FILE=/etc/membrane/policy.json",
			"-e", "MEMBRANE_POLICY_ROOTS=/policy-roots")
	}

	if len(cfg.Publish) != 0 {
		var ports []string
		for _, mapping := range cfg.Publish {
			port := strconv.Itoa(int(mapping.port))
			if !slices.Contains(ports, port) {
				ports = append(ports, port)
			}
		}
		handlerArgs = append(handlerArgs, "-e", "MEMBRANE_PUBLISHED_PORTS="+strings.Join(ports, ","))
	}
	handlerArgs = append(handlerArgs, handlerImageName)

	if out, err := exec.CommandContext(ctx, "docker", handlerArgs...).CombinedOutput(); err != nil {
		return cleanup, fmt.Errorf("start handler: %s: %w", out, err)
	}

	// Keep handler logs readable during the session; gzip them on cleanup.
	logPath := filepath.Join(s.logsDir, handlerImageName+"-"+s.id+".log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return cleanup, fmt.Errorf("create handler log file: %w", err)
	}
	logCmd := exec.Command("docker", "logs", "-f", s.handlerContainer)
	logCmd.Stdout = logFile
	logCmd.Stderr = logFile
	if err := logCmd.Start(); err != nil {
		logFile.Close()
		return cleanup, fmt.Errorf("start handler log capture: %w", err)
	}

	prevCleanup2 := cleanup
	cleanup = func() error {
		err := prevCleanup2()
		_ = logCmd.Process.Kill()
		_ = logCmd.Wait()
		logErr := logFile.Close()
		if logErr == nil {
			logErr = gzipFile(logPath + ".gz")
		}
		if logErr == nil {
			logErr = os.Remove(logPath)
		}
		if logErr != nil {
			err = errors.Join(err, fmt.Errorf("retain handler log %s: %w", logPath, logErr))
		}
		return err
	}

	if err := connectAgent(ctx, s); err != nil {
		return cleanup, err
	}

	// Wait for handler readiness inside the container so each poll is local.
	// Bound both the CLI and the remote process, which can outlive docker exec.
	readyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(readyCtx, "docker", "exec", s.handlerContainer,
		"timeout", "30", "sh", "-ec", `until test "$1" /tmp/handler-ready; do sleep 0.1; done`,
		"wait-ready", readyTest).Run(); err != nil {
		if ctx.Err() != nil {
			return cleanup, ctx.Err()
		}
		logs, _ := exec.CommandContext(ctx, "docker", "logs", s.handlerContainer).CombinedOutput()
		return cleanup, fmt.Errorf(
			"handler exited or did not become ready within 30s (after an upgrade, rebuild membrane-handler): %w\nHandler logs:\n%s", err, logs)
	}

	if len(cfg.Publish) != 0 {
		if err := exec.CommandContext(ctx, "docker", "exec", s.handlerContainer,
			"/usr/local/bin/membrane-forward", "--check").Run(); err != nil {
			return cleanup, fmt.Errorf("handler lacks TCP publishing support; rebuild membrane-handler: %w", err)
		}
	}

	// An older addon silently treats a glob deny as a literal prefix.
	needsGlobs := false
	for _, network := range slices.Concat(cfg.Allow, cfg.Deny) {
		for _, rule := range network.HTTP {
			needsGlobs = needsGlobs || slices.ContainsFunc(rule.Paths, func(p PathRule) bool { return p.Glob })
		}
	}
	if needsGlobs {
		if err := exec.CommandContext(ctx, "docker", "exec", s.handlerContainer,
			"grep", "-qx", "path-glob", "/tmp/mitmproxy-addon-loaded").Run(); err != nil {
			return cleanup, fmt.Errorf("handler lacks HTTP path glob support; rebuild membrane-handler: %w", err)
		}
	}

	return cleanup, nil
}

// prepareAgent resolves mounts, stages persistent files and returns the Docker create arguments.
func prepareAgent(ctx context.Context, workspaceDir string, cfg *config, passthrough []string, s sessionNames) ([]string, error) {
	if s.cgroupParent == "" {
		return nil, errors.New("workload requires a pre-created session cgroup")
	}
	interactive := "-i"
	if term.IsTerminal(int(os.Stdin.Fd())) {
		interactive = "-it"
	}
	args := []string{"create", interactive, "--init", "--name", s.agentContainer}

	for _, arg := range cfg.Args {
		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--runtime", "--network", "--net", "--privileged", "--security-opt", "--entrypoint", "--ipc", "--pid", "--uts", "--userns", "--cgroupns", "--device", "--annotation":
			return nil, fmt.Errorf("agent isolation requires Membrane to control %s", flag)
		}
	}
	// The Docker guest seccomp profile blocks nested runc's session keyring.
	// runsc retains its own host filters on the sandbox and Gofer.
	args = append(args,
		"--cap-add=NET_ADMIN", "--cap-add=SYS_ADMIN", "--security-opt=seccomp=unconfined",
		"--cap-add=CAP_SETPCAP",
		"--network", s.agentNetwork,
		"-e", "MEMBRANE_GATEWAY="+linkGateway,
		"--workdir", workspaceDir,
	)
	for _, mount := range s.directoryMounts {
		// Docker honors mount modes; eBPF independently enforces the
		// filesystem policy, including through writable aliases.
		args = append(args, "--mount", directoryBind(mount.Path, mount.Path, mount.Mode == "ro"))
	}

	args = append(args, "-v", s.sessionVolume+":/membrane-session:ro")
	args = append(args,
		// CA trust for runtimes that don't use the system store by default
		"-e", "NODE_EXTRA_CA_CERTS=/membrane-session/ca.crt",
		"-e", "NODE_USE_SYSTEM_CA=1",
		"-e", "REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"-e", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"-e", "CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
	)

	// Let Docker parse explicit mounts, including volumes-from, tmpfs and
	// aliases through nested binds. Only explicit mounts suppress guidance.
	args = append(args, cfg.Args...)
	args = append(args, "--label", sessionLabel("agent"), "--runtime=membrane-runsc", "--cgroup-parent="+s.cgroupParent, "--rm=false")
	var destinations []string
	for _, mount := range s.directoryMounts {
		destinations = append(destinations, mount.Path)
	}
	image := agentImageName
	if len(cfg.Persist) != 0 || len(s.agentFileMounts) != 0 && slices.ContainsFunc(cfg.Args, func(a string) bool {
		return strings.HasPrefix(a, "-v") || strings.HasPrefix(a, "--volume") || strings.HasPrefix(a, "--mount") || strings.HasPrefix(a, "--tmpfs")
	}) {
		// Inspect explicit mounts first. Docker rejects duplicate targets at
		// create time, and a persistence bind would hide the image path we
		// need to validate. Pin the inspected image for the real workload.
		out, err := exec.CommandContext(ctx, "docker", append(args, image)...).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("create mount inspection container: %s: %w", out, err)
		}
		var plan []selection
		staged := filepath.Join(s.runtimeDir, "agent-root")
		err = inspectAgentRoot(ctx, s.agentContainer, func(root agentFilesystem) error {
			image, destinations = root.image, root.mounts
			plan, err = root.planPersistence(staged, cfg.Persist, s.agentFileMounts)
			return err
		})
		if removeErr := exec.Command("docker", "rm", "-v", s.agentContainer).Run(); err != nil || removeErr != nil {
			return nil, fmt.Errorf("inspect mount destinations: %w", errors.Join(err, removeErr))
		}
		mounts, err := s.stagePersistence(ctx, plan)
		if err != nil {
			return nil, fmt.Errorf("prepare session artifacts: %w", err)
		}
		for _, mount := range mounts {
			args = append(args, "--mount", directoryBind(mount.source, mount.destination, false))
			// A staged instruction can move with its persisted parent. Keep
			// binding the original file read-only at its container path.
			for i, file := range s.agentFileMounts {
				if within(file.destination, mount.destination) && file.source == filepath.Join(staged, file.destination) {
					s.agentFileMounts[i].source = filepath.Join(s.dir, "artifacts", file.destination)
				}
			}
		}
	}
files:
	for _, file := range s.agentFileMounts {
		for _, destination := range destinations {
			if within(file.destination, destination) {
				continue files
			}
		}
		args = append(args, "--mount", directoryBind(file.source, file.destination, true))
	}
	if title := os.Getenv("MEMBRANE_TITLE"); title != "" {
		args = append(args, "-e", "MEMBRANE_TITLE="+title)
	}

	// Use the same caller identity for the private template and the workload.
	if runtime.GOOS == "darwin" {
		args = append(args, "-e", "MEMBRANE_MACOS_DOCKER_DESKTOP=1")
		// Only authorize the exact roots selected for this session. Avoid
		// invoking Git as root or modifying any user configuration.
		n := 0
		for _, mount := range s.directoryMounts {
			if _, err := os.Lstat(filepath.Join(mount.Path, ".git")); err == nil && !strings.HasSuffix(mount.Path, "/*") {
				args = append(args, "-e", fmt.Sprintf("GIT_CONFIG_KEY_%d=safe.directory", n), "-e", fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", n, mount.Path))
				n++
			}
		}
		if n != 0 {
			args = append(args, "-e", "GIT_CONFIG_COUNT="+strconv.Itoa(n))
		}
	}
	args = append(args, "-e", fmt.Sprintf("MEMBRANE_AGENT_ID=%d:%d", s.agentUID, s.agentGID))

	// Image name.
	args = append(args, image)

	// Passthrough args (non-flag arguments to membrane binary).
	args = append(args, passthrough...)

	return args, nil
}

// gzipFile compresses a closed handler log.
func gzipFile(dst string) (retErr error) {
	in, err := os.Open(strings.TrimSuffix(dst, ".gz"))
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, in.Close()) }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, out.Close()) }()
	gz := gzip.NewWriter(out)
	defer func() { retErr = errors.Join(retErr, gz.Close()) }()
	_, err = io.Copy(gz, in)
	return err
}

// runAgent keeps the existing terminal proxy for start/attach and stops the
// workload if its handler exits. Creation never executes image code.
func runAgent(ctx context.Context, s sessionNames, args []string) (retErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Watch required services throughout preparation, which can take longer
	// than container creation. A failed handler must cancel copy-in too.
	setupCtx, cancelSetup := context.WithCancel(ctx)
	defer cancelSetup()
	waitCtx, cancel := context.WithCancel(context.Background())
	handlerDone := make(chan error, 1)
	waitFinished := make(chan struct{})
	var handlerErr error
	defer func() {
		cancel()
		<-waitFinished
		if handlerErr == nil {
			select {
			case handlerErr = <-handlerDone:
			default:
			}
		}
		if handlerErr != nil {
			logs, _ := exec.Command("docker", "logs", s.handlerContainer).CombinedOutput()
			handlerErr = fmt.Errorf("%w\nHandler logs:\n%s", handlerErr, logs)
			// ExitError keeps the workload status at the CLI. Report the service
			// failure separately so that a concurrent exit cannot hide its cause.
			fmt.Fprintf(os.Stderr, "membrane: %v\n", handlerErr)
			retErr = errors.Join(retErr, handlerErr)
		}
	}()
	go func() {
		defer close(waitFinished)
		out, err := exec.CommandContext(waitCtx, "docker", "wait", s.handlerContainer).CombinedOutput()
		if waitCtx.Err() == nil {
			handlerDone <- fmt.Errorf("handler exited during session: %s (%v)", strings.TrimSpace(string(out)), err)
			cancelSetup()
		}
	}()
	if out, err := exec.CommandContext(setupCtx, "docker", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("create agent: %s: %w", out, err)
	}
	if err := copyAgentRoot(setupCtx, filepath.Join(s.runtimeDir, "agent-root"), s.agentContainer, s.agentUID, s.agentGID); err != nil {
		return fmt.Errorf("prepare agent filesystem: %w", err)
	}
	// Check Docker's effective settings after parsing any additional arguments.
	settings, err := exec.CommandContext(setupCtx, "docker", "inspect", "-f",
		`{{.HostConfig.Runtime}} {{.HostConfig.CgroupParent}} {{.HostConfig.NetworkMode}} {{.HostConfig.Privileged}} {{.Path}}`, s.agentContainer).Output()
	if err != nil || strings.TrimSpace(string(settings)) != "membrane-runsc "+s.cgroupParent+" "+s.agentNetwork+" false /usr/local/bin/entrypoint.sh" {
		return fmt.Errorf("unexpected agent isolation settings: %q (%v)", settings, err)
	}
	if err := setupCtx.Err(); err != nil {
		return err
	}
	agentDone := make(chan error, 1)
	go func() { agentDone <- execDocker([]string{"start", "--attach", "--interactive", s.agentContainer}) }()
	verifyCtx, cancelVerify := context.WithTimeout(setupCtx, 25*time.Second)
	defer cancelVerify()
	if err := verifyRuntime(verifyCtx, s); err != nil {
		_ = exec.Command("docker", "kill", s.agentContainer).Run()
		select {
		case <-agentDone:
		case <-time.After(5 * time.Second):
		}
		return fmt.Errorf("verify gVisor runtime: %w", err)
	}
	retErr, handlerErr = waitForAgent(ctx, s, agentDone, handlerDone)
	return retErr
}

// Keep the workload's exit code separate from a concurrent handler failure
// so runAgent can report the service logs regardless of which exited first.
func waitForAgent(ctx context.Context, s sessionNames, agentDone, handlerDone <-chan error) (error, error) {
	select {
	case err := <-agentDone:
		running, inspectErr := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", s.handlerContainer).Output()
		if inspectErr != nil || strings.TrimSpace(string(running)) != "true" {
			return err, errors.New("handler failed during session")
		}
		return err, nil
	case handlerErr := <-handlerDone:
		_ = exec.Command("docker", "kill", s.agentContainer).Run()
		err := stopWorkload(s)
		select {
		case agentErr := <-agentDone:
			return errors.Join(agentErr, err), handlerErr
		case <-time.After(30 * time.Second):
			return errors.Join(err, errors.New("timed out waiting for workload attachment to exit")), handlerErr
		}
	case <-ctx.Done():
		_ = exec.Command("docker", "stop", "-t", "2", s.agentContainer).Run()
		if err := <-agentDone; err != nil {
			return err, nil
		}
		return ctx.Err(), nil
	}
}

// ExitError carries the exit code from the attached Docker process.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("docker exited with code %d", e.Code)
}

// execDocker runs docker as a child process, proxies the terminal,
// forwards signals, and returns the child's exit code.
//
// When stdin is a terminal the child gets a PTY (interactive mode).
// Otherwise stdin/stdout/stderr are wired directly so that output can
// be captured by scripts and tools like GNU parallel.
func execDocker(args []string) error {
	done := make(chan struct{})
	defer close(done)
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return fmt.Errorf("docker not found in PATH: %w", err)
	}

	interactive := term.IsTerminal(int(os.Stdin.Fd()))

	if !interactive {
		cmd := exec.Command(dockerPath, args...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start docker: %w", err)
		}

		// Forward SIGINT, SIGTERM, and SIGHUP to the child process.
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		defer signal.Stop(sigCh)
		go func() {
			for {
				select {
				case sig := <-sigCh:
					_ = cmd.Process.Signal(sig)
				case <-done:
					return
				}
			}
		}()

		if err := cmd.Wait(); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return &ExitError{Code: exitErr.ExitCode()}
			}
			return fmt.Errorf("docker run: %w", err)
		}
		return nil
	}

	// Interactive path: allocate a PTY.
	cmd := exec.Command(dockerPath, args...)

	ptmx, err := pty.Start(cmd)
	if err != nil {
		return fmt.Errorf("start docker: %w", err)
	}
	defer ptmx.Close()

	// Propagate terminal resize events.
	resizeCh := make(chan os.Signal, 1)
	signal.Notify(resizeCh, syscall.SIGWINCH)
	defer signal.Stop(resizeCh)
	go func() {
		for {
			select {
			case <-resizeCh:
				if ws, err := pty.GetsizeFull(os.Stdin); err == nil {
					_ = pty.Setsize(ptmx, ws)
				}
			case <-done:
				return
			}
		}
	}()
	resizeCh <- syscall.SIGWINCH // set initial size

	// Put the host terminal into raw mode; restore on exit.
	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("set terminal raw mode: %w", err)
	}
	defer func() { _ = term.Restore(fd, oldState) }()

	// Forward SIGINT, SIGTERM, and SIGHUP to the child process.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	go func() {
		for {
			select {
			case sig := <-sigCh:
				_ = cmd.Process.Signal(sig)
			case <-done:
				return
			}
		}
	}()

	// Proxy I/O between the host terminal and the PTY.
	go func() { _, _ = io.Copy(ptmx, os.Stdin) }()
	_, _ = io.Copy(os.Stdout, ptmx)

	// Wait for the child to exit.
	if err := cmd.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &ExitError{Code: exitErr.ExitCode()}
		}
		return fmt.Errorf("docker run: %w", err)
	}
	return nil
}
