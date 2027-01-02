package membrane

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/term"
)

// ensureDeps checks that all required dependencies are installed,
// configured, and running. Runs at startup after ensureRepo.
func ensureDeps(repoDir string) error {
	var err error
	if runtime.GOOS == "darwin" {
		err = ensureDepsDarwin(repoDir)
	} else {
		err = ensureDepsLinux(repoDir)
	}
	if err != nil {
		return err
	}
	if err := checkRunsc(); err != nil {
		script := "scripts/install-linux.sh"
		if runtime.GOOS == "darwin" {
			script = "scripts/install-macos.sh"
		}
		if err := offerInstall(err.Error(), script, repoDir); err != nil {
			return err
		}
		return checkRunsc()
	}
	return nil
}

func ensureDepsDarwin(repoDir string) error {
	if err := checkBinary("docker", "scripts/install-macos.sh", repoDir); err != nil {
		return err
	}
	out, err := exec.Command("docker", "info", "--format", "{{.OperatingSystem}} {{.CgroupDriver}} {{.CgroupVersion}}").Output()
	if err != nil || strings.TrimSpace(string(out)) != "Docker Desktop cgroupfs 2" {
		return fmt.Errorf("start Docker Desktop with cgroup v2 and cgroupfs (desktop-linux)")
	}
	return nil
}

// ensureDepsLinux checks Linux-specific deps: docker CLI,
// cgroup permissions and Docker daemon running.
func ensureDepsLinux(repoDir string) error {
	// Phase 1: Installation
	if err := checkBinary("docker", "scripts/install-linux.sh", repoDir); err != nil {
		return err
	}

	// Phase 2: Running — inspect runtime registration only after Docker is up.
	if err := exec.Command("docker", "info").Run(); err != nil {
		if err := offerStart(
			"Docker is not running.",
			func() error {
				return exec.Command("sudo", "systemctl", "start", "docker").Run()
			},
		); err != nil {
			return err
		}
	}

	// Check for partial installations before creating a session.
	if os.Geteuid() != 0 {
		grant := fmt.Sprintf("/etc/sudoers.d/membrane-%d", os.Getuid())
		if err := checkCgroupSetup(cgroupHelper, grant); err != nil {
			// Updates can be disabled or fail while the checkout is still old.
			if _, statErr := os.Stat(filepath.Join(repoDir, "scripts/membrane-cgroup")); statErr != nil {
				return fmt.Errorf("%w; update the Membrane checkout at %s before running scripts/install-linux.sh", err, repoDir)
			}
			if err := offerInstall(err.Error(), "scripts/install-linux.sh", repoDir); err != nil {
				return err
			}
			if err := checkCgroupSetup(cgroupHelper, grant); err != nil {
				return fmt.Errorf("incomplete Linux setup: %w", err)
			}
		}
	}
	return nil
}

func checkCgroupSetup(helper, grant string) error {
	info, err := os.Stat(helper)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o005 != 0o005 {
		return fmt.Errorf("missing or unusable cgroup helper %s", helper)
	}
	// Some administrators restrict traversal of sudoers.d. Leave the
	// effective permission check to the actual noninteractive invocation.
	info, err = os.Stat(grant)
	if !os.IsPermission(err) && (err != nil || !info.Mode().IsRegular()) {
		return fmt.Errorf("missing or unusable cgroup authorization %s", grant)
	}
	return nil
}

// checkBinary checks if a binary is in PATH. If not, offers to run
// the install script.
func checkBinary(name, installScript, repoDir string) error {
	if _, err := exec.LookPath(name); err != nil {
		return offerInstall(
			fmt.Sprintf("%s not found.", name),
			installScript,
			repoDir,
		)
	}
	return nil
}

// Embed the installer pin so an updated checkout cannot change which
// runtime an existing CLI accepts.
//
//go:embed runsc.json
var runscManifest []byte

func pinnedRunsc() (string, []string, error) {
	var pin struct {
		Version     string
		Paths       map[string]string
		RuntimeArgs []string
	}
	if err := json.Unmarshal(runscManifest, &pin); err != nil {
		return "", nil, err
	}
	path := strings.ReplaceAll(pin.Paths[runtime.GOOS], "{version}", pin.Version)
	if path == "" || pin.Version == "" || len(pin.RuntimeArgs) == 0 {
		return "", nil, fmt.Errorf("missing gVisor pin for %s", runtime.GOOS)
	}
	return path, pin.RuntimeArgs, nil
}

func checkRunsc() error {
	path, args, err := pinnedRunsc()
	if err != nil {
		return err
	}
	out, err := exec.Command("docker", "info", "--format", `{{with index .Runtimes "membrane-runsc"}}{{.Path}} {{json .Args}}{{end}}`).Output()
	if err != nil {
		return fmt.Errorf("docker info failed: %w", err)
	}
	flags, _ := json.Marshal(args)
	if strings.TrimSpace(string(out)) != path+" "+string(flags) {
		return fmt.Errorf("membrane-runsc is missing or misconfigured in Docker")
	}
	return nil
}

// offerInstall prints a message and asks the user if they want to run
// the install script. If yes, runs it. If no, returns an error so
// membrane exits cleanly.
func offerInstall(problem, script, repoDir string) error {
	scriptPath := filepath.Join(repoDir, script)
	if _, err := os.Stat(scriptPath); err != nil {
		return fmt.Errorf("%s; install script unavailable at %s — update the Membrane checkout at %s", problem, scriptPath, repoDir)
	}
	if script == "scripts/install-linux.sh" && os.Geteuid() != 0 && !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("%s; run bash %s", problem, scriptPath)
	}

	fmt.Fprintf(os.Stderr, "%s\nRun %s to fix this? [y/N] ", problem, script)
	if !confirm() {
		return fmt.Errorf("dependency check failed: %s", problem)
	}

	cmd := exec.Command("bash", scriptPath)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("install script failed: %w", err)
	}

	return nil
}

// offerStart prints a message and asks the user if they want to start
// the dependency. If yes, runs the start function. If no, returns an
// error.
func offerStart(problem string, start func() error) error {
	fmt.Fprintf(os.Stderr, "%s\nStart it now? [y/N] ", problem)
	if !confirm() {
		return fmt.Errorf("dependency check failed: %s", problem)
	}

	if err := start(); err != nil {
		return fmt.Errorf("failed to start: %w", err)
	}

	return nil
}

// confirm reads a y/Y from stdin. Returns false for anything else.
func confirm() bool {
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return false
	}
	r := strings.TrimSpace(scanner.Text())
	return r == "y" || r == "Y"
}
