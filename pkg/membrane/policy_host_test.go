package membrane

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func hostFixtureCommand(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestCheckSysboxServices(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native host command fixture")
	}
	for _, test := range []struct{ name, runtimes, states, want string }{
		{"healthy", "runc\nsysbox-runc\n", "active\nactive\nactive\n", ""},
		{"unregistered", "runc\n", "", "not registered"},
		{"similarly named runtime", "other-sysbox-runc\n", "", "not registered"},
		{"dead component", "sysbox-runc\n", "active\nfailed\nactive\n", "backing Sysbox services are unavailable"},
		{"missing units", "sysbox-runc\n", "unknown\nunknown\nunknown\n", "backing Sysbox services are unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			hostFixtureCommand(t, dir, "docker", `printf '%s' "$TEST_RUNTIMES"`)
			// systemctl is-active succeeds if any of the requested units is active.
			hostFixtureCommand(t, dir, "systemctl", `printf '%s' "$TEST_STATES"`)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("TEST_RUNTIMES", test.runtimes)
			t.Setenv("TEST_STATES", test.states)
			err := checkSysbox()
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("want %q, got %v", test.want, err)
			}
		})
	}
}

// A failed or ambiguous read must never authorize detaching enforcement.
func TestWorkloadEmptyRequiresValidEvents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cgroup.events")
	reject := func() {
		t.Helper()
		if empty, err := workloadEmpty(dir); empty || err == nil {
			t.Fatalf("accepted invalid cgroup state: empty=%v err=%v", empty, err)
		}
	}
	reject() // missing
	for _, data := range []string{
		"", "frozen 0\n", "populated\n", "populated 2\n", "populated 0 extra\n",
		"populated 0\npopulated 0\n", "populated 0\npopulated 1\n",
		"populated 0\nfrozen 2\n", "populated 0\nnew_counter ?\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		reject()
	}
	// New counters and field ordering must not prevent a verified drain.
	for value, wantEmpty := range map[string]bool{"0": true, "1": false} {
		data := "frozen 0\npopulated " + value + "\nnew_counter 42\n"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if empty, err := workloadEmpty(dir); err != nil || empty != wantEmpty {
			t.Fatalf("events %q: empty=%v err=%v", data, empty, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// A directory produces a read error even when tests run as root.
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	reject()
}

// A previously installed Sysbox or regex grant alone cannot run the helper.
// Restricted sudoers.d traversal must not cause repeated installation offers.
func TestCgroupSetup(t *testing.T) {
	dir := t.TempDir()
	helper := filepath.Join(dir, "membrane-cgroup")
	grant := filepath.Join(dir, "membrane-1000")
	if err := os.WriteFile(grant, nil, 0440); err != nil {
		t.Fatal(err)
	}
	if err := checkCgroupSetup(helper, grant); err == nil {
		t.Fatal("accepted a grant without the helper")
	}
	if err := os.WriteFile(helper, nil, 0755); err != nil {
		t.Fatal(err)
	}
	if err := checkCgroupSetup(helper, grant); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(grant); err != nil {
		t.Fatal(err)
	}
	if err := checkCgroupSetup(helper, grant); err == nil {
		t.Fatal("accepted missing grant")
	}
	if os.Geteuid() != 0 {
		private := filepath.Join(dir, "sudoers.d")
		if err := os.Mkdir(private, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(private, 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkCgroupSetup(helper, filepath.Join(private, "grant")); err != nil {
			t.Fatal(err)
		}
	}
}
