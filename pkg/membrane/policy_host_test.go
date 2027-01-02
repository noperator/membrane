package membrane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hostFixtureCommand(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
}

// A valid runtime name alone cannot rule out host networking or disabled filters.
func TestCheckRunsc(t *testing.T) {
	dir := t.TempDir()
	hostFixtureCommand(t, dir, "docker", `printf '%s' "$TEST_RUNTIME"`)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	path, args, err := pinnedRunsc()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path string
		args []string
		ok   bool
	}{
		{path, args, true}, {"", nil, false}, {"/usr/bin/runc", args, false},
		{path, append(args, "--network=host"), false},
		{path, append(args, "--disable-seccomp"), false},
		{path, []string{strings.Join(args, " ")}, false},
	} {
		data, _ := json.Marshal(test.args)
		t.Setenv("TEST_RUNTIME", test.path+" "+string(data))
		if err := checkRunsc(); (err == nil) != test.ok {
			t.Errorf("registration %s %s: %v", test.path, data, err)
		}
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

// A previously installed regex grant alone cannot run the helper.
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
