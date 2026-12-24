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
