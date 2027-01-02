package membrane

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/creack/pty/v2"
)

func TestWriteDefaultFiles(t *testing.T) {
	for _, configState := range []string{"missing", "file", "symlink"} {
		for _, agentsState := range []string{"missing", "file", "symlink"} {
			t.Run(configState+"/"+agentsState, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Mkdir(filepath.Join(dir, "src"), 0755); err != nil {
					t.Fatal(err)
				}
				states := map[string]string{"config.yaml": configState, "agent-root/etc/membrane/AGENTS.md": agentsState}
				for name, state := range states {
					if err := os.WriteFile(filepath.Join(dir, "src", filepath.Base(name)), []byte("shipped "+name), 0644); err != nil {
						t.Fatal(err)
					}
					dest := filepath.Join(dir, name)
					if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
						t.Fatal(err)
					}
					if state == "symlink" {
						if err := os.Symlink(filepath.Base(name)+".user", dest); err != nil {
							t.Fatal(err)
						}
						dest += ".user"
					}
					if state != "missing" {
						if err := os.WriteFile(dest, []byte("user "+name), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				for start := 0; start < 2; start++ {
					if err := writeDefaultFiles(dir); err != nil {
						t.Fatal(err)
					}
					for name, state := range states {
						want := "user " + name
						if state == "missing" {
							want = "shipped " + name
						}
						data, err := os.ReadFile(filepath.Join(dir, name))
						if err != nil || string(data) != want {
							t.Fatalf("%s on start %d: %q, %v", name, start, data, err)
						}
						if state == "symlink" {
							target, err := os.Readlink(filepath.Join(dir, name))
							if err != nil || target != filepath.Base(name)+".user" {
								t.Fatalf("replaced symlink %s: %s, %v", name, target, err)
							}
						}
						// A subsequent repository update must not refresh either copy.
						if err := os.WriteFile(filepath.Join(dir, "src", filepath.Base(name)), []byte("updated"), 0644); err != nil {
							t.Fatal(err)
						}
					}
				}
			})
		}
	}
}

// Reset must include stopped containers, preserve records for ci, and name the data d will destroy.
// Only temporary files and fixture Docker commands are used, never real state.
func TestResetRetainedState(t *testing.T) {
	for _, component := range []string{"ci", "d", "", "decline"} {
		t.Run(component, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("HOME", dir)
			t.Setenv("TEST_ROOT", dir)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			hostFixtureCommand(t, dir, "docker", `
echo "$*" >> "$TEST_ROOT/calls"
case "$1" in
  ps) test "$2 $3" = '-a -q' || exit 91
      printf '%s\n' running stopped ;;
  network) if [ "$2" = ls ]; then echo stale-net; fi ;;
  volume) test "$2" = ls ;;
  rm|rmi) exit 0 ;;
  *) exit 92 ;;
esac`)
			files := []string{"config.yaml", "trusted-workspaces.yaml", "agent-root/home/agent/.codex/auth.json",
				"sessions/old/artifacts/home/agent/secret", "sessions/old/logs/trace.gz", "home/legacy"}
			for _, name := range append(files, "../workspace/.membrane.yaml") {
				path := filepath.Join(dir, ".membrane", name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			// A read-only artifact can block reset. Its links must never grant
			// reset permission to change directories outside Membrane.
			if component == "d" {
				private := filepath.Join(dir, ".membrane/sessions/old/artifacts/home/agent")
				outside := filepath.Join(dir, "workspace")
				t.Cleanup(func() {
					for _, path := range []string{outside, private} {
						if err := os.Chmod(path, 0700); err != nil && !os.IsNotExist(err) {
							t.Error(err)
						}
					}
				})
				if err := os.Symlink(outside, filepath.Join(private, "link")); err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{private, outside} {
					if err := os.Chmod(path, 0500); err != nil {
						t.Fatal(err)
					}
				}
			}
			answer, err := os.CreateTemp(dir, "answer")
			if err != nil {
				t.Fatal(err)
			}
			defer answer.Close()
			response := "y\n"
			if component == "decline" {
				response = "n\n"
			}
			if _, err := answer.WriteString(response); err != nil {
				t.Fatal(err)
			}
			if _, err := answer.Seek(0, 0); err != nil {
				t.Fatal(err)
			}
			output, err := os.CreateTemp(dir, "confirmation")
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()
			stdin, stderr := os.Stdin, os.Stderr
			os.Stdin, os.Stderr = answer, output
			defer func() { os.Stdin, os.Stderr = stdin, stderr }()
			selection := component
			if component == "decline" {
				selection = "cid"
			}
			if err := Reset(selection); err != nil {
				t.Fatal(err)
			}
			if component == "d" {
				if st, err := os.Stat(filepath.Join(dir, "workspace")); err != nil || st.Mode().Perm() != 0500 {
					t.Fatalf("reset changed symlink target: %v %v", st, err)
				}
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if component == "ci" || component == "" {
				if strings.Count(string(calls), "rm -f running\n") != 3 || strings.Count(string(calls), "rm -f stopped\n") != 3 ||
					!strings.Contains(string(calls), "network rm stale-net") || strings.Count(string(calls), "--filter label=io.membrane.") != 5 || strings.Count(string(calls), "rmi membrane-") != 2 {
					t.Fatalf("reset missed containers/images: %s", calls)
				}
			} else if len(calls) != 0 {
				t.Fatalf("unexpected Docker operations: %s", calls)
			}
			for _, name := range files {
				data, err := os.ReadFile(filepath.Join(dir, ".membrane", name))
				if component == "d" || component == "" {
					if !os.IsNotExist(err) {
						t.Fatalf("reset retained %s: %v", name, err)
					}
				} else if err != nil || string(data) != "keep" {
					t.Fatalf("reset changed retained %s: %q (%v)", name, data, err)
				}
			}
			if data, err := os.ReadFile(filepath.Join(dir, "workspace/.membrane.yaml")); err != nil || string(data) != "keep" {
				t.Fatalf("reset changed workspace configuration: %q (%v)", data, err)
			}
			if component != "ci" {
				text, err := os.ReadFile(output.Name())
				if err != nil || !strings.Contains(string(text), "templates/credentials") || !strings.Contains(string(text), "artifacts/logs") {
					t.Fatalf("confirmation omits retained data: %s (%v)", text, err)
				}
			}
		})
	}
}

func TestWriteDefaultFilesRejectsUnusableLinks(t *testing.T) {
	for _, name := range []string{"config.yaml"} {
		for _, target := range []string{"missing", name, "src"} {
			t.Run(name+"/"+target, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Mkdir(filepath.Join(dir, "src"), 0755); err != nil {
					t.Fatal(err)
				}
				for _, source := range []string{"config.yaml", "AGENTS.md"} {
					if err := os.WriteFile(filepath.Join(dir, "src", source), []byte("shipped"), 0644); err != nil {
						t.Fatal(err)
					}
				}
				link := filepath.Join(dir, name)
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				if err := writeDefaultFiles(dir); err == nil || !strings.Contains(err.Error(), link) {
					t.Fatalf("expected error identifying unusable link %s: %v", link, err)
				}
				if got, err := os.Readlink(link); err != nil || got != target {
					t.Fatalf("modified unusable link: %s, %v", got, err)
				}
				if _, err := os.Lstat(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
					t.Fatalf("created a dangling link's target: %v", err)
				}
			})
		}
	}
}

// An upgraded CLI needs the new installer before dependency setup. Declining
// setup must leave both existing image tags due for rebuild on the next explicit update.
func TestUpdateBeforeDependencySetup(t *testing.T) {
	home := t.TempDir()
	repo := filepath.Join(home, ".membrane", "src")
	for _, dir := range []string{".git", "scripts"} {
		if err := os.MkdirAll(filepath.Join(repo, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", home) // No Docker or Docker Desktop until setup completes.
	t.Setenv("DOCKER_CONTEXT", "")
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	oldClient, oldStdin := http.DefaultClient, os.Stdin
	t.Cleanup(func() {
		http.DefaultClient, os.Stdin = oldClient, oldStdin
		_ = stdin.Close()
	})
	http.DefaultClient = &http.Client{Transport: http.NewFileTransportFS(fstest.MapFS{
		"repos/noperator/membrane/commits/main": {Data: []byte(`{"sha":"abcdef1234"}`)},
	})}
	os.Stdin = stdin
	hostFixtureCommand(t, home, "git", `
case "$3 $4" in
  "rev-parse --abbrev-ref") echo main ;;
  "rev-parse HEAD") echo 1234567890 ;;
  "status --porcelain") ;;
  "pull --ff-only") : > "$2/scripts/install-linux.sh"; : > "$2/scripts/install-macos.sh" ;;
  *) exit 99 ;;
esac`)
	err = Run(true, false, "", nil, CLIOverrides{})
	if err == nil || (!strings.Contains(err.Error(), "dependency check failed") && !strings.Contains(err.Error(), "run bash")) {
		t.Fatalf("expected setup offer from updated checkout, got %v", err)
	}

	hostFixtureCommand(t, home, "docker", `
case "$1" in
  images) echo stale-image ;;
  build) echo "$3" >> "$HOME/builds" ;;
  *) exit 99 ;;
esac`)
	// Ordinary startup must leave an interrupted update pending.
	if err := ensureImages(repo, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "builds")); !os.IsNotExist(err) {
		t.Fatal("unexpected rebuild without --update")
	}
	for range 2 {
		if err := ensureImages(repo, true); err != nil {
			t.Fatal(err)
		}
	}
	builds, err := os.ReadFile(filepath.Join(home, "builds"))
	if err != nil || strings.Count(string(builds), agentImageName) != 1 || strings.Count(string(builds), handlerImageName) != 1 {
		t.Fatalf("expected exactly one rebuild of each image, got %q (%v)", builds, err)
	}
}

// Existing images need no version label; setup should build only missing images.
// A command fixture catches accidental inspections/upgrades without a real build.
func TestEnsureImagesBuildsOnlyMissing(t *testing.T) {
	for _, missing := range []string{"", agentImageName, handlerImageName} {
		t.Run("missing-"+missing, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("HOME", dir)
			t.Setenv("TEST_ROOT", dir)
			t.Setenv("MISSING_IMAGE", missing)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			hostFixtureCommand(t, dir, "docker", `
case "$1" in
  images) [ "$3" = "$MISSING_IMAGE" ] || echo unlabeled-image ;;
  build) printf '%s\n' "$*" >> "$TEST_ROOT/builds" ;;
  *) exit 99 ;;
esac
exit 0`)
			if err := ensureImages(dir, false); err != nil {
				t.Fatal(err)
			}
			builds, err := os.ReadFile(filepath.Join(dir, "builds"))
			if missing == "" {
				if !os.IsNotExist(err) {
					t.Fatalf("rebuilt existing images: %s (%v)", builds, err)
				}
			} else {
				context := strings.TrimPrefix(missing, "membrane-")
				want := "build -t " + missing + " " + filepath.Join(dir, "docker", context) + "\n"
				if err != nil || string(builds) != want {
					t.Fatalf("missing image build: %q, want %q (%v)", builds, want, err)
				}
			}
		})
	}
}

func TestLoadConfigSealed(t *testing.T) {
	home, workspace := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".membrane"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		filepath.Join(home, ".membrane/config.yaml"): "sealed: [.env]\nreadonly: [config/]\nmounts: [{path: ../global, mode: ro}, {type: git-root, mode: ro}]\n",
		filepath.Join(workspace, ".membrane.yaml"):   "sealed: [secrets/, '*.pem']\nmounts: [{path: ../local}]\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	trustConfigFixture(t, home, workspace)
	for _, skipGlobal := range []bool{false, true} {
		cfg, err := loadConfig(workspace, skipGlobal)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"secrets/", "*.pem"}
		wantMounts := []directoryMount{{Path: "../local", Mode: "rw"}}
		if !skipGlobal {
			wantMounts = append([]directoryMount{{Path: "../global", Mode: "ro"}, {Type: "git-root", Mode: "ro"}}, wantMounts...)
			want = append([]string{".env"}, want...)
			if !reflect.DeepEqual(cfg.Readonly, []string{"config/"}) {
				t.Fatalf("Readonly = %v", cfg.Readonly)
			}
		}
		if !reflect.DeepEqual(cfg.Mounts, wantMounts) {
			t.Fatalf("skipGlobal=%v: Mounts = %v, want %v", skipGlobal, cfg.Mounts, wantMounts)
		}
		if !reflect.DeepEqual(cfg.Sealed, want) {
			t.Fatalf("skipGlobal=%v: Sealed = %v, want %v", skipGlobal, cfg.Sealed, want)
		}
		if got := effectiveFilesystemPolicy(cfg, workspace, filepath.Join(workspace, "secrets"), "secrets", policyReadonly); got != policySealed {
			t.Fatalf("loaded sealed selector = %d, want SEALED over READONLY", got)
		}
	}
}

// A trusted workspace can add retained paths. It must not disable global
// entries, and skipping global configuration must not introduce defaults.
func TestConfigPrecedence(t *testing.T) {
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() { os.Stdin = previous; stdin.Close() })
	for _, test := range []struct {
		name, global, workspace string
		skipGlobal, untrusted   bool
		want                    []string
		wantResolver            string
	}{
		{"default", "", "", false, false, nil, ""},
		{"append", "persist: [/a/]", "persist: [/b]", false, false, []string{"/a/", "/b"}, ""},
		{"empty", "persist: [/a/]", "persist: []", false, false, []string{"/a/"}, ""},
		{"skip-global", "persist: [/a/]", "", true, false, nil, ""},
		{"skip-global-append", "persist: [/a/]", "persist: [/b]", true, false, []string{"/b"}, ""},
		{"untrusted", "persist: [/a/]", "persist: [/b]", false, true, []string{"/a/"}, ""},
		{"resolver-override", "dns_resolver: 9.9.9.9", "dns_resolver: 192.168.1.1", false, false, nil, "192.168.1.1"},
		{"resolver-inherit", "dns_resolver: 9.9.9.9", "dns_resolver: ''", false, false, nil, "9.9.9.9"},
		{"resolver-skip-global", "dns_resolver: 9.9.9.9", "dns_resolver: 192.168.1.1", true, false, nil, "192.168.1.1"},
		{"resolver-untrusted", "dns_resolver: 9.9.9.9", "dns_resolver: 192.168.1.1", false, true, nil, "9.9.9.9"},
	} {
		t.Run(test.name, func(t *testing.T) {
			home, workspace := t.TempDir(), t.TempDir()
			t.Setenv("HOME", home)
			if err := os.Mkdir(filepath.Join(home, ".membrane"), 0700); err != nil {
				t.Fatal(err)
			}
			for filename, data := range map[string]string{
				filepath.Join(home, ".membrane/config.yaml"): test.global,
				filepath.Join(workspace, ".membrane.yaml"):   test.workspace,
			} {
				if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if !test.untrusted {
				trustConfigFixture(t, home, workspace)
			}
			cfg, err := loadConfig(workspace, test.skipGlobal)
			if err != nil || !reflect.DeepEqual(cfg.Persist, test.want) {
				t.Fatalf("persist configuration: %+v, want %v (%v)", cfg, test.want, err)
			}
			if test.wantResolver != "" && cfg.dnsResolver() != test.wantResolver {
				t.Fatalf("DNS resolver = %q, want %q", cfg.dnsResolver(), test.wantResolver)
			}
		})
	}
}

// Cleaning traversal before checking it could redirect a bind outside the
// selected tree. Invalid YAML entries must not silently disappear either.
func TestPersistPathValidation(t *testing.T) {
	for _, value := range []string{"null", "relative", "[null]", "[3]", "[true]", "['']", "[relative]", "[/]", "[/a/.]", "['/home/../etc']", `["/bad\0path"]`} {
		if _, err := parseConfig("fixture.yaml", []byte("persist: "+value)); err == nil || !strings.Contains(err.Error(), "fixture.yaml") {
			t.Errorf("accepted invalid persist %s: %v", value, err)
		}
	}
}

// Appending trusted workspace mounts must not loosen a global readonly mount;
// skipping the global config must still remove that request entirely.
func TestLoadConfigMountModes(t *testing.T) {
	home := t.TempDir()
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".membrane"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		filepath.Join(home, ".membrane/config.yaml"): "mounts: [{path: ., mode: ro}]\n",
		filepath.Join(workspace, ".membrane.yaml"):   "mounts: [{path: ., mode: rw}]\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	trustConfigFixture(t, home, workspace)
	for _, skipGlobal := range []bool{false, true} {
		cfg, err := loadConfig(workspace, skipGlobal)
		if err != nil {
			t.Fatal(err)
		}
		mounts, warnings, err := resolveMountsWithWarnings(t, workspace, cfg.Mounts)
		mode := "ro"
		if skipGlobal {
			mode = "rw"
		}
		if err != nil || !reflect.DeepEqual(mounts, []directoryMount{{Path: workspace, Mode: mode}}) || (warnings == "") != skipGlobal {
			t.Fatalf("skipGlobal=%v: mounts=%v, warnings=%q, err=%v", skipGlobal, mounts, warnings, err)
		}
	}
}

func TestMountValidation(t *testing.T) {
	for _, test := range []struct {
		mounts string
		want   []directoryMount
	}{
		{"[{path: .}]", []directoryMount{{Path: ".", Mode: "rw"}}},
		{"[{type: git-root}]", []directoryMount{{Type: "git-root", Mode: "rw"}}},
		{"[{type: git-root, mode: ro}]", []directoryMount{{Type: "git-root", Mode: "ro"}}},
		// Metadata discovery shares the existing defaults and strict validation;
		// accepting ambiguous entries could silently expose the wrong directory.
		{"[{type: git-meta}]", []directoryMount{{Type: "git-meta", Mode: "rw"}}},
		{"[{type: git-meta, mode: rw}]", []directoryMount{{Type: "git-meta", Mode: "rw"}}},
		{"[{type: git-meta, mode: ro}]", []directoryMount{{Type: "git-meta", Mode: "ro"}}},
		{"[{path: ., type: git-meta}]", nil}, {"[{type: git-meta, mode: read}]", nil},
		{"[null]", nil}, {"[{}]", nil}, {"[{mode: ro}]", nil},
		{"[{path: '', type: git-root}]", nil}, {"[{path: ., type: ''}]", nil},
		{"[{path: ., type: git-root}]", nil}, {"[{path: null, type: git-root}]", nil},
		{"[{type: unknown}]", nil}, {"[{type: ''}]", nil}, {"[{type: null}]", nil},
		{"[{type: 1}]", nil}, {"[{type: true}]", nil}, {"[{type: []}]", nil},
		{"[{type: git-root, typo: ro}]", nil},
		{"[{type: git-root, mode: ''}]", nil}, {"[{type: git-root, mode: null}]", nil},
		{"[{type: git-root, mode: read}]", nil},
		{"[{path: ''}]", nil}, {"[{path: null}]", nil}, {"[{path: 1}]", nil},
		{"[{path: ., mode: ''}]", nil}, {"[{path: ., mode: null}]", nil}, {"[{path: ., mode: RO}]", nil},
		{"[{path: ., mode: read}]", nil}, {"[{path: ., mode: true}]", nil}, {"[{path: ., typo: ro}]", nil},
		{"[.]", nil}, {"{path: .}", nil}, {"[{path: []}]", nil}, {"[{path: ., mode: []}]", nil},
	} {
		t.Run(test.mounts, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte("mounts: "+test.mounts+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfigFile(path)
			if test.want != nil {
				if err != nil || !reflect.DeepEqual(cfg.Mounts, test.want) {
					t.Fatalf("mount config: %v, %v; want %v", cfg, err, test.want)
				}
			} else if err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("invalid mounts must identify config file: %v", err)
			}
			if test.mounts == "[{type: unknown}]" && (!strings.Contains(err.Error(), "git-root") || !strings.Contains(err.Error(), "git-meta")) {
				t.Fatalf("unsupported type must list both discovery options: %v", err)
			}
		})
	}
}

func TestLoadConfigRejectsLegacyPolicy(t *testing.T) {
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() { os.Stdin = previous; stdin.Close() })
	for _, location := range []string{"global", "workspace"} {
		for _, data := range []string{
			"ignore: [.env]\n",
			"sealed: [secrets/]\nignore: [.env]\n",
			"ignore: []\n",
			"ignore: null\n",
			"<<: {ignore: [.env]}\n",
		} {
			t.Run(location+"/"+strings.TrimSpace(data), func(t *testing.T) {
				home, workspace := t.TempDir(), t.TempDir()
				t.Setenv("HOME", home)
				path := filepath.Join(workspace, ".membrane.yaml")
				if location == "global" {
					if err := os.Mkdir(filepath.Join(home, ".membrane"), 0700); err != nil {
						t.Fatal(err)
					}
					path = filepath.Join(home, ".membrane/config.yaml")
				}
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				if location == "workspace" {
					cfg, err := loadConfig(workspace, false)
					if err != nil || cfg == nil || !reflect.DeepEqual(*cfg, config{}) {
						t.Fatalf("untrusted config must be ignored before parsing: cfg=%+v err=%v", cfg, err)
					}
					trustConfigFixture(t, home, workspace)
				}
				cfg, err := loadConfig(workspace, false)
				if cfg != nil || err == nil || !strings.Contains(err.Error(), path) ||
					!strings.Contains(err.Error(), "field ignore not found") {
					t.Fatalf("legacy config must fail with its path and key: cfg=%+v err=%v", cfg, err)
				}
			})
		}
	}
}

func TestLoadEmptyConfig(t *testing.T) {
	for _, data := range []string{"", "# No workspace overrides.\n", "{}\n"} {
		path := filepath.Join(t.TempDir(), ".membrane.yaml")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfigFile(path)
		if err != nil || cfg == nil || !reflect.DeepEqual(*cfg, config{}) {
			t.Fatalf("empty config %q: cfg=%+v err=%v", data, cfg, err)
		}
	}
}

func TestDenyConfig(t *testing.T) {
	home, workspace := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".membrane"), 0700); err != nil {
		t.Fatal(err)
	}
	global := `allow: [{dest: https://example.org, http: [{paths: [!glob "/*/*/read", /v1]}]}]
deny: [https://api.example.com/v1/]
`
	local := "allow: [api.example.com]\ndeny: [{dest: '*.example.com', ports: [443], http: [{methods: [GET, POST], paths: [v1, !glob \"*/read\"]}]}]\n"
	for path, contents := range map[string]string{
		filepath.Join(home, ".membrane/config.yaml"): global,
		filepath.Join(workspace, ".membrane.yaml"):   local,
	} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	trustConfigFixture(t, home, workspace)
	for _, skip := range []bool{false, true} {
		cfg, err := loadConfig(workspace, skip)
		if err != nil {
			t.Fatal(err)
		}
		want := 2
		if skip {
			want = 1
		}
		if len(cfg.Deny) != want || len(cfg.Allow) != want {
			t.Fatalf("skip=%v: %+v", skip, cfg)
		}
		if !skip && (cfg.Deny[0].Path != "/v1/" || cfg.Deny[0].Ports[0] != (portRule{443, "tcp"})) {
			t.Fatalf("URL deny: %+v", cfg.Deny[0])
		}
		rule := cfg.Deny[want-1]
		if rule.Type != "host-pattern" || rule.Ports[0] != (portRule{443, "tcp"}) || len(rule.HTTP[0].Methods) != 2 || len(rule.HTTP[0].Paths) != 2 {
			t.Fatalf("object deny: %+v", rule)
		}
		// Losing a glob tag during merging or serialization can silently disable a deny.
		file, err := writeNetworkRulesFile(t.TempDir(), cfg.Allow, cfg.Deny)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var policy map[string][]NetworkRule
		if err := json.Unmarshal(data, &policy); err != nil {
			t.Fatal(err)
		}
		if policy["deny"][want-1].HTTP[0].Paths[1] != (PathRule{Path: "*/read", Glob: true}) ||
			(!skip && !reflect.DeepEqual(policy["allow"][0].HTTP[0].Paths, []PathRule{{Path: "/*/*/read", Glob: true}, {Path: "/v1"}})) {
			t.Fatalf("lost path semantics: %s", data)
		}
	}
	for _, rules := range []string{"[example.com, 192.0.2.1, 192.0.2.0/24, '*', https://api.example.com/v1]", "[]", "null"} {
		path := filepath.Join(workspace, "rules.yaml")
		if err := os.WriteFile(path, []byte("allow: "+rules+"\ndeny: "+rules+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfigFile(path)
		if err != nil || !reflect.DeepEqual(cfg.Allow, cfg.Deny) {
			t.Fatalf("same grammar: cfg=%+v err=%v", cfg, err)
		}
	}
}

// A scalar method used to leave the method list empty, allowing any method
// on the matching path instead of limiting the rule to the requested one.
func TestGlobMethodConstraint(t *testing.T) {
	data := `allow: [{dest: https://example.org, http: [{methods: POST, paths: [!glob "/*/read"]}]}]`
	if _, err := parseConfig("fixture.yaml", []byte(data)); err == nil {
		t.Fatal("accepted a scalar method without enforcing it")
	}
}

// Typos or unsupported shapes must not collapse to a method-only rule.
func TestInvalidHTTPGlobs(t *testing.T) {
	for _, paths := range []string{
		`[!other "/a/*"]`, `!glob "/a/*"`, `[!glob ["/a/*"]]`, `[!glob ""]`,
		`[!glob "/a*/b"]`, `[!glob "/**"]`, `[!glob "/[abc]"]`, `[!glob "/?"]`,
		`[!glob "/(a|b)"]`, `[!glob "/a//b"]`, `[!glob "./*"]`, `[!glob "/../*"]`,
		`[!glob "/a%2Fb"]`, `[!glob "/a;b"]`, `[!glob "/a\\b"]`,
	} {
		for _, key := range []string{"allow", "deny"} {
			data := key + ": [{dest: https://example.org, http: [{paths: " + paths + "}]}]"
			if _, err := parseConfig("fixture.yaml", []byte(data)); err == nil {
				t.Errorf("accepted %s", data)
			}
		}
	}
}

// Deny-only validation must not tighten the existing allow grammar.
func TestDenyValidation(t *testing.T) {
	for _, rules := range []string{
		"[null]", "['']", "[{dest: example.com, http: [{methods: [{}]}]}]",
		"[{dest: example.com, ports: [53/udp], http: [{methods: [GET]}]}]",
		"[{dest: https://example.com/v1, ports: [443/udp], http: []}]",
		"[{dest: example.com, ports: [443, 443/udp], http: [{paths: [/v1]}]}]",
	} {
		for _, key := range []string{"allow", "deny"} {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(key+": "+rules+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := loadConfigFile(path)
			if (err != nil) != (key == "deny") {
				t.Fatalf("%s: %s: %v", key, rules, err)
			}
			if key == "deny" && strings.Contains(rules, "/udp") && !strings.Contains(err.Error(), "UDP ports cannot be combined") {
				t.Fatalf("unclear UDP error: %v", err)
			}
		}
	}
}

// These parser/merge fixtures explicitly trust only the bytes under test.
func trustConfigFixture(t *testing.T, home, workspace string) {
	t.Helper()
	path := filepath.Join(workspace, ".membrane.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store := workspaceTrustStore{Trusted: []workspaceTrustEntry{{Path: path, Hash: workspaceConfigHash(path, data)}}}
	if err := writeWorkspaceTrust(filepath.Join(home, ".membrane/trusted-workspaces.yaml"), store); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfigUsesApprovedBytes(t *testing.T) {
	home, workspace := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(workspace, ".membrane.yaml")
	data := []byte("args: [-e, APPROVED=original]\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	stdin, stderr := os.Stdin, os.Stderr
	os.Stdin, os.Stderr = slave, writer
	defer func() { os.Stdin, os.Stderr = stdin, stderr }()

	// Wait until the bytes have been read and the trust decision is pending.
	// Closing the PTY and pipe on timeout also unblocks either side on failure.
	timer := time.AfterFunc(5*time.Second, func() { master.Close(); reader.Close() })
	defer timer.Stop()
	done := make(chan error, 1)
	go func() {
		var prompt strings.Builder
		var b [1]byte
		for !strings.HasSuffix(prompt.String(), "Trust this workspace config? [y/n/p] ") {
			if _, err := io.ReadFull(reader, b[:]); err != nil {
				done <- fmt.Errorf("wait for trust prompt: %w", err)
				return
			}
			prompt.WriteByte(b[0])
		}
		if err := os.WriteFile(path, []byte("args: [-e, APPROVED=replaced]\n"), 0600); err != nil {
			done <- err
			master.Close()
			return
		}
		_, err := master.Write([]byte("y\n"))
		done <- err
	}()
	cfg, err := loadConfig(workspace, true)
	if promptErr := <-done; promptErr != nil {
		t.Fatal(promptErr)
	}
	if err != nil || cfg == nil || !reflect.DeepEqual(cfg.Args, []string{"-e", "APPROVED=original"}) {
		t.Fatalf("must parse approved snapshot: cfg=%+v err=%v", cfg, err)
	}
	store, err := readWorkspaceTrust(filepath.Join(home, ".membrane/trusted-workspaces.yaml"))
	if err != nil || len(store.Trusted) != 1 || store.Trusted[0].Hash != workspaceConfigHash(path, data) {
		t.Fatalf("must trust the parsed snapshot: store=%+v err=%v", store, err)
	}
}

// Empty hosts and zero ports can create wildcard or random listeners.
// Invalid list entries must fail rather than silently dropping a mapping.
func TestPublishConfig(t *testing.T) {
	for _, value := range []string{
		"null", "[null]", "[{}]", "[':80:80']", "['localhost:80:80']", "['80']",
		"['0:80']", "['80:0']", "['65536:1']", "['1:65536']", "['80:80/udp']",
		"['80-81:80']", "['80:90-91']", "['bad:1:2:3']", "['80:80', null]",
	} {
		if _, err := parseConfig("fixture", []byte("publish: "+value)); err == nil {
			t.Errorf("accepted publish: %s", value)
		}
	}
	cfg, err := parseConfig("fixture", []byte(`publish: ["9120:8080", "0.0.0.0:1:65535", "[::1]:9090:80"]`))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"127.0.0.1:9120", "0.0.0.0:1", "[::1]:9090"} {
		if cfg.Publish[i].host.String() != want || cfg.Publish[i].port != []uint16{8080, 65535, 80}[i] {
			t.Fatalf("incorrect listener or destination: %+v", cfg.Publish[i])
		}
	}
}
