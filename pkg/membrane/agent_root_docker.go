package membrane

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

type pathStat struct {
	Mode       os.FileMode
	LinkTarget string
}

type agentFilesystem struct {
	id, image        string
	reserved, mounts []string
	stat             func(string) (*pathStat, error)
}

func within(name, parent string) bool {
	return name == parent || strings.HasPrefix(name, strings.TrimSuffix(parent, "/")+"/")
}

// Docker archive operations materialize mounts even before start. Inspect
// aliases and protected paths in the Engine's view before planning any writes.
func inspectAgentRoot(ctx context.Context, container string, visit func(agentFilesystem) error) (retErr error) {
	out, err := exec.CommandContext(ctx, "docker", "inspect", container).Output()
	if err != nil {
		return fmt.Errorf("inspect template destination: %w", err)
	}
	var containers []struct {
		ID, Image  string
		State      struct{ Status string }
		Mounts     []struct{ Destination string }
		HostConfig struct{ Tmpfs map[string]string }
	}
	if err := json.Unmarshal(out, &containers); err != nil {
		return fmt.Errorf("decode template destination: %w", err)
	}
	if len(containers) != 1 || containers[0].State.Status != "created" {
		return errors.New("template destination must be a never-started container")
	}
	container = containers[0].ID
	// Include tmpfs even on Engines which omit it from inspect's Mounts list.
	var configuredMounts []string
	for _, mount := range containers[0].Mounts {
		configuredMounts = append(configuredMounts, path.Clean(mount.Destination))
	}
	for name := range containers[0].HostConfig.Tmpfs {
		configuredMounts = append(configuredMounts, path.Clean(name))
	}
	const startupPaths = "/usr/local/share/membrane/startup-paths"
	const rebuild = "rebuild the agent image from the Membrane source directory: docker build -t membrane-agent docker/agent"
	for _, mount := range configuredMounts {
		if startupPaths == mount || strings.HasPrefix(startupPaths, strings.TrimSuffix(mount, "/")+"/") {
			return fmt.Errorf("mount %s masks reserved Membrane startup path %s", mount, startupPaths)
		}
	}
	// This file belongs to the bundled image, before any template writes. It
	// includes the actual interpreter/library locations used by that image.
	out, err = exec.CommandContext(ctx, "docker", "cp", container+":"+startupPaths, "-").Output()
	if err != nil {
		return fmt.Errorf("read trusted startup path list %s; %s: %w", startupPaths, rebuild, err)
	}
	tr := tar.NewReader(bytes.NewReader(out))
	header, err := tr.Next()
	if err != nil {
		return fmt.Errorf("invalid trusted startup path list; %s: %w", rebuild, err)
	}
	if header.Typeflag != tar.TypeReg {
		return fmt.Errorf("trusted startup path list must be a regular file; %s", rebuild)
	}
	data, err := io.ReadAll(tr)
	if err != nil {
		return fmt.Errorf("read trusted startup path list; %s: %w", rebuild, err)
	}
	reserved := strings.Fields(string(data))
	// Older images lack the runtime readiness gate and inner bridge setup.
	if !slices.Contains(reserved, startupPaths) || !slices.Contains(reserved, "/usr/local/bin/entrypoint.sh") ||
		!slices.Contains(reserved, "/usr/local/share/membrane/accounts") || !slices.Contains(reserved, "/usr/sbin/iptables-legacy") {
		return fmt.Errorf("incomplete trusted startup path list; %s", rebuild)
	}
	for _, name := range reserved {
		if !path.IsAbs(name) || path.Clean(name) != name || name == "/" {
			return fmt.Errorf("invalid reserved startup path %q; %s", name, rebuild)
		}
	}
	// The CLI transports the small Engine stat requests using the selected
	// Docker context, including Docker Desktop/SSH/TLS, without another client library.
	proxy := exec.CommandContext(ctx, "docker", "system", "dial-stdio")
	var diagnostic bytes.Buffer
	proxy.Stderr = &diagnostic
	in, err := proxy.StdinPipe()
	if err != nil {
		return err
	}
	outPipe, err := proxy.StdoutPipe()
	if err != nil {
		in.Close()
		return err
	}
	if err := proxy.Start(); err != nil {
		in.Close()
		outPipe.Close()
		return err
	}
	defer func() {
		in.Close()
		outPipe.Close()
		if err := proxy.Wait(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("Docker template inspection: %s: %w", strings.TrimSpace(diagnostic.String()), err))
		}
	}()
	reader := bufio.NewReader(outPipe)
	cache := make(map[string]*pathStat)
	stat := func(name string) (*pathStat, error) {
		if info, ok := cache[name]; ok {
			return info, nil
		}
		req, err := http.NewRequest("HEAD", "http://docker/containers/"+container+"/archive?path="+url.QueryEscape(name), nil)
		if err != nil {
			return nil, err
		}
		if err := req.Write(in); err != nil {
			return nil, err
		}
		response, err := http.ReadResponse(reader, req)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusNotFound {
			cache[name] = nil
			return nil, nil
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("inspect container path %s: %s", name, response.Status)
		}
		data, err := base64.StdEncoding.DecodeString(response.Header.Get("X-Docker-Container-Path-Stat"))
		if err != nil {
			return nil, err
		}
		var info pathStat
		if err := json.Unmarshal(data, &info); err != nil {
			return nil, err
		}
		cache[name] = &info
		return &info, nil
	}

	// Runtime filesystems and Docker-generated host files are never template
	// targets. Include all configured mount kinds, not just Membrane's binds.
	runtimeMounts := []string{"/dev", "/proc", "/sys", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf"}
	mounts := append(runtimeMounts, configuredMounts...)
	sort.Slice(mounts, func(i, j int) bool { return len(mounts[i]) < len(mounts[j]) })
	var excluded []string
	for _, mount := range mounts {
		// /var/run, for example, can redirect a bind into /run. Exclude both
		// spellings so copying a canonical path cannot reach that host mount.
		resolved := "/"
		for _, component := range strings.Split(strings.TrimPrefix(path.Clean(mount), "/"), "/") {
			resolved = path.Join(resolved, component)
			// Resolve nested mounts too: a link in an earlier mount can send
			// a later mount to an otherwise unrelated private destination.
			info, err := stat(resolved)
			if err != nil {
				return fmt.Errorf("resolve mounted destination %s: %w", mount, err)
			}
			if info != nil && info.Mode&os.ModeSymlink != 0 {
				if !path.IsAbs(info.LinkTarget) {
					return fmt.Errorf("unresolved mounted destination %s: %q", mount, info.LinkTarget)
				}
				resolved = path.Clean(info.LinkTarget)
			}
		}
		for _, destination := range []string{mount, resolved} {
			for _, name := range reserved {
				if within(name, destination) || within(destination, name) {
					return fmt.Errorf("mount %s overlaps reserved Membrane startup path %s", mount, name)
				}
			}
		}
		excluded = append(excluded, path.Clean(mount), resolved)
	}

	return visit(agentFilesystem{container, containers[0].Image, append(reserved, runtimeMounts...), excluded, stat})
}

func copyAgentRoot(ctx context.Context, staged, container string, uid, gid int) error {
	return inspectAgentRoot(ctx, container, func(root agentFilesystem) error {
		return root.install(ctx, staged, uid, gid)
	})
}

func (root agentFilesystem) install(ctx context.Context, staged string, uid, gid int) error {
	type entry struct {
		name string
		info fs.FileInfo
	}
	var entries []entry
	err := filepath.Walk(staged, func(source string, info fs.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		relative, err := filepath.Rel(staged, source)
		if err != nil {
			return err
		}
		if relative == "." {
			if !info.IsDir() {
				return fmt.Errorf("staged template %s must be a directory", staged)
			}
			return nil
		}
		name := "/" + filepath.ToSlash(relative)
		if slices.ContainsFunc(root.mounts, func(mount string) bool { return within(name, mount) }) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported staged template path %s", source)
		}
		for _, protected := range root.reserved {
			if name == protected || strings.HasPrefix(name, protected+"/") {
				return fmt.Errorf("template path %s is reserved for Membrane startup (%s)", name, protected)
			}
		}
		// Walk visits every ancestor first. Reject links even when their target
		// is private, and reject type collisions before sending any file bytes.
		dest, err := root.stat(name)
		if err != nil {
			return fmt.Errorf("inspect template destination %s: %w", name, err)
		}
		if dest != nil && dest.Mode.Type() != info.Mode().Type() {
			return fmt.Errorf("template destination %s has incompatible type %s (template %s); symlinks and file/directory replacement are not allowed", name, dest.Mode.Type(), info.Mode().Type())
		}
		entries = append(entries, entry{relative, info})
		return nil
	})
	if err != nil || len(entries) == 0 {
		return err
	}

	// Build a private transfer file only after the full plan passes. No template
	// source or parent becomes an agent mount. The tar contains no links/devices.
	f, err := os.CreateTemp(filepath.Dir(staged), "agent-root-*.tar")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	tw := tar.NewWriter(f)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tar.FileInfoHeader(entry.info, "")
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(entry.name)
		h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
		if h.Name == "home/agent" || strings.HasPrefix(h.Name, "home/agent/") {
			h.Uid, h.Gid = uid, gid
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if entry.info.Mode().IsRegular() {
			in, err := os.Open(filepath.Join(staged, entry.name))
			if err != nil {
				return err
			}
			copyErr := copyTemplateFile(ctx, tw, in)
			if err := errors.Join(copyErr, in.Close()); err != nil {
				return err
			}
		}
	}
	if err := errors.Join(tw.Close(), f.Close()); err != nil {
		return err
	}
	f, err = os.Open(f.Name())
	if err != nil {
		return err
	}
	defer f.Close()
	copy := exec.CommandContext(ctx, "docker", "cp", "-", root.id+":/")
	copy.Stdin = f
	if out, err := copy.CombinedOutput(); err != nil {
		return fmt.Errorf("copy template into container: %s: %w", out, err)
	}
	return nil
}
