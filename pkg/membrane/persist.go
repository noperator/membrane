package membrane

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

type selection struct {
	name string
	dir  bool
}

// Resolve all requests against the image with explicit mounts and the independent,
// link-free staged tree. Keep descendants for initialization even when a
// single parent mount will cover them.
func (root agentFilesystem) planPersistence(staged string, requests []string, files []agentFileMount) ([]selection, error) {
	var plan []selection
	types := make(map[string]bool)
	for _, raw := range requests {
		dir := strings.HasSuffix(raw, "/")
		name := path.Clean(raw)
		if previous, ok := types[name]; ok && previous != dir {
			return nil, fmt.Errorf("persist %s requested as both file and directory", name)
		}
		types[name] = dir
	}
selectionLoop:
	for name, dir := range types {
		for parent := path.Dir(name); parent != "/"; parent = path.Dir(parent) {
			if isDir, ok := types[parent]; ok && !isDir {
				return nil, fmt.Errorf("persist file %s cannot contain %s", parent, name)
			}
		}
		for _, reserved := range root.reserved {
			if within(name, reserved) || within(reserved, name) {
				return nil, fmt.Errorf("persist %s overlaps reserved startup path %s", name, reserved)
			}
		}
		for _, mount := range root.mounts {
			if within(name, mount) || within(mount, name) {
				fmt.Fprintf(os.Stderr, "membrane: skipping persist %s because it overlaps mount %s\n", name, mount)
				continue selectionLoop
			}
		}
		for _, file := range files {
			if within(name, file.destination) || (!dir && within(file.destination, name)) {
				fmt.Fprintf(os.Stderr, "membrane: skipping persist %s because of read-only file %s\n", name, file.destination)
				continue selectionLoop
			}
		}
		current := "/"
		for _, part := range strings.Split(name[1:], "/") {
			current = path.Join(current, part)
			wantDir := current != name || dir
			valid := func(mode os.FileMode) bool {
				return mode.IsDir() && wantDir || mode.IsRegular() && !wantDir
			}
			info, err := root.stat(current)
			if err != nil {
				return nil, err
			}
			if info != nil && !valid(info.Mode) {
				return nil, fmt.Errorf("persist %s: incompatible image path %s (%s)", name, current, info.Mode)
			}
			src, err := os.Lstat(filepath.Join(staged, current))
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			if err == nil && !valid(src.Mode()) {
				return nil, fmt.Errorf("persist %s: incompatible template path %s (%s)", name, current, src.Mode())
			}
		}
		plan = append(plan, selection{name, dir})
	}
	// Supply mountpoints ourselves so Docker doesn't create root-owned
	// files in a writable parent. Keep any original template file underneath.
	for _, file := range files {
		if slices.ContainsFunc(plan, func(p selection) bool { return p.dir && within(file.destination, p.name) }) {
			info, err := os.Lstat(filepath.Join(staged, file.destination))
			if os.IsNotExist(err) {
				plan = append(plan, selection{file.destination, false})
			} else if err != nil {
				return nil, err
			} else if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("invalid mountpoint for %s", file.destination)
			}
		}
	}
	slices.SortFunc(plan, func(a, b selection) int { return strings.Compare(a.name, b.name) })
	return plan, nil
}

// Staging and artifacts are siblings in a fresh private session. No workload
// runs until all binds and copy-in have been prepared.
func (s sessionNames) stagePersistence(ctx context.Context, plan []selection) (mounts []agentFileMount, err error) {
	if len(plan) == 0 {
		return nil, nil
	}
	staged := filepath.Join(s.runtimeDir, "agent-root")
	artifacts := filepath.Join(s.dir, "artifacts")
	if err := os.Mkdir(artifacts, 0700); err != nil {
		return nil, err
	}

	// Moving a directory between parents requires write access to the
	// directory itself on Linux. Restore modes before exposing any mount.
	restore := map[string]os.FileMode{}
	defer func() {
		for name, mode := range restore {
			err = errors.Join(err, os.Chmod(name, mode))
		}
	}()
	writable := func(name, final string) error {
		info, err := os.Lstat(name)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("expected private directory %s", name)
		}
		if mode := info.Mode().Perm(); mode&0200 == 0 {
			if err := os.Chmod(name, mode|0200); err != nil {
				return err
			}
			restore[final] = mode
		}
		return nil
	}
	for _, item := range plan {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dst := filepath.Join(artifacts, item.name)
		nested := slices.ContainsFunc(mounts, func(m agentFileMount) bool { return within(item.name, m.destination) })
		if _, err := os.Lstat(dst); err == nil {
			if !nested {
				return nil, fmt.Errorf("persist paths alias %s", dst)
			}
			continue
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		parent := filepath.Dir(dst)
		for ancestor := parent; ancestor != artifacts; ancestor = filepath.Dir(ancestor) {
			if err := writable(ancestor, ancestor); !os.IsNotExist(err) {
				if err != nil {
					return nil, err
				}
				break
			}
		}
		if err := os.MkdirAll(parent, 0700); err != nil {
			return nil, err
		}
		if !nested {
			mounts = append(mounts, agentFileMount{dst, item.name})
			src := filepath.Join(staged, item.name)
			if _, err := os.Lstat(src); err == nil {
				if err := writable(filepath.Dir(src), filepath.Dir(src)); err != nil {
					return nil, err
				}
				if item.dir {
					if err := writable(src, dst); err != nil {
						return nil, err
					}
				}
				if err := os.Rename(src, dst); err != nil {
					return nil, err
				}
				continue
			} else if !os.IsNotExist(err) {
				return nil, err
			}
		}
		if item.dir {
			err = os.Mkdir(dst, 0700)
		} else {
			err = os.WriteFile(dst, nil, 0600)
		}
		if err != nil {
			return nil, err
		}
	}
	return mounts, nil
}
