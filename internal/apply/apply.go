// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Validate runs `haproxy -c -f path` using haproxyBinary.
func Validate(ctx context.Context, haproxyBinary, cfgPath string) error {
	// HAProxy can change UID/GID while checking a configuration. Inheriting a
	// private operator cwd then prevents it returning to that initial directory.
	// Resolve caller-relative inputs before using a neutral, traversable cwd.
	cfgPath, err := filepath.Abs(cfgPath)
	if err != nil {
		return fmt.Errorf("resolve HAProxy config path: %w", err)
	}
	cmd := exec.CommandContext(ctx, haproxyBinary, "-c", "-f", cfgPath)
	if cmd.Err == nil && !filepath.IsAbs(cmd.Path) {
		cmd.Path, err = filepath.Abs(cmd.Path)
		if err != nil {
			return fmt.Errorf("resolve HAProxy executable path: %w", err)
		}
	}
	cmd.Dir = filepath.VolumeName(cfgPath) + string(filepath.Separator)
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("haproxy -c: %w", errors.Join(ctx.Err(), err))
	}
	return nil
}

// WriteAtomic writes data to path via a uniquely named temp file in the same
// directory, fsyncs it, then renames it over path. Readers see either the old
// or the new content, and two concurrent writers never share a temp file.
func WriteAtomic(path string, data []byte, perm os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if retErr != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return SyncDir(dir)
}

// ReloadHAProxy reloads HAProxy if it is already running, otherwise starts it.
// Plain `systemctl reload` fails with "cannot reload" when the unit is inactive,
// which breaks apply-edge / API Apply on a cold edge after a template upgrade.
func ReloadHAProxy(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "systemctl", "reload-or-restart", "haproxy")
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl reload-or-restart haproxy: %w", errors.Join(ctx.Err(), err))
	}
	return nil
}
