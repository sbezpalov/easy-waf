// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package apply

import (
	"errors"
	"os"
	"syscall"
)

// SyncDir flushes directory metadata so a preceding atomic rename survives
// sudden power loss on filesystems that support directory fsync.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		if errors.Is(syncErr, syscall.EINVAL) ||
			errors.Is(syncErr, syscall.EROFS) ||
			errors.Is(syncErr, syscall.EPERM) ||
			errors.Is(syncErr, errors.ErrUnsupported) {
			return closeErr
		}
		return syncErr
	}
	return closeErr
}
