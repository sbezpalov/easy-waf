// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package apply

// SyncDir is a no-op on Windows, where directory handles are not fsynced.
func SyncDir(string) error {
	return nil
}
