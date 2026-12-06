// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFinishBootstrapDoesNotWipeWhenReportCannotBeSaved(t *testing.T) {
	state := t.TempDir()
	reportIsADirectory := t.TempDir()
	err := finishBootstrap(context.Background(), nil, state, reportIsADirectory, "DATABASE_URL=secret\n")
	if err == nil || !strings.Contains(err.Error(), "write credentials report") {
		t.Fatalf("got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(state, "haproxy")); statErr == nil {
		t.Fatal("state directory was wiped before the credentials report was saved")
	}
}

func TestWipeStateSubdirsReturnsErrorWhenFileBlocksMkdir(t *testing.T) {
	// A regular file as stateDir causes MkdirAll(filepath.Join(stateDir, ...)) to fail.
	stateFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(stateFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := wipeStateSubdirs(stateFile); err == nil {
		t.Fatal("expected error wiping subdirs under a regular file")
	}
}

func TestWipeStateSubdirsPermissionsAndSkippedRootDirs(t *testing.T) {
	state := t.TempDir()
	staleFile := filepath.Join(state, "haproxy", "stale.cfg")
	if err := os.MkdirAll(filepath.Dir(staleFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleFile, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := wipeStateSubdirs(state); err != nil {
		t.Fatalf("wipeStateSubdirs: %v", err)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("stale file in haproxy survived wipe: %v", err)
	}
	for _, absent := range []string{"rollback", "apt"} {
		if _, err := os.Stat(filepath.Join(state, absent)); !os.IsNotExist(err) {
			t.Fatalf("%s must not be created by wipeStateSubdirs", absent)
		}
	}
	wantPerms := map[string]os.FileMode{
		"secrets":                         0o700,
		filepath.Join("acme", "webroot"):  0o755,
		"haproxy":                         0o750,
		"geoip":                           0o750,
	}
	for rel, want := range wantPerms {
		st, err := os.Stat(filepath.Join(state, rel))
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != want {
			t.Fatalf("%s mode = %o, want %o", rel, st.Mode().Perm(), want)
		}
	}
}
