// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package mgmttls

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureSelfSignedAndManager(t *testing.T) {
	stateDir := t.TempDir()
	certPath, keyPath, err := EnsureSelfSigned(stateDir)
	if err != nil {
		t.Fatalf("EnsureSelfSigned failed: %v", err)
	}

	expectedCertPath, expectedKeyPath := Paths(stateDir)
	if certPath != expectedCertPath || keyPath != expectedKeyPath {
		t.Errorf("Paths mismatch: got (%q, %q), want (%q, %q)", certPath, keyPath, expectedCertPath, expectedKeyPath)
	}

	// Calling EnsureSelfSigned again should be idempotent and return existing paths
	certPath2, keyPath2, err := EnsureSelfSigned(stateDir)
	if err != nil {
		t.Fatalf("EnsureSelfSigned 2nd call failed: %v", err)
	}
	if certPath2 != certPath || keyPath2 != keyPath {
		t.Errorf("EnsureSelfSigned non-idempotent: got (%q, %q), want (%q, %q)", certPath2, keyPath2, certPath, keyPath)
	}

	// Test Manager
	var mgr Manager
	_, err = mgr.GetCertificate(nil)
	if err == nil {
		t.Errorf("GetCertificate on empty Manager should error")
	}

	if err := mgr.LoadFromFiles(certPath, keyPath); err != nil {
		t.Fatalf("LoadFromFiles failed: %v", err)
	}

	cert, err := mgr.GetCertificate(nil)
	if err != nil || cert == nil {
		t.Fatalf("GetCertificate after LoadFromFiles failed: %v", err)
	}

	// If writing keyPath fails (e.g. keyPath points to a directory), Store must
	// keep the previous certPath intact so cert and key remain paired on disk.
	origCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	newCertPEM, newKeyPEM, err := selfSigned("new-host", []string{"new-host"}, nil, cert.Leaf.NotAfter)
	if err != nil {
		t.Fatal(err)
	}
	badKeyDir := filepath.Join(stateDir, "key-is-dir")
	if err := os.MkdirAll(badKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Store(certPath, badKeyDir, newCertPEM, newKeyPEM); err == nil {
		t.Fatal("expected Store to fail when keyPath is a directory")
	}
	afterCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterCert, origCert) {
		t.Fatal("Store left overwritten certPath on disk after key write failure")
	}
}
