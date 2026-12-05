// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/easy-waf/easy-waf/internal/config"
)

func TestBuildCertificateBundlesReferencedFailureReturnsError(t *testing.T) {
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs")
	fullchain := filepath.Join(dir, "fullchain.pem")
	privkey := filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(fullchain, []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privkey, []byte("-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make bundle destination a directory so pemutil.WriteBundle fails.
	bundleConflict := filepath.Join(certDir, "cert-1", "bundle.pem")
	if err := os.MkdirAll(bundleConflict, 0o750); err != nil {
		t.Fatal(err)
	}

	certs := []config.Certificate{{
		ID:            "cert-1",
		PrimaryDomain: "app.example",
		FullchainPath: fullchain,
		PEMKeyPath:    privkey,
	}}
	// Unreferenced cert logs and skips without failing render.
	cm, err := buildCertificateBundles(certDir, nil, certs)
	if err != nil {
		t.Fatalf("unreferenced cert bundle failure should not error: %v", err)
	}
	if cm["cert-1"].BundlePath != "" {
		t.Fatalf("expected empty BundlePath when write failed, got %q", cm["cert-1"].BundlePath)
	}

	// Enabled app referencing the cert must fail fast with an error.
	apps := []config.Application{{
		ID:            "app-1",
		Enabled:       true,
		CertificateID: "cert-1",
	}}
	if _, err := buildCertificateBundles(certDir, apps, certs); err == nil || !strings.Contains(err.Error(), "write certificate bundle") {
		t.Fatalf("expected bundle error for referenced cert, got %v", err)
	}
}

func TestWaitNotificationsReturnsPromptly(t *testing.T) {
	var nilEng *Engine
	nilEng.WaitNotifications(context.Background())
	nilEng.notifyApplyFailure("test", errors.New("boom"))

	e := newArtifactTestEngine(t)
	e.notifyApplyFailure("ok", nil)
	e.notifyApplyFailure("disabled", errors.New("boom"))

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	e.WaitNotifications(ctx)
}
