// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
)

// The embedded root must match the fingerprint published in the hub.mscs.ru
// repository (deploy/pki/README.md). Updating the CA means updating both.
func TestINCOEnterpriseCAFingerprintMatchesPin(t *testing.T) {
	cert, ok := verifiedINCOEnterpriseRoot(incoEnterpriseCAPEM)
	if !ok {
		t.Fatal("embedded INCO Enterprise Root does not match its fingerprint pin")
	}
	if cn := cert.Subject.CommonName; cn != "INCO Enterprise Root" {
		t.Fatalf("unexpected subject CN %q", cn)
	}
	if !cert.IsCA {
		t.Fatal("embedded certificate is not a CA")
	}
	if cert.NotAfter.Year() != 2033 {
		t.Fatalf("unexpected NotAfter %s — CA replaced? update the pin and this test", cert.NotAfter)
	}
}

func TestFeedRootsContainINCOEnterpriseRoot(t *testing.T) {
	pool := buildFeedRoots(incoEnterpriseCAPEM)
	cert, ok := verifiedINCOEnterpriseRoot(incoEnterpriseCAPEM)
	if !ok {
		t.Fatal("pin mismatch")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("INCO Enterprise Root does not verify against the feed pool: %v", err)
	}
}

// A tampered or replaced PEM must not become trusted. The base pool is empty
// here so the check does not depend on the host's own trust store.
func TestFeedRootsRejectTamperedPEM(t *testing.T) {
	tampered := []byte(strings.Replace(string(incoEnterpriseCAPEM), "MII", "MIJ", 1))
	if _, ok := verifiedINCOEnterpriseRoot(tampered); ok {
		t.Fatal("tampered PEM passed the fingerprint pin")
	}
	pool := buildFeedRootsFrom(x509.NewCertPool(), tampered)
	cert, ok := verifiedINCOEnterpriseRoot(incoEnterpriseCAPEM)
	if !ok {
		t.Fatal("pin mismatch")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err == nil {
		t.Fatal("root from a tampered PEM still verifies")
	}
}

func TestFeedClientTLSConfig(t *testing.T) {
	client := newFeedClient(nil)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", client.Transport)
	}
	cfg := tr.TLSClientConfig
	if cfg == nil || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS config missing or MinVersion != TLS 1.2: %+v", cfg)
	}
	cert, ok := verifiedINCOEnterpriseRoot(incoEnterpriseCAPEM)
	if !ok {
		t.Fatal("pin mismatch")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     cfg.RootCAs,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("feed client pool does not trust the INCO Enterprise Root: %v", err)
	}
}
