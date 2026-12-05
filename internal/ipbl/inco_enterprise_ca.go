// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"log"
	"sync"
)

// incoEnterpriseCAPEM is the public self-signed "INCO Enterprise Root"
// (RSA-4096, SHA-256, valid 2023-01-27 … 2033-01-27). It is the trust anchor
// of the hub.mscs.ru distribution plane, so feed sources hosted there verify
// even when the appliance operator replaces the hub's public-CA certificate
// with an enterprise one. Trust is deliberately scoped to feed downloads
// only — nothing else in easy-waf trusts this root.
//
//go:embed inco-enterprise-ca.pem
var incoEnterpriseCAPEM []byte

// incoEnterpriseCAFingerprint pins the embedded copy to the fingerprint
// published in the hub.mscs.ru repository (deploy/pki/README.md). A mismatch
// means the PEM was tampered with or replaced without updating the pin: the
// root is then NOT trusted and feed fetches fall back to the system roots.
const incoEnterpriseCAFingerprint = "e5a84476a61983ff1444f0e5ba0db37bba372b140e8dbdd118e99296a6f6b237"

var (
	feedRootsOnce sync.Once
	feedRoots     *x509.CertPool
)

// feedTLSRoots returns the system certificate pool plus the verified INCO
// Enterprise Root, built once per process.
func feedTLSRoots() *x509.CertPool {
	feedRootsOnce.Do(func() {
		feedRoots = buildFeedRoots(incoEnterpriseCAPEM)
	})
	return feedRoots
}

func buildFeedRoots(incoPEM []byte) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	return buildFeedRootsFrom(pool, incoPEM)
}

// buildFeedRootsFrom adds the verified INCO Enterprise Root to base. A pin
// mismatch leaves base untouched: the root is not trusted.
func buildFeedRootsFrom(base *x509.CertPool, incoPEM []byte) *x509.CertPool {
	cert, ok := verifiedINCOEnterpriseRoot(incoPEM)
	if !ok {
		log.Print("[easy-waf] ipbl: embedded INCO Enterprise Root failed its fingerprint pin — not trusted; feed TLS uses system roots only")
		return base
	}
	base.AddCert(cert)
	return base
}

// verifiedINCOEnterpriseRoot parses the PEM and accepts it only when its
// SHA-256 fingerprint matches the published pin.
func verifiedINCOEnterpriseRoot(pemBytes []byte) (*x509.Certificate, bool) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, false
	}
	sum := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(sum[:]) != incoEnterpriseCAFingerprint {
		return nil, false
	}
	return cert, true
}
