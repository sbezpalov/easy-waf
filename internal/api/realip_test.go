// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestTrustedRealIP_UsesLastXForwardedForHeaderLine(t *testing.T) {
	var got string
	h := TrustedRealIP([]string{"127.0.0.0/8"})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.RemoteAddr
	}))

	// Trusted proxy appending a second X-Forwarded-For header line after a spoofed client line.
	r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	r.RemoteAddr = "127.0.0.1:43210"
	r.Header.Add("X-Forwarded-For", "127.0.0.1")
	r.Header.Add("X-Forwarded-For", "203.0.113.50")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got != "203.0.113.50" {
		t.Fatalf("appended XFF lines: got %q, want 203.0.113.50", got)
	}

	// Single comma-separated chain takes the rightmost element.
	r2 := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	r2.RemoteAddr = "127.0.0.1:43211"
	r2.Header.Set("X-Forwarded-For", "127.0.0.1, 203.0.113.51")
	h.ServeHTTP(httptest.NewRecorder(), r2)
	if got != "203.0.113.51" {
		t.Fatalf("comma XFF chain: got %q, want 203.0.113.51", got)
	}

	// Untrusted direct peer must ignore X-Forwarded-For completely.
	r3 := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	r3.RemoteAddr = "198.51.100.9:5555"
	r3.Header.Add("X-Forwarded-For", "127.0.0.1")
	h.ServeHTTP(httptest.NewRecorder(), r3)
	if got != "198.51.100.9:5555" {
		t.Fatalf("untrusted peer modified RemoteAddr: got %q", got)
	}
}

func TestClientRateKey_BucketsIPv6ByPrefix64(t *testing.T) {
	r1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	r1.RemoteAddr = "[2001:db8:abcd:12::1]:1000"
	r2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	r2.RemoteAddr = "[2001:db8:abcd:12:ff00::99]:2000"
	k1, k2 := clientRateKey(r1), clientRateKey(r2)
	if k1 != "2001:db8:abcd:12::/64" || k1 != k2 {
		t.Fatalf("expected shared IPv6 /64 bucket, got %q and %q", k1, k2)
	}

	r3 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	r3.RemoteAddr = "[::ffff:192.0.2.10]:3000"
	if k3 := clientRateKey(r3); k3 != "192.0.2.10" {
		t.Fatalf("expected unmapped IPv4 bucket, got %q", k3)
	}
}

func TestTrustedRealIP_MalformedXFFFailsClosedAndIPAllowedUnmaps(t *testing.T) {
	var got string
	h := TrustedRealIP([]string{"127.0.0.0/8"})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.RemoteAddr
	}))

	// Trusted proxy sends unparseable X-Forwarded-For -> RemoteAddr cleared instead of failing open to proxy loopback.
	r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	r.RemoteAddr = "127.0.0.1:43210"
	r.Header.Set("X-Forwarded-For", "unknown")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got != "" {
		t.Fatalf("malformed XFF from trusted proxy kept %q, want empty RemoteAddr (fail closed)", got)
	}

	// IPv4-mapped IPv6 address must match IPv4 allowlist prefixes in ipAllowed.
	mapped := netip.MustParseAddr("::ffff:192.168.1.50")
	if !ipAllowed(mapped, []string{"192.168.0.0/16"}) {
		t.Fatal("ipAllowed failed to match unmapped IPv4 prefix against ::ffff:192.168.1.50")
	}
}
