// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
)

func TestHardBlocked_always(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "169.254.169.254", "fd00:ec2::254", "0.0.0.0", "fe80::1", "100.64.0.1"} {
		ip := netip.MustParseAddr(s)
		if !hardBlocked(ip) {
			t.Fatalf("%s should be hard-blocked", s)
		}
	}
}

func TestCheckDestIP_IPv6IMDSOverridesULAAllowlist(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("fd00::/8")}
	if err := checkDestIP(netip.MustParseAddr("fd00:ec2::254"), allowed); err == nil {
		t.Fatal("fd00:ec2::254 must stay hard-blocked even when fd00::/8 is allowlisted")
	}
}

func TestSoftBlocked_public(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "203.0.113.10"} {
		ip := netip.MustParseAddr(s)
		if hardBlocked(ip) || softBlocked(ip) {
			t.Fatalf("%s should be public", s)
		}
	}
}

func TestCheckDestIP_hardOverridesAllowlist(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if err := checkDestIP(netip.MustParseAddr("127.0.0.1"), allowed); err == nil {
		t.Fatal("127.0.0.1 must stay hard-blocked even with 127.0.0.0/8 allowlist")
	}
}

func TestCheckDestIP_softAllowlist(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	if err := checkDestIP(netip.MustParseAddr("192.168.1.10"), allowed); err != nil {
		t.Fatal(err)
	}
	if err := checkDestIP(netip.MustParseAddr("192.168.2.1"), allowed); err == nil {
		t.Fatal("192.168.2.1 should be blocked outside allowlist")
	}
}

func TestValidateFeedURL_literalBlocked(t *testing.T) {
	ctx := context.Background()
	allowed := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	for _, raw := range []string{
		"http://127.0.0.1/x",
		"http://169.254.169.254/",
		"http://10.0.0.5/list",
	} {
		_, err := ValidateFeedURLContext(ctx, raw, allowed)
		if err == nil {
			t.Fatalf("%s: expected error", raw)
		}
	}
	_, err := ValidateFeedURLContext(ctx, "http://192.168.1.50/list.txt", allowed)
	if err != nil {
		t.Fatalf("192.168.1.50 in allowlist: %v", err)
	}
}

func TestValidateFeedURL_scheme(t *testing.T) {
	_, err := ValidateFeedURLContext(context.Background(), "ftp://203.0.113.1/x", nil)
	if err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("got %v", err)
	}
}

func TestValidateFeedURL_publicLiteral(t *testing.T) {
	u, err := ValidateFeedURLContext(context.Background(), "https://203.0.113.10/list.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if u.Hostname() != "203.0.113.10" {
		t.Fatalf("host %q", u.Hostname())
	}
}

func TestParseFeedAllowedPrefixes_deprecatedRFC1918(t *testing.T) {
	p := ParseFeedAllowedPrefixes(config.GlobalSettings{IPBLAllowPrivateFetch: true})
	if len(p) != 3 {
		t.Fatalf("got %d prefixes", len(p))
	}
}

func TestValidateFeedURL_RejectsCredentialsOpaqueAndEmptyHost(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{
		"https://user:pass@203.0.113.10/list.txt",
		"https:///list.txt",
		"http:opaque",
	} {
		_, err := ValidateFeedURLContext(ctx, raw, nil)
		if !errors.Is(err, ErrFeedRejected) {
			t.Fatalf("%q: expected ErrFeedRejected, got %v", raw, err)
		}
	}
}

func TestFeedClient_CheckRedirectStripsAuthOnCrossOriginOrDowngrade(t *testing.T) {
	client := newFeedClient(nil)
	origReq := func() *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "https://203.0.113.10/a", nil)
		r.Header.Set("Authorization", "Bearer top-secret")
		return r
	}
	for _, tc := range []struct {
		name     string
		target   string
		keepAuth bool
	}{
		{"same origin", "https://203.0.113.10/b", true},
		{"different host", "https://198.51.100.20/b", false},
		{"scheme downgrade", "http://203.0.113.10/b", false},
		{"different port", "https://203.0.113.10:8443/b", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := origReq()
			next, _ := http.NewRequest(http.MethodGet, tc.target, nil)
			next.Header.Set("Authorization", "Bearer top-secret")
			if err := client.CheckRedirect(next, []*http.Request{orig}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := next.Header.Get("Authorization")
			if tc.keepAuth && got != "Bearer top-secret" {
				t.Fatalf("expected Authorization kept, got %q", got)
			}
			if !tc.keepAuth && got != "" {
				t.Fatalf("expected Authorization stripped, got %q", got)
			}
		})
	}
}
