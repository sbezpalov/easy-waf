// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// awsIPv6IMDS is AWS EC2 IPv6 instance metadata address inside ULA fd00::/8.
var awsIPv6IMDS = netip.MustParseAddr("fd00:ec2::254")

// hardBlocked IPs/ranges that cannot be overridden by ipbl_fetch_allowed_cidrs (loopback, metadata, etc.).
func hardBlocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	return ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		ip == awsIPv6IMDS ||
		isCGNAT(ip)
}

func isCGNAT(ip netip.Addr) bool {
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	return ip.Is4() && cgnat.Contains(ip)
}

// softBlocked is RFC1918-style private space; may be allowed via ipbl_fetch_allowed_cidrs.
func softBlocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	return ip.IsPrivate()
}

// policyError is a refusal by the fetch policy (destination, scheme or URL
// shape). It matches ErrFeedRejected through errors.Is wherever it ends up
// wrapped (pre-check, dial control, redirect check) and keeps its message.
type policyError struct{ msg string }

func (e *policyError) Error() string        { return e.msg }
func (e *policyError) Is(target error) bool { return target == ErrFeedRejected }

func rejectf(format string, a ...any) error {
	return &policyError{msg: fmt.Sprintf(format, a...)}
}

// lookupNetIP resolves feed hosts; tests replace it.
var lookupNetIP = net.DefaultResolver.LookupNetIP

func checkDestIP(ip netip.Addr, allowed []netip.Prefix) error {
	if hardBlocked(ip) {
		return rejectf("blocked (hard): %s", ip)
	}
	if softBlocked(ip) {
		for _, p := range allowed {
			if p.Contains(ip) {
				return nil
			}
		}
		return rejectf("private address %s not in ipbl_fetch_allowed_cidrs", ip)
	}
	return nil
}

// ValidateFeedURLContext parses URL and checks resolved/dial destinations against allowlist.
func ValidateFeedURLContext(ctx context.Context, rawURL string, allowed []netip.Prefix) (*url.URL, error) {
	return validateFeedURLContext(ctx, rawURL, allowed)
}

func validateFeedURLContext(ctx context.Context, rawURL string, allowed []netip.Prefix) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, rejectf("invalid url: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, rejectf("scheme not allowed: %q (use http/https)", u.Scheme)
	}
	if u.User != nil {
		return nil, rejectf("embedded credentials in feed URL are not allowed; use auth_token")
	}
	if u.Opaque != "" {
		return nil, rejectf("opaque URL is not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return nil, rejectf("missing host in feed URL")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := checkDestIP(ip, allowed); err != nil {
			return nil, fmt.Errorf("url host: %w", err)
		}
		return u, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ips, err := lookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("dns lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for host %q", host)
	}
	for _, ip := range ips {
		if err := checkDestIP(ip, allowed); err != nil {
			return nil, fmt.Errorf("url host %q: %w", host, err)
		}
	}
	return u, nil
}

func safeDialControl(allowed []netip.Prefix) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("dial: cannot parse ip %q", host)
		}
		if err := checkDestIP(ip, allowed); err != nil {
			return fmt.Errorf("dial blocked: %w", err)
		}
		return nil
	}
}

// newFeedClient builds an http.Client with SSRF protections for external IPBL feeds.
// TLS trusts the system roots plus the pinned INCO Enterprise Root, so feeds
// served by hub.mscs.ru verify with either a public or an enterprise certificate.
func newFeedClient(allowed []netip.Prefix) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: safeDialControl(allowed)}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{RootCAs: feedTLSRoots(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Timeout:   45 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if _, err := validateFeedURLContext(req.Context(), req.URL.String(), allowed); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			// Never forward a feed bearer token across hosts, ports, or scheme changes
			// (stdlib HTTP client forwards Authorization across subdomains of the same domain).
			if len(via) > 0 && via[0].URL != nil {
				orig := via[0].URL
				if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(req.URL.Host, orig.Host) {
					req.Header.Del("Authorization")
				}
			}
			return nil
		},
	}
}
