// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/netip"
	"os"
	"strings"
)

var (
	xForwardedForHdr = http.CanonicalHeaderKey("X-Forwarded-For")
)

// defaultTrustedProxyCIDRs are TCP peers allowed to set client IP via forwarding headers.
// Direct clients (e.g. WAN → 0.0.0.0:8000) are not in this list, so X-Forwarded-For cannot bypass management ACL.
func defaultTrustedProxyCIDRs() []string {
	return []string{"127.0.0.0/8", "::1/128"}
}

// TrustedProxyCIDRs returns CIDRs for reverse proxies that may set X-Forwarded-For / X-Real-IP / True-Client-IP.
// Override with EASY_WAF_TRUSTED_PROXY_CIDRS (comma-separated) when the management proxy is not on loopback
// (e.g. NGINX on 192.168.1.5 → easy-waf-api:8000).
func TrustedProxyCIDRs() []string {
	raw := strings.TrimSpace(os.Getenv("EASY_WAF_TRUSTED_PROXY_CIDRS"))
	if raw == "" {
		return defaultTrustedProxyCIDRs()
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return defaultTrustedProxyCIDRs()
	}
	return out
}

// clientIPFromForwardingHeaders trusts only X-Forwarded-For and takes the
// rightmost valid IP from the last non-empty header line added by the trusted
// reverse proxy. It returns (ip, present) where present reports whether a
// non-empty X-Forwarded-For value was supplied.
func clientIPFromForwardingHeaders(r *http.Request) (string, bool) {
	vals := r.Header.Values(xForwardedForHdr)
	for i := len(vals) - 1; i >= 0; i-- {
		xff := strings.TrimSpace(vals[i])
		if xff == "" {
			continue
		}
		parts := strings.Split(xff, ",")
		raw := strings.TrimSpace(parts[len(parts)-1])
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.IsValid() {
			return "", true
		}
		return addr.Unmap().String(), true
	}
	return "", false
}

// TrustedRealIP rewrites Request.RemoteAddr from forwarding headers only when the TCP peer
// (connection source) is in trustedProxyCIDRs. Otherwise RemoteAddr stays the direct peer,
// preventing management ACL bypass via spoofed X-Forwarded-For. If a trusted proxy sends an
// unparseable X-Forwarded-For, RemoteAddr is cleared so ACLs fail closed rather than falling
// back to the proxy's loopback/LAN address.
func TrustedRealIP(trustedProxyCIDRs []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer, peerOK := clientIP(r)
			if peerOK && ipAllowed(peer, trustedProxyCIDRs) {
				if rip, present := clientIPFromForwardingHeaders(r); rip != "" {
					r.RemoteAddr = rip
				} else if present {
					r.RemoteAddr = ""
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
