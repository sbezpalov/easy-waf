// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package haproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
)

func TestGoldenReverseProxyOnlyMinimalRules(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "golden", "app-reverse-proxy-only.cfg"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "filter spoe") {
		t.Fatal("reverse-proxy-only golden must not load SPOE when no app uses CrowdSec")
	}
	if strings.Contains(s, "stick-table") {
		t.Fatal("reverse-proxy-only app must not use stick-table")
	}
	if strings.Contains(s, "http-request deny deny_status 403 if app_dbg1_host") {
		t.Fatal("reverse-proxy-only app must not emit per-app 403 denies")
	}
	if !strings.Contains(s, "use_backend bk_debug_example_com if app_dbg1_host") {
		t.Fatal("expected use_backend for debug host")
	}
}

func TestGoldenMixedAppsCrowdSecFilter(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "golden", "mixed-apps.cfg"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "filter spoe") {
		t.Fatal("mixed-apps: at least one app has CrowdSec → SPOE filter must be present")
	}
	if !strings.Contains(s, "http-request send-spoe-group") {
		t.Fatal("expected send-spoe-group for CrowdSec-enabled apps")
	}
}

func TestRenderMonitorOnlyAndNormalizeURI(t *testing.T) {
	sec := config.DefaultApplicationSecurity()
	sec.MonitorOnly = true
	sec.NormalizeURI = true
	app := config.Application{
		ID:            "app-mon",
		Name:          "Monitored App",
		PublicHost:    "mon.example.com",
		BackendHost:   "10.0.0.10",
		BackendPort:   8080,
		Profile:       "balanced",
		CertificateID: "cert-1",
		ListenMode:    "http_and_https",
		Enabled:       true,
		Security:      sec,
		RestrictedPaths: []config.RestrictedPath{
			{PathPrefix: "/admin", AllowedCIDRs: []string{"192.168.1.0/24"}},
		},
		PathPolicy: &config.PathPolicy{
			Mode:  config.PathModeAllowlist,
			Allow: []string{"/api"},
		},
	}
	gs := config.DefaultSettings("/var/lib/easy-waf")
	gs.SPOEConfigPath = "/etc/haproxy/crowdsec.cfg"
	res, err := Render(RenderInput{
		Settings:     gs,
		Applications: []config.Application{app},
		Certificates: map[string]config.Certificate{
			"cert-1": {ID: "cert-1", PrimaryDomain: "mon.example.com", BundlePath: "/var/lib/easy-waf/certs/mon.pem"},
		},
		CRTListPath:        "/var/lib/easy-waf/haproxy/crt-list.txt",
		IPBlacklistMapPath: "/var/lib/easy-waf/haproxy/ip_blacklist.map",
		UseIPBlacklist:     true,
		IPAllowlistMapPath: "/var/lib/easy-waf/haproxy/ip_allowlist.map",
		UseIPAllowlist:     true,
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	cfg := res.HAProxyConfig

	// Explicit access boundaries remain enforced even in monitor-only mode.
	for _, enforced := range []string{
		"http-request capture str(path_allowlist) id 1",
		"http-request deny deny_status 404 if",
		"http-request capture str(ip_blacklist) id 1",
		"http-request deny deny_status 403 if app_app-mon_host app_app-mon_black",
		"http-request deny deny_status 403 if http_app_app-mon_host app_app-mon_black",
	} {
		if !strings.Contains(cfg, enforced) {
			t.Errorf("expected explicit control %q to remain enforced:\n%s", enforced, cfg)
		}
	}

	// Heuristic WAF/bot/path/restricted/CrowdSec layers capture monitor:* without denying.
	for _, monCap := range []string{
		"http-request capture str(monitor:empty_ua) id 1",
		"http-request capture str(monitor:sqli) id 1",
		"http-request capture str(monitor:xss) id 1",
		"http-request capture str(monitor:traversal) id 1",
		"http-request capture str(monitor:method) id 1",
		"http-request capture str(monitor:blocked_path) id 1",
		"http-request capture str(monitor:restricted_path) id 1",
		"http-request capture str(monitor:crowdsec) id 1",
		"# monitor_only: rate limit tracked in stick-table without denying",
	} {
		if !strings.Contains(cfg, monCap) {
			t.Errorf("expected monitor capture/comment %q in config", monCap)
		}
	}
	for _, unexpectedDeny := range []string{
		"http-request deny deny_status 403 if app_app-mon_host app_app-mon_sqli",
		"http-request deny deny_status 403 if app_app-mon_host app_app-mon_empty_ua",
		"http-request deny deny_status 405 if app_app-mon_host app_app-mon_bm_",
		"http-request deny deny_status 403 if app_app-mon_host app_app-mon_rp_",
		"http-request return status 403 content-type \"text/html; charset=utf-8\"",
		"http-request deny deny_status 429",
	} {
		if strings.Contains(cfg, unexpectedDeny) {
			t.Errorf("monitor_only must not emit blocking directive %q", unexpectedDeny)
		}
	}

	// URI normalization directives and url_dec ACLs appear when normalize_uri is true.
	for _, norm := range []string{
		"http-request normalize-uri percent-decode-unreserved if app_app-mon_host",
		"http-request normalize-uri path-merge-slashes if app_app-mon_host",
		"http-request normalize-uri path-strip-dot if app_app-mon_host",
		"http-request normalize-uri path-strip-dotdot if app_app-mon_host",
		"acl app_app-mon_sqli query,url_dec -m reg -i",
		"acl app_app-mon_sqli_path path,url_dec -m reg -i",
		"acl app_app-mon_xss query,url_dec -m reg -i",
		"acl app_app-mon_xss_path path,url_dec -m reg -i",
		"acl app_app-mon_traversal path,url_dec -m reg -i",
	} {
		if !strings.Contains(cfg, norm) {
			t.Errorf("expected normalization rule %q in config", norm)
		}
	}
}

func TestRenderModernEdgePrimitives(t *testing.T) {
	sec := config.DefaultApplicationSecurity()
	tlsH2App := config.Application{
		ID:                 "app-tls-h2",
		Name:               "TLS H2 App",
		PublicHost:         "tls-h2.example",
		BackendHost:        "10.0.0.10",
		BackendPort:        8443,
		BackendHTTPS:       true,
		BackendTLSVerify:   config.BackendTLSVerifyRequired,
		BackendH2:          true,
		CompressionEnabled: true,
		CustomResponseHeaders: []config.CustomHeader{
			{Name: "X-Frame-Options", Value: "SAMEORIGIN"},
			{Name: "Content-Security-Policy", Value: "default-src 'self'; object-src 'none'"},
		},
		CertificateID: "cert-1",
		Profile:       "balanced",
		Enabled:       true,
		Security:      sec,
	}
	plainH2App := config.Application{
		ID:          "app-plain-h2",
		Name:        "Plain H2 App",
		PublicHost:  "plain-h2.example",
		BackendHost: "10.0.0.11",
		BackendPort: 8080,
		BackendH2:   true,
		Profile:     "balanced",
		ListenMode:  "http_only",
		Enabled:     true,
		Security:    sec,
	}
	gs := config.DefaultSettings("/var/lib/easy-waf")
	res, err := Render(RenderInput{
		Applications: []config.Application{tlsH2App, plainH2App},
		Settings:     gs,
		Certificates: map[string]config.Certificate{
			"cert-1": {ID: "cert-1", PrimaryDomain: "tls-h2.example", BundlePath: "/var/lib/easy-waf/certs/tls-h2.pem"},
		},
		CRTListPath: "/var/lib/easy-waf/haproxy/crt-list.txt",
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	cfg := res.HAProxyConfig
	for _, want := range []string{
		"server s1 10.0.0.10:8443 ssl verify required",
		"alpn h2,http/1.1 check",
		"server s1 10.0.0.11:8080 proto h2 check",
		"compression algo gzip",
		"compression type text/html text/plain text/css application/javascript application/json application/xml image/svg+xml",
		`http-response set-header X-Frame-Options "SAMEORIGIN"`,
		`http-response set-header Content-Security-Policy "default-src 'self'; object-src 'none'"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("expected modern edge directive %q in rendered config", want)
		}
	}
}
