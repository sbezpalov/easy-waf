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
		"http-request capture str(monitor:rate_limit) id 1 if rl_abuse_0 !be_ipwl_white_0",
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
		"\n\texpose-experimental-directives\n",
		"http-request normalize-uri percent-decode-unreserved if http_app_app-mon_host !acme",
		"http-request normalize-uri path-merge-slashes if http_app_app-mon_host !acme",
		"http-request normalize-uri path-strip-dot if http_app_app-mon_host !acme",
		"http-request normalize-uri path-strip-dotdot if http_app_app-mon_host !acme\n",
		"http-request normalize-uri percent-decode-unreserved if app_app-mon_norm_host",
		"http-request normalize-uri path-merge-slashes if app_app-mon_norm_host",
		"http-request normalize-uri path-strip-dot if app_app-mon_norm_host",
		"http-request normalize-uri path-strip-dotdot if app_app-mon_norm_host\n",
		"acl app_app-mon_sqli query,url_dec(1) -m reg -i",
		"acl app_app-mon_sqli_path path,url_dec -m reg -i",
		"acl app_app-mon_xss query,url_dec(1) -m reg -i",
		"acl app_app-mon_xss_path path,url_dec -m reg -i",
		"acl app_app-mon_traversal path,url_dec -m reg -i",
	} {
		if !strings.Contains(cfg, norm) {
			t.Errorf("expected normalization rule %q in config", norm)
		}
	}

	// Normalization must precede universal sensitive-path denies and PathPolicy checks on both frontends.
	feHTTPSIdx := strings.Index(cfg, "frontend fe_https")
	if feHTTPSIdx < 0 {
		t.Fatal("missing fe_https")
	}
	feHTTP := cfg[:feHTTPSIdx]
	feHTTPS := cfg[feHTTPSIdx:]
	assertOrder := func(section, label, first, second string) {
		t.Helper()
		i1 := strings.Index(section, first)
		i2 := strings.Index(section, second)
		if i1 < 0 || i2 < 0 || i1 >= i2 {
			t.Errorf("%s: expected %q (idx %d) before %q (idx %d)", label, first, i1, second, i2)
		}
	}
	assertOrder(feHTTP, "fe_http", "http-request normalize-uri percent-decode-unreserved if http_app_app-mon_host !acme", "http-request normalize-uri path-strip-dotdot if http_app_app-mon_host !acme")
	assertOrder(feHTTP, "fe_http", "http-request capture str(monitor:traversal) id 1 if http_app_app-mon_host http_app_app-mon_pre_traversal !http_app_app-mon_norm_white !acme", "http-request normalize-uri path-strip-dotdot if http_app_app-mon_host !acme")
	assertOrder(feHTTP, "fe_http", "http-request normalize-uri path-strip-dotdot if http_app_app-mon_host !acme", "acl p_http_git")
	assertOrder(feHTTP, "fe_http", "acl p_http_git", "http-request capture str(path_allowlist) id 1")

	assertOrder(feHTTPS, "fe_https", "http-request normalize-uri percent-decode-unreserved if app_app-mon_norm_host", "http-request normalize-uri path-strip-dotdot if app_app-mon_norm_host")
	assertOrder(feHTTPS, "fe_https", "http-request capture str(monitor:traversal) id 1 if app_app-mon_norm_host app_app-mon_pre_traversal !app_app-mon_norm_white", "http-request normalize-uri path-strip-dotdot if app_app-mon_norm_host")
	assertOrder(feHTTPS, "fe_https", "http-request normalize-uri path-strip-dotdot if app_app-mon_norm_host", "acl p_git")
	assertOrder(feHTTPS, "fe_https", "acl p_git", "http-request capture str(path_allowlist) id 1")
}

func TestRenderNormalizeURIEnforcedBeforePathPolicyWithoutBasicWAF(t *testing.T) {
	sec := config.DefaultApplicationSecurity()
	sec.NormalizeURI = true
	sec.BasicWAFEnabled = false
	sec.MonitorOnly = false
	app := config.Application{
		ID:            "app-norm-enforce",
		Name:          "Normalized App",
		PublicHost:    "norm.example.com",
		BackendHost:   "10.0.0.12",
		BackendPort:   8080,
		Profile:       "balanced",
		CertificateID: "cert-1",
		ListenMode:    "redirect_to_https",
		Enabled:       true,
		Security:      sec,
		PathPolicy: &config.PathPolicy{
			Mode:  config.PathModeAllowlist,
			Allow: []string{"/api"},
		},
		PolicyRules: []config.PublicationRule{
			{ID: "block-admin", Action: config.RuleBlock, Match: config.PublicationMatch{PathPrefix: "/api/admin"}},
		},
	}
	gs := config.DefaultSettings("/var/lib/easy-waf")
	res, err := Render(RenderInput{
		Settings:     gs,
		Applications: []config.Application{app},
		Certificates: map[string]config.Certificate{
			"cert-1": {ID: "cert-1", PrimaryDomain: "norm.example.com", BundlePath: "/var/lib/easy-waf/certs/norm.pem"},
		},
		CRTListPath: "/var/lib/easy-waf/haproxy/crt-list.txt",
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	cfg := res.HAProxyConfig
	dotdotIdx := strings.Index(cfg, "http-request normalize-uri path-strip-dotdot if app_app-norm-enforce_norm_host")
	gitIdx := strings.Index(cfg, "acl p_git")
	allowIdx := strings.Index(cfg, "http-request deny deny_status 404 if app_app-norm-enforce_host !app_app-norm-enforce_allow")
	ruleIdx := strings.Index(cfg, "http-request deny deny_status 403 if app_app-norm-enforce_host")
	if dotdotIdx < 0 || gitIdx < 0 || allowIdx < 0 || ruleIdx < 0 {
		t.Fatalf("missing expected directives:\n%s", cfg)
	}
	if !(dotdotIdx < gitIdx && gitIdx < allowIdx && allowIdx < ruleIdx) {
		t.Fatalf("expected normalize-uri (%d) < universal blocks (%d) < path allowlist (%d) < policy rules (%d)", dotdotIdx, gitIdx, allowIdx, ruleIdx)
	}
	if strings.Contains(cfg, "pre_traversal") {
		t.Fatalf("unexpected pre_traversal ACL when basic_waf_enabled is false")
	}
}

func TestRenderNormalizeURIPreTraversalDeniesWhenEnforced(t *testing.T) {
	sec := config.DefaultApplicationSecurity()
	sec.NormalizeURI = true
	sec.BasicWAFEnabled = true
	sec.MonitorOnly = false
	app := config.Application{
		ID:            "app-trav",
		Name:          "Traversal App",
		PublicHost:    "trav.example.com",
		BackendHost:   "10.0.0.13",
		BackendPort:   8080,
		Profile:       "balanced",
		CertificateID: "cert-1",
		ListenMode:    "redirect_to_https",
		Enabled:       true,
		Security:      sec,
	}
	res, err := Render(RenderInput{
		Settings:     config.DefaultSettings("/var/lib/easy-waf"),
		Applications: []config.Application{app},
		Certificates: map[string]config.Certificate{
			"cert-1": {ID: "cert-1", PrimaryDomain: "trav.example.com", BundlePath: "/var/lib/easy-waf/certs/trav.pem"},
		},
		CRTListPath: "/var/lib/easy-waf/haproxy/crt-list.txt",
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	cfg := res.HAProxyConfig
	denyPre := "http-request deny deny_status 403 if app_app-trav_norm_host app_app-trav_pre_traversal"
	dotdot := "http-request normalize-uri path-strip-dotdot if app_app-trav_norm_host"
	i1 := strings.Index(cfg, denyPre)
	i2 := strings.Index(cfg, dotdot)
	if i1 < 0 || i2 < 0 || i1 >= i2 {
		t.Fatalf("expected enforced pre_traversal deny (%d) before path-strip-dotdot (%d):\n%s", i1, i2, cfg)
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

func TestRenderEdgeSecurityHardening(t *testing.T) {
	sec := config.DefaultApplicationSecurity()
	gs := config.DefaultSettings("/var/lib/easy-waf")
	gs.BlockEmptyUA = true
	res, err := Render(RenderInput{
		Settings: gs,
		Applications: []config.Application{
			{
				ID:             "dual",
				Name:           "Dual",
				PublicHost:     "dual.example.com",
				BackendHost:    "10.0.0.5",
				BackendPort:    8080,
				ForwardAuthURL: "http://127.0.0.1:9091/api/verify",
				Profile:        "balanced",
				ListenMode:     "http_and_https",
				CertificateID:  "cert-1",
				Enabled:        true,
				Security:       sec,
				PathPolicy: &config.PathPolicy{
					Rules: []config.PathRule{{
						PathPrefix:         "/api",
						RequireHeader:      "X-Token",
						RequireValuePrefix: "-flag-prefix",
						RatePer10s:         50,
					}},
				},
			},
		},
		Certificates: map[string]config.Certificate{
			"cert-1": {ID: "cert-1", PrimaryDomain: "dual.example.com", BundlePath: "/var/lib/easy-waf/certs/dual.pem"},
		},
		CRTListPath: "/var/lib/easy-waf/haproxy/crt-list.txt",
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	cfg := res.HAProxyConfig
	for _, want := range []string{
		"http-request set-var(txn.hsts_exempt) int(1) if hsts_exempt",
		"!{ var(txn.hsts_exempt) -m found }",
		"acl app_dual_empty_ua req.hdr_cnt(User-Agent) eq 0",
		"acl app_dual_empty_ua req.fhdr(User-Agent) -m len 0",
		`req.fhdr(X-Token) -m beg -- "-flag-prefix"`,
		"http-request capture str(forward_auth) id 1 if !{ var(txn.auth_ok) -m bool }",
		"http-request capture str(rate_limit) id 1 if",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("expected hardened directive %q in config", want)
		}
	}
}
