// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/easy-waf/easy-waf/internal/auth"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/engine"
	"github.com/easy-waf/easy-waf/internal/store"
)

func TestOAuthBearerTokenSchemeCaseInsensitive(t *testing.T) {
	token := newSecret()
	for _, header := range []string{
		"Bearer " + token,
		"bearer " + token,
		"BEARER " + token,
		"  BeArEr   " + token + "  ",
	} {
		got, ok := oauthBearerToken(header)
		if !ok || got != token {
			t.Fatalf("oauthBearerToken(%q) = %q, %v; want token, true", header, got, ok)
		}
	}
	for _, header := range []string{"", token, "Basic " + token, "Bearer", "Bearer   "} {
		if got, ok := oauthBearerToken(header); ok || got != "" {
			t.Fatalf("oauthBearerToken(%q) = %q, %v; want no credential", header, got, ok)
		}
	}
}

func testMCPRateLimiter(maxInWindow int) *LoginRateLimiter {
	return &LoginRateLimiter{
		ips:      make(map[string]*loginAttempt),
		window:   time.Minute,
		maxInWin: maxInWindow,
		lockout:  5 * time.Minute,
	}
}

func TestMCPOAuthRateLimitCannotBeBypassedByBearerSpray(t *testing.T) {
	s := &Server{MCPRateLimiter: testMCPRateLimiter(3)}
	nextCalls := 0
	handler := s.rateLimitMCPOAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalls++
		w.WriteHeader(http.StatusNoContent)
	}))

	call := func(remoteAddr, authorization string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "https://waf.home.arpa/mcp", nil)
		r.RemoteAddr = remoteAddr
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// Distinct arbitrary Bearer tokens from the same IP share the IP bucket.
	for i := 0; i < 3; i++ {
		if w := call("127.0.0.1:31000", "Bearer "+newSecret()); w.Code != http.StatusNoContent {
			t.Fatalf("allowed call %d returned %d: %s", i+1, w.Code, w.Body)
		}
	}
	w := call("127.0.0.1:31001", "bearer "+newSecret())
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("4th call with fresh Bearer token returned %d, Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
	if nextCalls != 3 {
		t.Fatalf("limited request reached next handler: nextCalls=%d", nextCalls)
	}

	// A different client IP keeps its own bucket.
	if w := call("192.0.2.50:31000", "Bearer "+newSecret()); w.Code != http.StatusNoContent {
		t.Fatalf("distinct client IP shared the limited bucket: %d", w.Code)
	}
}

func TestMCPOAuthRateLimitFallsBackToClientIP(t *testing.T) {
	s := &Server{MCPRateLimiter: testMCPRateLimiter(2)}
	s.JWTSecret = []byte(newSecret())
	s.Eng = engine.New(t.TempDir(), &store.Store{}, config.GlobalSettings{
		ManagementAllowedCIDRs: []string{"127.0.0.0/8", "::1/128"},
	})
	s.mcpTransport = http.NotFoundHandler()
	router := s.Router()

	call := func() *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://waf.home.arpa"+resourceMeta, nil)
		r.RemoteAddr = "127.0.0.1:31000"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	for i := 0; i < 2; i++ {
		if w := call(); w.Code != http.StatusOK {
			t.Fatalf("OAuth discovery call %d returned %d: %s", i+1, w.Code, w.Body)
		}
	}
	if w := call(); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("third discovery call returned %d, Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestLocalMCPDiagnosticsRateLimitSkipsUnauthorized(t *testing.T) {
	secret := strings.Repeat("m", 40)
	t.Setenv("EASY_WAF_MCP_API_TOKEN", secret)
	s := &Server{
		Eng:            engine.New(t.TempDir(), nil, config.GlobalSettings{}),
		MCPAPIToken:    auth.LoadMCPAPIToken(nil),
		MCPRateLimiter: testMCPRateLimiter(3),
	}
	router := s.Router()

	call := func(authorized bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://localhost/api/v1/mcp/diagnostics/ready", nil)
		r.RemoteAddr = "127.0.0.1:31000"
		if authorized {
			r.Header.Set("Authorization", "Bearer "+secret)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if w := call(false); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized diagnostics call returned %d", w.Code)
	}
	for i := 0; i < 3; i++ {
		if w := call(true); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("authorized diagnostics call %d returned %d: %s", i+1, w.Code, w.Body)
		}
	}
	if w := call(true); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("limited diagnostics call returned %d, Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
}
