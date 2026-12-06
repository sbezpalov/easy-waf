// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func testClient(t *testing.T, srv *httptest.Server, key string) Client {
	t.Helper()
	t.Setenv("CROWDSEC_LAPI_ALLOWED_ORIGINS", "")
	o, err := ParseOrigin(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return Client{BaseURL: srv.URL, APIKey: key, AllowedOrigins: []Origin{o}}
}

func TestHasIPBan(t *testing.T) {
	for _, tc := range []struct {
		name, ip, query, body string
		match, invalid        bool
	}{
		{"none", "192.0.2.17", "192.0.2.17", "null", false, false},
		{"mapped IP", "::ffff:192.0.2.17", "192.0.2.17", `[{"scope":"Ip","type":"ban","value":"192.0.2.17"}]`, true, false},
		{"IPv6 range", "2001:db8::42", "2001:db8::42", `[{"scope":"Range","type":"ban","value":"2001:db8::/64"}]`, true, false},
		{"unrelated or non-ban", "192.0.2.17", "192.0.2.17", `[{"scope":"Ip","type":"ban","value":"192.0.2.18"},{"scope":"Ip","type":"captcha","value":"192.0.2.17"}]`, false, false},
		{"bad range", "192.0.2.17", "192.0.2.17", `[{"scope":"Range","type":"ban","value":"invalid"}]`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/decisions" || r.URL.Query().Get("ip") != tc.query ||
					len(r.URL.Query()) != 1 || r.Header.Get("X-Api-Key") != "fixture-key" {
					t.Errorf("unexpected LAPI request: %s %s", r.Method, r.URL)
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			client := testClient(t, srv, "fixture-key")
			got, err := client.HasIPBan(t.Context(), netip.MustParseAddr(tc.ip))
			if got != tc.match || (err != nil) != tc.invalid {
				t.Fatalf("match = %v, err = %v", got, err)
			}
		})
	}
}

func TestParseOrigin_rejectsUserinfo(t *testing.T) {
	if _, err := ParseOrigin("http://secret@127.0.0.1:8080"); err == nil {
		t.Fatal("expected userinfo rejection")
	}
}

func TestValidateLAPIURL_defaultLoopback(t *testing.T) {
	t.Setenv("CROWDSEC_LAPI_ALLOWED_ORIGINS", "")
	if _, err := ValidateLAPIURL("http://127.0.0.1:8080/", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateLAPIURL("http://[::1]:8080", nil); err != nil {
		t.Fatal(err)
	}
}

func TestValidateLAPIURL_unapprovedHost(t *testing.T) {
	t.Setenv("CROWDSEC_LAPI_ALLOWED_ORIGINS", "")
	if _, err := ValidateLAPIURL("http://192.0.2.1:8080", nil); err == nil {
		t.Fatal("expected unapproved host")
	}
}

func TestValidateLAPIURL_alternatePort(t *testing.T) {
	t.Setenv("CROWDSEC_LAPI_ALLOWED_ORIGINS", "")
	if _, err := ValidateLAPIURL("http://127.0.0.1:8081", nil); err == nil {
		t.Fatal("expected alternate port rejected")
	}
}

func TestValidateLAPIURL_approvedRemote(t *testing.T) {
	t.Setenv("CROWDSEC_LAPI_ALLOWED_ORIGINS", "")
	extra := []Origin{{Scheme: "https", Host: "crowdsec.example.test", Port: "8443"}}
	if _, err := ValidateLAPIURL("https://crowdsec.example.test:8443/v1", extra); err != nil {
		t.Fatal(err)
	}
}

func TestValidateLAPIURL_envApprovedRemote(t *testing.T) {
	t.Setenv("CROWDSEC_LAPI_ALLOWED_ORIGINS", "https://crowdsec.example.test:8443")
	if _, err := ValidateLAPIURL("https://crowdsec.example.test:8443/", nil); err != nil {
		t.Fatal(err)
	}
}

func TestClient_redirectRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") == "" {
			t.Fatal("missing key on first hop")
		}
		http.Redirect(w, r, "http://192.0.2.55/steal", http.StatusFound)
	}))
	defer srv.Close()
	c := testClient(t, srv, "super-secret-key")
	_, err := c.DecisionsSample(context.Background())
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal, got %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "super-secret-key") {
		t.Fatalf("error leaked api key: %v", err)
	}
}

func TestClient_unapprovedBaseURL(t *testing.T) {
	t.Setenv("CROWDSEC_LAPI_ALLOWED_ORIGINS", "")
	c := Client{BaseURL: "http://192.0.2.9:8080", APIKey: "k"}
	st := c.Ping(context.Background())
	if st.Reachable {
		t.Fatal("unapproved origin must not be reachable")
	}
	if strings.Contains(st.LastMessage, "k") {
		t.Fatalf("leaked key: %s", st.LastMessage)
	}
}

func TestDeleteDecision_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != "/v1/decisions/42" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("X-Api-Key") != "k" {
			t.Fatalf("missing X-Api-Key auth, got %q", r.Header.Get("X-Api-Key"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := testClient(t, srv, "k")
	if err := c.DeleteDecision(context.Background(), "42"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteDecision_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"not found"}`)
	}))
	defer srv.Close()

	c := testClient(t, srv, "k")
	err := c.DeleteDecision(context.Background(), "999")
	if err == nil {
		t.Fatal("expected error")
	}
	if err != ErrDecisionNotFound {
		t.Fatalf("expected ErrDecisionNotFound, got %v", err)
	}
}

func TestAddDecision_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/decisions" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `"value":"203.0.113.1"`) {
			t.Fatalf("body: %s", b)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := testClient(t, srv, "k")
	err := c.AddDecision(context.Background(), AddDecisionRequest{
		IP: "203.0.113.1", Type: "ban", Duration: "24h", Reason: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAddDecision_Whitelist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `"type":"whitelist"`) {
			t.Fatalf("body: %s", b)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	c := testClient(t, srv, "k")
	if err := c.AddDecision(context.Background(), AddDecisionRequest{IP: "203.0.113.2", Type: "whitelist"}); err != nil {
		t.Fatal(err)
	}
}

func TestDecisionsSample_XApiKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "secret" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := testClient(t, srv, "secret")
	raw, err := c.DecisionsSample(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "[]" {
		t.Fatalf("got %s", raw)
	}
}

func TestDecisionsSampleValidatesUpstreamPayload(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
		size       int
	}{
		{"empty list", "[]", true, 0},
		{"null list", "null", true, 0},
		{"decision list", `[{"id":1,"value":"192.0.2.1"}]`, true, 1},
		{"wrapped list", `{"data":[{"id":1},{"id":2}]}`, true, 2},
		{"wrapped empty list", `{"data":null}`, true, 0},
		{"HTML", "<html>login</html>", false, 0},
		{"invalid JSON", "[", false, 0},
		{"unexpected object", `{"error":"unavailable"}`, false, 0},
		{"wrapped error", `{"data":"unavailable"}`, false, 0},
		{"scalar entry", `["not a decision"]`, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := testClient(t, srv, "fixture-key")
			raw, size, err := c.decisionSample(t.Context())
			if tc.valid {
				if err != nil || string(raw) != tc.body || size != tc.size {
					t.Fatalf("expected unchanged decision payload and size %d, got %q, %d, %v", tc.size, raw, size, err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatalf("unexpected payload was accepted: %q, %v", raw, err)
			}
		})
	}
}

func TestDecisionSampleSizeRequiresLAPI(t *testing.T) {
	c := Client{}
	if _, err := c.DecisionSampleSize(t.Context()); err == nil {
		t.Fatal("expected an error when no LAPI URL is configured")
	}
	raw, err := c.DecisionsSample(t.Context())
	if err != nil || string(raw) != "[]" {
		t.Fatalf("expected the legacy empty response, got %q, %v", raw, err)
	}
}

func TestAddDecision_InvalidIP(t *testing.T) {
	c := Client{BaseURL: "http://127.0.0.1:8080", APIKey: "k"}
	err := c.AddDecision(context.Background(), AddDecisionRequest{IP: "not-an-ip", Type: "ban", Duration: "1h", Reason: "x"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestClientTransportDisablesKeepAlivesAndPingBoundsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, strings.Repeat("x", 128<<10))
	}))
	defer srv.Close()

	c := testClient(t, srv, "fixture-key")
	tr, ok := c.httpClient().Transport.(*http.Transport)
	if !ok || !tr.DisableKeepAlives {
		t.Fatal("expected DisableKeepAlives=true on LAPI transport")
	}
	st := c.Ping(t.Context())
	if !st.Reachable || st.LastMessage != "http 401" {
		t.Fatalf("unexpected Ping status: %+v", st)
	}
}

func TestParseOrigin_rejectsQueryAndFragment(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8080/?x=1",
		"http://127.0.0.1:8080?",
		"http://127.0.0.1:8080/#frag",
	} {
		if _, err := ParseOrigin(raw); err == nil {
			t.Fatalf("expected query/fragment rejection for %q", raw)
		}
	}
}

func TestRedactErr_preservesWrappedErrors(t *testing.T) {
	plain := fmt.Errorf("dial failed: %w", context.DeadlineExceeded)
	if got := redactErr(plain); !errors.Is(got, context.DeadlineExceeded) || got != plain {
		t.Fatalf("expected plain error preserved intact, got %v", got)
	}
	leaked := fmt.Errorf("X-Api-Key=supersecret: %w", context.Canceled)
	got := redactErr(leaked)
	if !errors.Is(got, context.Canceled) || strings.Contains(got.Error(), "supersecret") {
		t.Fatalf("expected wrapped Canceled without secret leak, got %v", got)
	}
}
