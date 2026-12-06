// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/ipbl"
)

func TestSyncResultJSONOmitsMergedList(t *testing.T) {
	b, err := json.Marshal(ipbl.SyncResult{LocalLines: 1, ExternalLines: 2, TotalLines: 3, MapPath: "/m", AllCIDRs: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `{"local_lines":1,"external_lines":2,"total_lines":3,"map_path":"/m"}`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// The feed token is a write-only credential: neither the source view nor the
// config struct may serialize it.
func TestIPBLSourceTokenNeverSerialized(t *testing.T) {
	src := config.IPBLExternalSource{ID: "s1", Name: "hub", URL: "https://hub.example/feeds/ip", AuthToken: "secret-token", DropPrivate: true}
	for name, v := range map[string]any{"view": ipblSourceView(src), "config": src} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "secret-token") || strings.Contains(string(b), `"auth_token"`) {
			t.Fatalf("%s serialized the token: %s", name, b)
		}
	}
	b, err := json.Marshal(ipblSourceView(src))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"auth_token_set":true`) || !strings.Contains(string(b), `"drop_private":true`) {
		t.Fatalf("view misses token/flag state: %s", b)
	}
	// A bundle import cannot smuggle a token in either.
	var decoded config.IPBLExternalSource
	if err := json.Unmarshal([]byte(`{"id":"s1","name":"x","url":"https://e.example/l","auth_token":"evil"}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.AuthToken != "" {
		t.Fatal("auth_token accepted through the shared config struct")
	}
}

func TestIPBLSourceRequestTokenTriState(t *testing.T) {
	var req ipblSourceRequest
	if err := json.Unmarshal([]byte(`{"name":"x","url":"https://e.example/l"}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.AuthToken != nil || req.Enabled != nil {
		t.Fatalf("omitted fields must stay nil: %+v", req)
	}
	if err := json.Unmarshal([]byte(`{"name":"x","url":"https://e.example/l","auth_token":""}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.AuthToken == nil || *req.AuthToken != "" {
		t.Fatalf("explicit empty token must clear, got %+v", req.AuthToken)
	}
}

func TestBlockedUARejectsControlCharacters(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.addBlockedUA(rec, httptest.NewRequest(http.MethodPost, "/api/v1/security/blocked-ua", strings.NewReader(`{"pattern":"curl\nwget"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
}

func TestIPBLLocalRejectsInvalidCIDR(t *testing.T) {
	s := &Server{}
	for _, body := range []string{`{"cidr":""}`, `{"cidr":"not-an-ip"}`, `{"cidr":"10.0.0.0/33"}`} {
		rec := httptest.NewRecorder()
		s.upsertIPBLLocal(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ipbl/local", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", body, rec.Code)
		}
	}
}

func TestIPBLLocalEnabledDefaultsOn(t *testing.T) {
	s := applyFailingServer(t)
	rec := httptest.NewRecorder()
	s.upsertIPBLLocal(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ipbl/local", strings.NewReader(`{"cidr":"198.51.100.7"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var e config.IPBLLocalEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Eng.Store.DeleteIPBLLocal(context.Background(), e.ID) })
	if !e.Enabled {
		t.Fatal("an entry posted without \"enabled\" was stored disabled")
	}
}

func TestIPBLSourceFetchStatusIsServerOwned(t *testing.T) {
	s := applyFailingServer(t)
	ctx := context.Background()
	fetched := time.Now().UTC().Truncate(time.Second)
	src := config.IPBLExternalSource{Name: fmt.Sprintf("src%d", time.Now().UnixNano()), URL: "https://example.com/list.txt", Enabled: true}
	if err := s.Eng.Store.UpsertIPBLExternalSource(ctx, &src); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Eng.Store.DeleteIPBLExternalSource(context.Background(), src.ID) })
	if err := s.Eng.Store.TouchIPBLSourceFetch(ctx, src.ID, fetched, "HTTP 503"); err != nil {
		t.Fatal(err)
	}

	// An edit that omits the fetch status, or sends a forged one, keeps the stored status.
	for _, extra := range []string{``, `,"last_error":"","last_fetch_at":"2000-01-01T00:00:00Z"`} {
		body := fmt.Sprintf(`{"id":%q,"name":%q,"url":%q%s}`, src.ID, src.Name, src.URL, extra)
		if err := s.Eng.Store.UpsertIPBLExternalSource(ctx, mustSource(t, body)); err != nil {
			t.Fatal(err)
		}
		got := findSource(t, s, src.ID)
		if got.LastError != "HTTP 503" || got.LastFetchAt == nil || !got.LastFetchAt.Equal(fetched) {
			t.Fatalf("body %s: fetch status became %q %v", body, got.LastError, got.LastFetchAt)
		}
	}
}

// Token lifecycle through the real handlers: set on create, kept when the
// field is omitted, replaced when sent, cleared by an explicit empty string;
// no response ever carries the token itself.
func TestIPBLSourceTokenLifecycle(t *testing.T) {
	s := applyFailingServer(t)
	post := func(body string) (int, string) {
		rec := httptest.NewRecorder()
		s.upsertIPBLSource(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ipbl/sources", strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	const feedURL = "https://203.0.113.10/feeds/ip"
	name := fmt.Sprintf("tok%d", time.Now().UnixNano())

	code, resp := post(fmt.Sprintf(`{"name":%q,"url":%q,"auth_token":"first-token","drop_private":true}`, name, feedURL))
	if code != http.StatusOK {
		t.Fatalf("create: %d %s", code, resp)
	}
	if strings.Contains(resp, "first-token") || !strings.Contains(resp, `"auth_token_set":true`) || !strings.Contains(resp, `"drop_private":true`) {
		t.Fatalf("create response: %s", resp)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(resp), &created); err != nil || created.ID == "" {
		t.Fatalf("create response has no id: %s", resp)
	}
	t.Cleanup(func() { _ = s.Eng.Store.DeleteIPBLExternalSource(context.Background(), created.ID) })
	stored := func() config.IPBLExternalSource {
		return findSource(t, s, created.ID)
	}
	if stored().AuthToken != "first-token" {
		t.Fatal("token not stored")
	}

	// Omitted field keeps the stored token; drop_private edits apply.
	code, resp = post(fmt.Sprintf(`{"id":%q,"name":%q,"url":%q,"drop_private":false}`, created.ID, name, feedURL))
	if code != http.StatusOK || strings.Contains(resp, `"auth_token_set":false`) || strings.Contains(resp, `"drop_private":true`) {
		t.Fatalf("keep: %d %s", code, resp)
	}
	if stored().AuthToken != "first-token" || stored().DropPrivate {
		t.Fatal("omitted token was not kept or flag not updated")
	}

	// A new value replaces it.
	if code, resp = post(fmt.Sprintf(`{"id":%q,"name":%q,"url":%q,"auth_token":"second-token"}`, created.ID, name, feedURL)); code != http.StatusOK {
		t.Fatalf("replace: %d %s", code, resp)
	}
	if stored().AuthToken != "second-token" {
		t.Fatal("token not replaced")
	}

	// Explicit empty clears it.
	code, resp = post(fmt.Sprintf(`{"id":%q,"name":%q,"url":%q,"auth_token":""}`, created.ID, name, feedURL))
	if code != http.StatusOK || !strings.Contains(resp, `"auth_token_set":false`) {
		t.Fatalf("clear: %d %s", code, resp)
	}
	if stored().AuthToken != "" {
		t.Fatal("token not cleared")
	}

	// A token that cannot travel in a header is rejected.
	if code, resp = post(fmt.Sprintf(`{"name":%q,"url":%q,"auth_token":"bad token"}`, name, feedURL)); code != http.StatusBadRequest || !strings.Contains(resp, "auth_token") {
		t.Fatalf("invalid token accepted: %d %s", code, resp)
	}

	// The list endpoint reports state without the secret.
	rec := httptest.NewRecorder()
	s.listIPBLSources(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ipbl/sources", nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "-token") {
		t.Fatalf("list leaked a token: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDeleteIPBLSource(t *testing.T) {
	s := applyFailingServer(t)
	src := config.IPBLExternalSource{Name: fmt.Sprintf("del%d", time.Now().UnixNano()), URL: "https://example.com/l.txt"}
	if err := s.Eng.Store.UpsertIPBLExternalSource(context.Background(), &src); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{http.StatusNoContent, http.StatusNotFound} {
		rec := httptest.NewRecorder()
		s.deleteIPBLSource(rec, withURLParam(httptest.NewRequest(http.MethodDelete, "/api/v1/ipbl/sources/x", nil), "id", src.ID))
		if rec.Code != want {
			t.Fatalf("status %d, want %d", rec.Code, want)
		}
	}
}

func TestDeleteUnknownLocalEntriesIs404(t *testing.T) {
	s := applyFailingServer(t)
	const unknown = "00000000-0000-0000-0000-000000000000"
	handlers := map[string]http.HandlerFunc{
		"ipbl/local":          s.deleteIPBLLocal,
		"ipwl/local":          s.deleteIPWLLocal,
		"security/blocked-ua": s.deleteBlockedUA,
	}
	for name, h := range handlers {
		rec := httptest.NewRecorder()
		h(rec, withURLParam(httptest.NewRequest(http.MethodDelete, "/api/v1/"+name+"/x", nil), "id", unknown))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", name, rec.Code)
		}
	}
}

func TestIPBLSourceRejectsInvalidInput(t *testing.T) {
	s := &Server{}
	for _, body := range []string{
		`{"name":"","url":"https://203.0.113.10/list.txt"}`,
		`{"name":"   ","url":"https://203.0.113.10/list.txt"}`,
		`{"id":"../escape","name":"feed","url":"https://203.0.113.10/list.txt"}`,
		`{"id":"bad id","name":"feed","url":"https://203.0.113.10/list.txt"}`,
		`{"name":"feed","url":"https://203.0.113.10/list.txt","refresh_seconds":-1}`,
	} {
		rec := httptest.NewRecorder()
		s.upsertIPBLSource(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ipbl/sources", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d (%s), want 400", body, rec.Code, rec.Body.String())
		}
	}
}

func mustSource(t *testing.T, body string) *config.IPBLExternalSource {
	t.Helper()
	var e config.IPBLExternalSource
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatal(err)
	}
	return &e
}

func findSource(t *testing.T, s *Server, id string) config.IPBLExternalSource {
	t.Helper()
	srcs, err := s.Eng.Store.ListIPBLExternalSources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range srcs {
		if src.ID == id {
			return src
		}
	}
	t.Fatalf("source %s not found", id)
	return config.IPBLExternalSource{}
}
