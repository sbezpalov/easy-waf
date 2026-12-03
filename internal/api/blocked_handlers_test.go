// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/easy-waf/easy-waf/internal/blocklog"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/engine"
	"github.com/easy-waf/easy-waf/internal/host/journal"
)

func TestListPolicyMatches(t *testing.T) {
	original := readPolicyJournal
	t.Cleanup(func() { readPolicyJournal = original })
	now := time.Now()
	readPolicyJournal = func(context.Context, time.Time, int) (journal.Sample, error) {
		return journal.Sample{JSON: strings.Join([]string{
			journalLine(`192.0.2.1:1 [x] fe_http be_app/local 0/0/0/0/0 200 1 - - ---- 1/1/0/0/0 0/0 {Other.example:443||policy-count:watch} "GET /?token=sensitive HTTP/1.1"`, now),
			journalLine(`192.0.2.1:2 [x] fe_http fe_http/<NOSRV> 0/-1/-1/-1/0 403 1 - - PR-- 1/1/0/0/0 0/0 {app.example|policy_block|policy-count:watch|policy-block:deny} "GET /?token=sensitive`, now.Add(time.Minute)),
			journalLine(`192.0.2.1:3 [x] fe_http be_app/local 0/0/0/0/0 200 1 - - ---- 1/1/0/0/0 0/0 {app.example||} "GET /{app.example|policy-count:forged} HTTP/1.1"`, now.Add(2*time.Minute)),
		}, "\n")}, nil
	}
	rec := httptest.NewRecorder()
	(&Server{}).listPolicyMatches(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/policy-matches?period=1h&limit=1", nil))
	var resp struct {
		Truncated bool                 `json:"truncated"`
		Events    []blocklog.RuleEvent `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 200 || !resp.Truncated || len(resp.Events) != 1 || resp.Events[0].Status != 403 {
		t.Fatalf("unexpected response: %s", rec.Body)
	}
	matches := resp.Events[0].Matches
	if len(matches) != 2 || matches[0].ID != "watch" || matches[0].Action != "count" || matches[1].ID != "deny" || matches[1].Action != "block" {
		t.Fatalf("unexpected match order: %v", matches)
	}
	if strings.Contains(rec.Body.String(), "sensitive") || strings.Contains(rec.Body.String(), "192.0.2.1") {
		t.Fatalf("unexpected request contents in journal: %s", rec.Body)
	}
	for _, tc := range []struct {
		host string
		want int
	}{{"other.example", 1}, {"example", 0}} {
		rec = httptest.NewRecorder()
		(&Server{}).listPolicyMatches(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/policy-matches?limit=1&host="+tc.host, nil))
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 200 || resp.Truncated || len(resp.Events) != tc.want || (tc.want == 1 && resp.Events[0].Status != 200) {
			t.Fatalf("filter %q: %s", tc.host, rec.Body)
		}
	}
}

func journalLine(msg string, t time.Time) string {
	b, _ := json.Marshal(map[string]string{"MESSAGE": msg, "__REALTIME_TIMESTAMP": jsonInt(t.UnixMicro())})
	return string(b)
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestListBlocked(t *testing.T) {
	orig := readBlockedJournal
	t.Cleanup(func() { readBlockedJournal = orig })
	now := time.Now()
	var gotSince time.Time
	readBlockedJournal = func(_ context.Context, since time.Time, _ int) (journal.Sample, error) {
		gotSince = since
		return journal.Sample{JSON: strings.Join([]string{
			journalLine(`203.0.113.9:1 [x] fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 403 1 - - PR-- 1/1/0/0/0 0/0 {a.example|sqli} "GET /callback?next=https://example.test/elsewhere&token=sensitive HTTP/1.1"`, now.Add(-2*time.Minute)),
			journalLine(`203.0.113.9:2 [x] fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 403 1 - - PR-- 1/1/0/0/0 0/0 {a.example|geoip} "GET / HTTP/1.1"`, now.Add(-time.Minute)),
			journalLine(`198.51.100.1:3 [x] fe_http fe_http/<NOSRV> 0/-1/-1/-1/0 301 1 - - LR-- 1/1/0/0/0 0/0 {a.example|} "GET / HTTP/1.1"`, now),
		}, "\n"), Truncated: true}, nil
	}
	s := &Server{Eng: engine.New("", nil, config.GlobalSettings{})}

	rec := httptest.NewRecorder()
	s.listBlocked(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/blocked?period=1h", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if d := now.Sub(gotSince); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("since %v ago", d)
	}
	var resp blockedResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Truncated || resp.Summary.Total != 2 || len(resp.Events) != 2 || resp.Events[0].Rule != "geoip" {
		t.Fatalf("newest first, redirects skipped: %+v", resp)
	}
	if resp.Events[1].Path != "/callback" || strings.Contains(rec.Body.String(), "sensitive") {
		t.Fatalf("expected only the blocked path, got %q", resp.Events[1].Path)
	}
	if len(resp.Summary.TopIPs) != 1 || resp.Summary.TopIPs[0].Count != 2 {
		t.Fatalf("top ips: %+v", resp.Summary.TopIPs)
	}

	rec = httptest.NewRecorder()
	s.listBlocked(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/blocked?period=30d", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad period: %d", rec.Code)
	}

	readBlockedJournal = func(context.Context, time.Time, int) (journal.Sample, error) {
		return journal.Sample{}, errors.New("broker down")
	}
	rec = httptest.NewRecorder()
	s.listBlocked(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/blocked", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("journal error: %d", rec.Code)
	}
}

func TestListBlockedPagination(t *testing.T) {
	orig := readBlockedJournal
	t.Cleanup(func() { readBlockedJournal = orig })
	now := time.Now().UTC().Truncate(time.Microsecond)
	readBlockedJournal = func(context.Context, time.Time, int) (journal.Sample, error) {
		return journal.Sample{JSON: strings.Join([]string{
			journalLine(`203.0.113.9:1 [x] fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 403 1 - - PR-- 1/1/0/0/0 0/0 {a.example|sqli} "GET /one HTTP/1.1"`, now),
			journalLine(`203.0.113.9:2 [x] fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 403 1 - - PR-- 1/1/0/0/0 0/0 {a.example|geoip} "GET /two HTTP/1.1"`, now),
			journalLine(`203.0.113.9:3 [x] fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 403 1 - - PR-- 1/1/0/0/0 0/0 {a.example|other} "GET /older HTTP/1.1"`, now.Add(-time.Second)),
		}, "\n")}, nil
	}
	s := &Server{Eng: engine.New("", nil, config.GlobalSettings{})}
	get := func(query string) (int, blockedResponse) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.listBlocked(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/blocked?"+query, nil))
		var resp blockedResponse
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, resp
	}

	status, first := get("period=1h&limit=2")
	if status != http.StatusOK || len(first.Events) != 2 || first.Summary.Total != 3 ||
		!first.HasMore || first.NextBeforeSeq != 2 || first.NextBeforeTime != now.Format(time.RFC3339Nano) {
		t.Fatalf("unexpected first page: status=%d response=%+v", status, first)
	}
	if first.Events[0].Path != "/one" || first.Events[1].Path != "/two" {
		t.Fatalf("unexpected first-page order: %+v", first.Events)
	}

	status, second := get("period=1h&limit=2&before_time=" + first.NextBeforeTime + "&before_seq=2")
	if status != http.StatusOK || len(second.Events) != 1 || second.Events[0].Path != "/older" ||
		second.Summary.Total != 3 || second.HasMore || second.NextBeforeTime != "" || second.NextBeforeSeq != 0 {
		t.Fatalf("unexpected second page: status=%d response=%+v", status, second)
	}

	for _, query := range []string{
		"before_time=bad",
		"before_seq=1",
		"before_time=" + now.Format(time.RFC3339Nano) + "&before_seq=-1",
	} {
		if status, _ := get(query); status != http.StatusBadRequest {
			t.Errorf("query %q: status=%d, want %d", query, status, http.StatusBadRequest)
		}
	}
}

func TestListMonitorEvents(t *testing.T) {
	orig := readMonitorJournal
	t.Cleanup(func() { readMonitorJournal = orig })
	now := time.Now().UTC().Truncate(time.Microsecond)
	readMonitorJournal = func(context.Context, time.Time, int) (journal.Sample, error) {
		return journal.Sample{JSON: strings.Join([]string{
			journalLine(`203.0.113.10:1 [x] fe_https~ be_app/s1 0/0/1/2/3 200 100 - - ---- 1/1/0/0/0 0/0 {app.example|monitor:waf_sqli|} "GET /search?q=1+OR+1 HTTP/1.1"`, now.Add(-time.Minute)),
			journalLine(`203.0.113.10:2 [x] fe_https~ be_app/s1 0/0/1/2/3 200 100 - - ---- 1/1/0/0/0 0/0 {app.example|monitor:crowdsec|} "GET /api/ping HTTP/1.1"`, now),
			journalLine(`203.0.113.11:3 [x] fe_https~ be_app/s1 0/0/1/2/3 200 100 - - ---- 1/1/0/0/0 0/0 {app.example||} "GET /monitor:forged HTTP/1.1"`, now.Add(time.Second)),
		}, "\n")}, nil
	}
	s := &Server{Eng: engine.New("", nil, config.GlobalSettings{})}
	rec := httptest.NewRecorder()
	s.listMonitorEvents(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/monitor?period=1h&limit=10", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var resp blockedResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Summary.Total != 2 || len(resp.Events) != 2 {
		t.Fatalf("expected 2 monitor events, got %+v", resp)
	}
	if resp.Events[0].Rule != "monitor:crowdsec" || resp.Events[1].Rule != "monitor:waf_sqli" {
		t.Fatalf("unexpected rules/order: %+v", resp.Events)
	}
	if resp.Events[1].Path != "/search" {
		t.Fatalf("expected sanitized path without query, got %q", resp.Events[1].Path)
	}
}
