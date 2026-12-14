// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/easy-waf/easy-waf/internal/config"
)

func okFeed(lines ...string) func(context.Context, config.IPBLExternalSource) ([]string, error) {
	return func(context.Context, config.IPBLExternalSource) ([]string, error) { return lines, nil }
}

func failingFeed(context.Context, config.IPBLExternalSource) ([]string, error) {
	return nil, errors.New("http 503")
}

var testSrc = config.IPBLExternalSource{ID: "src-1", URL: "https://feed.example/list", Enabled: true}

func TestLiveFeedPresets(t *testing.T) {
	if os.Getenv("EASY_WAF_TEST_LIVE_FEEDS") != "1" {
		t.Skip("set EASY_WAF_TEST_LIVE_FEEDS=1 to fetch public feeds")
	}
	for _, p := range config.FeedPresets() {
		t.Run(p.Name, func(t *testing.T) {
			src := config.IPBLExternalSource{ID: "preset", URL: p.URL, DropPrivate: p.DropPrivate}
			got := refreshFeed(t.Context(), src, guardedFetch(nil), t.TempDir(), time.Now())
			if got.lastError != "" || len(got.lines) == 0 {
				t.Fatalf("feed import failed: %s", got.lastError)
			}
			t.Logf("%d normalized entries", len(got.lines))
		})
	}
}

func TestDropFeed(t *testing.T) {
	const metadata = `{"type":"metadata","records":1,"timestamp":1796916404,"copyright":"(c) Spamhaus; #1"}`
	for url, cidr := range map[string]string{config.DropV4URL: "1.10.16.0/20", config.DropV6URL: "2001:678:254::/48"} {
		src := config.IPBLExternalSource{ID: "drop", URL: url, Enabled: true, DropPrivate: true}
		state := t.TempDir()
		dir := FeedCacheDir(state)
		now := time.Now()
		record := fmt.Sprintf(`{"cidr":%q,"sblid":"SBL1"}`, cidr)
		raw, err := fetchPlainList(t.Context(), feedClient(record+"\n"+metadata+"\n"), src)
		if err != nil {
			t.Fatal(err)
		}
		got := refreshFeed(t.Context(), src, okFeed(raw...), dir, now)
		if got.lastError != "" || !reflect.DeepEqual(got.lines, []string{cidr}) {
			t.Fatalf("fresh: %+v", got)
		}
		if n := CachedEntryCount(state, src); n == nil || *n != 1 {
			t.Fatal("missing count")
		}
		data, err := os.ReadFile(filepath.Join(dir, "drop.list"))
		if err != nil || !strings.Contains(string(data), metadata) {
			t.Fatal("missing attribution", err)
		}
		for _, bad := range [][]string{{record}, {record, record, metadata}, {"bogus", metadata}, {`{"cidr":"0.0.0.0/0"}`, metadata}, {record, "{}"}} {
			got = refreshFeed(t.Context(), src, okFeed(bad...), dir, now.Add(time.Hour))
			if !strings.Contains(got.lastError, "using last-good") || !reflect.DeepEqual(got.lines, []string{cidr}) {
				t.Fatalf("fallback: %+v", got)
			}
		}
		if _, _, err := parseDrop(raw, url != config.DropV4URL); err == nil {
			t.Fatal("accepted wrong family")
		}
		src.LastFetchAt = &now
		if len(prefetchSources(t.Context(), []config.IPBLExternalSource{src}, failingFeed, "", now.Add(time.Minute), false)) != 0 {
			t.Fatal("retried too soon")
		}
	}
}

// R5: a successful download followed by a failing one keeps the previous
// protection instead of dropping the feed's entries.
func TestRefreshFeed_FailureKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	first := refreshFeed(context.Background(), testSrc, okFeed("192.0.2.1", "bogus", "2001:db8::/32"), dir, t0)
	if first.lastError != "" {
		t.Fatalf("first fetch: %s", first.lastError)
	}
	want := []string{"192.0.2.1", "2001:db8::/32"}
	if !reflect.DeepEqual(first.lines, want) {
		t.Fatalf("first fetch lines: %v", first.lines)
	}

	second := refreshFeed(context.Background(), testSrc, failingFeed, dir, t0.Add(time.Hour))
	if !reflect.DeepEqual(second.lines, want) {
		t.Fatalf("failed fetch dropped the last good entries: %v", second.lines)
	}
	if !strings.Contains(second.lastError, "http 503") || !strings.Contains(second.lastError, "last-good copy from 2026-10-01T12:00:00Z") {
		t.Fatalf("last error does not say a stale copy is in use: %q", second.lastError)
	}
}

func TestRefreshFeed_StaleCopyExpires(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	refreshFeed(context.Background(), testSrc, okFeed("192.0.2.1"), dir, t0)
	out := refreshFeed(context.Background(), testSrc, failingFeed, dir, t0.Add(FeedMaxStale+time.Second))
	if len(out.lines) != 0 {
		t.Fatalf("copy older than FeedMaxStale still used: %v", out.lines)
	}
	if !strings.Contains(out.lastError, "older than") {
		t.Fatalf("last error: %q", out.lastError)
	}
}

// A source re-pointed at another URL must not inherit the old URL's list.
func TestRefreshFeed_CopyFromOtherURLIgnored(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	refreshFeed(context.Background(), testSrc, okFeed("192.0.2.1"), dir, t0)
	moved := testSrc
	moved.URL = "https://other.example/list"
	out := refreshFeed(context.Background(), moved, failingFeed, dir, t0.Add(time.Minute))
	if len(out.lines) != 0 {
		t.Fatalf("other URL's copy used: %v", out.lines)
	}
}

func TestRefreshFeed_NoCopyYet(t *testing.T) {
	out := refreshFeed(context.Background(), testSrc, failingFeed, t.TempDir(), time.Now())
	if len(out.lines) != 0 || !strings.Contains(out.lastError, "no last-good copy") {
		t.Fatalf("got %v %q", out.lines, out.lastError)
	}
}

// Deleting a source removes only that source's entries: its cached copy goes.
func TestPruneFeedCache_RemovesDeletedSources(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	other := config.IPBLExternalSource{ID: "src-2", URL: "https://two.example/list"}
	refreshFeed(context.Background(), testSrc, okFeed("192.0.2.1"), dir, now)
	refreshFeed(context.Background(), other, okFeed("198.51.100.1"), dir, now)
	other.Enabled = true
	pruneFeedCache(dir, []config.IPBLExternalSource{other})
	if _, err := os.Stat(filepath.Join(dir, "src-1.list")); !os.IsNotExist(err) {
		t.Fatalf("deleted source's copy kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "src-2.list")); err != nil {
		t.Fatalf("remaining source's copy removed: %v", err)
	}
}

// Source IDs become file names; anything that could escape the directory is
// refused rather than used as a path.
func TestRefreshFeed_UnsafeIDNotCached(t *testing.T) {
	dir := t.TempDir()
	bad := testSrc
	bad.ID = "../escape"
	out := refreshFeed(context.Background(), bad, okFeed("192.0.2.1"), dir, time.Now())
	if len(out.lines) != 1 || !strings.Contains(out.lastError, "saving the last-good copy failed") {
		t.Fatalf("got %v %q", out.lines, out.lastError)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape.list")); !os.IsNotExist(err) {
		t.Fatal("file written outside the cache directory")
	}
}

// A disabled source loses its copy too: re-enabling it must not bring back
// entries the operator switched off.
func TestPruneFeedCache_RemovesDisabledSources(t *testing.T) {
	dir := t.TempDir()
	refreshFeed(context.Background(), testSrc, okFeed("192.0.2.1"), dir, time.Now())
	disabled := testSrc
	disabled.Enabled = false
	pruneFeedCache(dir, []config.IPBLExternalSource{disabled})
	if _, err := os.Stat(filepath.Join(dir, "src-1.list")); !os.IsNotExist(err) {
		t.Fatalf("disabled source's copy kept: %v", err)
	}
}

// A URL the fetch policy refuses is configuration, not an outage: no fallback.
func TestRefreshFeed_PolicyRejectionSkipsLastGood(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	refreshFeed(context.Background(), testSrc, okFeed("192.0.2.1"), dir, t0)
	rejected := func(context.Context, config.IPBLExternalSource) ([]string, error) {
		return nil, fmt.Errorf("%w: %w", ErrFeedRejected, errors.New("destination 10.0.0.5 not allowed"))
	}
	out := refreshFeed(context.Background(), testSrc, rejected, dir, t0.Add(time.Minute))
	if len(out.lines) != 0 {
		t.Fatalf("rejected feed still contributed %v", out.lines)
	}
	if !strings.Contains(out.lastError, "not allowed") || !strings.Contains(out.lastError, "refused by the fetch policy") {
		t.Fatalf("last error does not say why the copy was skipped: %q", out.lastError)
	}
}

// The destination policy can refuse a feed before the request, at dial time
// or on a redirect; all three must count as a rejection (no fallback).
func TestPolicyRefusalsMatchErrFeedRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.1\n"))
	}))
	defer srv.Close()
	ctx := context.Background()

	// Pre-check: loopback literal is hard-blocked.
	_, err := guardedFetch(nil)(ctx, config.IPBLExternalSource{URL: srv.URL})
	if !errors.Is(err, ErrFeedRejected) || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("pre-check: %v", err)
	}
	// Dial time: skip the pre-check, as when DNS changes between check and dial.
	_, err = fetchPlainList(ctx, newFeedClient(nil), config.IPBLExternalSource{URL: srv.URL})
	if !errors.Is(err, ErrFeedRejected) || !strings.Contains(err.Error(), "dial blocked") {
		t.Fatalf("dial: %v", err)
	}
	// Redirect to a forbidden destination.
	client := newFeedClient(nil)
	first, _ := http.NewRequest(http.MethodGet, "https://feed.example/list", nil)
	next, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/list", nil)
	if err := client.CheckRedirect(next, []*http.Request{first}); !errors.Is(err, ErrFeedRejected) {
		t.Fatalf("redirect: %v", err)
	}
	// Bad scheme; the message is unchanged for the API that shows it.
	if _, err := validateFeedURLContext(ctx, "ftp://feed.example/list", nil); !errors.Is(err, ErrFeedRejected) ||
		err.Error() != `scheme not allowed: "ftp" (use http/https)` {
		t.Fatalf("scheme: %v", err)
	}
}

// A DNS failure is an outage: the feed keeps its last good copy.
func TestDNSFailureKeepsLastGood(t *testing.T) {
	ctx := context.Background()
	orig := lookupNetIP
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "server misbehaving", Name: "feed.example", IsTemporary: true}
	}
	t.Cleanup(func() { lookupNetIP = orig })
	src := config.IPBLExternalSource{ID: "src-dns", URL: "https://feed.example/list", Enabled: true}
	_, err := guardedFetch(nil)(ctx, src)
	if err == nil || !strings.Contains(err.Error(), "dns lookup failed") {
		t.Fatalf("expected a DNS failure, got %v", err)
	}
	if errors.Is(err, ErrFeedRejected) {
		t.Fatalf("DNS failure classified as a policy rejection: %v", err)
	}
	dir := t.TempDir()
	t0 := time.Now()
	refreshFeed(ctx, src, okFeed("192.0.2.1"), dir, t0)
	out := refreshFeed(ctx, src, guardedFetch(nil), dir, t0.Add(time.Minute))
	if len(out.lines) != 1 || !strings.Contains(out.lastError, "last-good copy") {
		t.Fatalf("DNS outage dropped the feed: %v %q", out.lines, out.lastError)
	}
}

func TestForgetAllFeedCopies(t *testing.T) {
	state := t.TempDir()
	refreshFeed(context.Background(), testSrc, okFeed("192.0.2.1"), FeedCacheDir(state), time.Now())
	ForgetAllFeedCopies(state)
	if _, err := os.Stat(filepath.Join(FeedCacheDir(state), "src-1.list")); !os.IsNotExist(err) {
		t.Fatalf("copy kept: %v", err)
	}
	ForgetAllFeedCopies("") // no state dir: must not touch a relative path
}

func TestPrefetchSources_HonorsTTLAndForceAndDropPrivate(t *testing.T) {
	dir := t.TempDir()
	src := testSrc
	src.RefreshSeconds = 600
	src.DropPrivate = true
	t0 := time.Now().UTC().Add(-2 * time.Minute)
	refreshFeed(context.Background(), src, okFeed("192.0.2.1", "10.0.0.1"), dir, t0)

	var calls atomic.Int32
	countingFetch := func(_ context.Context, _ config.IPBLExternalSource) ([]string, error) {
		calls.Add(1)
		return []string{"192.0.2.1", "10.0.0.1"}, nil
	}

	// Fresh cache within RefreshSeconds is skipped when force=false.
	if res := prefetchSources(context.Background(), []config.IPBLExternalSource{src}, countingFetch, dir, t0.Add(time.Minute), false); len(res) != 0 || calls.Load() != 0 {
		t.Fatalf("expected fresh feed to skip fetch, got res=%d calls=%d", len(res), calls.Load())
	}

	// Changing DropPrivate from true -> false forces a refresh so stripped private CIDRs are recovered.
	keepPrivate := src
	keepPrivate.DropPrivate = false
	if res := prefetchSources(context.Background(), []config.IPBLExternalSource{keepPrivate}, countingFetch, dir, t0.Add(time.Minute), false); len(res) != 1 || calls.Load() != 1 {
		t.Fatalf("expected drop_private=false transition to fetch, got res=%d calls=%d", len(res), calls.Load())
	}

	// Write a fresh cache with drop_private=true at expired timestamp and verify expired TTL triggers fetch.
	expiredAt := time.Now().UTC().Add(-15 * time.Minute)
	refreshFeed(context.Background(), src, okFeed("192.0.2.1"), dir, expiredAt)
	calls.Store(0)
	if res := prefetchSources(context.Background(), []config.IPBLExternalSource{src}, countingFetch, dir, time.Now().UTC(), false); len(res) != 1 || calls.Load() != 1 {
		t.Fatalf("expected expired feed to fetch, got res=%d calls=%d", len(res), calls.Load())
	}

	// force=true always fetches even right after saving.
	calls.Store(0)
	if res := prefetchSources(context.Background(), []config.IPBLExternalSource{src}, countingFetch, dir, time.Now().UTC(), true); len(res) != 1 || calls.Load() != 1 {
		t.Fatalf("expected force=true to fetch, got res=%d calls=%d", len(res), calls.Load())
	}
}

func TestPrefetchSources_BoundedConcurrency(t *testing.T) {
	dir := t.TempDir()
	srcs := make([]config.IPBLExternalSource, 10)
	for i := range srcs {
		srcs[i] = config.IPBLExternalSource{
			ID:      fmt.Sprintf("src-%d", i),
			URL:     fmt.Sprintf("https://feed%d.example/list", i),
			Enabled: true,
		}
	}
	var cur, maxSeen atomic.Int32
	slowFetch := func(_ context.Context, _ config.IPBLExternalSource) ([]string, error) {
		n := cur.Add(1)
		for {
			prev := maxSeen.Load()
			if n <= prev || maxSeen.CompareAndSwap(prev, n) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		cur.Add(-1)
		return []string{"192.0.2.1"}, nil
	}
	res := prefetchSources(context.Background(), srcs, slowFetch, dir, time.Now().UTC(), false)
	if len(res) != len(srcs) {
		t.Fatalf("got %d results, want %d", len(res), len(srcs))
	}
	if maxSeen.Load() > maxConcurrentFeedFetches {
		t.Fatalf("concurrency exceeded bound %d: max=%d", maxConcurrentFeedFetches, maxSeen.Load())
	}
	if maxSeen.Load() < 2 {
		t.Fatalf("expected concurrent fetches, max concurrent was %d", maxSeen.Load())
	}
}
