// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/easy-waf/easy-waf/internal/apply"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/mapfile"
	"github.com/easy-waf/easy-waf/internal/store"
)

// SyncResult describes a merge operation for observability.
type SyncResult struct {
	LocalLines    int    `json:"local_lines"`
	ExternalLines int    `json:"external_lines"`
	TotalLines    int    `json:"total_lines"`
	MapPath       string `json:"map_path"`
	// AllCIDRs is the sorted unique CIDR/IP lines written to the blacklist map
	// (GeoIP batch uses this). It is not part of the API response: it can run
	// to hundreds of thousands of lines and the map file already holds it.
	AllCIDRs []string `json:"-"`
}

// PrefetchOptions controls external feed downloading during PrefetchFeedsOpts.
type PrefetchOptions struct {
	// Force downloads every enabled source even if its cached copy is still
	// within RefreshSeconds.
	Force bool
}

const maxConcurrentFeedFetches = 4

type prefetchResult struct {
	id        string
	fetchedAt time.Time
	lastError string
}

// PrefetchFeeds downloads due enabled external feeds into the on-disk cache.
// Call it outside the HAProxy apply lock so Apply/SyncIPBL only hold the lock
// for merge + atomic map promote.
func PrefetchFeeds(ctx context.Context, st *store.Store, g config.GlobalSettings, stateDir string) error {
	_, err := PrefetchFeedsOpts(ctx, st, g, stateDir, PrefetchOptions{})
	return err
}

// PrefetchFeedsOpts downloads enabled external feeds that are due according to
// RefreshSeconds (or all enabled sources when opts.Force is true) with bounded
// concurrency. It returns the number of sources that were fetched.
func PrefetchFeedsOpts(ctx context.Context, st *store.Store, g config.GlobalSettings, stateDir string, opts PrefetchOptions) (int, error) {
	if !g.IPBLExternalEnabled {
		return 0, nil
	}
	srcs, err := st.ListIPBLExternalSources(ctx)
	if err != nil {
		return 0, err
	}
	cacheDir := FeedCacheDir(stateDir)
	fetch := guardedFetch(ParseFeedAllowedPrefixes(g))
	results := prefetchSources(ctx, srcs, fetch, cacheDir, time.Now().UTC(), opts.Force)
	for _, r := range results {
		if err := st.TouchIPBLSourceFetch(ctx, r.id, r.fetchedAt, r.lastError); err != nil {
			log.Printf("ipbl: touch fetch status for %s: %v", r.id, err)
		}
	}
	return len(results), nil
}

func prefetchSources(ctx context.Context, srcs []config.IPBLExternalSource, fetch func(context.Context, config.IPBLExternalSource) ([]string, error), cacheDir string, now time.Time, force bool) []prefetchResult {
	var due []config.IPBLExternalSource
	for _, src := range srcs {
		if !src.Enabled {
			continue
		}
		// Respect DROP's hourly automatic download limit even on failed fetches.
		if !force && isDrop(src.URL) && src.LastFetchAt != nil && now.Sub(*src.LastFetchAt) < time.Hour {
			continue
		}
		if !force && feedCacheFresh(cacheDir, src, now) {
			continue
		}
		due = append(due, src)
	}
	if len(due) == 0 {
		return nil
	}
	results := make([]prefetchResult, len(due))
	sem := make(chan struct{}, maxConcurrentFeedFetches)
	var wg sync.WaitGroup
	for i, src := range due {
		wg.Add(1)
		go func(idx int, s config.IPBLExternalSource) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fetchAt := time.Now().UTC()
			if cacheDir == "" {
				// Pure unit tests pass fixed timestamps with no cache dir; preserve passed clock when unused.
				fetchAt = now
			}
			out := refreshFeed(ctx, s, fetch, cacheDir, fetchAt)
			results[idx] = prefetchResult{id: s.ID, fetchedAt: fetchAt, lastError: out.lastError}
		}(i, src)
	}
	wg.Wait()
	return results
}

// SyncOptions controls whether SyncAndWrite performs network fetches.
type SyncOptions struct {
	// SkipFetch uses only local rows and already-cached feed copies (after
	// PrefetchFeeds). Network work must not run under the apply lock.
	SkipFetch bool
}

// A feed that fails to download contributes its last good copy (see FeedMaxStale).
func SyncAndWrite(ctx context.Context, st *store.Store, g config.GlobalSettings, stateDir string) (SyncResult, error) {
	return SyncAndWriteOpts(ctx, st, g, stateDir, SyncOptions{})
}

// SyncAndWriteOpts merges local + external IPBL entries and writes the map.
func SyncAndWriteOpts(ctx context.Context, st *store.Store, g config.GlobalSettings, stateDir string, opts SyncOptions) (SyncResult, error) {
	outPath := g.IPBlacklistMapPath
	if outPath == "" {
		outPath = filepath.Join(stateDir, "haproxy", "ip_blacklist.map")
	}
	_ = os.MkdirAll(filepath.Dir(outPath), 0o750)

	local, err := st.ListIPBLLocal(ctx)
	if err != nil {
		return SyncResult{}, err
	}
	set := map[string]struct{}{}
	for _, e := range local {
		if !e.Enabled {
			continue
		}
		line := strings.TrimSpace(e.CIDR)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := validateCIDRLine(line); err != nil {
			continue
		}
		set[line] = struct{}{}
	}
	localN := len(set)

	extN := 0
	if !g.IPBLExternalEnabled {
		// Feeds are switched off: no source may come back from a saved copy.
		ForgetAllFeedCopies(stateDir)
	} else {
		srcs, err := st.ListIPBLExternalSources(ctx)
		if err != nil {
			return SyncResult{}, err
		}
		cacheDir := FeedCacheDir(stateDir)
		pruneFeedCache(cacheDir, srcs)
		var fetch func(context.Context, config.IPBLExternalSource) ([]string, error)
		if !opts.SkipFetch {
			fetch = guardedFetch(ParseFeedAllowedPrefixes(g))
		}
		for _, src := range srcs {
			if !src.Enabled {
				continue
			}
			now := time.Now().UTC()
			var out feedOutcome
			if opts.SkipFetch {
				out = feedFromCacheOnly(src, cacheDir, now)
			} else {
				out = refreshFeed(ctx, src, fetch, cacheDir, now)
				_ = st.TouchIPBLSourceFetch(ctx, src.ID, now, out.lastError)
			}
			for _, line := range out.lines {
				if _, exists := set[line]; !exists {
					set[line] = struct{}{}
					extN++
				}
			}
		}
	}

	lines := make([]string, 0, len(set))
	for k := range set {
		lines = append(lines, k)
	}
	sort.Strings(lines)

	var b strings.Builder
	b.WriteString("# easy-waf ip blacklist — generated; do not edit by hand\n")
	for _, ln := range lines {
		b.WriteString(ln)
		b.WriteByte('\n')
	}

	// 0640: HAProxy reads this as the haproxy user, a member of the easy-waf group.
	if err := apply.WriteAtomic(outPath, []byte(b.String()), 0o640); err != nil {
		return SyncResult{}, err
	}

	return SyncResult{
		LocalLines:    localN,
		ExternalLines: extN,
		TotalLines:    len(lines),
		MapPath:       outPath,
		AllCIDRs:      append([]string(nil), lines...),
	}, nil
}

// guardedFetch downloads a feed through the SSRF guard: destination checked
// before the request, at dial time and on every redirect. Policy refusals
// match ErrFeedRejected; DNS, network and HTTP failures do not. The source's
// auth token travels only in the Authorization header, never in the URL, so
// it cannot leak through error messages that quote the URL.
func guardedFetch(allowed []netip.Prefix) func(context.Context, config.IPBLExternalSource) ([]string, error) {
	client := newFeedClient(allowed)
	return func(ctx context.Context, src config.IPBLExternalSource) ([]string, error) {
		if _, err := validateFeedURLContext(ctx, src.URL, allowed); err != nil {
			return nil, err
		}
		return fetchPlainList(ctx, client, src)
	}
}

// FileHasEntries returns true if data contains at least one non-comment line
// (used before enabling a HAProxy ACL). Thin wrapper over mapfile.HasEntries,
// kept for the existing callers.
func FileHasEntries(data []byte) bool { return mapfile.HasEntries(data) }

func validateCIDRLine(s string) error {
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err
	}
	if ip := net.ParseIP(s); ip == nil {
		return fmt.Errorf("invalid ip")
	}
	return nil
}

func fetchPlainList(ctx context.Context, client *http.Client, src config.IPBLExternalSource) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return nil, err
	}
	if src.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+src.AuthToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	const (
		maxFeedBytes   = 16 << 20
		maxFeedEntries = 250_000
		maxLineBytes   = 64 << 10
	)
	limited := &io.LimitedReader{R: resp.Body, N: maxFeedBytes + 1}
	var lines []string
	sc := bufio.NewScanner(limited)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, maxLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !isDrop(src.URL) {
			line = stripFeedComment(line)
		}
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if len(lines) > maxFeedEntries {
			return nil, fmt.Errorf("feed exceeds %d entries", maxFeedEntries)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("feed exceeds %d bytes", maxFeedBytes)
	}
	return lines, nil
}
