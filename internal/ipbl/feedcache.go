// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/easy-waf/easy-waf/internal/apply"
	"github.com/easy-waf/easy-waf/internal/config"
)

// FeedMaxStale is how long the last successfully fetched copy of an external
// feed keeps protecting after the feed starts failing. Every render refetches
// the feeds; without a fallback, one transient outage during an unrelated
// apply would silently drop every block that feed supplied. Past this age a
// failing feed contributes nothing, so a feed that is gone for good does not
// keep blocking with ever older data.
const FeedMaxStale = 7 * 24 * time.Hour

// ErrFeedRejected matches errors where the fetch policy refused a feed: a
// destination the SSRF guard or ipbl_fetch_allowed_cidrs forbids (checked
// before the request, at dial time and on every redirect), or a URL with a
// bad scheme or shape. That is configuration saying "do not use this feed",
// not an outage, so the last good copy is not used for it. DNS failures are
// outages and do not match.
var ErrFeedRejected = errors.New("feed URL rejected by fetch policy")

// DefaultFeedRefreshSeconds is used when a source omits or sets <= 0 refresh_seconds.
const DefaultFeedRefreshSeconds = 3600

const (
	feedCacheHeader      = "# easy-waf ipbl feed cache — last good download; do not edit"
	feedCacheURL         = "# url: "
	feedCacheFetched     = "# fetched: "
	feedCacheDropPrivate = "# drop_private: "
	feedCacheCount       = "# entries: "
)

// FeedCacheDir holds one last-known-good file per external source.
func FeedCacheDir(stateDir string) string {
	return filepath.Join(stateDir, "ipbl", "feeds")
}

// feedOutcome is the result of refreshing one source.
type feedOutcome struct {
	lines []string // entries to merge (fresh, or last known good)
	// lastError is stored as the source's last_error: empty after a
	// successful download, else the failure and whether a cached copy was used.
	lastError string
}

// feedFromCacheOnly merges the last-good copy without touching the network.
func feedFromCacheOnly(src config.IPBLExternalSource, cacheDir string, now time.Time) feedOutcome {
	if cacheDir == "" {
		return feedOutcome{lastError: "feed fetch skipped and no cache dir"}
	}
	lines, fetched, cerr := readFeedCache(cacheDir, src)
	switch {
	case errors.Is(cerr, fs.ErrNotExist):
		return feedOutcome{lastError: "no cached feed copy yet"}
	case cerr != nil:
		return feedOutcome{lastError: "no usable cached feed copy: " + cerr.Error()}
	case now.Sub(fetched) > FeedMaxStale:
		return feedOutcome{lastError: fmt.Sprintf("cached feed from %s is older than %s and was dropped",
			fetched.UTC().Format(time.RFC3339), FeedMaxStale)}
	default:
		return feedOutcome{lines: lines}
	}
}

// refreshFeed downloads src with fetch. On success the normalized entries are
// stored as the source's last-known-good copy. On failure the last-known-good
// copy is used when it was downloaded from the same URL less than FeedMaxStale
// ago. cacheDir == "" disables the fallback.
func refreshFeed(ctx context.Context, src config.IPBLExternalSource, fetch func(context.Context, config.IPBLExternalSource) ([]string, error), cacheDir string, now time.Time) feedOutcome {
	raw, err := fetch(ctx, src)
	var attribution string
	if err == nil && isDrop(src.URL) {
		raw, attribution, err = parseDrop(raw, src.URL == config.DropV4URL)
	}
	var lines []string
	if err == nil {
		lines = NormalizeFeedLines(raw, src.DropPrivate)
		if len(lines) == 0 && (isDrop(src.URL) || src.URL == config.TIFURL) {
			err = errors.New("preset feed contains no usable addresses")
		}
	}
	if err == nil {
		if cacheDir != "" {
			if werr := writeFeedCache(cacheDir, src, lines, now, attribution); werr != nil {
				// The fresh list is still used; only the fallback is degraded.
				return feedOutcome{lines: lines, lastError: "fetched, but saving the last-good copy failed: " + werr.Error()}
			}
		}
		return feedOutcome{lines: lines}
	}
	if errors.Is(err, ErrFeedRejected) {
		return feedOutcome{lastError: err.Error() + "; refused by the fetch policy, so no last-good copy is used"}
	}
	if cacheDir == "" {
		return feedOutcome{lastError: err.Error()}
	}
	lines, fetched, cerr := readFeedCache(cacheDir, src)
	switch {
	case errors.Is(cerr, fs.ErrNotExist):
		return feedOutcome{lastError: err.Error() + "; no last-good copy yet"}
	case cerr != nil:
		return feedOutcome{lastError: err.Error() + "; no usable last-good copy: " + cerr.Error()}
	case now.Sub(fetched) > FeedMaxStale:
		return feedOutcome{lastError: fmt.Sprintf("%v; last-good copy from %s is older than %s and was dropped",
			err, fetched.UTC().Format(time.RFC3339), FeedMaxStale)}
	default:
		return feedOutcome{lines: lines, lastError: fmt.Sprintf("%v; using last-good copy from %s",
			err, fetched.UTC().Format(time.RFC3339))}
	}
}

func feedCachePath(cacheDir string, src config.IPBLExternalSource) (string, error) {
	if err := config.ValidateResourceID("ipbl source", src.ID); err != nil {
		return "", err
	}
	return filepath.Join(cacheDir, src.ID+".list"), nil
}

func writeFeedCache(cacheDir string, src config.IPBLExternalSource, lines []string, now time.Time, attribution string) error {
	path, err := feedCachePath(cacheDir, src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return err
	}
	var b bytes.Buffer
	b.WriteString(feedCacheHeader + "\n")
	b.WriteString(feedCacheURL + src.URL + "\n")
	b.WriteString(feedCacheFetched + now.UTC().Format(time.RFC3339) + "\n")
	b.WriteString(feedCacheDropPrivate + strconv.FormatBool(src.DropPrivate) + "\n")
	b.WriteString(feedCacheCount + strconv.Itoa(len(lines)) + "\n")
	if attribution != "" {
		b.WriteString("# " + attribution + "\n")
	}
	for _, ln := range lines {
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return apply.WriteAtomic(path, b.Bytes(), 0o640)
}

var errFeedCacheOtherURL = errors.New("cached copy belongs to a different URL")

// CachedEntryCount reads only the header, even for large custom feeds.
// Older caches have no count until their next successful refresh.
func CachedEntryCount(stateDir string, src config.IPBLExternalSource) *int {
	path, err := feedCachePath(FeedCacheDir(stateDir), src)
	if err != nil || stateDir == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() || sc.Text() != feedCacheHeader || !sc.Scan() || sc.Text() != feedCacheURL+src.URL {
		return nil
	}
	for sc.Scan() && strings.HasPrefix(sc.Text(), "#") {
		if value, ok := strings.CutPrefix(sc.Text(), feedCacheCount); ok {
			if n, err := strconv.Atoi(value); err == nil && n >= 0 {
				return &n
			}
			break
		}
	}
	return nil
}

type cachedFeed struct {
	lines          []string
	fetched        time.Time
	dropPrivate    bool
	hasDropPrivate bool
}

func feedTTL(src config.IPBLExternalSource) time.Duration {
	if src.RefreshSeconds > 0 {
		return time.Duration(src.RefreshSeconds) * time.Second
	}
	return DefaultFeedRefreshSeconds * time.Second
}

func feedCacheFresh(cacheDir string, src config.IPBLExternalSource, now time.Time) bool {
	if cacheDir == "" {
		return false
	}
	meta, err := readFeedCacheMeta(cacheDir, src)
	if err != nil {
		return false
	}
	age := now.Sub(meta.fetched)
	if age < 0 || age >= feedTTL(src) {
		return false
	}
	// A cached copy saved with drop_private=true (or legacy cache without
	// metadata) already dropped private CIDRs, so turning drop_private off
	// requires a fresh download.
	if !src.DropPrivate && (!meta.hasDropPrivate || meta.dropPrivate) {
		return false
	}
	return true
}

func readFeedCache(cacheDir string, src config.IPBLExternalSource) ([]string, time.Time, error) {
	meta, err := readFeedCacheMeta(cacheDir, src)
	if err != nil {
		return nil, time.Time{}, err
	}
	return meta.lines, meta.fetched, nil
}

func readFeedCacheMeta(cacheDir string, src config.IPBLExternalSource) (cachedFeed, error) {
	path, err := feedCachePath(cacheDir, src)
	if err != nil {
		return cachedFeed{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cachedFeed{}, err
	}
	var (
		url  string
		meta cachedFeed
	)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, feedCacheURL):
			url = strings.TrimPrefix(line, feedCacheURL)
		case strings.HasPrefix(line, feedCacheFetched):
			if t, perr := time.Parse(time.RFC3339, strings.TrimPrefix(line, feedCacheFetched)); perr == nil {
				meta.fetched = t
			}
		case strings.HasPrefix(line, feedCacheDropPrivate):
			if v, perr := strconv.ParseBool(strings.TrimSpace(strings.TrimPrefix(line, feedCacheDropPrivate))); perr == nil {
				meta.dropPrivate = v
				meta.hasDropPrivate = true
			}
		case strings.HasPrefix(line, "#"):
		default:
			meta.lines = append(meta.lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		return cachedFeed{}, err
	}
	if meta.fetched.IsZero() {
		return cachedFeed{}, errors.New("cached copy has no fetch time")
	}
	// A source edited to point elsewhere must not inherit the old URL's list.
	if url != src.URL {
		return cachedFeed{}, errFeedCacheOtherURL
	}
	// Cached lines are already normalized; re-running is idempotent and
	// applies the source's current drop_private setting to older copies.
	meta.lines = NormalizeFeedLines(meta.lines, src.DropPrivate)
	return meta, nil
}

// pruneFeedCache removes cached copies of sources that are deleted or
// disabled. It runs on every sync, under the apply lock, so no concurrent
// download can write a copy back; a re-enabled source then starts from its
// next successful download.
func pruneFeedCache(cacheDir string, srcs []config.IPBLExternalSource) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	keep := make(map[string]struct{}, len(srcs))
	for _, s := range srcs {
		if s.Enabled {
			keep[s.ID+".list"] = struct{}{}
		}
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		if _, ok := keep[e.Name()]; !ok {
			_ = os.Remove(filepath.Join(cacheDir, e.Name()))
		}
	}
}

// ForgetAllFeedCopies deletes every saved copy; a sync runs it when external
// feeds are switched off, so none can come back through the fallback.
func ForgetAllFeedCopies(stateDir string) {
	if strings.TrimSpace(stateDir) == "" {
		return
	}
	pruneFeedCache(FeedCacheDir(stateDir), nil)
}
