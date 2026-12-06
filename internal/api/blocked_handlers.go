// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"log"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/easy-waf/easy-waf/internal/blocklog"
	"github.com/easy-waf/easy-waf/internal/host/journal"
)

// readBlockedJournal is replaced in tests.
var readBlockedJournal = journal.ReadBlocked
var readPolicyJournal = journal.ReadPolicy
var readMonitorJournal = journal.ReadMonitor

var blockedPeriods = map[string]time.Duration{
	"1h":  time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

const (
	blockedDefaultLimit = 200
	blockedMaxLimit     = 1000
	blockedTopN         = 10
)

type blockedResponse struct {
	Period string    `json:"period"`
	Since  time.Time `json:"since"`
	// Truncated marks a sample constrained by the read budget.
	Truncated bool             `json:"truncated"`
	Summary   blocklog.Summary `json:"summary"`
	Events    []blocklog.Event `json:"events"`
	HasMore   bool             `json:"has_more"`
	// The sequence number disambiguates events with the same timestamp.
	NextBeforeTime string `json:"next_before_time,omitempty"`
	NextBeforeSeq  int    `json:"next_before_seq,omitempty"`
}

// listBlocked serves GET /security/blocked: requests the edge refused, from the
// haproxy.service journal.
func (s *Server) listBlocked(w http.ResponseWriter, r *http.Request) {
	s.serveEdgeEvents(w, r, journal.BlockedLines, readBlockedJournal, blocklog.ParseJournal)
}

// listMonitorEvents serves GET /security/monitor: monitor-only detections
// recorded in the haproxy.service journal without blocking requests.
func (s *Server) listMonitorEvents(w http.ResponseWriter, r *http.Request) {
	s.serveEdgeEvents(w, r, journal.PolicyLines, readMonitorJournal, blocklog.ParseMonitorJournal)
}

func (s *Server) serveEdgeEvents(
	w http.ResponseWriter,
	r *http.Request,
	lines int,
	reader func(context.Context, time.Time, int) (journal.Sample, error),
	parser func(string) ([]blocklog.Event, int),
) {
	period, limit, since, ok := edgeJournalWindow(w, r)
	if !ok {
		return
	}
	beforeTime, beforeSeq, ok := blockedBeforeCursor(w, r)
	if !ok {
		return
	}
	sample, err := reader(r.Context(), since, lines)
	if err != nil {
		log.Printf("blocked journal read: %v", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "HAProxy journal is temporarily unavailable"})
		return
	}
	events, _ := parser(sample.JSON)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.After(events[j].Time) })
	resp := blockedResponse{
		Period:    period,
		Since:     since.UTC(),
		Truncated: sample.Truncated,
		Summary:   blocklog.Summarize(events, blockedTopN),
	}
	s.addBlockedCountries(r.Context(), resp.Summary.TopIPs)

	start := 0
	if !beforeTime.IsZero() {
		sameTimeSeen := 0
		for start < len(events) {
			at := events[start].Time
			if at.After(beforeTime) {
				start++
				continue
			}
			if at.Equal(beforeTime) {
				sameTimeSeen++
				if sameTimeSeen <= beforeSeq {
					start++
					continue
				}
			}
			break
		}
	}
	resp.HasMore = len(events)-start > limit
	end := min(len(events), start+limit)
	resp.Events = nonNil(events[start:end])
	if resp.HasMore && end > start {
		last := end - 1
		resp.NextBeforeTime = events[last].Time.UTC().Format(time.RFC3339Nano)
		for i := 0; i <= last; i++ {
			if events[i].Time.Equal(events[last].Time) {
				resp.NextBeforeSeq++
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func blockedBeforeCursor(w http.ResponseWriter, r *http.Request) (time.Time, int, bool) {
	rawTime := strings.TrimSpace(r.URL.Query().Get("before_time"))
	rawSeq := strings.TrimSpace(r.URL.Query().Get("before_seq"))
	if rawTime == "" {
		if rawSeq != "" {
			http.Error(w, "before_seq requires before_time", http.StatusBadRequest)
			return time.Time{}, 0, false
		}
		return time.Time{}, 0, true
	}
	beforeTime, err := time.Parse(time.RFC3339Nano, rawTime)
	if err != nil {
		http.Error(w, "before_time must be an RFC3339 timestamp", http.StatusBadRequest)
		return time.Time{}, 0, false
	}
	beforeSeq := 0
	if rawSeq != "" {
		beforeSeq, err = strconv.Atoi(rawSeq)
		if err != nil || beforeSeq < 0 {
			http.Error(w, "before_seq must be a non-negative integer", http.StatusBadRequest)
			return time.Time{}, 0, false
		}
	}
	return beforeTime, beforeSeq, true
}

func edgeJournalWindow(w http.ResponseWriter, r *http.Request) (period string, limit int, since time.Time, ok bool) {
	period = r.URL.Query().Get("period")
	if period == "" {
		period = "24h"
	}
	d, ok := blockedPeriods[period]
	if !ok {
		http.Error(w, "period must be 1h, 24h or 7d", http.StatusBadRequest)
		return "", 0, time.Time{}, false
	}
	limit = blockedDefaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > blockedMaxLimit {
			http.Error(w, "limit must be 1-1000", http.StatusBadRequest)
			return "", 0, time.Time{}, false
		}
		limit = n
	}
	return period, limit, time.Now().Add(-d), true
}

func (s *Server) listPolicyMatches(w http.ResponseWriter, r *http.Request) {
	period, limit, since, ok := edgeJournalWindow(w, r)
	if !ok {
		return
	}
	sample, err := readPolicyJournal(r.Context(), since, journal.PolicyLines)
	if err != nil {
		log.Printf("policy journal read: %v", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "HAProxy journal is temporarily unavailable"})
		return
	}
	events, _ := blocklog.ParseRuleJournal(sample.JSON)
	if host := strings.TrimSpace(r.URL.Query().Get("host")); host != "" {
		events = slices.DeleteFunc(events, func(event blocklog.RuleEvent) bool {
			name := event.Host
			if h, _, err := net.SplitHostPort(name); err == nil {
				name = h
			}
			return !strings.EqualFold(name, host)
		})
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.After(events[j].Time) })
	writeJSON(w, http.StatusOK, struct {
		Period    string               `json:"period"`
		Since     time.Time            `json:"since"`
		Truncated bool                 `json:"truncated"`
		Events    []blocklog.RuleEvent `json:"events"`
	}{period, since.UTC(), sample.Truncated || len(events) > limit, nonNil(events[:min(len(events), limit)])})
}

// addBlockedCountries looks up only the top list, under one short deadline: a
// remote GeoIP provider is billed or rate limited per lookup.
func (s *Server) addBlockedCountries(ctx context.Context, ips []blocklog.Count) {
	g := s.Eng.Settings()
	geo := s.Eng.GeoIP()
	if !g.GeoIPEnabled || geo == nil || len(ips) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for i := range ips {
		if c, _, err := geo.Lookup(ctx, g, ips[i].Key); err == nil {
			ips[i].Country = c
		}
		if ctx.Err() != nil {
			return
		}
	}
}
