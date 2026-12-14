// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"time"
)

// IPBLLocalEntry is a user-managed CIDR or single IP for denylist (HAProxy map source).
type IPBLLocalEntry struct {
	ID        string    `json:"id"`
	CIDR      string    `json:"cidr"`
	Note      string    `json:"note,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const (
	DropV4URL = "https://www.spamhaus.org/drop/drop_v4.json"
	DropV6URL = "https://www.spamhaus.org/drop/drop_v6.json"
	TIFURL    = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/tif.txt"
)

type FeedPreset struct {
	Name           string `json:"name"`
	URL            string `json:"url"`
	Description    string `json:"description"`
	Enabled        bool   `json:"enabled"`
	RefreshSeconds int    `json:"refresh_seconds"`
	DropPrivate    bool   `json:"drop_private"`
}

func FeedPresets() []FeedPreset {
	return []FeedPreset{
		{"Spamhaus DROP IPv4", DropV4URL, "High-risk IPv4 networks · The Spamhaus Project", true, 43200, true},
		{"Spamhaus DROP IPv6", DropV6URL, "High-risk IPv6 networks · The Spamhaus Project", true, 43200, true},
		{"HaGeZi TIF IPs", TIFURL, "Additional IPv4 threat intelligence · Review for false positives", false, 43200, true},
	}
}

// IPBLExternalSource is a downloadable text or Spamhaus DROP feed.
type IPBLExternalSource struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	URL            string `json:"url"`
	Enabled        bool   `json:"enabled"`
	RefreshSeconds int    `json:"refresh_seconds"`
	// AuthToken is sent to the feed URL as "Authorization: Bearer <token>".
	// It is a credential: the API accepts it on write but never returns it
	// (auth_token_set reports whether one is stored), and config bundles
	// neither export nor import it.
	AuthToken string `json:"-"`
	// DropPrivate removes private and otherwise non-routable entries
	// (RFC1918, CGNAT, loopback, documentation ranges, ...) from the
	// downloaded feed, so an aggregated public blocklist cannot deny
	// LAN clients.
	DropPrivate bool       `json:"drop_private,omitempty"`
	LastFetchAt *time.Time `json:"last_fetch_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// ValidateIPBLFeedToken rejects tokens that cannot travel safely in an
// Authorization header. Empty is allowed: it means "no token" / "keep the
// stored one" depending on the caller.
func ValidateIPBLFeedToken(s string) error {
	if len(s) > 512 {
		return errors.New("auth_token is too long")
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return errors.New("auth_token must not contain spaces or control characters")
		}
	}
	return nil
}
