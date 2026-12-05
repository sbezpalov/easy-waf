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

// IPBLExternalSource is a downloadable blocklist (plain text, one IP/CIDR per line).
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
