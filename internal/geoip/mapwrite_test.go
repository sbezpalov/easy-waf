// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package geoip

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
)

type stubGeo map[string]string

func (m stubGeo) Lookup(_ context.Context, ip string) (string, error) {
	cc, ok := m[ip]
	if !ok {
		return "", fmt.Errorf("stub: unknown %s", ip)
	}
	return cc, nil
}

func TestWriteEnforceMapDenyList(t *testing.T) {
	td := t.TempDir()
	g := config.GlobalSettings{
		GeoIPDefaultPolicy:  "deny",
		GeoIPCountryList:    []string{"RU", "CN"},
		GeoIPEnforceMapPath: filepath.Join(td, "geoip_enforce.map"),
	}
	cache := NewMemoryCache(100, 0)
	prov := stubGeo{"1.1.1.1": "RU", "8.8.8.8": "US"}
	if err := WriteEnforceMap(context.Background(), prov, cache, g, td, []string{"1.1.1.1", "8.8.8.8"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(g.GeoIPEnforceMapPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "1.1.1.1") {
		t.Fatalf("expected 1.1.1.1 in map:\n%s", s)
	}
	if strings.Contains(s, "8.8.8.8") {
		t.Fatalf("did not expect 8.8.8.8 in deny-list map:\n%s", s)
	}
}

func TestWriteEnforceMapAllowList(t *testing.T) {
	td := t.TempDir()
	g := config.GlobalSettings{
		GeoIPDefaultPolicy:  "allow",
		GeoIPCountryList:    []string{"US"},
		GeoIPEnforceMapPath: filepath.Join(td, "geoip_enforce.map"),
	}
	cache := NewMemoryCache(100, 0)
	prov := stubGeo{"1.1.1.1": "RU", "8.8.8.8": "US"}
	if err := WriteEnforceMap(context.Background(), prov, cache, g, td, []string{"1.1.1.1", "8.8.8.8"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(g.GeoIPEnforceMapPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "1.1.1.1") {
		t.Fatalf("expected 1.1.1.1 (not allow-listed):\n%s", s)
	}
	if strings.Contains(s, "8.8.8.8") {
		t.Fatalf("did not expect 8.8.8.8 in allow-list enforce map:\n%s", s)
	}
}

func TestWriteEnforceMap_CanceledCtxPreservesExistingFile(t *testing.T) {
	td := t.TempDir()
	out := filepath.Join(td, "geoip_enforce.map")
	want := "# existing enforce map\n198.51.100.1\n"
	if err := os.WriteFile(out, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	g := config.GlobalSettings{
		GeoIPDefaultPolicy:  "deny",
		GeoIPCountryList:    []string{"RU"},
		GeoIPEnforceMapPath: out,
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := WriteEnforceMap(ctx, stubGeo{"1.1.1.1": "RU"}, NewMemoryCache(10, 0), g, td, []string{"1.1.1.1"})
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	got, rerr := os.ReadFile(out)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != want {
		t.Fatalf("existing enforce map overwritten: got %q, want %q", string(got), want)
	}
}
