// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveDatabaseURL(t *testing.T) {
	const ambient = "postgres://inherited/database"
	const configured = "postgres://configured/database?application_name=$(literal)"
	const override = "postgres://override/database"
	t.Setenv("DATABASE_URL", ambient)
	tests := []struct {
		name     string
		content  string
		override string
		want     string
		empty    bool
	}{
		{name: "missing file", want: ambient},
		{name: "missing entry", content: "DATABASE_URL_OTHER=ignored\n", want: ambient},
		{name: "quoted last value", content: "DATABASE_URL=postgres://older/database\r\nDATABASE_URL=\"" + configured + "\"\r\n", want: configured},
		{name: "single quoted last line", content: "# DATABASE_URL=ignored\nDATABASE_URL='" + configured + "'", want: configured},
		{name: "empty entry", content: "DATABASE_URL=" + configured + "\nDATABASE_URL=\n", empty: true},
		{name: "quoted empty entry", content: "DATABASE_URL=\"\"\n", empty: true},
		{name: "explicit override", content: "DATABASE_URL=''\n", override: override, want: override},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "easy-waf.env")
			if tt.content != "" {
				if err := os.WriteFile(file, []byte(tt.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := ResolveDatabaseURL(file, tt.override)
			if tt.empty {
				if got != "" || err == nil || !strings.Contains(err.Error(), "DATABASE_URL is empty") {
					t.Fatal("an empty configured value must stop resolution")
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatal("resolved a different database URL than expected")
			}
		})
	}
}

func TestUpsertAndRemoveEnvKeyRejectsInjectionAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "easy-waf.env")
	if err := os.WriteFile(envPath, []byte("# comment\nKEEP=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct{ k, v string }{
		{"", "v"},
		{"BAD=KEY", "v"},
		{"BAD KEY", "v"},
		{"BAD\nKEY", "v"},
		{"GOOD_KEY", "bad\nINJECT=1"},
		{"GOOD_KEY", "bad\rvalue"},
	} {
		if err := UpsertEnvKey(envPath, bad.k, bad.v); err == nil {
			t.Fatalf("expected injection rejection for (%q, %q)", bad.k, bad.v)
		}
	}
	if err := UpsertEnvKey(envPath, "KEEP", "2"); err != nil {
		t.Fatal(err)
	}
	if err := UpsertEnvKey(envPath, "ADDED", "val"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEnvKey(envPath, "KEEP"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "# comment\n\nADDED=val\n" {
		t.Fatalf("unexpected env content: %q", string(got))
	}

	link := filepath.Join(dir, "link.env")
	if err := os.Symlink(envPath, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := UpsertEnvKey(link, "ADDED", "x"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection on UpsertEnvKey, got %v", err)
	}
	if err := RemoveEnvKey(link, "ADDED"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection on RemoveEnvKey, got %v", err)
	}
}
