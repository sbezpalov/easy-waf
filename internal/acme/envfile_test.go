// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestApplyEnvFromFilePreservesInnerQuotesAndRestoresEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dns.env")
	content := "# comment\nCLOUDFLARE_DNS_API_TOKEN=\"tok'en\\\"inner\"\nSINGLE_KEY='abc\"def'\nUNQUOTED_KEY=plain\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDFLARE_DNS_API_TOKEN", "orig")
	cleanup, err := ApplyEnvFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("CLOUDFLARE_DNS_API_TOKEN"); got != `tok'en\"inner` {
		t.Fatalf("double-quoted value = %q", got)
	}
	if got := os.Getenv("SINGLE_KEY"); got != `abc"def` {
		t.Fatalf("single-quoted value = %q", got)
	}
	if got := os.Getenv("UNQUOTED_KEY"); got != "plain" {
		t.Fatalf("unquoted value = %q", got)
	}
	cleanup()
	if got := os.Getenv("CLOUDFLARE_DNS_API_TOKEN"); got != "orig" {
		t.Fatalf("did not restore original env: %q", got)
	}
	if got := os.Getenv("SINGLE_KEY"); got != "" {
		t.Fatalf("did not unset added env: %q", got)
	}
}

func TestApplyEnvFromFileRejectsForbiddenPathsKeysSizeAndSymlinks(t *testing.T) {
	for _, p := range []string{
		"/etc/easy-waf/easy-waf.env",
		"/tmp/easy-waf.env",
		"/var/lib/easy-waf/secrets/jwt.secret",
		"/var/lib/easy-waf/secrets/enrollment.secret",
		"/var/lib/easy-waf/secrets/custom.secret",
		"/var/lib/easy-waf/secrets/management.key",
	} {
		if _, err := ApplyEnvFromFile(p); err == nil || !strings.Contains(err.Error(), "appliance secrets") {
			t.Fatalf("expected forbidden path rejection for %s, got %v", p, err)
		}
	}

	dir := t.TempDir()
	for _, key := range []string{
		"DATABASE_URL", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PATH", "EASY_WAF_METRICS_TOKEN",
		"LEGO_CA_CERTIFICATES", "LEGO_CA_SERVER_NAME", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "AWS_CA_BUNDLE",
	} {
		f := filepath.Join(dir, key+".env")
		if err := os.WriteFile(f, []byte(key+"=override\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyEnvFromFile(f); err == nil || !strings.Contains(err.Error(), "forbidden env key") {
			t.Fatalf("expected forbidden key error for %s, got %v", key, err)
		}
	}

	oversized := filepath.Join(dir, "huge.env")
	if err := os.WriteFile(oversized, []byte("CF_TOKEN="+strings.Repeat("x", maxEnvFileBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyEnvFromFile(oversized); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size limit error, got %v", err)
	}

	target := filepath.Join(dir, "real.env")
	if err := os.WriteFile(target, []byte("CF_TOKEN=ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.env")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := ApplyEnvFromFile(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got %v", err)
	}

	sub := filepath.Join(dir, "realdir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "dns.env"), []byte("CF_TOKEN=ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(sub, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyEnvFromFile(filepath.Join(linkDir, "dns.env")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlinked directory error, got %v", err)
	}
}
