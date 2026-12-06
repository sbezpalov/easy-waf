// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestPostgresSuperuserSQLCommandReadsSQLFromStdin(t *testing.T) {
	const sql = "ALTER USER fixture WITH PASSWORD 'fixture-password';"
	cmd := postgresSuperuserSQLCommand(sql)
	want := []string{"runuser", "-u", "postgres", "--", "psql", "-X", "-w", "-v", "ON_ERROR_STOP=1", "-f", "-"}
	if !slices.Equal(cmd.Args, want) {
		t.Fatal("unexpected PostgreSQL client arguments")
	}
	input, err := io.ReadAll(cmd.Stdin)
	if err != nil || string(input) != sql+"\n" {
		t.Fatal("PostgreSQL client did not receive the SQL statement on stdin")
	}
}

func TestRandomAlphanumericPassword_lengthAndAlphabet(t *testing.T) {
	s, err := RandomAlphanumericPassword(19)
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 19 {
		t.Fatalf("len=%d", len(s))
	}
	for _, r := range s {
		if !strings.ContainsRune(PasswordAlphabet, r) {
			t.Fatalf("unexpected rune %q in %q", r, s)
		}
	}
}

func TestParsePostgresURLReportsMalformedInputWithoutCredentials(t *testing.T) {
	const dsn = "postgres://fixture:fixture-password%zz@localhost/easywaf"
	_, err := ParsePostgresURL(dsn)
	if err == nil || err.Error() != "invalid PostgreSQL URL syntax" {
		t.Fatal("expected a fixed diagnostic for malformed PostgreSQL URLs")
	}
}

func TestParseAndBuildPostgresURL_roundTrip(t *testing.T) {
	raw := "postgres://easywaf:oldpass@127.0.0.1:5432/easywaf?sslmode=disable"
	parts, err := ParsePostgresURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parts.User != "easywaf" || parts.Host != "127.0.0.1" || parts.Port != "5432" || parts.DBName != "easywaf" || parts.SSLMode != "disable" {
		t.Fatalf("%+v", parts)
	}
	out := BuildPostgresURL(parts.User, "newpass", parts)
	p2, err := ParsePostgresURL(out)
	if err != nil {
		t.Fatal(err)
	}
	if p2.User != "easywaf" {
		t.Fatalf("%+v", p2)
	}
}

func TestParseAndBuildPostgresURL_PreservesQueryParams(t *testing.T) {
	raw := "postgres://easywaf:oldpass@127.0.0.1:5432/easywaf?sslmode=verify-full&connect_timeout=5&application_name=easy-waf"
	parts, err := ParsePostgresURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := BuildPostgresURL(parts.User, "newpass", parts)
	if !strings.Contains(out, "connect_timeout=5") || !strings.Contains(out, "application_name=easy-waf") || !strings.Contains(out, "sslmode=verify-full") {
		t.Fatalf("lost query params in BuildPostgresURL: %s", out)
	}
}

func TestWriteBootstrapReport_RejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(realFile, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := WriteBootstrapReport(link, "secret"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}
}
