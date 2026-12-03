// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package hostspec

import (
	"testing"

	"github.com/easy-waf/easy-waf/internal/blocklog"
)

func TestValidToken(t *testing.T) {
	if !ValidToken("abcdef0123456789") {
		t.Fatal("valid")
	}
	if ValidToken("abc") {
		t.Fatal("short")
	}
	if ValidToken("ghijklmnop") {
		t.Fatal("non-hex")
	}
}

func TestClampRollback(t *testing.T) {
	if ClampRollback(0) != RollbackDefaultSec {
		t.Fatal("default")
	}
	if ClampRollback(29) != RollbackMinSec {
		t.Fatal("min")
	}
	if ClampRollback(9999) != RollbackMaxSec {
		t.Fatal("max")
	}
}

func TestDeletableUsername(t *testing.T) {
	if DeletableUsername("root") {
		t.Fatal("root")
	}
	if !DeletableUsername("alice") {
		t.Fatal("alice")
	}
}

func TestManageableUsername(t *testing.T) {
	for _, name := range []string{"root", "easy-waf", "Bad Name"} {
		if ManageableUsername(name) {
			t.Fatalf("%q must be protected", name)
		}
	}
	if !ManageableUsername("alice") {
		t.Fatal("alice")
	}
}

func TestValidStagedPath(t *testing.T) {
	if !ValidStagedPath("/var/lib/easy-waf/staging/foo.yaml") {
		t.Fatal("ok")
	}
	if ValidStagedPath("/etc/passwd") {
		t.Fatal("reject")
	}
	if ValidStagedPath("/var/lib/easy-waf/staging-evil/foo.yaml") {
		t.Fatal("reject sibling prefix")
	}
}

func TestValidJailName(t *testing.T) {
	if !ValidJailName("sshd") {
		t.Fatal("sshd")
	}
	if ValidJailName("../evil") {
		t.Fatal("reject path")
	}
}

func TestValidIP(t *testing.T) {
	if !ValidIP("203.0.113.1") {
		t.Fatal("v4")
	}
	if ValidIP("not-ip") {
		t.Fatal("reject")
	}
}

func TestValidateJournalArgsGrepAllowlist(t *testing.T) {
	for _, pat := range []string{"[PL]R--", blocklog.JournalGrepBlocked, blocklog.JournalGrepPolicy, blocklog.JournalGrepMonitor} {
		if err := ValidateJournalArgs([]string{"-u", "haproxy.service", "--grep", pat}); err != nil {
			t.Fatalf("%q rejected: %v", pat, err)
		}
	}
	for _, bad := range [][]string{{"--grep"}, {"--grep", ".*"}, {"--grep", "(?i)pr--"}} {
		if err := ValidateJournalArgs(bad); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
}

func TestValidateJournalArgs(t *testing.T) {
	if err := ValidateJournalArgs([]string{"--no-pager", "-n", "10", "-u", "haproxy.service"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateJournalArgs([]string{"-u", "ssh.service"}); err == nil {
		t.Fatal("ssh not allowed")
	}
	if err := ValidateJournalArgs([]string{"--evil"}); err == nil {
		t.Fatal("unknown flag")
	}
	if err := ValidateJournalArgs([]string{"--no-pager", "-n", "10"}); err == nil {
		t.Fatal("missing -u must be rejected")
	}
	if err := ValidateJournalArgs([]string{"--no-pager", "-n", "5001", "-u", "haproxy.service"}); err == nil {
		t.Fatal("oversize -n must be rejected")
	}
	if err := ValidateJournalArgs([]string{"-u", "haproxy.service", "--output", "export"}); err == nil {
		t.Fatal("export output must be rejected")
	}
}

func TestValidateJournalArgsUTCCutoff(t *testing.T) {
	const valid = "2026-11-01 05:30:00.123456 UTC"
	if err := ValidateJournalArgs([]string{"-u", "haproxy.service", "--since", valid}); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		"2026-11-01 01:30:00.123456 America/New_York",
		"2026-11-01 05:30:00.1234567 UTC",
		valid + " --file=/tmp/fixture",
	} {
		if err := ValidateJournalArgs([]string{"-u", "haproxy.service", "--since", invalid}); err == nil {
			t.Errorf("accepted unsupported cutoff %q", invalid)
		}
	}
}
