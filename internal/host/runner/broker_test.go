// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivileged_noSocket(t *testing.T) {
	t.Setenv("EASY_WAF_HOSTD_SOCKET", filepath.Join(t.TempDir(), "missing.sock"))
	_, err := Privileged(context.Background(), "nft-list")
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("got %v", err)
	}
}

func TestPrivilegedTimeout_UsesExtendedDeadlineForSyncAPT(t *testing.T) {
	for _, op := range []string{"apt-update", "apt-upgrade", "apt-clean"} {
		if got := privilegedTimeout(op); got != 35*time.Minute {
			t.Fatalf("privilegedTimeout(%q) = %s, want 35m", op, got)
		}
	}
	for _, op := range []string{"nft-list", "apt-simulate", "service-status"} {
		if got := privilegedTimeout(op); got != 2*time.Minute {
			t.Fatalf("privilegedTimeout(%q) = %s, want 2m", op, got)
		}
	}
}
