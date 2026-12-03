// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"
)

func TestMergeApplicationSecurityJSON(t *testing.T) {
	base := DefaultApplicationSecurity()
	out, err := MergeApplicationSecurityJSON(base, []byte(`{"basic_waf_enabled":false}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.BasicWAFEnabled {
		t.Fatal("expected basic_waf false")
	}
	if !out.RateLimitEnabled {
		t.Fatal("expected rate limit preserved")
	}

	mon, err := MergeApplicationSecurityJSON(base, []byte(`{"monitor_only":true,"normalize_uri":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !mon.MonitorOnly || !mon.NormalizeURI {
		t.Fatalf("expected monitor_only and normalize_uri enabled: %+v", mon)
	}

	var emptyMode ApplicationSecurity
	emptyMode.MonitorOnly = true
	emptyMode.NormalizeURI = true
	NormalizeApplicationSecurity(&emptyMode)
	if emptyMode.Mode != "balanced" || !emptyMode.MonitorOnly || !emptyMode.NormalizeURI {
		t.Fatalf("expected MonitorOnly and NormalizeURI preserved when Mode is empty: %+v", emptyMode)
	}
}
