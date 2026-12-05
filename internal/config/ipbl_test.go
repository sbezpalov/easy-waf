// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestValidateIPBLFeedToken(t *testing.T) {
	for _, ok := range []string{"", "abc", strings.Repeat("t", 512), "Bearerish._-~+/="} {
		if err := ValidateIPBLFeedToken(ok); err != nil {
			t.Errorf("token %q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{" lead", "has space", "tab\ttab", "new\nline", "del\x7fchar", strings.Repeat("t", 513)} {
		if err := ValidateIPBLFeedToken(bad); err == nil {
			t.Errorf("token %q accepted", bad)
		}
	}
}
