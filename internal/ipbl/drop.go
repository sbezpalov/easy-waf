// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/easy-waf/easy-waf/internal/config"
)

func isDrop(url string) bool {
	return url == config.DropV4URL || url == config.DropV6URL
}

// DROP is newline-delimited JSON. The trailing metadata record lets us
// distinguish a complete download from one cut off between networks.
func parseDrop(raw []string, ipv4 bool) ([]string, string, error) {
	if len(raw) < 2 {
		return nil, "", errors.New("incomplete DROP feed")
	}
	last := len(raw) - 1
	var meta struct {
		Type      string
		Records   int
		Timestamp int64
		Copyright string
	}
	if json.Unmarshal([]byte(raw[last]), &meta) != nil || meta.Type != "metadata" || meta.Records != last || meta.Timestamp <= 0 || meta.Copyright == "" {
		return nil, "", errors.New("invalid DROP metadata or record count")
	}
	lines := make([]string, 0, last)
	for i, line := range raw[:last] {
		var row struct{ CIDR netip.Prefix }
		if json.Unmarshal([]byte(line), &row) != nil || !row.CIDR.IsValid() || row.CIDR.Bits() == 0 ||
			row.CIDR.Addr().Is4() != ipv4 || row.CIDR.Addr().Is4In6() || row.CIDR != row.CIDR.Masked() {
			return nil, "", fmt.Errorf("invalid DROP network at line %d", i+1)
		}
		lines = append(lines, row.CIDR.String())
	}
	return lines, raw[last], nil
}
