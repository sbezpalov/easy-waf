// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// NormalizeFeedLines turns raw downloaded lines into map-ready entries:
// comments and blanks are skipped, single IPs and CIDRs pass through,
// "first-last" address ranges (FireHOL/Spamhaus style) expand into the
// minimal covering CIDR set, and — when dropPrivate — entries that cannot
// be a public client address are removed. Invalid lines are dropped.
// The result is deduplicated.
func NormalizeFeedLines(raw []string, dropPrivate bool) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	add := func(s string) {
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, line := range raw {
		line = stripFeedComment(line)
		if line == "" {
			continue
		}
		if first, last, ok := strings.Cut(line, "-"); ok {
			for _, p := range expandAddrRange(strings.TrimSpace(first), strings.TrimSpace(last)) {
				if !dropPrivate || !nonRoutablePrefix(p) {
					add(p.String())
				}
			}
			continue
		}
		if err := validateCIDRLine(line); err != nil {
			continue
		}
		if dropPrivate && nonRoutableLine(line) {
			continue
		}
		add(line)
	}
	return out
}

// stripFeedComment removes full-line and inline # or ; comments (used by
// FireHOL and Spamhaus DROP lists) and trims surrounding whitespace.
func stripFeedComment(s string) string {
	if idx := strings.IndexAny(s, "#;"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

// expandAddrRange converts an inclusive first-last address range into the
// minimal list of CIDR prefixes covering exactly that range. Returns nil for
// unparseable input, mixed address families or first > last.
func expandAddrRange(first, last string) []netip.Prefix {
	a, err := netip.ParseAddr(first)
	if err != nil {
		return nil
	}
	b, err := netip.ParseAddr(last)
	if err != nil {
		return nil
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	if b.Is4In6() {
		b = b.Unmap()
	}
	if a.Is4() != b.Is4() || a.Compare(b) > 0 {
		return nil
	}
	var out []netip.Prefix
	for {
		// Largest block starting at a: bounded by a's alignment and by the
		// range remainder (b-a+1). The remainder's floor-log2 is bitLen-d-1,
		// or bitLen-d exactly when b is the last address of the /d block.
		d := commonPrefixLen(a, b)
		sizeBits := a.BitLen() - d - 1
		if lastAddrOfPrefix(netip.PrefixFrom(a, d)) == b {
			sizeBits = a.BitLen() - d
		}
		bits := a.BitLen() - trailingZeroBits(a)
		if v := a.BitLen() - sizeBits; v > bits {
			bits = v
		}
		p := netip.PrefixFrom(a, bits)
		out = append(out, p)
		last := lastAddrOfPrefix(p)
		if last.Compare(b) >= 0 {
			return out
		}
		a = last.Next()
	}
}

func trailingZeroBits(a netip.Addr) int {
	if a.Is4() {
		v := addr4ToUint(a)
		if v == 0 {
			return 32
		}
		n := 0
		for v&1 == 0 {
			n++
			v >>= 1
		}
		return n
	}
	v := a.As16()
	n := 0
	for i := 15; i >= 0; i-- {
		if v[i] == 0 {
			n += 8
			continue
		}
		b := v[i]
		for b&1 == 0 {
			n++
			b >>= 1
		}
		return n
	}
	return 128
}

func commonPrefixLen(a, b netip.Addr) int {
	if a.Is4() {
		x := addr4ToUint(a) ^ addr4ToUint(b)
		n := 0
		for n < 32 && x&(1<<31) == 0 {
			n++
			x <<= 1
		}
		return n
	}
	xa, xb := a.As16(), b.As16()
	n := 0
	for i := 0; i < 16; i++ {
		d := xa[i] ^ xb[i]
		if d == 0 {
			n += 8
			continue
		}
		for d&0x80 == 0 {
			n++
			d <<= 1
		}
		break
	}
	return n
}

func addr4ToUint(a netip.Addr) uint32 {
	v := a.As4()
	return uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
}

func lastAddrOfPrefix(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	hostBits := a.BitLen() - p.Bits()
	if a.Is4() {
		v := addr4ToUint(a)
		if hostBits > 0 {
			// 2^hostBits - 1 without overflowing on hostBits == 32.
			v |= (uint32(1)<<(hostBits-1)<<1 - 1)
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		return netip.AddrFrom4(b)
	}
	v := a.As16()
	for i := 0; i < hostBits/8; i++ {
		v[15-i] = 0xff
	}
	if r := hostBits % 8; r > 0 {
		v[15-hostBits/8] |= byte((1 << r) - 1)
	}
	return netip.AddrFrom16(v)
}

// nonRoutableLine reports whether a validated IP/CIDR line cannot be a public
// client address.
func nonRoutableLine(line string) bool {
	if strings.Contains(line, "/") {
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return false
		}
		return nonRoutablePrefix(p)
	}
	ip, err := netip.ParseAddr(line)
	if err != nil {
		return false
	}
	return nonRoutableAddr(ip)
}

// nonRoutablePrefixes are the special-purpose ranges a public edge never sees
// as a legitimate client source. Dropping them from downloaded feeds keeps an
// aggregate list (FireHOL bogons and friends) from denying LAN clients.
var nonRoutablePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func nonRoutableAddr(ip netip.Addr) bool {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	for _, p := range nonRoutablePrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// nonRoutablePrefix reports whether every address of p is non-routable.
// Partial overlaps are kept: dropping them would unblock the public part.
func nonRoutablePrefix(p netip.Prefix) bool {
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return false // wider than the whole IPv4 space: a partial overlap, keep it
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	for _, b := range nonRoutablePrefixes {
		if b.Bits() <= p.Bits() && b.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
