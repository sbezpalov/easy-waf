// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestExpandAddrRange(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, last string
		want        []string
	}{
		{"single address", "192.0.2.7", "192.0.2.7", []string{"192.0.2.7/32"}},
		{"aligned block", "10.0.0.0", "10.0.0.255", []string{"10.0.0.0/24"}},
		{"whole v4 space", "0.0.0.0", "255.255.255.255", []string{"0.0.0.0/0"}},
		{
			"unaligned run", "10.0.0.0", "10.0.0.100",
			[]string{"10.0.0.0/26", "10.0.0.64/27", "10.0.0.96/30", "10.0.0.100/32"},
		},
		{
			"crossing octet", "192.168.1.200", "192.168.2.10",
			[]string{
				"192.168.1.200/29", "192.168.1.208/28", "192.168.1.224/27",
				"192.168.2.0/29", "192.168.2.8/31", "192.168.2.10/32",
			},
		},
		{"v6 single", "2001:db8::1", "2001:db8::1", []string{"2001:db8::1/128"}},
		{"v6 block", "2001:db8::", "2001:db8::ff", []string{"2001:db8::/120"}},
		{"4in6 unmapped", "::ffff:10.0.0.0", "::ffff:10.0.0.3", []string{"10.0.0.0/30"}},
		{"reversed", "10.0.0.5", "10.0.0.1", nil},
		{"mixed families", "10.0.0.1", "2001:db8::1", nil},
		{"garbage first", "not-an-ip", "10.0.0.1", nil},
		{"garbage last", "10.0.0.1", "999.0.0.1", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := expandAddrRange(tc.first, tc.last)
			var gotStr []string
			for _, p := range got {
				gotStr = append(gotStr, p.String())
			}
			if !reflect.DeepEqual(gotStr, tc.want) {
				t.Fatalf("expandAddrRange(%q, %q) = %v, want %v", tc.first, tc.last, gotStr, tc.want)
			}
			assertRangeCoveredExactly(t, tc.first, tc.last, got)
		})
	}
}

// assertRangeCoveredExactly checks the union of prefixes is exactly
// [first, last] with no overlaps and no gaps.
func assertRangeCoveredExactly(t *testing.T, first, last string, got []netip.Prefix) {
	t.Helper()
	if len(got) == 0 {
		return
	}
	a := netip.MustParseAddr(first)
	if a.Is4In6() {
		a = a.Unmap()
	}
	b := netip.MustParseAddr(last)
	if b.Is4In6() {
		b = b.Unmap()
	}
	cur := a
	total := 0
	for _, p := range got {
		if p.Addr() != cur {
			t.Fatalf("gap or overlap: %s starts at %s, expected %s", p, p.Addr(), cur)
		}
		hosts := 1
		for i := 0; i < p.Addr().BitLen()-p.Bits(); i++ {
			hosts *= 2
		}
		total += hosts
		cur = lastAddrOfPrefix(p).Next()
	}
	if lastAddrOfPrefix(got[len(got)-1]) != b {
		t.Fatalf("range ends at %s, expected %s", lastAddrOfPrefix(got[len(got)-1]), b)
	}
	// Counting addresses only fits in an int for reasonably small ranges.
	if span := b.Compare(a); span == 0 && total != 1 {
		t.Fatalf("single-address range produced %d addresses", total)
	}
}

func TestNormalizeFeedLinesRanges(t *testing.T) {
	got := NormalizeFeedLines([]string{
		"# comment",
		"; semicolon full-line comment",
		"",
		" 198.51.100.7 ",
		"1.10.16.0/20 ; SBL12345",
		"198.51.100.8 # inline hash comment",
		"192.0.2.1-192.0.2.2 # range comment",
		"10.0.0.0-10.0.0.3",
		"bogus-10.0.0.1",
		"192.0.2.9-192.0.2.5",
		"203.0.113.0/24",
		"203.0.113.0/24", // duplicate
	}, false)
	want := []string{"198.51.100.7", "1.10.16.0/20", "198.51.100.8", "192.0.2.1/32", "192.0.2.2/32", "10.0.0.0/30", "203.0.113.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestNormalizeFeedLinesDropPrivate(t *testing.T) {
	raw := []string{
		"192.168.0.0/16",       // FireHOL bogon: dropped
		"10.1.2.3",             // RFC1918 host: dropped
		"100.64.0.0/10",        // CGNAT: dropped
		"169.254.169.254",      // metadata: dropped
		"198.51.100.0/24",      // TEST-NET-2: dropped
		"224.0.0.0/4",          // multicast: dropped
		"fd00::/8",             // ULA: dropped (fc00::/7)
		"192.168.0.0/15",       // spans public 192.169.0.0/16: kept
		"203.0.114.0/24",       // public: kept
		"8.8.8.8",              // public: kept
		"10.0.0.0-10.0.0.255",  // private range: dropped after expansion
		"8.8.8.8-8.8.8.9",      // public range: kept
		"2606:4700:4700::1111", // public v6: kept
	}
	got := NormalizeFeedLines(raw, true)
	want := []string{"192.168.0.0/15", "203.0.114.0/24", "8.8.8.8", "8.8.8.8/31", "2606:4700:4700::1111"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Without the flag everything valid stays (each range expands to one CIDR).
	if all := NormalizeFeedLines(raw, false); len(all) != len(raw) {
		t.Fatalf("dropPrivate=false changed the list: %v", all)
	}
}

func TestNonRoutablePrefix(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		want   bool
	}{
		{"10.0.0.0/8", true},
		{"10.0.0.0/24", true},
		{"10.0.0.1/32", true},
		{"10.0.0.0/7", false}, // spans public space
		{"192.168.0.0/15", false},
		{"0.0.0.0/0", false},
		{"::ffff:10.0.0.0/104", true},
		{"::ffff:10.0.0.0/95", false},
		{"fc00::/7", true},
		{"fd12::/32", true},
		{"fe80::/10", true},
		{"2001:db8::/32", true},
		{"2606:4700::/32", false},
	} {
		p := netip.MustParsePrefix(tc.prefix)
		if got := nonRoutablePrefix(p); got != tc.want {
			t.Errorf("nonRoutablePrefix(%s) = %v, want %v", tc.prefix, got, tc.want)
		}
	}
}

func TestLastAddrOfPrefix(t *testing.T) {
	for _, tc := range []struct{ prefix, want string }{
		{"10.0.0.0/24", "10.0.0.255"},
		{"10.0.0.0/30", "10.0.0.3"},
		{"0.0.0.0/0", "255.255.255.255"},
		{"10.0.0.1/32", "10.0.0.1"},
		{"2001:db8::/120", "2001:db8::ff"},
		{"2001:db8::/128", "2001:db8::"},
		{"2001:db8::/64", "2001:db8::ffff:ffff:ffff:ffff"},
	} {
		p := netip.MustParsePrefix(tc.prefix)
		if got := lastAddrOfPrefix(p); got != netip.MustParseAddr(tc.want) {
			t.Errorf("lastAddrOfPrefix(%s) = %s, want %s", tc.prefix, got, tc.want)
		}
	}
}
