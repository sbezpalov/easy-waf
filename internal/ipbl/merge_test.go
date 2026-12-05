// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package ipbl

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func feedClient(body string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})}
}

func TestFetchPlainList(t *testing.T) {
	lines, err := fetchPlainList(context.Background(), feedClient("# comment\n; semicolon comment\n192.0.2.1 # inline\n1.10.16.0/20 ; SBL1\n\n2001:db8::/32\n"), config.IPBLExternalSource{URL: "https://feed.example/list"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1", "1.10.16.0/20", "2001:db8::/32"}
	if len(lines) != len(want) || lines[0] != want[0] || lines[1] != want[1] || lines[2] != want[2] {
		t.Fatalf("got %v, want %v", lines, want)
	}
}

// The source token travels as a Bearer header; nothing is added without one.
func TestFetchPlainListSendsBearerToken(t *testing.T) {
	var gotAuth string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotAuth = r.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("192.0.2.1\n")),
			Header:     make(http.Header),
		}, nil
	})}
	src := config.IPBLExternalSource{URL: "https://feed.example/list", AuthToken: "feed-token-1"}
	if _, err := fetchPlainList(context.Background(), client, src); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer feed-token-1" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	gotAuth = "sentinel"
	src.AuthToken = ""
	if _, err := fetchPlainList(context.Background(), client, src); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "" {
		t.Fatalf("Authorization sent without a token: %q", gotAuth)
	}
}

func TestFetchPlainListRejectsOversizedLine(t *testing.T) {
	_, err := fetchPlainList(context.Background(), feedClient(strings.Repeat("1", (64<<10)+1)), config.IPBLExternalSource{URL: "https://feed.example/list"})
	if err == nil {
		t.Fatal("expected oversized line to fail")
	}
}
