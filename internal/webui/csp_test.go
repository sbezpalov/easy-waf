// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"regexp"
	"strings"
	"testing"
)

func TestInlineScriptHash(t *testing.T) {
	got, err := inlineScriptHash([]byte("<html><script>alert(1)</script></html>"))
	if err != nil {
		t.Fatal(err)
	}
	// echo -n 'alert(1)' | openssl dgst -sha256 -binary | base64
	if want := "sha256-bhHHL3z2vDgxUt0W3dWQOrprscmda2Y5pLsLg4GF+pI="; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if _, err := inlineScriptHash([]byte("<script>a</script><script>b</script>")); err == nil {
		t.Fatal("a second script block would be blocked by the policy")
	}
}

func TestInlineStyleHash(t *testing.T) {
	got, err := inlineStyleHash([]byte("<html><style>body{color:red}</style></html>"))
	if err != nil {
		t.Fatal(err)
	}
	// Independently calculated from the exact inline style text.
	if want := "sha256-FcQqt3aNlV7AZnGV4zkQRVeCeJOxbMPnQSx258L803E="; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if _, err := inlineStyleHash([]byte("<style>a{color:red}</style><style>b{color:red}</style>")); err == nil {
		t.Fatal("a second style block would be blocked by the policy")
	}
	if _, err := inlineStyleHash([]byte(`<style media="print">a{color:red}</style>`)); err == nil {
		t.Fatal("only the generated plain style block has an allowlisted hash")
	}
}

func TestInlineHashesUseHTMLNewlineNormalization(t *testing.T) {
	// Browsers normalize CRLF and lone CR before hashing inline blocks.
	for _, tc := range []struct {
		name string
		tag  string
		text string
		want string
	}{
		{"script", "script", "\nalert(1)\n", "sha256-J8+4/wmqNoqVGih0Xof49bzVEIwR8aHhR5HvZK1wlzY="},
		{"style", "style", "\nbody{color:red}\n", "sha256-PFRJ4lR08lNjAJDg71pFA/FM5Bk8n+FD8rhx5ZjtfSk="},
	} {
		for _, text := range []string{tc.text, strings.ReplaceAll(tc.text, "\n", "\r\n"), strings.ReplaceAll(tc.text, "\n", "\r"), "\r\n" + strings.TrimPrefix(tc.text, "\n")} {
			t.Run(tc.name+"/"+strings.ReplaceAll(strings.ReplaceAll(text, "\r", "CR"), "\n", "LF"), func(t *testing.T) {
				got, err := inlineBlockHash([]byte("<"+tc.tag+">"+text+"</"+tc.tag+">"), tc.tag)
				if err != nil {
					t.Fatal(err)
				}
				if got != tc.want {
					t.Fatalf("policy blocks the browser-normalized %s: got %s, want %s", tc.tag, got, tc.want)
				}
			})
		}
	}
}

// Inline event handlers are not covered by a script hash: one in the page
// would silently stop working under the policy.
func TestPageHasNoInlineEventHandlers(t *testing.T) {
	html, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	markup, _, _ := strings.Cut(string(html), "<script>")
	if m := regexp.MustCompile(`(?i)<[^>]+\son[a-z]+\s*=`).FindString(markup); m != "" {
		t.Fatalf("inline handler: %s", m)
	}
}

func TestPolicyRestrictsScriptsAndStyles(t *testing.T) {
	html, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	styleHash, err := inlineStyleHash(html)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"script-src 'sha256-", "style-src 'self' '" + styleHash + "'",
		"default-src 'self'", "object-src 'none'", "frame-ancestors 'none'",
	} {
		if !strings.Contains(ContentSecurityPolicy, want) {
			t.Errorf("policy lacks %q: %s", want, ContentSecurityPolicy)
		}
	}
	for _, directive := range []string{"script-src 'unsafe", "style-src 'unsafe"} {
		if strings.Contains(ContentSecurityPolicy, directive) {
			t.Errorf("unsafe active-content source: %s", ContentSecurityPolicy)
		}
	}
}

func TestStepUpRetryIsResponseDriven(t *testing.T) {
	html, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(html)
	if strings.Contains(page, "needsStepUp") {
		t.Fatal("step-up retry uses a route allowlist that can omit new privileged operations")
	}
	for _, want := range []string{"r.status !== 403", "j.error !== 'step_up_required'", "await confirmStepUp()"} {
		if !strings.Contains(page, want) {
			t.Fatalf("generic step-up retry lacks %q", want)
		}
	}
}
