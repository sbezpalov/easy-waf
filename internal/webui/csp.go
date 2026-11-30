// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// ContentSecurityPolicy is the policy for every response. The session token
// lives in sessionStorage, where any script on the page can read it, and it
// reaches the root broker, so scripts are limited to the one inline block the
// UI ships. Its hash comes from the embedded file, so it cannot go stale.
var ContentSecurityPolicy = mustPolicy()

func mustPolicy() string {
	html, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		panic(err)
	}
	scriptHash, err := inlineScriptHash(html)
	if err != nil {
		panic(err)
	}
	styleHash, err := inlineStyleHash(html)
	if err != nil {
		panic(err)
	}
	return "default-src 'self'; script-src '" + scriptHash + "'; style-src 'self' '" + styleHash + "'; " +
		"img-src 'self' data:; connect-src 'self'; form-action 'self'; " +
		"frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
}

func inlineScriptHash(html []byte) (string, error) {
	return inlineBlockHash(html, "script")
}

func inlineStyleHash(html []byte) (string, error) {
	return inlineBlockHash(html, "style")
}

// inlineBlockHash returns the CSP source for the page's only block of a kind.
func inlineBlockHash(html []byte, tag string) (string, error) {
	open, closing := "<"+tag+">", "</"+tag+">"
	if n := bytes.Count(html, []byte("<"+tag)); n != 1 {
		return "", fmt.Errorf("webui: want one %s block, found %d", tag, n)
	}
	start := bytes.Index(html, []byte(open))
	end := bytes.Index(html, []byte(closing))
	if start < 0 || end < start {
		return "", fmt.Errorf("webui: no plain %s block", open)
	}
	// HTML input preprocessing turns CRLF and lone CR into LF before the
	// browser computes an inline block's CSP hash. Match that text, including
	// when a Windows checkout supplies CRLF-encoded embedded assets.
	block := html[start+len(open) : end]
	block = bytes.ReplaceAll(block, []byte("\r\n"), []byte("\n"))
	block = bytes.ReplaceAll(block, []byte("\r"), []byte("\n"))
	sum := sha256.Sum256(block)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:]), nil
}
