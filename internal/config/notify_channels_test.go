// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestNotifyNtfyAndDiscordSettingsPatch(t *testing.T) {
	const token = "tk_test_ntfy_token_1234567890"
	gs, err := ApplySettingsJSONPatch(GlobalSettings{}, []byte(`{
		"notify_ntfy_url": " https://ntfy.example/easy-waf ",
		"notify_ntfy_token": "`+token+`",
		"notify_discord_webhook_url": "https://discord.com/api/webhooks/123/abc"
	}`))
	if err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	if gs.NotifyNtfyURL != "https://ntfy.example/easy-waf" || gs.NotifyNtfyToken != token || gs.NotifyDiscordWebhookURL != "https://discord.com/api/webhooks/123/abc" {
		t.Fatalf("unexpected settings: %+v", gs)
	}

	kept, err := ApplySettingsJSONPatch(gs, []byte(`{"notify_ntfy_token":""}`))
	if err != nil || kept.NotifyNtfyToken != token {
		t.Fatalf("empty ntfy token should preserve stored token: %+v %v", kept, err)
	}

	cleared, err := ApplySettingsJSONPatch(gs, []byte(`{"notify_ntfy_url":""}`))
	if err != nil || cleared.NotifyNtfyToken != "" {
		t.Fatalf("clearing ntfy URL should clear ntfy token: %+v %v", cleared, err)
	}

	for _, bad := range []string{
		`{"notify_ntfy_url":"file:///etc/passwd"}`,
		`{"notify_ntfy_url":"not-a-url"}`,
		`{"notify_discord_webhook_url":"ftp://discord.com/hook"}`,
		`{"notify_ntfy_token":"bad\ntoken"}`,
		`{"notify_ntfy_token":"` + strings.Repeat("x", 513) + `"}`,
		`{"notify_discord_webhook_url":"http://discord.com/api/webhooks/123/abc"}`,
		`{"notify_discord_webhook_url":"https://evil.example/api/webhooks/123/abc"}`,
		`{"notify_discord_webhook_url":"https://discord.com/not-webhooks/123/abc"}`,
		`{"notify_discord_webhook_url":"https://user:pass@discord.com/api/webhooks/123/abc"}`,
		`{"notify_discord_webhook_url":"https://discord.com/api/webhooks/123"}`,
	} {
		if _, err := ApplySettingsJSONPatch(gs, []byte(bad)); err == nil {
			t.Errorf("accepted invalid patch: %s", bad)
		}
	}

	for _, good := range []string{
		"https://discord.com/api/webhooks/123/abc",
		"https://discordapp.com/api/webhooks/123/abc",
		"https://canary.discord.com/api/webhooks/123/abc",
	} {
		if err := ValidateNotifyDiscordWebhookURL(good); err != nil {
			t.Errorf("rejected valid Discord webhook %q: %v", good, err)
		}
	}
}
