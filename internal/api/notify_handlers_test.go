// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/engine"
)

func TestSettingsResponseHidesTelegramToken(t *testing.T) {
	const token = "123456789:THIS_IS_A_TEST_TOKEN_NOT_A_SECRET_1234"
	const ntfyToken = "tk_secret_ntfy_token_for_test"
	const webhookURL = "https://hooks.example.test/secret-webhook"
	const discordURL = "https://discord.com/api/webhooks/12345/secret-discord"
	s := &Server{Eng: engine.New("", nil, config.GlobalSettings{
		NotifyWebhookURL:        webhookURL,
		NotifyTelegramChatID:    "42",
		NotifyTelegramBotToken:  token,
		NotifyNtfyURL:           "https://ntfy.example/easy-waf",
		NotifyNtfyToken:         ntfyToken,
		NotifyDiscordWebhookURL: discordURL,
	})}
	rec := httptest.NewRecorder()
	s.getSettings(rec, httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil))
	body := rec.Body.String()
	for _, secret := range []string{token, ntfyToken, webhookURL, discordURL} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret leaked in GET /settings: %q", secret)
		}
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["notify_telegram_bot_token_set"] != true || got["notify_telegram_chat_id"] != "42" ||
		got["notify_ntfy_token_set"] != true || got["notify_ntfy_url"] != "https://ntfy.example/easy-waf" ||
		got["notify_webhook_url_set"] != true || got["notify_discord_webhook_url_set"] != true {
		t.Fatalf("settings: %v", got)
	}
}

func TestNotifyTestNeedsAChannel(t *testing.T) {
	s := &Server{Eng: engine.New("", nil, config.GlobalSettings{})}
	rec := httptest.NewRecorder()
	s.notifyTest(rec, httptest.NewRequest(http.MethodPost, "/api/v1/notify/test", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
}
