// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/easy-waf/easy-waf/internal/config"
)

func allowTestDiscordURL(t *testing.T) {
	t.Helper()
	orig := validateDiscordWebhookURL
	validateDiscordWebhookURL = config.ValidateNotifyWebhookURL
	t.Cleanup(func() { validateDiscordWebhookURL = orig })
}

const testToken = "123456789:THIS_IS_A_TEST_TOKEN_NOT_A_SECRET_1234"

func TestSendWebhookAndTelegram(t *testing.T) {
	allowTestLoopback(t)
	var mu sync.Mutex
	var hook map[string]any
	var tgPath string
	var tg map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/hook" {
			mu.Lock()
			_ = json.Unmarshal(b, &hook)
			mu.Unlock()
			return
		}
		mu.Lock()
		tgPath = r.URL.Path
		_ = json.Unmarshal(b, &tg)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	orig := telegramAPI
	telegramAPI = srv.URL
	t.Cleanup(func() { telegramAPI = orig })

	gs := config.GlobalSettings{NotifyWebhookURL: srv.URL + "/hook", NotifyTelegramChatID: "-1001234", NotifyTelegramBotToken: testToken}
	if !Enabled(gs) || !TelegramEnabled(gs) {
		t.Fatal("channels should be enabled")
	}
	ev := Event{Kind: "backend_down", Severity: SeverityCritical, Title: "Backend down: bk_a", Text: "details"}
	if err := Send(context.Background(), gs, ev); err != nil {
		t.Fatal(err)
	}
	if hook["source"] != "easy-waf" || hook["event"] != "backend_down" || hook["severity"] != "critical" || hook["title"] != ev.Title || hook["time"] == nil {
		t.Fatalf("webhook payload: %v", hook)
	}
	if tgPath != "/bot"+testToken+"/sendMessage" || tg["chat_id"] != "-1001234" {
		t.Fatalf("telegram request: %s %v", tgPath, tg)
	}
	if text, _ := tg["text"].(string); !strings.Contains(text, "Backend down: bk_a\ndetails") {
		t.Fatalf("telegram text: %q", text)
	}
}

func TestTelegramErrorHidesToken(t *testing.T) {
	allowTestLoopback(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found for ` + testToken + `"}`))
	}))
	defer srv.Close()
	orig := telegramAPI
	telegramAPI = srv.URL
	t.Cleanup(func() { telegramAPI = orig })

	gs := config.GlobalSettings{NotifyTelegramChatID: "42", NotifyTelegramBotToken: testToken}
	err := SendTelegram(context.Background(), gs, Event{Title: "x"})
	if err == nil || !strings.Contains(err.Error(), "chat not found") || strings.Contains(err.Error(), testToken) {
		t.Fatalf("err = %v", err)
	}
	if err := SendTelegram(context.Background(), config.GlobalSettings{}, Event{}); err != nil {
		t.Fatalf("unconfigured Telegram is a no-op: %v", err)
	}
}

func TestCertificateEvent(t *testing.T) {
	ev := CertificateEvent([]Notice{{Domain: "a.example", Attention: "renewal failed", LastError: "dns"}, {Domain: "b.example", Attention: "expires in 5 days"}})
	if ev.Title != "2 certificate(s) need attention" || ev.Text != "a.example: renewal failed (dns)\nb.example: expires in 5 days" {
		t.Fatalf("%+v", ev)
	}
}

func TestSendNtfyAndDiscordAndRedaction(t *testing.T) {
	allowTestLoopback(t)
	allowTestDiscordURL(t)
	const ntfySecret = "tk_ntfy_secret_value"
	const discordSecret = "discord-secret-token"
	var mu sync.Mutex
	var ntfyHeaders http.Header
	var ntfyBody string
	var discordBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/ntfy/easy-waf":
			mu.Lock()
			ntfyHeaders = r.Header.Clone()
			ntfyBody = string(b)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/discord/hook":
			mu.Lock()
			_ = json.Unmarshal(b, &discordBody)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	gs := config.GlobalSettings{
		NotifyNtfyURL:           srv.URL + "/ntfy/easy-waf",
		NotifyNtfyToken:         ntfySecret,
		NotifyDiscordWebhookURL: srv.URL + "/discord/hook?token=" + discordSecret,
	}
	if !Enabled(gs) || !NtfyEnabled(gs) || !DiscordEnabled(gs) {
		t.Fatal("ntfy and discord channels should be enabled")
	}

	ev := Event{Kind: "apply_failed", Severity: SeverityCritical, Title: "Apply failed\ncheck logs", Text: "HAProxy rejected config"}
	if err := Send(context.Background(), gs, ev); err != nil {
		t.Fatal(err)
	}
	if ntfyHeaders.Get("Authorization") != "Bearer "+ntfySecret {
		t.Fatalf("missing ntfy bearer header: %v", ntfyHeaders)
	}
	if ntfyHeaders.Get("Priority") != "urgent" || ntfyHeaders.Get("Tags") != "rotating_light" {
		t.Fatalf("unexpected ntfy priority/tags: %v", ntfyHeaders)
	}
	if strings.ContainsAny(ntfyHeaders.Get("Title"), "\r\n") || !strings.Contains(ntfyHeaders.Get("Title"), "Apply failed check logs") {
		t.Fatalf("unexpected ntfy Title header: %q", ntfyHeaders.Get("Title"))
	}
	if ntfyBody != ev.Text {
		t.Fatalf("ntfy body = %q, want %q", ntfyBody, ev.Text)
	}

	embeds, ok := discordBody["embeds"].([]any)
	if !ok || len(embeds) != 1 {
		t.Fatalf("discord embeds: %v", discordBody)
	}
	embed := embeds[0].(map[string]any)
	if embed["title"] != ev.Title || embed["description"] != ev.Text || int(embed["color"].(float64)) != 0xDC2626 {
		t.Fatalf("unexpected discord embed: %v", embed)
	}

	// Ensure errors from unreachable channels never expose URL secrets or ntfy tokens.
	bad := Send(context.Background(), config.GlobalSettings{
		NotifyNtfyURL:           srv.URL + "/missing?secret=" + ntfySecret,
		NotifyNtfyToken:         ntfySecret,
		NotifyDiscordWebhookURL: srv.URL + "/missing?token=" + discordSecret,
	}, ev)
	if bad == nil {
		t.Fatal("expected error for 404 endpoints")
	}
	if strings.Contains(bad.Error(), ntfySecret) || strings.Contains(bad.Error(), discordSecret) {
		t.Fatalf("secret leaked in error: %v", bad)
	}
}

func TestSendCertificateAttentionAllChannels(t *testing.T) {
	allowTestLoopback(t)
	allowTestDiscordURL(t)
	var mu sync.Mutex
	var paths []string
	var webhookPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if r.URL.Path == "/webhook" {
			body, _ = io.ReadAll(r.Body)
		}
		mu.Lock()
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/webhook" {
			_ = json.Unmarshal(body, &webhookPayload)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	gs := config.GlobalSettings{
		NotifyWebhookURL:        srv.URL + "/webhook",
		NotifyNtfyURL:           srv.URL + "/ntfy",
		NotifyDiscordWebhookURL: srv.URL + "/discord",
	}
	notices := []Notice{{Domain: "ha.example", Attention: "expires in 4 days"}}
	if err := SendCertificateAttention(context.Background(), gs, notices); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 3 {
		t.Fatalf("expected 3 channel deliveries, got %v", paths)
	}
	if webhookPayload["event"] != "certificate_attention" || webhookPayload["certificates"] == nil || webhookPayload["severity"] != SeverityWarning {
		t.Fatalf("unexpected certificate webhook payload: %v", webhookPayload)
	}
}

func TestSendConcurrentDoesNotBlockFastChannel(t *testing.T) {
	allowTestLoopback(t)
	ntfyDone := make(chan struct{})
	releaseSlow := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-releaseSlow:
			}
			w.WriteHeader(http.StatusNoContent)
		case "/fast":
			close(ntfyDone)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	defer close(releaseSlow)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	gs := config.GlobalSettings{
		NotifyWebhookURL: srv.URL + "/slow",
		NotifyNtfyURL:    srv.URL + "/fast",
	}
	err := Send(ctx, gs, Event{Kind: "apply_failed", Severity: SeverityWarning, Title: "test"})
	if err == nil {
		t.Fatal("expected error from canceled slow webhook")
	}
	select {
	case <-ntfyDone:
	default:
		t.Fatal("fast ntfy channel was starved by slow webhook")
	}
}
