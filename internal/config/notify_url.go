// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var (
	telegramTokenRe = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,64}$`)
	telegramChatRe  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
)

// ValidateTelegramBotToken accepts a token as BotFather issues it. The token
// goes into the request path, so nothing else is allowed.
func ValidateTelegramBotToken(s string) error {
	if !telegramTokenRe.MatchString(s) {
		return errors.New("notify_telegram_bot_token must look like 123456:ABC... (from @BotFather)")
	}
	return nil
}

// ValidateTelegramChatID accepts an empty value (Telegram off), a numeric chat
// ID or a public @channel name.
func ValidateTelegramChatID(s string) error {
	if s != "" && !telegramChatRe.MatchString(s) {
		return errors.New("notify_telegram_chat_id must be a numeric chat ID or @channel")
	}
	return nil
}

// ValidateNotifyWebhookURL accepts an empty value (notifications off) or an
// absolute http(s) URL. The URL is not fetched here.
func ValidateNotifyWebhookURL(raw string) error {
	return validateNotifyHTTPURL("notify_webhook_url", raw)
}

// ValidateNotifyNtfyURL accepts an empty value (ntfy off) or an absolute http(s) topic URL.
func ValidateNotifyNtfyURL(raw string) error {
	return validateNotifyHTTPURL("notify_ntfy_url", raw)
}

// ValidateNotifyDiscordWebhookURL accepts an empty value (Discord off) or an
// https Discord webhook URL (https://<sub.>discord.com/api/webhooks/<id>/<token>).
func ValidateNotifyDiscordWebhookURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" {
		return errors.New("notify_discord_webhook_url must be an https Discord webhook URL")
	}
	host := strings.ToLower(u.Hostname())
	if host != "discord.com" && host != "discordapp.com" &&
		!strings.HasSuffix(host, ".discord.com") && !strings.HasSuffix(host, ".discordapp.com") {
		return errors.New("notify_discord_webhook_url must target discord.com or discordapp.com")
	}
	const prefix = "/api/webhooks/"
	if !strings.HasPrefix(u.Path, prefix) {
		return errors.New("notify_discord_webhook_url path must start with /api/webhooks/")
	}
	rest := strings.TrimPrefix(u.Path, prefix)
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("notify_discord_webhook_url must include webhook id and token in /api/webhooks/<id>/<token>")
	}
	return nil
}

// ValidateNotifyNtfyToken rejects control characters and oversized tokens that cannot fit safely in HTTP headers.
func ValidateNotifyNtfyToken(s string) error {
	if len(s) > 512 {
		return errors.New("notify_ntfy_token is too long")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return errors.New("notify_ntfy_token contains invalid control characters")
		}
	}
	return nil
}

func validateNotifyHTTPURL(field, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" {
		return errors.New(field + " must be an http or https URL")
	}
	return nil
}
