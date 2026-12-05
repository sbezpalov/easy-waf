// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/host/hostspec"
)

// Severity values of Event.
const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// Event is one operational notification. It carries no secret.
type Event struct {
	Kind     string `json:"event"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Text     string `json:"text"`
}

type eventPayload struct {
	Source string    `json:"source"`
	Host   string    `json:"host,omitempty"`
	Time   time.Time `json:"time"`
	Event
}

// telegramAPI and validateDiscordWebhookURL are overridden in tests.
var (
	telegramAPI               = "https://api.telegram.org"
	validateDiscordWebhookURL = config.ValidateNotifyDiscordWebhookURL
)

const perChannelNotifyTimeout = 10 * time.Second

const telegramMaxText = 4000

// TelegramEnabled reports whether both the chat and the bot token are set.
func TelegramEnabled(gs config.GlobalSettings) bool {
	return strings.TrimSpace(gs.NotifyTelegramChatID) != "" && strings.TrimSpace(gs.NotifyTelegramBotToken) != ""
}

// NtfyEnabled reports whether an ntfy topic URL is configured.
func NtfyEnabled(gs config.GlobalSettings) bool {
	return strings.TrimSpace(gs.NotifyNtfyURL) != ""
}

// DiscordEnabled reports whether a Discord webhook URL is configured.
func DiscordEnabled(gs config.GlobalSettings) bool {
	return strings.TrimSpace(gs.NotifyDiscordWebhookURL) != ""
}

// Enabled reports whether any notification channel is configured.
func Enabled(gs config.GlobalSettings) bool {
	return strings.TrimSpace(gs.NotifyWebhookURL) != "" || TelegramEnabled(gs) || NtfyEnabled(gs) || DiscordEnabled(gs)
}

// Send delivers ev to every configured channel: the webhook gets JSON, Telegram,
// ntfy, and Discord get formatted messages. Channels run concurrently with bounded
// per-channel timeouts so one hanging destination cannot starve others.
func Send(ctx context.Context, gs config.GlobalSettings, ev Event) error {
	if !Enabled(gs) {
		return nil
	}
	host := hostspec.ReportHostname()
	var tasks []func(context.Context) error
	if raw := strings.TrimSpace(gs.NotifyWebhookURL); raw != "" {
		tasks = append(tasks, func(cctx context.Context) error {
			body, err := json.Marshal(eventPayload{Source: "easy-waf", Host: host, Time: time.Now().UTC(), Event: ev})
			if err != nil {
				return err
			}
			return postJSONWithLabel(cctx, raw, body, "easy-waf", "webhook")
		})
	}
	tasks = appendNonWebhookTasks(tasks, gs, host, ev)
	return runChannelDeliveries(ctx, tasks)
}

// SendCertificateAttention delivers daily certificate attention notices to every
// configured channel, preserving the legacy certificates webhook payload alongside
// the unified Event fields.
func SendCertificateAttention(ctx context.Context, gs config.GlobalSettings, notices []Notice) error {
	if len(notices) == 0 || !Enabled(gs) {
		return nil
	}
	host := hostspec.ReportHostname()
	ev := CertificateEvent(notices)
	var tasks []func(context.Context) error
	if raw := strings.TrimSpace(gs.NotifyWebhookURL); raw != "" {
		tasks = append(tasks, func(cctx context.Context) error {
			return PostWebhook(cctx, raw, notices)
		})
	}
	tasks = appendNonWebhookTasks(tasks, gs, host, ev)
	return runChannelDeliveries(ctx, tasks)
}

func appendNonWebhookTasks(tasks []func(context.Context) error, gs config.GlobalSettings, host string, ev Event) []func(context.Context) error {
	if TelegramEnabled(gs) {
		tasks = append(tasks, func(cctx context.Context) error {
			return sendTelegram(cctx, gs, telegramText(host, ev))
		})
	}
	if NtfyEnabled(gs) {
		tasks = append(tasks, func(cctx context.Context) error {
			return sendNtfy(cctx, gs, host, ev)
		})
	}
	if DiscordEnabled(gs) {
		tasks = append(tasks, func(cctx context.Context) error {
			return sendDiscord(cctx, gs, host, ev)
		})
	}
	return tasks
}

func runChannelDeliveries(ctx context.Context, tasks []func(context.Context) error) error {
	if len(tasks) == 0 {
		return nil
	}
	errs := make([]error, len(tasks))
	var wg sync.WaitGroup
	for i, fn := range tasks {
		wg.Add(1)
		go func(idx int, delivery func(context.Context) error) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, perChannelNotifyTimeout)
			defer cancel()
			errs[idx] = delivery(cctx)
		}(i, fn)
	}
	wg.Wait()
	return errors.Join(errs...)
}

// SendTelegram delivers ev to Telegram only, when it is configured.
func SendTelegram(ctx context.Context, gs config.GlobalSettings, ev Event) error {
	if !TelegramEnabled(gs) {
		return nil
	}
	host := hostspec.ReportHostname()
	return sendTelegram(ctx, gs, telegramText(host, ev))
}

// sendTelegram calls the Bot API sendMessage. Errors never contain the token.
func sendTelegram(ctx context.Context, gs config.GlobalSettings, text string) error {
	token := strings.TrimSpace(gs.NotifyTelegramBotToken)
	if err := config.ValidateTelegramBotToken(token); err != nil {
		return errors.New("telegram bot token is not valid")
	}
	body, err := json.Marshal(map[string]any{
		"chat_id":                  strings.TrimSpace(gs.NotifyTelegramChatID),
		"text":                     text,
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramAPI+"/bot"+token+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return errors.New("telegram request is not usable")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := newClient().Do(req)
	if err != nil {
		if errors.Is(err, errWebhookBlocked) {
			return errors.New("telegram destination is not allowed")
		}
		return errors.New("telegram request failed")
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&out)
	if resp.StatusCode == http.StatusOK && out.OK {
		return nil
	}
	desc := strings.ReplaceAll(out.Description, token, "***")
	if len(desc) > 200 {
		desc = desc[:200]
	}
	if desc == "" {
		return fmt.Errorf("telegram returned HTTP %d", resp.StatusCode)
	}
	return fmt.Errorf("telegram returned HTTP %d: %s", resp.StatusCode, desc)
}

func telegramText(host string, ev Event) string {
	prefix := "Easy Home WAF"
	if host != "" {
		prefix += " (" + host + ")"
	}
	s := prefix + ": " + ev.Title
	if ev.Text != "" {
		s += "\n" + ev.Text
	}
	if len(s) > telegramMaxText {
		s = s[:telegramMaxText]
	}
	return s
}

// CertificateEvent summarizes certificate notices for Telegram.
func CertificateEvent(notices []Notice) Event {
	lines := make([]string, 0, len(notices))
	for _, n := range notices {
		l := n.Domain + ": " + n.Attention
		if n.LastError != "" {
			l += " (" + n.LastError + ")"
		}
		lines = append(lines, l)
	}
	return Event{
		Kind:     "certificate_attention",
		Severity: SeverityWarning,
		Title:    fmt.Sprintf("%d certificate(s) need attention", len(notices)),
		Text:     strings.Join(lines, "\n"),
	}
}

func sendNtfy(ctx context.Context, gs config.GlobalSettings, host string, ev Event) error {
	rawURL := strings.TrimSpace(gs.NotifyNtfyURL)
	if err := config.ValidateNotifyNtfyURL(rawURL); err != nil {
		return err
	}
	token := strings.TrimSpace(gs.NotifyNtfyToken)
	if token != "" {
		if err := config.ValidateNotifyNtfyToken(token); err != nil {
			return errors.New("ntfy token is not valid")
		}
	}
	bodyText := strings.TrimSpace(ev.Text)
	if bodyText == "" {
		bodyText = strings.TrimSpace(ev.Title)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(bodyText))
	if err != nil {
		return errors.New("ntfy url is not usable")
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("User-Agent", "easy-waf")
	req.Header.Set("Title", sanitizeHeaderValue(ntfyTitle(host, ev)))
	priority, tags := ntfyMetadata(ev.Severity)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", tags)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return doHTTPRequest(req, "ntfy")
}

func ntfyTitle(host string, ev Event) string {
	prefix := "Easy Home WAF"
	if host != "" {
		prefix += " (" + host + ")"
	}
	if strings.TrimSpace(ev.Title) == "" {
		return prefix
	}
	return prefix + ": " + ev.Title
}

func sanitizeHeaderValue(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(s)), " ")
}

func ntfyMetadata(severity string) (priority, tags string) {
	switch severity {
	case SeverityCritical:
		return "urgent", "rotating_light"
	case SeverityWarning:
		return "high", "warning"
	default:
		return "default", "information_source"
	}
}

type discordEmbedFooter struct {
	Text string `json:"text"`
}

type discordEmbed struct {
	Title       string              `json:"title,omitempty"`
	Description string              `json:"description,omitempty"`
	Color       int                 `json:"color"`
	Timestamp   string              `json:"timestamp"`
	Footer      *discordEmbedFooter `json:"footer,omitempty"`
}

type discordPayload struct {
	Username string         `json:"username"`
	Embeds   []discordEmbed `json:"embeds"`
}

func sendDiscord(ctx context.Context, gs config.GlobalSettings, host string, ev Event) error {
	rawURL := strings.TrimSpace(gs.NotifyDiscordWebhookURL)
	if err := validateDiscordWebhookURL(rawURL); err != nil {
		return err
	}
	embed := discordEmbed{
		Title:       truncateRunes(ev.Title, 256),
		Description: truncateRunes(ev.Text, 4096),
		Color:       discordColor(ev.Severity),
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}
	if host != "" {
		embed.Footer = &discordEmbedFooter{Text: host}
	}
	body, err := json.Marshal(discordPayload{
		Username: "Easy Home WAF",
		Embeds:   []discordEmbed{embed},
	})
	if err != nil {
		return err
	}
	return postJSONWithLabel(ctx, rawURL, body, "easy-waf", "discord")
}

func discordColor(severity string) int {
	switch severity {
	case SeverityCritical:
		return 0xDC2626
	case SeverityWarning:
		return 0xD97706
	default:
		return 0x2563EB
	}
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}
