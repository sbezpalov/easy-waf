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
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/host/hostspec"
)

// Notice is one certificate an operator should look at. It carries no secret.
type Notice struct {
	Domain    string `json:"domain"`
	Attention string `json:"attention"`
	LastError string `json:"last_error,omitempty"`
}

type payload struct {
	Source       string    `json:"source"`
	Host         string    `json:"host,omitempty"`
	Time         time.Time `json:"time"`
	Event        string    `json:"event"`
	Severity     string    `json:"severity"`
	Title        string    `json:"title"`
	Text         string    `json:"text"`
	Certificates []Notice  `json:"certificates"`
}

// Notices lists certificates that need attention. An empty slice means nothing to send.
func Notices(certs []config.Certificate, now time.Time) []Notice {
	var out []Notice
	for i := range certs {
		why := config.CertificateAttention(&certs[i], now)
		if why == "" {
			continue
		}
		out = append(out, Notice{
			Domain:    certs[i].PrimaryDomain,
			Attention: why,
			LastError: strings.TrimSpace(certs[i].LastError),
		})
	}
	return out
}

// PostWebhook delivers certificate notices. Errors never include the URL: it
// may carry a token. Redirects are not followed. Loopback and link-local
// addresses (including IPv4 and IPv6 cloud metadata) are refused, while private
// LAN addresses are allowed so a webhook on the LAN works.
func PostWebhook(ctx context.Context, rawURL string, notices []Notice) error {
	if len(notices) == 0 {
		return config.ValidateNotifyWebhookURL(rawURL)
	}
	ev := CertificateEvent(notices)
	body, err := json.Marshal(payload{
		Source:       "easy-waf",
		Host:         hostspec.ReportHostname(),
		Time:         time.Now().UTC(),
		Event:        ev.Kind,
		Severity:     ev.Severity,
		Title:        ev.Title,
		Text:         ev.Text,
		Certificates: notices,
	})
	if err != nil {
		return err
	}
	return postJSONWithLabel(ctx, rawURL, body, "easy-waf-acmed", "webhook")
}

// newClient refuses redirects, loopback, and cloud metadata destinations (see dialWebhook).
func newClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("webhook redirects are not followed")
		},
		Transport: &http.Transport{
			DialContext:           dialWebhook,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
	}
}

func postJSONWithLabel(ctx context.Context, rawURL string, body []byte, userAgent, label string) error {
	if err := config.ValidateNotifyWebhookURL(rawURL); err != nil {
		return err
	}
	if strings.TrimSpace(rawURL) == "" {
		return fmt.Errorf("%s url is empty", label)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(rawURL), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s url is not usable", label)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	return doHTTPRequest(req, label)
}

func doHTTPRequest(req *http.Request, label string) error {
	resp, err := newClient().Do(req)
	if err != nil {
		if errors.Is(err, errWebhookBlocked) {
			return fmt.Errorf("%s destination is not allowed", label)
		}
		// The client wraps the redirect refusal with the request URL.
		if strings.Contains(err.Error(), "webhook redirects are not followed") {
			return fmt.Errorf("%s redirects are not followed", label)
		}
		return fmt.Errorf("%s request failed", label)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s returned HTTP %d", label, resp.StatusCode)
	}
	return nil
}

var errWebhookBlocked = errors.New("webhook destination is not allowed")

var (
	awsIPv6IMDS          = netip.MustParseAddr("fd00:ec2::254")
	allowLoopbackForTest bool
)

func dialWebhook(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errWebhookBlocked
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errWebhookBlocked
	}
	for _, ip := range ips {
		if webhookIPBlocked(ip) {
			return nil, errWebhookBlocked
		}
	}
	var (
		d       net.Dialer
		lastErr error
	)
	for _, ip := range ips {
		conn, dialErr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errWebhookBlocked
}

func webhookIPBlocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip == awsIPv6IMDS {
		return true
	}
	if !allowLoopbackForTest && ip.IsLoopback() {
		return true
	}
	return false
}
