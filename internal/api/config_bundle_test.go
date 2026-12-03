// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
)

type memoryBundleBackend struct {
	stateDir    string
	settings    config.GlobalSettings
	apps        []config.Application
	certs       []config.Certificate
	ipblLocal   []config.IPBLLocalEntry
	ipblSources []config.IPBLExternalSource
	ipwlLocal   []config.IPWLLocalEntry
	blockedUA   []config.BlockedUserAgent
	audits      []string
	applyCalls  int
}

func (m *memoryBundleBackend) StateDir() string                { return m.stateDir }
func (m *memoryBundleBackend) Settings() config.GlobalSettings { return m.settings }
func (m *memoryBundleBackend) UpdateSettings(_ context.Context, fn func(config.GlobalSettings) (config.GlobalSettings, error)) (config.GlobalSettings, error) {
	next, err := fn(m.settings)
	if err != nil {
		return m.settings, err
	}
	m.settings = next
	return next, nil
}
func (m *memoryBundleBackend) ListApplications(context.Context) ([]config.Application, error) {
	return append([]config.Application(nil), m.apps...), nil
}
func (m *memoryBundleBackend) UpsertApplication(_ context.Context, a *config.Application) error {
	for i := range m.apps {
		if m.apps[i].ID == a.ID {
			m.apps[i] = *a
			return nil
		}
	}
	m.apps = append(m.apps, *a)
	return nil
}
func (m *memoryBundleBackend) ListCertificates(context.Context) ([]config.Certificate, error) {
	return append([]config.Certificate(nil), m.certs...), nil
}
func (m *memoryBundleBackend) ListIPBLLocal(context.Context) ([]config.IPBLLocalEntry, error) {
	return append([]config.IPBLLocalEntry(nil), m.ipblLocal...), nil
}
func (m *memoryBundleBackend) UpsertIPBLLocal(_ context.Context, e *config.IPBLLocalEntry) error {
	for i := range m.ipblLocal {
		if m.ipblLocal[i].ID == e.ID {
			m.ipblLocal[i] = *e
			return nil
		}
	}
	m.ipblLocal = append(m.ipblLocal, *e)
	return nil
}
func (m *memoryBundleBackend) ListIPBLExternalSources(context.Context) ([]config.IPBLExternalSource, error) {
	return append([]config.IPBLExternalSource(nil), m.ipblSources...), nil
}
func (m *memoryBundleBackend) UpsertIPBLExternalSource(_ context.Context, e *config.IPBLExternalSource) error {
	for i := range m.ipblSources {
		if m.ipblSources[i].ID == e.ID {
			m.ipblSources[i] = *e
			return nil
		}
	}
	m.ipblSources = append(m.ipblSources, *e)
	return nil
}
func (m *memoryBundleBackend) ListIPWLLocal(context.Context) ([]config.IPWLLocalEntry, error) {
	return append([]config.IPWLLocalEntry(nil), m.ipwlLocal...), nil
}
func (m *memoryBundleBackend) UpsertIPWLLocal(_ context.Context, e *config.IPWLLocalEntry) error {
	for i := range m.ipwlLocal {
		if m.ipwlLocal[i].ID == e.ID {
			m.ipwlLocal[i] = *e
			return nil
		}
	}
	m.ipwlLocal = append(m.ipwlLocal, *e)
	return nil
}
func (m *memoryBundleBackend) ListBlockedUserAgents(context.Context) ([]config.BlockedUserAgent, error) {
	return append([]config.BlockedUserAgent(nil), m.blockedUA...), nil
}
func (m *memoryBundleBackend) UpsertBlockedUserAgent(_ context.Context, e *config.BlockedUserAgent) error {
	for i := range m.blockedUA {
		if m.blockedUA[i].ID == e.ID {
			m.blockedUA[i] = *e
			return nil
		}
	}
	m.blockedUA = append(m.blockedUA, *e)
	return nil
}
func (m *memoryBundleBackend) AppendAudit(_ context.Context, action string, _ any) error {
	m.audits = append(m.audits, action)
	return nil
}
func (m *memoryBundleBackend) MaybeAutoApply(context.Context, string) error {
	m.applyCalls++
	return nil
}

func newTestBundleServer() (*Server, *memoryBundleBackend) {
	gs := config.DefaultSettings("/var/lib/easy-waf")
	gs.CrowdSecLAPIKey = "secret-crowdsec-key"
	gs.NotifyWebhookURL = "https://hooks.example.test/secret-path"
	gs.NotifyTelegramBotToken = "123456:SECRET_TELEGRAM_TOKEN"
	gs.NotifyNtfyToken = "tk_secret_ntfy"
	gs.NotifyDiscordWebhookURL = "https://discord.com/api/webhooks/1/secret-discord"

	be := &memoryBundleBackend{
		stateDir: "/var/lib/easy-waf",
		settings: gs,
		certs:    []config.Certificate{{ID: "cert-existing", PrimaryDomain: "app.example.com"}},
		apps: []config.Application{{
			ID:            "app-1",
			Name:          "Existing App",
			PublicHost:    "app.example.com",
			BackendHost:   "10.0.0.10",
			BackendPort:   8080,
			Profile:       "balanced",
			ListenMode:    "https_only",
			CertificateID: "cert-existing",
			Enabled:       true,
			Security:      config.DefaultApplicationSecurity(),
		}},
		ipblLocal: []config.IPBLLocalEntry{{ID: "bl-1", CIDR: "198.51.100.1", Enabled: true}},
		ipwlLocal: []config.IPWLLocalEntry{{ID: "wl-1", CIDR: "10.0.0.0/24"}},
		blockedUA: []config.BlockedUserAgent{{ID: "ua-1", Pattern: "badbot"}},
	}
	return &Server{bundleBackend: be}, be
}

func TestConfigExportStripsSecrets(t *testing.T) {
	s, _ := newTestBundleServer()
	rec := httptest.NewRecorder()
	s.exportConfigBundle(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config/export", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	for _, secret := range []string{
		"secret-crowdsec-key",
		"https://hooks.example.test/secret-path",
		"SECRET_TELEGRAM_TOKEN",
		"tk_secret_ntfy",
		"secret-discord",
	} {
		if strings.Contains(raw, secret) {
			t.Fatalf("exported bundle leaked secret %q", secret)
		}
	}
	var out ConfigBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.SchemaVersion != ConfigBundleSchemaVersion || len(out.Applications) != 1 || len(out.IPBLLocal) != 1 {
		t.Fatalf("unexpected exported bundle: %+v", out)
	}
}

func TestConfigImportDryRunAndApply(t *testing.T) {
	s, be := newTestBundleServer()

	// Build bundle referencing an existing app (unchanged), a new HTTP-only app,
	// a new enabled HTTPS app with a missing cert (for warning in dry-run),
	// and cleared settings secrets (which must preserve DB secrets).
	bundle := ConfigBundle{
		SchemaVersion: ConfigBundleSchemaVersion,
		Settings:      stripBundleSettings(be.settings),
		Applications: []config.Application{
			be.apps[0],
			{
				ID:            "app-2",
				Name:          "Missing Cert HTTPS App",
				PublicHost:    "missing-cert.example.com",
				BackendHost:   "10.0.0.20",
				BackendPort:   8443,
				Profile:       "balanced",
				ListenMode:    "https_only",
				CertificateID: "cert-missing-999",
				Enabled:       true,
				Security:      config.DefaultApplicationSecurity(),
			},
		},
		IPBLLocal: []config.IPBLLocalEntry{
			be.ipblLocal[0],
			{ID: "bl-2", CIDR: "203.0.113.0/24", Note: "new", Enabled: true},
		},
		IPWLLocal:         be.ipwlLocal,
		BlockedUserAgents: be.blockedUA,
	}
	bundle.Settings.SecurityHeadersEnabled = !bundle.Settings.SecurityHeadersEnabled
	payload, _ := json.Marshal(bundle)

	// Default dry_run=true validates, computes diff & warnings, and performs zero writes.
	rec := httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import", bytes.NewReader(payload)))
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run status=%d body=%s", rec.Code, rec.Body)
	}
	var resp ConfigImportResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.DryRun || resp.Applied || !resp.Diff.SettingsChanged ||
		resp.Diff.Applications.Unchanged != 1 || resp.Diff.Applications.Create != 1 ||
		resp.Diff.IPBLLocal.Create != 1 || len(resp.Warnings) != 1 {
		t.Fatalf("unexpected dry-run response: %+v", resp)
	}
	if be.applyCalls != 0 || len(be.apps) != 1 || len(be.audits) != 0 {
		t.Fatalf("dry-run mutated state: applyCalls=%d apps=%d audits=%v", be.applyCalls, len(be.apps), be.audits)
	}

	// Live import with missing certificate on enabled HTTPS app must be rejected.
	rec = httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import?dry_run=false", bytes.NewReader(payload)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when applying enabled app with missing cert, got %d: %s", rec.Code, rec.Body)
	}

	// Switch app-2 to existing certificate and apply cleanly.
	bundle.Applications[1].CertificateID = "cert-existing"
	payload, _ = json.Marshal(bundle)
	rec = httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import?dry_run=false", bytes.NewReader(payload)))
	if rec.Code != http.StatusOK {
		t.Fatalf("apply status=%d body=%s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DryRun || !resp.Applied || be.applyCalls != 1 || len(be.apps) != 2 || len(be.ipblLocal) != 2 {
		t.Fatalf("unexpected apply state: resp=%+v applyCalls=%d apps=%d", resp, be.applyCalls, len(be.apps))
	}
	if len(be.audits) != 1 || be.audits[0] != "config_imported" {
		t.Fatalf("expected config_imported audit, got %v", be.audits)
	}
	if be.settings.CrowdSecLAPIKey != "secret-crowdsec-key" ||
		be.settings.NotifyTelegramBotToken != "123456:SECRET_TELEGRAM_TOKEN" ||
		be.settings.NotifyDiscordWebhookURL != "https://discord.com/api/webhooks/1/secret-discord" {
		t.Fatal("existing secrets must be preserved when omitted from imported bundle")
	}

	// Reject unsupported schema version and unsafe header injection.
	bad := bundle
	bad.SchemaVersion = 99
	badBytes, _ := json.Marshal(bad)
	rec = httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import", bytes.NewReader(badBytes)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for schema_version 99, got %d", rec.Code)
	}
}
