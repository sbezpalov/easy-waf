// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	applyErr    error
}

func (m *memoryBundleBackend) StateDir() string                { return m.stateDir }
func (m *memoryBundleBackend) Settings() config.GlobalSettings { return m.settings }
func (m *memoryBundleBackend) ListApplications(context.Context) ([]config.Application, error) {
	return append([]config.Application(nil), m.apps...), nil
}
func (m *memoryBundleBackend) ListCertificates(context.Context) ([]config.Certificate, error) {
	return append([]config.Certificate(nil), m.certs...), nil
}
func (m *memoryBundleBackend) ListIPBLLocal(context.Context) ([]config.IPBLLocalEntry, error) {
	return append([]config.IPBLLocalEntry(nil), m.ipblLocal...), nil
}
func (m *memoryBundleBackend) ListIPBLExternalSources(context.Context) ([]config.IPBLExternalSource, error) {
	return append([]config.IPBLExternalSource(nil), m.ipblSources...), nil
}
func (m *memoryBundleBackend) ListIPWLLocal(context.Context) ([]config.IPWLLocalEntry, error) {
	return append([]config.IPWLLocalEntry(nil), m.ipwlLocal...), nil
}
func (m *memoryBundleBackend) ListBlockedUserAgents(context.Context) ([]config.BlockedUserAgent, error) {
	return append([]config.BlockedUserAgent(nil), m.blockedUA...), nil
}
func (m *memoryBundleBackend) AppendAudit(_ context.Context, action string, _ any) error {
	m.audits = append(m.audits, action)
	return nil
}
func (m *memoryBundleBackend) CommitBundle(
	_ context.Context,
	settings config.GlobalSettings,
	apps []config.Application,
	ipblLocal []config.IPBLLocalEntry,
	ipblSources []config.IPBLExternalSource,
	ipwlLocal []config.IPWLLocalEntry,
	blockedUA []config.BlockedUserAgent,
) error {
	prevSettings := m.settings
	prevApps := append([]config.Application(nil), m.apps...)
	prevIPBL := append([]config.IPBLLocalEntry(nil), m.ipblLocal...)
	prevSources := append([]config.IPBLExternalSource(nil), m.ipblSources...)
	prevIPWL := append([]config.IPWLLocalEntry(nil), m.ipwlLocal...)
	prevUA := append([]config.BlockedUserAgent(nil), m.blockedUA...)

	m.settings = settings
	upsert := func() {
		for _, a := range apps {
			found := false
			for i := range m.apps {
				if m.apps[i].ID == a.ID {
					m.apps[i] = a
					found = true
					break
				}
			}
			if !found {
				m.apps = append(m.apps, a)
			}
		}
		for _, e := range ipblLocal {
			found := false
			for i := range m.ipblLocal {
				if m.ipblLocal[i].ID == e.ID {
					m.ipblLocal[i] = e
					found = true
					break
				}
			}
			if !found {
				m.ipblLocal = append(m.ipblLocal, e)
			}
		}
		for _, e := range ipblSources {
			found := false
			for i := range m.ipblSources {
				if m.ipblSources[i].ID == e.ID {
					m.ipblSources[i] = e
					found = true
					break
				}
			}
			if !found {
				m.ipblSources = append(m.ipblSources, e)
			}
		}
		for _, e := range ipwlLocal {
			found := false
			for i := range m.ipwlLocal {
				if m.ipwlLocal[i].ID == e.ID {
					m.ipwlLocal[i] = e
					found = true
					break
				}
			}
			if !found {
				m.ipwlLocal = append(m.ipwlLocal, e)
			}
		}
		for _, e := range blockedUA {
			found := false
			for i := range m.blockedUA {
				if m.blockedUA[i].ID == e.ID {
					m.blockedUA[i] = e
					found = true
					break
				}
			}
			if !found {
				m.blockedUA = append(m.blockedUA, e)
			}
		}
	}
	upsert()
	m.applyCalls++
	if m.applyErr != nil {
		m.settings = prevSettings
		m.apps = prevApps
		m.ipblLocal = prevIPBL
		m.ipblSources = prevSources
		m.ipwlLocal = prevIPWL
		m.blockedUA = prevUA
		return fmt.Errorf("%w: %v", errBundleApplyRejected, m.applyErr)
	}
	return nil
}

func newTestBundleServer() (*Server, *memoryBundleBackend) {
	gs := config.DefaultSettings("/var/lib/easy-waf")
	gs.CrowdSecLAPIKey = "secret-crowdsec-key"
	gs.NotifyWebhookURL = "https://hooks.example.test/secret-path"
	gs.NotifyTelegramBotToken = "123456:SECRET_TELEGRAM_TOKEN"
	gs.NotifyNtfyURL = "https://ntfy.example.test/secret-topic?auth=tk_query"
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
		"https://ntfy.example.test/secret-topic",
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
		be.settings.NotifyNtfyURL != "https://ntfy.example.test/secret-topic?auth=tk_query" ||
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

func TestConfigImportValidationAndAtomicRollback(t *testing.T) {
	s, be := newTestBundleServer()

	// 1. Invalid spike threshold is rejected.
	b := ConfigBundle{SchemaVersion: ConfigBundleSchemaVersion, Settings: stripBundleSettings(be.settings)}
	b.Settings.NotifyBlockedSpikeThreshold = 2_000_000
	raw, _ := json.Marshal(b)
	rec := httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import", bytes.NewReader(raw)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for excessive spike threshold, got %d", rec.Code)
	}

	// 2. Host collision with a different application ID is rejected before DB writes.
	b = ConfigBundle{
		SchemaVersion: ConfigBundleSchemaVersion,
		Settings:      stripBundleSettings(be.settings),
		Applications: []config.Application{{
			ID:          "different-id",
			Name:        "Conflicting App",
			PublicHost:  "app.example.com",
			BackendHost: "10.0.0.15",
			BackendPort: 8080,
			Profile:     "balanced",
			ListenMode:  "http_only",
			Enabled:     true,
			Security:    config.DefaultApplicationSecurity(),
		}},
	}
	raw, _ = json.Marshal(b)
	rec = httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import?dry_run=false", bytes.NewReader(raw)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for public_host collision, got %d: %s", rec.Code, rec.Body)
	}

	// 3. Invalid resource ID on IPBL entry is rejected.
	b = ConfigBundle{
		SchemaVersion: ConfigBundleSchemaVersion,
		Settings:      stripBundleSettings(be.settings),
		IPBLLocal:     []config.IPBLLocalEntry{{ID: "bad/id", CIDR: "203.0.113.5", Enabled: true}},
	}
	raw, _ = json.Marshal(b)
	rec = httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import", bytes.NewReader(raw)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IPBL resource ID, got %d", rec.Code)
	}

	// 4. Disabled app referencing missing certificate clears certificate_id on live apply.
	b = ConfigBundle{
		SchemaVersion: ConfigBundleSchemaVersion,
		Settings:      stripBundleSettings(be.settings),
		Applications: []config.Application{
			be.apps[0],
			{
				ID:            "app-disabled",
				Name:          "Disabled App",
				PublicHost:    "disabled.example.com",
				BackendHost:   "10.0.0.21",
				BackendPort:   8080,
				Profile:       "balanced",
				ListenMode:    "https_only",
				CertificateID: "missing-cert",
				Enabled:       false,
				Security:      config.DefaultApplicationSecurity(),
			},
		},
	}
	raw, _ = json.Marshal(b)
	rec = httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import?dry_run=false", bytes.NewReader(raw)))
	if rec.Code != http.StatusOK {
		t.Fatalf("disabled app with missing cert failed: %d: %s", rec.Code, rec.Body)
	}
	if be.apps[1].CertificateID != "" {
		t.Fatalf("expected missing certificate_id on disabled app to be cleared, got %q", be.apps[1].CertificateID)
	}

	// 5. Failed MaybeAutoApply rolls back all bundle changes atomically.
	be.applyErr = errors.New("haproxy -c failed")
	b = ConfigBundle{
		SchemaVersion: ConfigBundleSchemaVersion,
		Settings:      stripBundleSettings(be.settings),
		IPWLLocal:     []config.IPWLLocalEntry{{ID: "wl-new", CIDR: "192.168.10.0/24"}},
	}
	b.Settings.SecurityHeadersEnabled = !be.settings.SecurityHeadersEnabled
	raw, _ = json.Marshal(b)
	rec = httptest.NewRecorder()
	s.importConfigBundle(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/import?dry_run=false", bytes.NewReader(raw)))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on failed auto-apply, got %d: %s", rec.Code, rec.Body)
	}
	if len(be.ipwlLocal) != 1 || be.settings.SecurityHeadersEnabled == b.Settings.SecurityHeadersEnabled {
		t.Fatalf("expected atomic rollback after failed apply: ipwl=%d settings=%+v", len(be.ipwlLocal), be.settings)
	}
}
