// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/ipbl"
	"github.com/easy-waf/easy-waf/internal/profiles"
)

// ConfigBundleSchemaVersion is the supported declarative bundle format version.
const ConfigBundleSchemaVersion = 1

const maxConfigBundleBytes = 2 << 20

// ConfigBundle is a portable declarative snapshot of control-plane configuration.
// Credentials, webhook tokens, TLS certificates/keys, and panel users are excluded.
type ConfigBundle struct {
	SchemaVersion     int                         `json:"schema_version"`
	ExportedAt        time.Time                   `json:"exported_at"`
	Settings          config.GlobalSettings       `json:"settings"`
	Applications      []config.Application        `json:"applications"`
	IPBLLocal         []config.IPBLLocalEntry     `json:"ipbl_local"`
	IPBLSources       []config.IPBLExternalSource `json:"ipbl_sources"`
	IPWLLocal         []config.IPWLLocalEntry     `json:"ipwl_local"`
	BlockedUserAgents []config.BlockedUserAgent   `json:"blocked_user_agents"`
}

// CollectionDiff summarizes create, update, and unchanged item counts for one list.
type CollectionDiff struct {
	Create    int `json:"create"`
	Update    int `json:"update"`
	Unchanged int `json:"unchanged"`
}

// ConfigImportDiff summarizes what an import changes relative to stored state.
type ConfigImportDiff struct {
	SettingsChanged   bool           `json:"settings_changed"`
	Applications      CollectionDiff `json:"applications"`
	IPBLLocal         CollectionDiff `json:"ipbl_local"`
	IPBLSources       CollectionDiff `json:"ipbl_sources"`
	IPWLLocal         CollectionDiff `json:"ipwl_local"`
	BlockedUserAgents CollectionDiff `json:"blocked_user_agents"`
}

// ConfigImportResponse reports dry-run validation or applied declarative import state.
type ConfigImportResponse struct {
	DryRun   bool             `json:"dry_run"`
	Applied  bool             `json:"applied"`
	Warnings []string         `json:"warnings,omitempty"`
	Diff     ConfigImportDiff `json:"diff"`
}

type configBundleBackend interface {
	StateDir() string
	Settings() config.GlobalSettings
	UpdateSettings(ctx context.Context, fn func(config.GlobalSettings) (config.GlobalSettings, error)) (config.GlobalSettings, error)
	ListApplications(ctx context.Context) ([]config.Application, error)
	UpsertApplication(ctx context.Context, a *config.Application) error
	ListCertificates(ctx context.Context) ([]config.Certificate, error)
	ListIPBLLocal(ctx context.Context) ([]config.IPBLLocalEntry, error)
	UpsertIPBLLocal(ctx context.Context, e *config.IPBLLocalEntry) error
	ListIPBLExternalSources(ctx context.Context) ([]config.IPBLExternalSource, error)
	UpsertIPBLExternalSource(ctx context.Context, e *config.IPBLExternalSource) error
	ListIPWLLocal(ctx context.Context) ([]config.IPWLLocalEntry, error)
	UpsertIPWLLocal(ctx context.Context, e *config.IPWLLocalEntry) error
	ListBlockedUserAgents(ctx context.Context) ([]config.BlockedUserAgent, error)
	UpsertBlockedUserAgent(ctx context.Context, e *config.BlockedUserAgent) error
	AppendAudit(ctx context.Context, action string, detail any) error
	MaybeAutoApply(ctx context.Context, label string) error
}

type engineBundleBackend struct {
	srv *Server
}

func (b engineBundleBackend) StateDir() string                { return b.srv.Eng.StateDir }
func (b engineBundleBackend) Settings() config.GlobalSettings { return b.srv.Eng.Settings() }
func (b engineBundleBackend) UpdateSettings(ctx context.Context, fn func(config.GlobalSettings) (config.GlobalSettings, error)) (config.GlobalSettings, error) {
	return b.srv.Eng.UpdateSettings(ctx, fn)
}
func (b engineBundleBackend) ListApplications(ctx context.Context) ([]config.Application, error) {
	return b.srv.Eng.Store.ListApplications(ctx)
}
func (b engineBundleBackend) UpsertApplication(ctx context.Context, a *config.Application) error {
	return b.srv.Eng.Store.UpsertApplication(ctx, a)
}
func (b engineBundleBackend) ListCertificates(ctx context.Context) ([]config.Certificate, error) {
	return b.srv.Eng.Store.ListCertificates(ctx)
}
func (b engineBundleBackend) ListIPBLLocal(ctx context.Context) ([]config.IPBLLocalEntry, error) {
	return b.srv.Eng.Store.ListIPBLLocal(ctx)
}
func (b engineBundleBackend) UpsertIPBLLocal(ctx context.Context, e *config.IPBLLocalEntry) error {
	return b.srv.Eng.Store.UpsertIPBLLocal(ctx, e)
}
func (b engineBundleBackend) ListIPBLExternalSources(ctx context.Context) ([]config.IPBLExternalSource, error) {
	return b.srv.Eng.Store.ListIPBLExternalSources(ctx)
}
func (b engineBundleBackend) UpsertIPBLExternalSource(ctx context.Context, e *config.IPBLExternalSource) error {
	return b.srv.Eng.Store.UpsertIPBLExternalSource(ctx, e)
}
func (b engineBundleBackend) ListIPWLLocal(ctx context.Context) ([]config.IPWLLocalEntry, error) {
	return b.srv.Eng.Store.ListIPWLLocal(ctx)
}
func (b engineBundleBackend) UpsertIPWLLocal(ctx context.Context, e *config.IPWLLocalEntry) error {
	return b.srv.Eng.Store.UpsertIPWLLocal(ctx, e)
}
func (b engineBundleBackend) ListBlockedUserAgents(ctx context.Context) ([]config.BlockedUserAgent, error) {
	return b.srv.Eng.Store.ListBlockedUserAgents(ctx)
}
func (b engineBundleBackend) UpsertBlockedUserAgent(ctx context.Context, e *config.BlockedUserAgent) error {
	return b.srv.Eng.Store.UpsertBlockedUserAgent(ctx, e)
}
func (b engineBundleBackend) AppendAudit(ctx context.Context, action string, detail any) error {
	return b.srv.Eng.Store.AppendAudit(ctx, action, detail)
}
func (b engineBundleBackend) MaybeAutoApply(ctx context.Context, label string) error {
	_, err := b.srv.maybeAutoApply(ctx, label)
	return err
}

func (s *Server) configBackend() configBundleBackend {
	if s.bundleBackend != nil {
		return s.bundleBackend
	}
	return engineBundleBackend{srv: s}
}

func stripBundleSettings(gs config.GlobalSettings) config.GlobalSettings {
	gs.CrowdSecLAPIKey = ""
	gs.NotifyWebhookURL = ""
	gs.NotifyTelegramBotToken = ""
	gs.NotifyNtfyToken = ""
	gs.NotifyDiscordWebhookURL = ""
	return gs
}

func (s *Server) exportConfigBundle(w http.ResponseWriter, r *http.Request) {
	be := s.configBackend()
	ctx := r.Context()

	apps, err := be.ListApplications(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	ipblLocal, err := be.ListIPBLLocal(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	ipblSources, err := be.ListIPBLExternalSources(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	ipwlLocal, err := be.ListIPWLLocal(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	blockedUA, err := be.ListBlockedUserAgents(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}

	bundle := ConfigBundle{
		SchemaVersion:     ConfigBundleSchemaVersion,
		ExportedAt:        time.Now().UTC(),
		Settings:          stripBundleSettings(be.Settings()),
		Applications:      nonNil(apps),
		IPBLLocal:         nonNil(ipblLocal),
		IPBLSources:       nonNil(ipblSources),
		IPWLLocal:         nonNil(ipwlLocal),
		BlockedUserAgents: nonNil(blockedUA),
	}
	w.Header().Set("Content-Disposition", `attachment; filename="easy-waf-config.json"`)
	writeJSON(w, http.StatusOK, bundle)
}

func parseDryRunFlag(r *http.Request) (bool, error) {
	raw := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("dry_run")))
	switch raw {
	case "", "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("dry_run must be true or false")
	}
}

func decodeConfigBundle(w http.ResponseWriter, r *http.Request) (ConfigBundle, error) {
	var bundle ConfigBundle
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfigBundleBytes))
	if err != nil {
		return bundle, fmt.Errorf("reading bundle: %w", err)
	}
	if err := json.Unmarshal(body, &bundle); err != nil {
		return bundle, fmt.Errorf("invalid bundle JSON: %w", err)
	}
	if bundle.SchemaVersion != ConfigBundleSchemaVersion {
		return bundle, fmt.Errorf("unsupported schema_version %d (want %d)", bundle.SchemaVersion, ConfigBundleSchemaVersion)
	}
	return bundle, nil
}

func mergeBundleSettings(cur, imported config.GlobalSettings) (config.GlobalSettings, error) {
	merged := imported
	if strings.TrimSpace(merged.CrowdSecLAPIKey) == "" {
		merged.CrowdSecLAPIKey = cur.CrowdSecLAPIKey
	}
	if strings.TrimSpace(merged.NotifyWebhookURL) == "" {
		merged.NotifyWebhookURL = cur.NotifyWebhookURL
	}
	if strings.TrimSpace(merged.NotifyTelegramBotToken) == "" {
		merged.NotifyTelegramBotToken = cur.NotifyTelegramBotToken
	}
	if strings.TrimSpace(merged.NotifyNtfyToken) == "" {
		merged.NotifyNtfyToken = cur.NotifyNtfyToken
	}
	if strings.TrimSpace(merged.NotifyDiscordWebhookURL) == "" {
		merged.NotifyDiscordWebhookURL = cur.NotifyDiscordWebhookURL
	}
	if len(merged.ManagementAllowedCIDRs) == 0 {
		merged.ManagementAllowedCIDRs = cur.ManagementAllowedCIDRs
	}
	if err := ValidateManagementCIDRs(merged.ManagementAllowedCIDRs); err != nil {
		return merged, err
	}
	if err := validateGeoIPSettings(merged); err != nil {
		return merged, err
	}
	if err := validateRuntimeSettings(merged); err != nil {
		return merged, err
	}
	if err := config.ValidateSettingsRenderSafety(&merged); err != nil {
		return merged, err
	}
	return merged, nil
}

func validateAndNormalizeApps(
	stateDir string,
	imported []config.Application,
	existing []config.Application,
	certIDs map[string]struct{},
	dryRun bool,
) ([]config.Application, []string, CollectionDiff, error) {
	existingByID := make(map[string]config.Application, len(existing))
	existingByHost := make(map[string]config.Application, len(existing))
	for _, a := range existing {
		existingByID[a.ID] = a
		existingByHost[strings.ToLower(strings.TrimSpace(a.PublicHost))] = a
	}

	seenIDs := make(map[string]struct{}, len(imported))
	seenHosts := make(map[string]struct{}, len(imported))
	out := make([]config.Application, 0, len(imported))
	var warnings []string
	var missingEnabledCerts []string
	var diff CollectionDiff

	for i, raw := range imported {
		app := raw
		if _, err := profiles.Resolve(app.Profile); err != nil {
			return nil, nil, diff, fmt.Errorf("applications[%d]: %w", i, err)
		}
		config.NormalizeListenMode(&app)
		normalizeRequestSecurity(&app.Security)
		config.NormalizeBackendTLS(&app)
		if err := validateAppHostnames(&app); err != nil {
			return nil, nil, diff, fmt.Errorf("applications[%d]: %w", i, err)
		}
		if err := validateBackendTLS(stateDir, &app); err != nil {
			return nil, nil, diff, fmt.Errorf("applications[%d]: %w", i, err)
		}
		if err := config.ValidatePathPolicy(app.PathPolicy); err != nil {
			return nil, nil, diff, fmt.Errorf("applications[%d]: %w", i, err)
		}
		if err := config.ValidatePublicationRules(app.PolicyRules); err != nil {
			return nil, nil, diff, fmt.Errorf("applications[%d]: %w", i, err)
		}
		if err := config.ValidateCustomResponseHeaders(app.CustomResponseHeaders); err != nil {
			return nil, nil, diff, fmt.Errorf("applications[%d]: %w", i, err)
		}

		hostKey := strings.ToLower(strings.TrimSpace(app.PublicHost))
		if _, dup := seenHosts[hostKey]; dup {
			return nil, nil, diff, fmt.Errorf("applications[%d]: duplicate public_host %q", i, app.PublicHost)
		}
		seenHosts[hostKey] = struct{}{}

		if certID := strings.TrimSpace(app.CertificateID); certID != "" {
			if _, ok := certIDs[certID]; !ok {
				label := strings.TrimSpace(app.Name)
				if label == "" {
					label = app.PublicHost
				}
				warnings = append(warnings, fmt.Sprintf("application %s: certificate_id %q does not exist on this host", label, certID))
				if !dryRun && app.Enabled && config.ListenModeRequiresCertificate(app.ListenMode) {
					missingEnabledCerts = append(missingEnabledCerts, fmt.Sprintf("%s (%s)", label, certID))
				}
			}
		} else if config.ListenModeRequiresCertificate(app.ListenMode) {
			return nil, nil, diff, fmt.Errorf("applications[%d]: certificate_id is required for listen_mode %s", i, app.ListenMode)
		}

		var prev *config.Application
		if strings.TrimSpace(app.ID) != "" {
			if _, dup := seenIDs[app.ID]; dup {
				return nil, nil, diff, fmt.Errorf("applications[%d]: duplicate id %q", i, app.ID)
			}
			seenIDs[app.ID] = struct{}{}
			if cur, ok := existingByID[app.ID]; ok {
				prev = &cur
			}
		} else if cur, ok := existingByHost[hostKey]; ok {
			app.ID = cur.ID
			seenIDs[app.ID] = struct{}{}
			prev = &cur
		} else {
			app.ID = uuid.NewString()
		}

		switch {
		case prev == nil:
			diff.Create++
		case appsEqualForBundle(*prev, app):
			diff.Unchanged++
		default:
			diff.Update++
		}
		out = append(out, app)
	}
	if len(missingEnabledCerts) > 0 {
		return nil, nil, diff, fmt.Errorf("cannot apply import while enabled HTTPS applications reference missing certificates: %s", strings.Join(missingEnabledCerts, ", "))
	}
	return out, warnings, diff, nil
}

func appsEqualForBundle(a, b config.Application) bool {
	normalize := func(x config.Application) []byte {
		x.CreatedAt = time.Time{}
		x.UpdatedAt = time.Time{}
		config.NormalizeListenMode(&x)
		normalizeRequestSecurity(&x.Security)
		config.NormalizeBackendTLS(&x)
		raw, _ := json.Marshal(x)
		return raw
	}
	return bytes.Equal(normalize(a), normalize(b))
}

func validateIPBLEntries(
	imported []config.IPBLLocalEntry,
	existing []config.IPBLLocalEntry,
) ([]config.IPBLLocalEntry, CollectionDiff, error) {
	byID := make(map[string]config.IPBLLocalEntry, len(existing))
	for _, cur := range existing {
		byID[cur.ID] = cur
	}
	seenIDs := make(map[string]struct{}, len(imported))
	out := make([]config.IPBLLocalEntry, 0, len(imported))
	var diff CollectionDiff
	for i, raw := range imported {
		e := raw
		e.CIDR = strings.TrimSpace(e.CIDR)
		if e.CIDR == "" {
			return nil, diff, fmt.Errorf("ipbl_local[%d]: cidr required", i)
		}
		if err := validateIPOrCIDR(e.CIDR); err != nil {
			return nil, diff, fmt.Errorf("ipbl_local[%d]: %w", i, err)
		}
		if strings.TrimSpace(e.ID) != "" {
			if _, dup := seenIDs[e.ID]; dup {
				return nil, diff, fmt.Errorf("ipbl_local[%d]: duplicate id %q", i, e.ID)
			}
			seenIDs[e.ID] = struct{}{}
		}
		if cur, ok := byID[e.ID]; ok {
			cur.CreatedAt, cur.UpdatedAt = time.Time{}, time.Time{}
			cmp := e
			cmp.CreatedAt, cmp.UpdatedAt = time.Time{}, time.Time{}
			if reflect.DeepEqual(cur, cmp) {
				diff.Unchanged++
			} else {
				diff.Update++
			}
		} else {
			if strings.TrimSpace(e.ID) == "" {
				e.ID = uuid.NewString()
			}
			diff.Create++
		}
		out = append(out, e)
	}
	return out, diff, nil
}

func validateIPBLSourcesBundle(
	ctx context.Context,
	settings config.GlobalSettings,
	imported []config.IPBLExternalSource,
	existing []config.IPBLExternalSource,
) ([]config.IPBLExternalSource, CollectionDiff, error) {
	allowed := ipbl.ParseFeedAllowedPrefixes(settings)
	byID := make(map[string]config.IPBLExternalSource, len(existing))
	for _, cur := range existing {
		byID[cur.ID] = cur
	}
	seenIDs := make(map[string]struct{}, len(imported))
	out := make([]config.IPBLExternalSource, 0, len(imported))
	var diff CollectionDiff
	for i, raw := range imported {
		e := raw
		if strings.TrimSpace(e.Name) == "" {
			return nil, diff, fmt.Errorf("ipbl_sources[%d]: name required", i)
		}
		if _, err := ipbl.ValidateFeedURLContext(ctx, e.URL, allowed); err != nil {
			return nil, diff, fmt.Errorf("ipbl_sources[%d]: %w", i, err)
		}
		if strings.TrimSpace(e.ID) != "" {
			if _, dup := seenIDs[e.ID]; dup {
				return nil, diff, fmt.Errorf("ipbl_sources[%d]: duplicate id %q", i, e.ID)
			}
			seenIDs[e.ID] = struct{}{}
		}
		if cur, ok := byID[e.ID]; ok {
			if cur.Name == e.Name && cur.URL == e.URL && cur.Enabled == e.Enabled && cur.RefreshSeconds == e.RefreshSeconds {
				diff.Unchanged++
			} else {
				diff.Update++
			}
		} else {
			if strings.TrimSpace(e.ID) == "" {
				e.ID = uuid.NewString()
			}
			diff.Create++
		}
		out = append(out, e)
	}
	return out, diff, nil
}

func validateIPWLEntries(
	imported []config.IPWLLocalEntry,
	existing []config.IPWLLocalEntry,
) ([]config.IPWLLocalEntry, CollectionDiff, error) {
	byID := make(map[string]config.IPWLLocalEntry, len(existing))
	for _, cur := range existing {
		byID[cur.ID] = cur
	}
	seenIDs := make(map[string]struct{}, len(imported))
	out := make([]config.IPWLLocalEntry, 0, len(imported))
	var diff CollectionDiff
	for i, raw := range imported {
		e := raw
		e.CIDR = strings.TrimSpace(e.CIDR)
		if e.CIDR == "" {
			return nil, diff, fmt.Errorf("ipwl_local[%d]: cidr required", i)
		}
		if err := validateIPOrCIDR(e.CIDR); err != nil {
			return nil, diff, fmt.Errorf("ipwl_local[%d]: %w", i, err)
		}
		if strings.TrimSpace(e.ID) != "" {
			if _, dup := seenIDs[e.ID]; dup {
				return nil, diff, fmt.Errorf("ipwl_local[%d]: duplicate id %q", i, e.ID)
			}
			seenIDs[e.ID] = struct{}{}
		}
		if cur, ok := byID[e.ID]; ok {
			if cur.CIDR == e.CIDR && cur.Comment == e.Comment {
				diff.Unchanged++
			} else {
				diff.Update++
			}
		} else {
			if strings.TrimSpace(e.ID) == "" {
				e.ID = uuid.NewString()
			}
			diff.Create++
		}
		out = append(out, e)
	}
	return out, diff, nil
}

func validateBlockedUABundle(
	imported []config.BlockedUserAgent,
	existing []config.BlockedUserAgent,
) ([]config.BlockedUserAgent, CollectionDiff, error) {
	byID := make(map[string]config.BlockedUserAgent, len(existing))
	for _, cur := range existing {
		byID[cur.ID] = cur
	}
	seenIDs := make(map[string]struct{}, len(imported))
	out := make([]config.BlockedUserAgent, 0, len(imported))
	var diff CollectionDiff
	for i, raw := range imported {
		e := raw
		e.Pattern = strings.TrimSpace(e.Pattern)
		if e.Pattern == "" {
			return nil, diff, fmt.Errorf("blocked_user_agents[%d]: pattern required", i)
		}
		if strings.ContainsFunc(e.Pattern, unicode.IsControl) {
			return nil, diff, fmt.Errorf("blocked_user_agents[%d]: pattern must not contain control characters", i)
		}
		if strings.TrimSpace(e.ID) != "" {
			if _, dup := seenIDs[e.ID]; dup {
				return nil, diff, fmt.Errorf("blocked_user_agents[%d]: duplicate id %q", i, e.ID)
			}
			seenIDs[e.ID] = struct{}{}
		}
		if cur, ok := byID[e.ID]; ok {
			if cur.Pattern == e.Pattern && cur.Comment == e.Comment {
				diff.Unchanged++
			} else {
				diff.Update++
			}
		} else {
			if strings.TrimSpace(e.ID) == "" {
				e.ID = uuid.NewString()
			}
			diff.Create++
		}
		out = append(out, e)
	}
	return out, diff, nil
}

func (s *Server) importConfigBundle(w http.ResponseWriter, r *http.Request) {
	dryRun, err := parseDryRunFlag(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	bundle, err := decodeConfigBundle(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	be := s.configBackend()
	ctx := r.Context()
	curSettings := be.Settings()
	mergedSettings, err := mergeBundleSettings(curSettings, bundle.Settings)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	certs, err := be.ListCertificates(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	certIDs := make(map[string]struct{}, len(certs))
	for _, c := range certs {
		certIDs[c.ID] = struct{}{}
	}
	curApps, err := be.ListApplications(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	apps, warnings, appsDiff, err := validateAndNormalizeApps(be.StateDir(), bundle.Applications, curApps, certIDs, dryRun)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	curIPBL, err := be.ListIPBLLocal(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	ipblLocal, ipblDiff, err := validateIPBLEntries(bundle.IPBLLocal, curIPBL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	curSources, err := be.ListIPBLExternalSources(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	ipblSources, sourcesDiff, err := validateIPBLSourcesBundle(ctx, mergedSettings, bundle.IPBLSources, curSources)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	curIPWL, err := be.ListIPWLLocal(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	ipwlLocal, ipwlDiff, err := validateIPWLEntries(bundle.IPWLLocal, curIPWL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	curUA, err := be.ListBlockedUserAgents(ctx)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	blockedUA, uaDiff, err := validateBlockedUABundle(bundle.BlockedUserAgents, curUA)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	diff := ConfigImportDiff{
		SettingsChanged:   !reflect.DeepEqual(stripBundleSettings(curSettings), stripBundleSettings(mergedSettings)),
		Applications:      appsDiff,
		IPBLLocal:         ipblDiff,
		IPBLSources:       sourcesDiff,
		IPWLLocal:         ipwlDiff,
		BlockedUserAgents: uaDiff,
	}
	if dryRun {
		writeJSON(w, http.StatusOK, ConfigImportResponse{
			DryRun:   true,
			Applied:  false,
			Warnings: warnings,
			Diff:     diff,
		})
		return
	}

	if err := applyConfigBundle(ctx, be, mergedSettings, apps, ipblLocal, ipblSources, ipwlLocal, blockedUA); err != nil {
		if errors.Is(err, errBundleApplyRejected) {
			writeApplyRejected(w, err)
			return
		}
		writeInternalError(w, err)
		return
	}
	_ = be.AppendAudit(ctx, "config_imported", diff)
	writeJSON(w, http.StatusOK, ConfigImportResponse{
		DryRun:   false,
		Applied:  true,
		Warnings: warnings,
		Diff:     diff,
	})
}

var errBundleApplyRejected = errors.New("edge apply after import")

func applyConfigBundle(
	ctx context.Context,
	be configBundleBackend,
	mergedSettings config.GlobalSettings,
	apps []config.Application,
	ipblLocal []config.IPBLLocalEntry,
	ipblSources []config.IPBLExternalSource,
	ipwlLocal []config.IPWLLocalEntry,
	blockedUA []config.BlockedUserAgent,
) error {
	if _, err := be.UpdateSettings(ctx, func(cur config.GlobalSettings) (config.GlobalSettings, error) {
		return mergeBundleSettings(cur, mergedSettings)
	}); err != nil {
		return err
	}
	for i := range apps {
		a := apps[i]
		if err := be.UpsertApplication(ctx, &a); err != nil {
			return err
		}
	}
	for i := range ipblLocal {
		e := ipblLocal[i]
		if err := be.UpsertIPBLLocal(ctx, &e); err != nil {
			return err
		}
	}
	for i := range ipblSources {
		e := ipblSources[i]
		if err := be.UpsertIPBLExternalSource(ctx, &e); err != nil {
			return err
		}
	}
	for i := range ipwlLocal {
		e := ipwlLocal[i]
		if err := be.UpsertIPWLLocal(ctx, &e); err != nil {
			return err
		}
	}
	for i := range blockedUA {
		e := blockedUA[i]
		if err := be.UpsertBlockedUserAgent(ctx, &e); err != nil {
			return err
		}
	}
	if err := be.MaybeAutoApply(ctx, "api-config-import"); err != nil {
		return fmt.Errorf("%w: %v", errBundleApplyRejected, err)
	}
	return nil
}
