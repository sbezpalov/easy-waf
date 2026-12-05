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
	"os"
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
	ListApplications(ctx context.Context) ([]config.Application, error)
	ListCertificates(ctx context.Context) ([]config.Certificate, error)
	ListIPBLLocal(ctx context.Context) ([]config.IPBLLocalEntry, error)
	ListIPBLExternalSources(ctx context.Context) ([]config.IPBLExternalSource, error)
	ListIPWLLocal(ctx context.Context) ([]config.IPWLLocalEntry, error)
	ListBlockedUserAgents(ctx context.Context) ([]config.BlockedUserAgent, error)
	CommitBundle(
		ctx context.Context,
		settings config.GlobalSettings,
		apps []config.Application,
		ipblLocal []config.IPBLLocalEntry,
		ipblSources []config.IPBLExternalSource,
		ipwlLocal []config.IPWLLocalEntry,
		blockedUA []config.BlockedUserAgent,
	) error
	AppendAudit(ctx context.Context, action string, detail any) error
}

type engineBundleBackend struct {
	srv *Server
}

func (b engineBundleBackend) StateDir() string                { return b.srv.Eng.StateDir }
func (b engineBundleBackend) Settings() config.GlobalSettings { return b.srv.Eng.Settings() }
func (b engineBundleBackend) ListApplications(ctx context.Context) ([]config.Application, error) {
	return b.srv.Eng.Store.ListApplications(ctx)
}
func (b engineBundleBackend) ListCertificates(ctx context.Context) ([]config.Certificate, error) {
	return b.srv.Eng.Store.ListCertificates(ctx)
}
func (b engineBundleBackend) ListIPBLLocal(ctx context.Context) ([]config.IPBLLocalEntry, error) {
	return b.srv.Eng.Store.ListIPBLLocal(ctx)
}
func (b engineBundleBackend) ListIPBLExternalSources(ctx context.Context) ([]config.IPBLExternalSource, error) {
	return b.srv.Eng.Store.ListIPBLExternalSources(ctx)
}
func (b engineBundleBackend) ListIPWLLocal(ctx context.Context) ([]config.IPWLLocalEntry, error) {
	return b.srv.Eng.Store.ListIPWLLocal(ctx)
}
func (b engineBundleBackend) ListBlockedUserAgents(ctx context.Context) ([]config.BlockedUserAgent, error) {
	return b.srv.Eng.Store.ListBlockedUserAgents(ctx)
}
func (b engineBundleBackend) AppendAudit(ctx context.Context, action string, detail any) error {
	return b.srv.Eng.Store.AppendAudit(ctx, action, detail)
}

func addedIDs[T any](next, prev []T, idOf func(T) string) []string {
	existing := make(map[string]struct{}, len(prev))
	for _, item := range prev {
		existing[idOf(item)] = struct{}{}
	}
	var added []string
	for _, item := range next {
		id := idOf(item)
		if _, ok := existing[id]; !ok {
			added = append(added, id)
		}
	}
	return added
}

func (b engineBundleBackend) CommitBundle(
	ctx context.Context,
	settings config.GlobalSettings,
	apps []config.Application,
	ipblLocal []config.IPBLLocalEntry,
	ipblSources []config.IPBLExternalSource,
	ipwlLocal []config.IPWLLocalEntry,
	blockedUA []config.BlockedUserAgent,
) error {
	mutCtx, release, err := b.srv.Eng.LockApplicationMutation(ctx)
	if err != nil {
		return fmt.Errorf("%w: %v", errBundleApplyRejected, err)
	}
	defer func() { _ = release() }()

	if err := b.srv.Eng.LoadSettings(mutCtx); err != nil {
		return err
	}
	prevSettings := b.srv.Eng.Settings()
	prevApps, err := b.srv.Eng.Store.ListApplications(mutCtx)
	if err != nil {
		return err
	}
	prevIPBL, err := b.srv.Eng.Store.ListIPBLLocal(mutCtx)
	if err != nil {
		return err
	}
	prevSources, err := b.srv.Eng.Store.ListIPBLExternalSources(mutCtx)
	if err != nil {
		return err
	}
	prevIPWL, err := b.srv.Eng.Store.ListIPWLLocal(mutCtx)
	if err != nil {
		return err
	}
	prevUA, err := b.srv.Eng.Store.ListBlockedUserAgents(mutCtx)
	if err != nil {
		return err
	}

	if err := b.srv.Eng.Store.ApplyConfigBundle(mutCtx, settings, apps, ipblLocal, ipblSources, ipwlLocal, blockedUA); err != nil {
		return err
	}
	if err := b.srv.Eng.LoadSettings(mutCtx); err != nil {
		return err
	}
	if _, err := b.srv.maybeAutoApply(mutCtx, "api-config-import"); err != nil {
		undoCtx, cancel := context.WithTimeout(context.WithoutCancel(mutCtx), 15*time.Second)
		defer cancel()
		_ = b.srv.Eng.Store.RestoreConfigBundle(
			undoCtx,
			prevSettings, prevApps, prevIPBL, prevSources, prevIPWL, prevUA,
			addedIDs(apps, prevApps, func(a config.Application) string { return a.ID }),
			addedIDs(ipblLocal, prevIPBL, func(e config.IPBLLocalEntry) string { return e.ID }),
			addedIDs(ipblSources, prevSources, func(e config.IPBLExternalSource) string { return e.ID }),
			addedIDs(ipwlLocal, prevIPWL, func(e config.IPWLLocalEntry) string { return e.ID }),
			addedIDs(blockedUA, prevUA, func(e config.BlockedUserAgent) string { return e.ID }),
		)
		_ = b.srv.Eng.LoadSettings(undoCtx)
		return fmt.Errorf("%w: %v", errBundleApplyRejected, err)
	}
	return nil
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
	gs.NotifyNtfyURL = ""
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
	// Declarative bundles never expose or mutate credentials/webhook secrets.
	merged.CrowdSecLAPIKey = cur.CrowdSecLAPIKey
	merged.NotifyWebhookURL = cur.NotifyWebhookURL
	merged.NotifyTelegramBotToken = cur.NotifyTelegramBotToken
	merged.NotifyNtfyURL = cur.NotifyNtfyURL
	merged.NotifyNtfyToken = cur.NotifyNtfyToken
	merged.NotifyDiscordWebhookURL = cur.NotifyDiscordWebhookURL
	merged.NotifyTelegramChatID = strings.TrimSpace(merged.NotifyTelegramChatID)
	if err := config.ValidateTelegramChatID(merged.NotifyTelegramChatID); err != nil {
		return merged, fmt.Errorf("notify_telegram_chat_id: %w", err)
	}
	if cur.NotifyTelegramChatID != "" && merged.NotifyTelegramChatID == "" {
		merged.NotifyTelegramBotToken = ""
	}
	if merged.NotifyBlockedSpikeThreshold < 0 || merged.NotifyBlockedSpikeThreshold > 1000000 {
		return merged, fmt.Errorf("notify_blocked_spike_threshold must be 0-1000000")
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

		app.CertificateID = strings.TrimSpace(app.CertificateID)
		if app.CertificateID != "" {
			if _, ok := certIDs[app.CertificateID]; !ok {
				label := strings.TrimSpace(app.Name)
				if label == "" {
					label = app.PublicHost
				}
				warnings = append(warnings, fmt.Sprintf("application %s: certificate_id %q does not exist on this host", label, app.CertificateID))
				if !dryRun && app.Enabled && config.ListenModeRequiresCertificate(app.ListenMode) {
					missingEnabledCerts = append(missingEnabledCerts, fmt.Sprintf("%s (%s)", label, app.CertificateID))
				} else if !dryRun {
					app.CertificateID = ""
				}
			}
		} else if config.ListenModeRequiresCertificate(app.ListenMode) {
			return nil, nil, diff, fmt.Errorf("applications[%d]: certificate_id is required for listen_mode %s", i, app.ListenMode)
		}

		var prev *config.Application
		if strings.TrimSpace(app.ID) != "" {
			if err := config.ValidateResourceID("application", app.ID); err != nil {
				return nil, nil, diff, fmt.Errorf("applications[%d]: %w", i, err)
			}
			if _, dup := seenIDs[app.ID]; dup {
				return nil, nil, diff, fmt.Errorf("applications[%d]: duplicate id %q", i, app.ID)
			}
			if cur, ok := existingByHost[hostKey]; ok && cur.ID != app.ID {
				return nil, nil, diff, fmt.Errorf("applications[%d]: public_host %q is already assigned to application %q", i, app.PublicHost, cur.ID)
			}
			seenIDs[app.ID] = struct{}{}
			if cur, ok := existingByID[app.ID]; ok {
				prev = &cur
			}
		} else if cur, ok := existingByHost[hostKey]; ok {
			if _, dup := seenIDs[cur.ID]; dup {
				return nil, nil, diff, fmt.Errorf("applications[%d]: duplicate id %q", i, cur.ID)
			}
			app.ID = cur.ID
			seenIDs[app.ID] = struct{}{}
			prev = &cur
		} else {
			app.ID = uuid.NewString()
		}

		var prevPolicy *config.PathPolicy
		if prev != nil {
			prevPolicy = prev.PathPolicy
		}
		app.PathPolicy = profiles.ResolvePathPolicy(app.Profile, app.PathPolicy, prevPolicy)
		if app.PathPolicy != nil {
			for _, rule := range app.PathPolicy.Rules {
				if !rule.EdgeTokenConfigured && strings.TrimSpace(rule.EdgeToken) == "" {
					continue
				}
				tokPath, tokErr := config.EdgeTokenFile(stateDir, app.ID, rule.PathPrefix, rule.EdgeTokenHeader)
				var statErr error
				if tokErr == nil {
					_, statErr = os.Stat(tokPath)
				}
				if tokErr != nil || statErr != nil {
					label := strings.TrimSpace(app.Name)
					if label == "" {
						label = app.PublicHost
					}
					if dryRun {
						warnings = append(warnings, fmt.Sprintf("application %s: missing edge token file for %s; configure the token on this host before applying", label, rule.PathPrefix))
					} else {
						return nil, nil, diff, fmt.Errorf("applications[%d]: edge token for %s is not configured on this host", i, rule.PathPrefix)
					}
				}
			}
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
			if err := config.ValidateResourceID("ipbl_local", e.ID); err != nil {
				return nil, diff, fmt.Errorf("ipbl_local[%d]: %w", i, err)
			}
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
			if err := config.ValidateResourceID("ipbl_source", e.ID); err != nil {
				return nil, diff, fmt.Errorf("ipbl_sources[%d]: %w", i, err)
			}
			if _, dup := seenIDs[e.ID]; dup {
				return nil, diff, fmt.Errorf("ipbl_sources[%d]: duplicate id %q", i, e.ID)
			}
			seenIDs[e.ID] = struct{}{}
		}
		if cur, ok := byID[e.ID]; ok {
			// Bundles never carry feed tokens: an import keeps the stored one.
			e.AuthToken = cur.AuthToken
			if cur.Name == e.Name && cur.URL == e.URL && cur.Enabled == e.Enabled &&
				cur.RefreshSeconds == e.RefreshSeconds && cur.DropPrivate == e.DropPrivate {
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
			if err := config.ValidateResourceID("ipwl_local", e.ID); err != nil {
				return nil, diff, fmt.Errorf("ipwl_local[%d]: %w", i, err)
			}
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
			if err := config.ValidateResourceID("blocked_user_agent", e.ID); err != nil {
				return nil, diff, fmt.Errorf("blocked_user_agents[%d]: %w", i, err)
			}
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

	extendWriteDeadline(w, longOpWriteDeadline)
	if err := be.CommitBundle(ctx, mergedSettings, apps, ipblLocal, ipblSources, ipwlLocal, blockedUA); err != nil {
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
