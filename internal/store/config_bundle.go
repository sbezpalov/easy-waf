// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/easy-waf/easy-waf/internal/config"
)

// SettingsKeyGlobal is the settings table key holding GlobalSettings JSON.
const SettingsKeyGlobal = "global_settings_json"

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ApplyConfigBundle persists global settings and declarative configuration collections
// in a single PostgreSQL transaction.
func (s *Store) ApplyConfigBundle(
	ctx context.Context,
	settings config.GlobalSettings,
	apps []config.Application,
	ipblLocal []config.IPBLLocalEntry,
	ipblSources []config.IPBLExternalSource,
	ipwlLocal []config.IPWLLocalEntry,
	blockedUA []config.BlockedUserAgent,
) error {
	return s.applyConfigBundle(ctx, settings, apps, ipblLocal, ipblSources, ipwlLocal, blockedUA, nil, nil, nil, nil, nil)
}

// RestoreConfigBundle restores a prior declarative snapshot and removes any IDs
// inserted during a rejected auto-apply in a single PostgreSQL transaction.
func (s *Store) RestoreConfigBundle(
	ctx context.Context,
	settings config.GlobalSettings,
	apps []config.Application,
	ipblLocal []config.IPBLLocalEntry,
	ipblSources []config.IPBLExternalSource,
	ipwlLocal []config.IPWLLocalEntry,
	blockedUA []config.BlockedUserAgent,
	deleteAppIDs []string,
	deleteIPBLIDs []string,
	deleteSourceIDs []string,
	deleteIPWLIDs []string,
	deleteUAIDs []string,
) error {
	return s.applyConfigBundle(ctx, settings, apps, ipblLocal, ipblSources, ipwlLocal, blockedUA,
		deleteAppIDs, deleteIPBLIDs, deleteSourceIDs, deleteIPWLIDs, deleteUAIDs)
}

func (s *Store) applyConfigBundle(
	ctx context.Context,
	settings config.GlobalSettings,
	apps []config.Application,
	ipblLocal []config.IPBLLocalEntry,
	ipblSources []config.IPBLExternalSource,
	ipwlLocal []config.IPWLLocalEntry,
	blockedUA []config.BlockedUserAgent,
	deleteAppIDs []string,
	deleteIPBLIDs []string,
	deleteSourceIDs []string,
	deleteIPWLIDs []string,
	deleteUAIDs []string,
) error {
	rawSettings, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("marshal settings: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := setSettingExec(ctx, tx, SettingsKeyGlobal, string(rawSettings)); err != nil {
		return err
	}
	for _, id := range deleteAppIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM applications WHERE id = $1`, id); err != nil {
			return err
		}
	}
	for _, id := range deleteIPBLIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ipbl_local WHERE id = $1`, id); err != nil {
			return err
		}
	}
	for _, id := range deleteSourceIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ipbl_external_sources WHERE id = $1`, id); err != nil {
			return err
		}
	}
	for _, id := range deleteIPWLIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ipwl_local WHERE id = $1`, id); err != nil {
			return err
		}
	}
	for _, id := range deleteUAIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM blocked_user_agents WHERE id = $1`, id); err != nil {
			return err
		}
	}
	for i := range apps {
		a := apps[i]
		if err := upsertApplicationExec(ctx, tx, &a); err != nil {
			return err
		}
	}
	for i := range ipblLocal {
		e := ipblLocal[i]
		if err := upsertIPBLLocalExec(ctx, tx, &e); err != nil {
			return err
		}
	}
	for i := range ipblSources {
		e := ipblSources[i]
		if err := upsertIPBLExternalSourceExec(ctx, tx, &e); err != nil {
			return err
		}
	}
	for i := range ipwlLocal {
		e := ipwlLocal[i]
		if err := upsertIPWLLocalExec(ctx, tx, &e); err != nil {
			return err
		}
	}
	for i := range blockedUA {
		e := blockedUA[i]
		if err := upsertBlockedUserAgentExec(ctx, tx, &e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func setSettingExec(ctx context.Context, ex sqlExecer, key, value string) error {
	_, err := ex.ExecContext(ctx, `
		INSERT INTO settings(key, value) VALUES($1,$2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
		WHERE settings.value IS DISTINCT FROM EXCLUDED.value`, key, value)
	return err
}

func upsertApplicationExec(ctx context.Context, ex sqlExecer, a *config.Application) error {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = uuid.NewString()
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	rp := a.RestrictedPaths
	if rp == nil {
		rp = []config.RestrictedPath{}
	}
	rpJSON, err := json.Marshal(rp)
	if err != nil {
		return err
	}
	config.NormalizeApplicationSecurity(&a.Security)
	config.NormalizeListenMode(a)
	config.NormalizeBackendTLS(a)
	secJSON, err := json.Marshal(a.Security)
	if err != nil {
		return err
	}
	policy := a.PathPolicy
	if policy == nil {
		policy = &config.PathPolicy{}
	}
	ppJSON, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	servers := a.BackendServers
	if servers == nil {
		servers = []config.BackendServer{}
	}
	bsJSON, err := json.Marshal(servers)
	if err != nil {
		return err
	}
	bypass := a.MaintenanceBypassCIDRs
	if bypass == nil {
		bypass = []string{}
	}
	mbJSON, err := json.Marshal(bypass)
	if err != nil {
		return err
	}
	faBypass := a.ForwardAuthBypassCIDRs
	if faBypass == nil {
		faBypass = []string{}
	}
	faJSON, err := json.Marshal(faBypass)
	if err != nil {
		return err
	}
	rules := a.PolicyRules
	if rules == nil {
		rules = []config.PublicationRule{}
	}
	rulesJSON, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	headers := a.CustomResponseHeaders
	if headers == nil {
		headers = []config.CustomHeader{}
	}
	chJSON, err := json.Marshal(headers)
	if err != nil {
		return err
	}
	err = ex.QueryRowContext(ctx, `
		INSERT INTO applications (
			id, name, public_host, backend_host, backend_port, backend_https,
			backend_tls_verify, backend_tls_ca_file, backend_tls_server_name, websocket,
			health_path, path_prefix, restricted_paths, path_policy, profile, certificate_id, listen_mode, enabled, security, created_at, updated_at,
			backend_servers, backend_balance, maintenance, maintenance_bypass_cidrs, forward_auth_url, forward_auth_bypass_cidrs, policy_rules,
			custom_response_headers, compression_enabled, backend_h2
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			public_host = EXCLUDED.public_host,
			backend_host = EXCLUDED.backend_host,
			backend_port = EXCLUDED.backend_port,
			backend_https = EXCLUDED.backend_https,
			backend_tls_verify = EXCLUDED.backend_tls_verify,
			backend_tls_ca_file = EXCLUDED.backend_tls_ca_file,
			backend_tls_server_name = EXCLUDED.backend_tls_server_name,
			backend_servers = EXCLUDED.backend_servers,
			backend_balance = EXCLUDED.backend_balance,
			maintenance = EXCLUDED.maintenance,
			maintenance_bypass_cidrs = EXCLUDED.maintenance_bypass_cidrs,
			forward_auth_url = EXCLUDED.forward_auth_url,
			forward_auth_bypass_cidrs = EXCLUDED.forward_auth_bypass_cidrs,
			websocket = EXCLUDED.websocket,
			health_path = EXCLUDED.health_path,
			path_prefix = EXCLUDED.path_prefix,
			restricted_paths = EXCLUDED.restricted_paths,
			path_policy = EXCLUDED.path_policy,
			policy_rules = EXCLUDED.policy_rules,
			custom_response_headers = EXCLUDED.custom_response_headers,
			compression_enabled = EXCLUDED.compression_enabled,
			backend_h2 = EXCLUDED.backend_h2,
			profile = EXCLUDED.profile,
			certificate_id = EXCLUDED.certificate_id,
			listen_mode = EXCLUDED.listen_mode,
			enabled = EXCLUDED.enabled,
			security = EXCLUDED.security,
			updated_at = GREATEST(EXCLUDED.updated_at, applications.updated_at + interval '1 microsecond')
		RETURNING updated_at
	`, a.ID, a.Name, a.PublicHost, a.BackendHost, a.BackendPort, a.BackendHTTPS,
		a.BackendTLSVerify, nullStrPtr(a.BackendTLSCAFile), nullStrPtr(a.BackendTLSServerName), a.WebSocket,
		nullStrPtr(a.HealthPath), nullStrPtr(a.PathPrefix), rpJSON, ppJSON, a.Profile, nullStrPtr(a.CertificateID), a.ListenMode, a.Enabled, secJSON, a.CreatedAt, a.UpdatedAt,
		bsJSON, a.BackendBalance, a.Maintenance, mbJSON, a.ForwardAuthURL, faJSON, rulesJSON, chJSON, a.CompressionEnabled, a.BackendH2).Scan(&a.UpdatedAt)
	if err == nil {
		a.UpdatedAt = a.UpdatedAt.UTC()
	}
	return err
}

func upsertIPWLLocalExec(ctx context.Context, ex sqlExecer, e *config.IPWLLocalEntry) error {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	_, err := ex.ExecContext(ctx, `
		INSERT INTO ipwl_local (id, cidr, "comment", created_at)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (id) DO UPDATE SET
			cidr = EXCLUDED.cidr,
			"comment" = EXCLUDED."comment"
	`, e.ID, e.CIDR, nullStrPtr(e.Comment), e.CreatedAt)
	return err
}

func upsertIPBLLocalExec(ctx context.Context, ex sqlExecer, e *config.IPBLLocalEntry) error {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = uuid.NewString()
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	_, err := ex.ExecContext(ctx, `
		INSERT INTO ipbl_local (id, cidr, note, enabled, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (id) DO UPDATE SET
			cidr = EXCLUDED.cidr,
			note = EXCLUDED.note,
			enabled = EXCLUDED.enabled,
			updated_at = EXCLUDED.updated_at
	`, e.ID, e.CIDR, nullStrPtr(e.Note), e.Enabled, e.CreatedAt, e.UpdatedAt)
	return err
}

func upsertIPBLExternalSourceExec(ctx context.Context, ex sqlExecer, e *config.IPBLExternalSource) error {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = uuid.NewString()
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if e.RefreshSeconds <= 0 {
		e.RefreshSeconds = 3600
	}
	// last_fetch_at and last_error belong to the fetcher (TouchIPBLSourceFetch):
	// a new source starts without them and an edit keeps them, so a client
	// can neither forge nor clear a source's fetch status.
	_, err := ex.ExecContext(ctx, `
		INSERT INTO ipbl_external_sources (
			id, name, url, enabled, refresh_seconds, auth_token, drop_private, last_fetch_at, last_error, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,NULL,NULL,$8,$9)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			url = EXCLUDED.url,
			enabled = EXCLUDED.enabled,
			refresh_seconds = EXCLUDED.refresh_seconds,
			auth_token = EXCLUDED.auth_token,
			drop_private = EXCLUDED.drop_private,
			updated_at = EXCLUDED.updated_at
	`, e.ID, e.Name, e.URL, e.Enabled, e.RefreshSeconds, e.AuthToken, e.DropPrivate, e.CreatedAt, e.UpdatedAt)
	return err
}

func upsertBlockedUserAgentExec(ctx context.Context, ex sqlExecer, e *config.BlockedUserAgent) error {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	_, err := ex.ExecContext(ctx, `
		INSERT INTO blocked_user_agents (id, pattern, "comment", created_at)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (id) DO UPDATE SET
			pattern = EXCLUDED.pattern,
			"comment" = EXCLUDED."comment"
	`, e.ID, strings.TrimSpace(e.Pattern), nullStrPtr(e.Comment), e.CreatedAt)
	return err
}
