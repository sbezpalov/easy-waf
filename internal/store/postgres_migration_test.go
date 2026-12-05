// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/easy-waf/easy-waf/internal/config"
)

func TestDiagnosticStoreOpenSkipsMigrations(t *testing.T) {
	st, err := OpenPostgresForDiagnostics(freshSchemaDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var migrationsAbsent bool
	if err := st.db.QueryRowContext(t.Context(), "SELECT to_regclass('schema_migrations') IS NULL").Scan(&migrationsAbsent); err != nil {
		t.Fatal(err)
	}
	if !migrationsAbsent {
		t.Fatal("diagnostic store created the migration ledger")
	}
}

func TestInvalidConnectionSettingsReportOnlySafeDiagnostic(t *testing.T) {
	for _, dsn := range []string{
		"postgres://fixture:fixture-password%zz@localhost/easywaf",
		"host=localhost password='fixture-password",
	} {
		for _, open := range []func(string) (*Store, error){OpenPostgres, OpenPostgresForDiagnostics} {
			st, err := open(dsn)
			if st != nil {
				err = st.Ping(t.Context())
				_ = st.Close()
			}
			if !errors.Is(err, errInvalidPostgresSettings) || strings.Contains(err.Error(), "fixture-password") {
				t.Fatal("expected invalid connection settings to return a fixed diagnostic")
			}
		}
	}
}

func TestMigration018LegacyBackfillDoesNotDowngradeRequired(t *testing.T) {
	t.Parallel()

	statements := splitSQLStatements(migrationSQL("018_backend_tls_verify.sql"))
	foundLegacyBackfill := false
	for _, statement := range statements {
		normalized := strings.ToLower(strings.Join(strings.Fields(statement), " "))
		if !strings.Contains(normalized, "set backend_tls_verify = 'none'") {
			continue
		}
		foundLegacyBackfill = true
		if !strings.Contains(normalized, "backend_tls_verify is null") {
			t.Fatalf("legacy verify-none backfill must only update NULL rows: %s", normalized)
		}
		if strings.Contains(normalized, "backend_tls_verify = 'required'") {
			t.Fatalf("migration must not downgrade an operator-selected required value: %s", normalized)
		}
	}
	if !foundLegacyBackfill {
		t.Fatal("migration 018 must preserve compatibility by backfilling legacy HTTPS rows to verify none")
	}

	normalizedMigration := strings.ToLower(strings.Join(strings.Fields(migrationSQL("018_backend_tls_verify.sql")), " "))
	for _, required := range []string{
		"set backend_tls_verify = 'required' where backend_tls_verify is null",
		"alter column backend_tls_verify set default 'required'",
		"alter column backend_tls_verify set not null",
	} {
		if !strings.Contains(normalizedMigration, required) {
			t.Fatalf("migration 018 is missing repeat-safe invariant %q", required)
		}
	}
}

func TestMigration032ApplicationEdgeOptions(t *testing.T) {
	t.Parallel()

	normalized := strings.ToLower(strings.Join(strings.Fields(migrationSQL("032_application_edge_options.sql")), " "))
	for _, required := range []string{
		"add column if not exists custom_response_headers jsonb not null default '[]'::jsonb",
		"add column if not exists compression_enabled boolean not null default false",
		"add column if not exists backend_h2 boolean not null default false",
	} {
		if !strings.Contains(normalized, required) {
			t.Fatalf("migration 032 is missing repeat-safe column %q: %s", required, normalized)
		}
	}
}

func TestApplicationEdgeOptionsRoundTrip(t *testing.T) {
	st := openFresh(t, freshSchemaDSN(t))
	ctx := t.Context()

	app := config.Application{
		ID:                 "edge-opt-app",
		Name:               "Edge Options App",
		PublicHost:         "edge-opt.example.com",
		BackendHost:        "10.0.0.20",
		BackendPort:        8443,
		BackendHTTPS:       true,
		BackendTLSVerify:   config.BackendTLSVerifyRequired,
		Profile:            "balanced",
		ListenMode:         "http_only",
		Enabled:            true,
		Security:           config.DefaultApplicationSecurity(),
		CompressionEnabled: true,
		BackendH2:          true,
		CustomResponseHeaders: []config.CustomHeader{
			{Name: "X-Frame-Options", Value: "SAMEORIGIN"},
			{Name: "Permissions-Policy", Value: "camera=()"},
		},
	}
	if err := st.UpsertApplication(ctx, &app); err != nil {
		t.Fatalf("UpsertApplication insert: %v", err)
	}

	got, err := st.GetApplication(ctx, app.ID)
	if err != nil {
		t.Fatalf("GetApplication: %v", err)
	}
	if !got.CompressionEnabled || !got.BackendH2 || !reflect.DeepEqual(got.CustomResponseHeaders, app.CustomResponseHeaders) {
		t.Fatalf("GetApplication mismatch: got comp=%v h2=%v headers=%#v", got.CompressionEnabled, got.BackendH2, got.CustomResponseHeaders)
	}

	listed, err := st.ListApplications(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListApplications: len=%d err=%v", len(listed), err)
	}
	if !listed[0].CompressionEnabled || !listed[0].BackendH2 || !reflect.DeepEqual(listed[0].CustomResponseHeaders, app.CustomResponseHeaders) {
		t.Fatalf("ListApplications mismatch: got comp=%v h2=%v headers=%#v", listed[0].CompressionEnabled, listed[0].BackendH2, listed[0].CustomResponseHeaders)
	}

	app.CompressionEnabled = false
	app.BackendH2 = false
	app.CustomResponseHeaders = nil
	if err := st.UpsertApplication(ctx, &app); err != nil {
		t.Fatalf("UpsertApplication update: %v", err)
	}
	updated, err := st.GetApplication(ctx, app.ID)
	if err != nil {
		t.Fatalf("GetApplication after update: %v", err)
	}
	if updated.CompressionEnabled || updated.BackendH2 || len(updated.CustomResponseHeaders) != 0 {
		t.Fatalf("expected cleared edge options after update, got comp=%v h2=%v headers=%#v", updated.CompressionEnabled, updated.BackendH2, updated.CustomResponseHeaders)
	}
}

func TestMigration034IPBLSourceEdgeTrigger(t *testing.T) {
	t.Parallel()

	normalized := strings.ToLower(strings.Join(strings.Fields(migrationSQL("034_ipbl_source_edge_trigger.sql")), " "))
	for _, required := range []string{
		"drop trigger if exists ipbl_sources_edge_generation_values on ipbl_external_sources",
		"create trigger ipbl_sources_edge_generation_values",
		"after update of name, url, enabled, auth_token, drop_private on ipbl_external_sources",
	} {
		if !strings.Contains(normalized, required) {
			t.Fatalf("migration 034 is missing %q: %s", required, normalized)
		}
	}
	for _, excluded := range []string{"last_fetch_at", "last_error"} {
		if strings.Contains(normalized, excluded) {
			t.Fatalf("migration 034 must not trigger edge generation on fetch status column %q: %s", excluded, normalized)
		}
	}
}
