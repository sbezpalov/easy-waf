// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/easy-waf/easy-waf/internal/audit"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Store is the PostgreSQL-backed configuration store (SME / future HA).
type Store struct {
	db *sql.DB
}

// OpenPostgres connects using DATABASE_URL (postgres://user:pass@host:port/db?sslmode=disable).
func OpenPostgres(dsn string) (*Store, error) {
	return openPostgres(dsn, true)
}

// OpenPostgresForDiagnostics connects without applying migrations.
// Diagnostic callers should issue their queries in a read-only transaction.
func OpenPostgresForDiagnostics(dsn string) (*Store, error) {
	return openPostgres(dsn, false)
}

var errInvalidPostgresSettings = errors.New("invalid PostgreSQL connection settings (check DATABASE_URL)")

type postgresConnector struct {
	dsn string
}

func (c postgresConnector) Connect(ctx context.Context) (driver.Conn, error) {
	// Parse on each new connection so updated PostgreSQL service and TLS files
	// continue to take effect as database/sql replaces pooled connections.
	connConfig, err := pgx.ParseConfig(c.dsn)
	if err != nil {
		// pgx redacts recognizable credentials on a best-effort basis. Never
		// propagate the parser error from a configuration that may be malformed.
		return nil, errInvalidPostgresSettings
	}
	return stdlib.GetConnector(*connConfig).Connect(ctx)
}

func (postgresConnector) Driver() driver.Driver { return stdlib.GetDefaultDriver() }

func openPostgres(dsn string, runMigrations bool) (*Store, error) {
	db := sql.OpenDB(postgresConnector{dsn: dsn})
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	s := &Store{db: db}
	if !runMigrations {
		return s, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the pool.
func (s *Store) Close() error { return s.db.Close() }

// Ping verifies connectivity to the underlying PostgreSQL database.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// ServerVersion reports the connected database's version, including remote installations.
func (s *Store) ServerVersion(ctx context.Context) (string, error) {
	var version string
	err := s.db.QueryRowContext(ctx, `SHOW server_version`).Scan(&version)
	return version, err
}

// BeginReadOnly starts a database-enforced read-only transaction for diagnostics.
func (s *Store) BeginReadOnly(ctx context.Context) (*sql.Tx, error) {
	return s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
}

func scanApplicationFromRow(scan func(dest ...any) error) (config.Application, error) {
	var a config.Application
	var certID sql.NullString
	var hp, pp sql.NullString
	var rpJSON, secJSON, ppJSON, bsJSON, mbJSON, faJSON, rulesJSON, chJSON []byte
	var tlsCA, tlsSNI sql.NullString
	if err := scan(&a.ID, &a.Name, &a.PublicHost, &a.BackendHost, &a.BackendPort,
		&a.BackendHTTPS, &a.BackendTLSVerify, &tlsCA, &tlsSNI, &bsJSON, &a.BackendBalance, &a.Maintenance, &mbJSON, &a.ForwardAuthURL, &faJSON, &a.WebSocket, &hp, &pp, &rpJSON, &ppJSON, &a.Profile, &certID, &a.ListenMode, &a.Enabled, &secJSON, &a.CreatedAt, &a.UpdatedAt, &rulesJSON, &chJSON, &a.CompressionEnabled, &a.BackendH2); err != nil {
		return a, err
	}
	if tlsCA.Valid {
		a.BackendTLSCAFile = tlsCA.String
	}
	if tlsSNI.Valid {
		a.BackendTLSServerName = tlsSNI.String
	}
	config.NormalizeBackendTLS(&a)
	if len(bsJSON) > 0 && string(bsJSON) != "null" && string(bsJSON) != "[]" {
		if err := json.Unmarshal(bsJSON, &a.BackendServers); err != nil {
			return a, fmt.Errorf("decode application %q backend_servers: %w", a.ID, err)
		}
	}
	if len(mbJSON) > 0 && string(mbJSON) != "null" && string(mbJSON) != "[]" {
		if err := json.Unmarshal(mbJSON, &a.MaintenanceBypassCIDRs); err != nil {
			return a, fmt.Errorf("decode application %q maintenance_bypass_cidrs: %w", a.ID, err)
		}
	}
	if len(faJSON) > 0 && string(faJSON) != "null" && string(faJSON) != "[]" {
		if err := json.Unmarshal(faJSON, &a.ForwardAuthBypassCIDRs); err != nil {
			return a, fmt.Errorf("decode application %q forward_auth_bypass_cidrs: %w", a.ID, err)
		}
	}
	if certID.Valid {
		a.CertificateID = certID.String
	}
	if hp.Valid {
		a.HealthPath = hp.String
	}
	if pp.Valid {
		a.PathPrefix = pp.String
	}
	if len(rpJSON) > 0 && string(rpJSON) != "null" {
		if err := json.Unmarshal(rpJSON, &a.RestrictedPaths); err != nil {
			return a, fmt.Errorf("decode application %q restricted_paths: %w", a.ID, err)
		}
	}
	if len(ppJSON) > 0 && string(ppJSON) != "null" && string(ppJSON) != "{}" {
		var policy config.PathPolicy
		if err := json.Unmarshal(ppJSON, &policy); err != nil {
			return a, fmt.Errorf("decode application %q path_policy: %w", a.ID, err)
		}
		for i := range policy.Rules {
			policy.Rules[i].EdgeToken = ""
			policy.Rules[i].ClearEdgeToken = false
		}
		if !config.PathPolicyUnset(policy) {
			a.PathPolicy = &policy
		}
	}
	if len(secJSON) > 0 && string(secJSON) != "null" {
		if err := json.Unmarshal(secJSON, &a.Security); err != nil {
			return a, fmt.Errorf("decode application %q security: %w", a.ID, err)
		}
	}
	if err := json.Unmarshal(rulesJSON, &a.PolicyRules); err != nil {
		return a, fmt.Errorf("decode application %q policy_rules: %w", a.ID, err)
	}
	if len(chJSON) > 0 && string(chJSON) != "null" && string(chJSON) != "[]" {
		if err := json.Unmarshal(chJSON, &a.CustomResponseHeaders); err != nil {
			return a, fmt.Errorf("decode application %q custom_response_headers: %w", a.ID, err)
		}
	}
	config.NormalizeApplicationSecurity(&a.Security)
	config.NormalizeListenMode(&a)
	return a, nil
}

// ListApplications returns all apps.
func (s *Store) ListApplications(ctx context.Context) ([]config.Application, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, public_host, backend_host, backend_port, backend_https,
		       backend_tls_verify, backend_tls_ca_file, backend_tls_server_name, backend_servers, backend_balance, maintenance, maintenance_bypass_cidrs, forward_auth_url, forward_auth_bypass_cidrs, websocket,
		       health_path, path_prefix, restricted_paths, path_policy, profile, certificate_id, listen_mode, enabled, security, created_at, updated_at, policy_rules,
		       custom_response_headers, compression_enabled, backend_h2
		FROM applications ORDER BY public_host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []config.Application
	for rows.Next() {
		a, err := scanApplicationFromRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetApplication returns one application by id.
func (s *Store) GetApplication(ctx context.Context, id string) (config.Application, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, public_host, backend_host, backend_port, backend_https,
		       backend_tls_verify, backend_tls_ca_file, backend_tls_server_name, backend_servers, backend_balance, maintenance, maintenance_bypass_cidrs, forward_auth_url, forward_auth_bypass_cidrs, websocket,
		       health_path, path_prefix, restricted_paths, path_policy, profile, certificate_id, listen_mode, enabled, security, created_at, updated_at, policy_rules,
		       custom_response_headers, compression_enabled, backend_h2
		FROM applications WHERE id = $1`, id)
	a, err := scanApplicationFromRow(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return config.Application{}, sql.ErrNoRows
		}
		return config.Application{}, err
	}
	return a, nil
}

// UpsertApplication inserts or updates an application.
func (s *Store) UpsertApplication(ctx context.Context, a *config.Application) error {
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
	err = s.db.QueryRowContext(ctx, `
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

func nullStrPtr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// DeleteApplication removes an application by id.
func (s *Store) DeleteApplication(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM applications WHERE id = $1`, id)
	return err
}

// GetSetting returns a string setting or empty if missing.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = $1`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// DeleteSetting removes a setting; a missing key is not an error.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = $1`, key)
	return err
}

// SetSetting upserts a setting.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings(key, value) VALUES($1,$2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
		WHERE settings.value IS DISTINCT FROM EXCLUDED.value`, key, value)
	return err
}

// auditLogLine formats a record for the journal. Values are quoted because
// some come from clients: a newline must not forge a second entry.
func auditLogLine(action string, detail []byte, user, ip any) string {
	return fmt.Sprintf("audit action=%q user=%q source_ip=%q detail=%q", action, fmt.Sprint(valueOr(user)), fmt.Sprint(valueOr(ip)), detail)
}

func valueOr(v any) any {
	if v == nil {
		return ""
	}
	return v
}

func auditRecordArgs(ctx context.Context, detail any) ([]byte, any, any, error) {
	var b []byte
	if detail != nil {
		var err error
		b, err = json.Marshal(detail)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	userArg := any(nil)
	ipArg := any(nil)
	if m, ok := audit.From(ctx); ok {
		if strings.TrimSpace(m.User) != "" {
			userArg = strings.TrimSpace(m.User)
		}
		if strings.TrimSpace(m.SourceIP) != "" {
			ipArg = strings.TrimSpace(m.SourceIP)
		}
	}
	return b, userArg, ipArg, nil
}

// AppendAudit writes an audit record. user_name and source_ip are taken from
// audit.Meta on the context when present (see API attachAuditRequestMeta after auth.Session).
//
// The record also goes to the service log. The application's database role owns
// audit_log, so whoever has that role can rewrite it; the journal is out of reach
// of the easy-waf account and is what can be forwarded off the appliance.
func (s *Store) AppendAudit(ctx context.Context, action string, detail any) error {
	b, userArg, ipArg, err := auditRecordArgs(ctx, detail)
	if err != nil {
		return err
	}
	log.Print(auditLogLine(action, b, userArg, ipArg))
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO audit_log(at, action, detail_json, user_name, source_ip)
		VALUES ($1,$2,$3,$4,$5)`,
		time.Now().UTC(), action, b, userArg, ipArg)
	return err
}

// AcquireAdvisoryLock holds a PostgreSQL session advisory lock until the returned
// release function is called. A dedicated sql.Conn keeps the lock on one session.
// Contended attempts return their connection to the pool before waiting, so the
// lock owner can still borrow connections for the work needed to release it.
func (s *Store) AcquireAdvisoryLock(ctx context.Context, key int64) (func() error, error) {
	var conn *sql.Conn
	for {
		candidate, err := s.db.Conn(ctx)
		if err != nil {
			return nil, err
		}
		var acquired bool
		if err := candidate.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&acquired); err != nil {
			discardAdvisoryLockConn(candidate)
			return nil, err
		}
		if acquired {
			conn = candidate
			break
		}
		if err := candidate.Close(); err != nil {
			return nil, err
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	var once sync.Once
	var releaseErr error
	release := func() error {
		once.Do(func() {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var unlocked bool
			if err := conn.QueryRowContext(releaseCtx, `SELECT pg_advisory_unlock($1)`, key).Scan(&unlocked); err != nil {
				releaseErr = err
			} else if !unlocked {
				releaseErr = fmt.Errorf("postgres advisory lock %d was not held", key)
			}
			if releaseErr != nil {
				discardAdvisoryLockConn(conn)
				return
			}
			releaseErr = conn.Close()
		})
		return releaseErr
	}
	return release, nil
}

func discardAdvisoryLockConn(conn *sql.Conn) {
	// Close alone returns the physical session to the pool. ErrBadConn makes
	// database/sql discard it, releasing even a lock whose reply was lost.
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
}

// AppendRevision records a successful HAProxy config revision.
func (s *Store) AppendRevision(ctx context.Context, label, sha256, path string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO config_revisions(at, label, haproxy_sha256, content_path) VALUES($1,$2,$3,$4)`,
		time.Now().UTC(), label, sha256, path)
	return err
}

// AppendRevisionAndAudit records a successful revision, its audit event and
// persistent edge outcome in one transaction so callers never retain partial
// bookkeeping or claim the wrong applied generation.
func (s *Store) AppendRevisionAndAudit(
	ctx context.Context,
	label, sha256, path, action string,
	detail any,
	edge EdgeApplyRecord,
) error {
	b, userArg, ipArg, err := auditRecordArgs(ctx, detail)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO config_revisions(at, label, haproxy_sha256, content_path)
		VALUES($1,$2,$3,$4)`, now, label, sha256, path); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log(at, action, detail_json, user_name, source_ip)
		VALUES ($1,$2,$3,$4,$5)`, now, action, b, userArg, ipArg); err != nil {
		return err
	}
	edge.At = now
	if err := recordEdgeApply(ctx, tx, edge); err != nil {
		return err
	}
	return tx.Commit()
}

// ConfigRevision is one row in config_revisions (HAProxy cfg snapshot metadata).
type ConfigRevision struct {
	ID            int64
	At            time.Time
	Label         string
	HAProxySHA256 string
	ContentPath   string
}

// ListConfigRevisions returns the newest rows first (id DESC).
func (s *Store) ListConfigRevisions(ctx context.Context, limit int) ([]ConfigRevision, error) {
	if limit <= 0 {
		limit = 30
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, at, label, haproxy_sha256, content_path
		FROM config_revisions ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConfigRevision
	for rows.Next() {
		var r ConfigRevision
		var label sql.NullString
		if err := rows.Scan(&r.ID, &r.At, &label, &r.HAProxySHA256, &r.ContentPath); err != nil {
			return nil, err
		}
		r.Label = label.String
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetConfigRevision returns a single revision by primary key.
func (s *Store) GetConfigRevision(ctx context.Context, id int64) (ConfigRevision, error) {
	var r ConfigRevision
	var label sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, at, label, haproxy_sha256, content_path
		FROM config_revisions WHERE id = $1`, id).Scan(&r.ID, &r.At, &label, &r.HAProxySHA256, &r.ContentPath)
	if err != nil {
		return ConfigRevision{}, err
	}
	r.Label = label.String
	return r, nil
}

// ListCertificates returns all certificate rows.
func (s *Store) ListCertificates(ctx context.Context) ([]config.Certificate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+certificateColumns+` FROM certificates ORDER BY primary_domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCertificates(rows)
}

// certificateColumns is the column list scanCertificates expects, in order.
const certificateColumns = `id, primary_domain, san_json, mode, staging, acme_status, dns_provider, dns_credentials_env_file,
	pem_crt_path, pem_key_path, fullchain_path, not_before, not_after, last_error, created_at, updated_at,
	acme_attempts, acme_next_attempt_at`

func scanCertificates(rows *sql.Rows) ([]config.Certificate, error) {
	var out []config.Certificate
	for rows.Next() {
		var c config.Certificate
		var san []byte
		var pc, pk, fc, acmeSt, dnsP, dnsEnv, le sql.NullString
		var nb, na, next sql.NullTime
		if err := rows.Scan(&c.ID, &c.PrimaryDomain, &san, &c.Mode, &c.Staging, &acmeSt,
			&dnsP, &dnsEnv,
			&pc, &pk, &fc, &nb, &na, &le, &c.CreatedAt, &c.UpdatedAt,
			&c.ACMEAttempts, &next); err != nil {
			return nil, err
		}
		if next.Valid {
			t := next.Time
			c.ACMENextAttemptAt = &t
		}
		if len(san) > 0 {
			if err := json.Unmarshal(san, &c.SAN); err != nil {
				return nil, fmt.Errorf("decode certificate %q san_json: %w", c.ID, err)
			}
		}
		if acmeSt.Valid {
			c.ACMEStatus = acmeSt.String
		}
		if dnsP.Valid {
			c.DNSProvider = dnsP.String
		}
		if dnsEnv.Valid {
			c.DNSCredentialsEnvFile = dnsEnv.String
		}
		if pc.Valid {
			c.PEMCrtPath = pc.String
		}
		if pk.Valid {
			c.PEMKeyPath = pk.String
		}
		if fc.Valid {
			c.FullchainPath = fc.String
		}
		if nb.Valid {
			t := nb.Time
			c.NotBefore = &t
		}
		if na.Valid {
			t := na.Time
			c.NotAfter = &t
		}
		if le.Valid {
			c.LastError = le.String
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountApplicationsByCertificateID returns how many applications reference this certificate.
func (s *Store) CountApplicationsByCertificateID(ctx context.Context, certID string) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM applications WHERE certificate_id = $1`, certID).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// DeleteCertificate removes a certificate row by id.
func (s *Store) DeleteCertificate(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM certificates WHERE id = $1`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpsertCertificate inserts or updates a certificate record.
func (s *Store) UpsertCertificate(ctx context.Context, c *config.Certificate) error {
	now := time.Now().UTC()
	if c.ID == "" {
		c.ID = uuid.NewString()
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.ACMEStatus == "" {
		c.ACMEStatus = "ready"
	}
	var sanJSON any
	if len(c.SAN) > 0 {
		b, err := json.Marshal(c.SAN)
		if err != nil {
			return err
		}
		sanJSON = b
	}
	var nb, na any
	if c.NotBefore != nil {
		nb = *c.NotBefore
	}
	if c.NotAfter != nil {
		na = *c.NotAfter
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO certificates (
			id, primary_domain, san_json, mode, staging, acme_status, dns_provider, dns_credentials_env_file,
			pem_crt_path, pem_key_path, fullchain_path, not_before, not_after, last_error, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		ON CONFLICT (id) DO UPDATE SET
			primary_domain = EXCLUDED.primary_domain,
			san_json = EXCLUDED.san_json,
			mode = EXCLUDED.mode,
			staging = EXCLUDED.staging,
			acme_status = EXCLUDED.acme_status,
			dns_provider = EXCLUDED.dns_provider,
			dns_credentials_env_file = EXCLUDED.dns_credentials_env_file,
			pem_crt_path = EXCLUDED.pem_crt_path,
			pem_key_path = EXCLUDED.pem_key_path,
			fullchain_path = EXCLUDED.fullchain_path,
			not_before = EXCLUDED.not_before,
			not_after = EXCLUDED.not_after,
			last_error = EXCLUDED.last_error,
			updated_at = EXCLUDED.updated_at,
			acme_attempts = CASE WHEN EXCLUDED.acme_status = 'pending' THEN 0 ELSE certificates.acme_attempts END,
			acme_next_attempt_at = CASE WHEN EXCLUDED.acme_status = 'pending' THEN NULL ELSE certificates.acme_next_attempt_at END
	`, c.ID, c.PrimaryDomain, sanJSON, c.Mode, c.Staging, c.ACMEStatus,
		nullStrPtr(c.DNSProvider), nullStrPtr(c.DNSCredentialsEnvFile),
		nullStrPtr(c.PEMCrtPath), nullStrPtr(c.PEMKeyPath), nullStrPtr(c.FullchainPath),
		nb, na, nullStrPtr(c.LastError), c.CreatedAt, c.UpdatedAt)
	return err
}

// UpsertCertificateMetadata inserts operator-provided certificate metadata or
// updates only operator-owned columns. On conflict it deliberately leaves ACME
// status, retry state, validity, errors and generated PEM paths untouched so a
// concurrent worker completion cannot be overwritten by an API edit.
func (s *Store) UpsertCertificateMetadata(ctx context.Context, c *config.Certificate) error {
	now := time.Now().UTC()
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	c.CreatedAt = now
	c.UpdatedAt = now

	var sanJSON any
	if len(c.SAN) > 0 {
		b, err := json.Marshal(c.SAN)
		if err != nil {
			return err
		}
		sanJSON = b
	}
	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	if mode != "manual" && mode != "self-signed" {
		// Generated ACME paths are written only by CompleteCertificateACME.
		c.PEMCrtPath = ""
		c.PEMKeyPath = ""
		c.FullchainPath = ""
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO certificates (
			id, primary_domain, san_json, mode, staging, dns_provider, dns_credentials_env_file,
			pem_crt_path, pem_key_path, fullchain_path, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (id) DO UPDATE SET
			primary_domain = EXCLUDED.primary_domain,
			san_json = EXCLUDED.san_json,
			mode = EXCLUDED.mode,
			staging = EXCLUDED.staging,
			dns_provider = EXCLUDED.dns_provider,
			dns_credentials_env_file = EXCLUDED.dns_credentials_env_file,
			pem_crt_path = CASE WHEN EXCLUDED.mode IN ('manual', 'self-signed') THEN EXCLUDED.pem_crt_path ELSE certificates.pem_crt_path END,
			pem_key_path = CASE WHEN EXCLUDED.mode IN ('manual', 'self-signed') THEN EXCLUDED.pem_key_path ELSE certificates.pem_key_path END,
			fullchain_path = CASE WHEN EXCLUDED.mode IN ('manual', 'self-signed') THEN EXCLUDED.fullchain_path ELSE certificates.fullchain_path END,
			updated_at = EXCLUDED.updated_at
	`, c.ID, c.PrimaryDomain, sanJSON, mode, c.Staging,
		nullStrPtr(c.DNSProvider), nullStrPtr(c.DNSCredentialsEnvFile),
		nullStrPtr(c.PEMCrtPath), nullStrPtr(c.PEMKeyPath), nullStrPtr(c.FullchainPath),
		c.CreatedAt, c.UpdatedAt)
	return err
}

// --- IP allowlist (local) ---

// ListIPWLLocal returns all allowlist rows ordered by CIDR.
func (s *Store) ListIPWLLocal(ctx context.Context) ([]config.IPWLLocalEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, cidr, "comment", created_at FROM ipwl_local ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []config.IPWLLocalEntry
	for rows.Next() {
		var e config.IPWLLocalEntry
		var cm sql.NullString
		if err := rows.Scan(&e.ID, &e.CIDR, &cm, &e.CreatedAt); err != nil {
			return nil, err
		}
		if cm.Valid {
			e.Comment = cm.String
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertIPWLLocal inserts or updates a local allow entry.
func (s *Store) UpsertIPWLLocal(ctx context.Context, e *config.IPWLLocalEntry) error {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ipwl_local (id, cidr, "comment", created_at)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (id) DO UPDATE SET
			cidr = EXCLUDED.cidr,
			"comment" = EXCLUDED."comment"
	`, e.ID, e.CIDR, nullStrPtr(e.Comment), e.CreatedAt)
	return err
}

// DeleteIPWLLocal removes a row by id.
func (s *Store) DeleteIPWLLocal(ctx context.Context, id string) error {
	return s.deleteByID(ctx, `DELETE FROM ipwl_local WHERE id = $1`, id)
}

// --- IPBL ---

// ListIPBLLocal returns enabled and disabled entries.
func (s *Store) ListIPBLLocal(ctx context.Context) ([]config.IPBLLocalEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, cidr, COALESCE(note, ''), enabled, created_at, updated_at FROM ipbl_local ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []config.IPBLLocalEntry
	for rows.Next() {
		var e config.IPBLLocalEntry
		if err := rows.Scan(&e.ID, &e.CIDR, &e.Note, &e.Enabled, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertIPBLLocal inserts or updates a local deny entry.
func (s *Store) UpsertIPBLLocal(ctx context.Context, e *config.IPBLLocalEntry) error {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = uuid.NewString()
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `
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

// DeleteIPBLLocal removes a local entry.
func (s *Store) DeleteIPBLLocal(ctx context.Context, id string) error {
	return s.deleteByID(ctx, `DELETE FROM ipbl_local WHERE id = $1`, id)
}

// ListIPBLExternalSources returns configured download sources.
func (s *Store) ListIPBLExternalSources(ctx context.Context) ([]config.IPBLExternalSource, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, url, enabled, refresh_seconds, last_fetch_at, last_error, created_at, updated_at
		FROM ipbl_external_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []config.IPBLExternalSource
	for rows.Next() {
		var e config.IPBLExternalSource
		var lf sql.NullTime
		var le sql.NullString
		if err := rows.Scan(&e.ID, &e.Name, &e.URL, &e.Enabled, &e.RefreshSeconds, &lf, &le, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		if lf.Valid {
			t := lf.Time
			e.LastFetchAt = &t
		}
		if le.Valid {
			e.LastError = le.String
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertIPBLExternalSource inserts or updates an external list source.
func (s *Store) UpsertIPBLExternalSource(ctx context.Context, e *config.IPBLExternalSource) error {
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
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ipbl_external_sources (
			id, name, url, enabled, refresh_seconds, last_fetch_at, last_error, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,NULL,NULL,$6,$7)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			url = EXCLUDED.url,
			enabled = EXCLUDED.enabled,
			refresh_seconds = EXCLUDED.refresh_seconds,
			updated_at = EXCLUDED.updated_at
	`, e.ID, e.Name, e.URL, e.Enabled, e.RefreshSeconds, e.CreatedAt, e.UpdatedAt)
	return err
}

// DeleteIPBLExternalSource removes a source, or returns sql.ErrNoRows. Its
// saved feed copy is forgotten by the next sync or apply.
func (s *Store) DeleteIPBLExternalSource(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM ipbl_external_sources WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// TouchIPBLSourceFetch updates fetch metadata for a source.
func (s *Store) TouchIPBLSourceFetch(ctx context.Context, id string, fetchAt time.Time, fetchErr string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE ipbl_external_sources SET last_fetch_at = $2, last_error = $3, updated_at = $4 WHERE id = $1`,
		id, fetchAt, nullStrPtr(fetchErr), time.Now().UTC())
	return err
}

// --- Blocked User-Agent patterns ---

// ListBlockedUserAgents returns all rows ordered by pattern.
func (s *Store) ListBlockedUserAgents(ctx context.Context) ([]config.BlockedUserAgent, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, pattern, "comment", created_at FROM blocked_user_agents ORDER BY pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []config.BlockedUserAgent
	for rows.Next() {
		var e config.BlockedUserAgent
		var cm sql.NullString
		if err := rows.Scan(&e.ID, &e.Pattern, &cm, &e.CreatedAt); err != nil {
			return nil, err
		}
		if cm.Valid {
			e.Comment = cm.String
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertBlockedUserAgent inserts or updates a pattern row.
func (s *Store) UpsertBlockedUserAgent(ctx context.Context, e *config.BlockedUserAgent) error {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO blocked_user_agents (id, pattern, "comment", created_at)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (id) DO UPDATE SET
			pattern = EXCLUDED.pattern,
			"comment" = EXCLUDED."comment"
	`, e.ID, strings.TrimSpace(e.Pattern), nullStrPtr(e.Comment), e.CreatedAt)
	return err
}

// DeleteBlockedUserAgent removes a row by id.
func (s *Store) DeleteBlockedUserAgent(ctx context.Context, id string) error {
	return s.deleteByID(ctx, `DELETE FROM blocked_user_agents WHERE id = $1`, id)
}

// FactoryReset removes all configuration rows (destructive). Schema and the
// edge-state singleton are kept. The reset advances the desired generation and
// clears applied truth because the current edge may still serve old artifacts.
func (s *Store) FactoryReset(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT quote_ident(tablename)
		FROM pg_tables
		WHERE schemaname = current_schema() AND tablename NOT IN ('schema_migrations', 'edge_state')
		ORDER BY tablename`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(tables) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "TRUNCATE "+strings.Join(tables, ", ")+" RESTART IDENTITY CASCADE"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE edge_state
		SET saved_generation = saved_generation + 1, applied_generation = NULL,
		    last_apply_outcome = NULL, last_apply_at = NULL,
		    last_apply_revision_sha = NULL, last_apply_error_code = NULL
		WHERE singleton = 1`); err != nil {
		return err
	}
	return tx.Commit()
}

// deleteByID runs a single-row delete and returns sql.ErrNoRows when no row
// had that id, so handlers can answer 404 instead of a silent 204.
func (s *Store) deleteByID(ctx context.Context, query, id string) error {
	res, err := s.db.ExecContext(ctx, query, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}
