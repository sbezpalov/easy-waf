// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/easy-waf/easy-waf"
	"github.com/easy-waf/easy-waf/internal/auth"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/crowdsec"
	"github.com/easy-waf/easy-waf/internal/engine"
	"github.com/easy-waf/easy-waf/internal/envflag"
	"github.com/easy-waf/easy-waf/internal/geoip"
	"github.com/easy-waf/easy-waf/internal/host/hosttime"
	"github.com/easy-waf/easy-waf/internal/ipbl"
	"github.com/easy-waf/easy-waf/internal/metrics"
	"github.com/easy-waf/easy-waf/internal/mgmttls"
	"github.com/easy-waf/easy-waf/internal/profiles"
	"github.com/easy-waf/easy-waf/internal/store"
)

// Server exposes REST API for the UI and automation.
type Server struct {
	Eng          *engine.Engine
	JWTSecret    []byte
	MCPAPIToken  auth.StaticToken
	mcpTransport http.Handler
	// LoginRL optional per-IP login rate limiter (nil skips limiting).
	LoginRL *LoginRateLimiter
	// MCPRateLimiter optional per-client/per-token limiter for diagnostics and OAuth MCP traffic (nil skips limiting).
	MCPRateLimiter *LoginRateLimiter
	// MgmtTLS optional: when set, PUT /settings/management-tls replaces cert on disk and in-memory (HTTPS listener).
	MgmtTLS         *mgmttls.Manager
	MgmtTLSCertPath string
	MgmtTLSKeyPath  string
	HAProxyMetrics  *metrics.HAProxyCollector
	statsOnce       sync.Once
	Prom            *metrics.PrometheusExporter
	bundleBackend   configBundleBackend
}

func (s *Server) Router() chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(securityHeaders)
	r.Use(limitRequestBody(maxAPIRequestBodyBytes, geoipDatabaseUploadPath))
	// Forwarding headers apply only when the TCP peer is a trusted proxy (loopback by default); see docs/SECURITY.md.
	r.Use(TrustedRealIP(TrustedProxyCIDRs()))
	r.Use(s.managementACL)
	r.Use(middleware.RequestLogger(&managementLogFormatter{middleware.DefaultLogFormatter{
		Logger: log.New(os.Stdout, "", log.LstdFlags), NoColor: true,
	}}))
	r.Use(middleware.Recoverer)
	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	// /health says the process is up; /health/ready also says it can reach
	// PostgreSQL, so a probe can tell a live API from a useful one.
	r.Get("/health/ready", s.handleReady)
	r.Get("/help/backup-restore.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, easywaf.RecoveryGuide())
	})
	r.Handle("/metrics", s.metricsHandler())

	if s.MCPAPIToken.Enabled() {
		s.mcpTransport = s.managementMCPTransport()
	}
	s.mountOAuth(r)
	r.Route("/api/v1", func(r chi.Router) {
		r.Use(RequireXHR)
		if s.MCPAPIToken.Enabled() {
			s.mountMCPDiagnostics(r)
		}
		r.Get("/auth/status", s.handleAuthStatus)
		r.Post("/auth/login", s.handleLogin)
		r.Post("/auth/enroll", s.handleEnroll)
		r.Group(func(r chi.Router) {
			r.Use(auth.Session(s.Eng.Store, s.JWTSecret))
			r.Use(attachAuditRequestMeta)
			r.Use(s.auditHTTPMutations)
			r.Get("/auth/me", s.handleAuthMe)
			r.Post("/auth/logout", s.handleLogout)
			r.Post("/auth/change-password", s.handleChangePassword)
			r.Group(func(r chi.Router) {
				r.Use(auth.PasswordChangeGate)
				r.Use(auth.ReadOnlyGate)
				r.Post("/auth/confirm", s.handleConfirmPassword)
				r.Get("/status", s.handleStatus)
				r.Get("/about", s.handleAbout)
				r.Get("/edge/status", s.handleEdgeStatus)
				r.Get("/integrations/mcp/status", s.handleMCPServiceStatus)
				r.With(auth.RequireAdmin).Get("/integrations/mcp/grants", s.oauthGrants)
				r.With(auth.RequireAdmin, auth.RequireStepUp(stepUpWindow)).Patch("/integrations/mcp/grants/{id}", s.oauthGrantLifetime)
				r.With(auth.RequireAdmin, auth.RequireStepUp(stepUpWindow)).Post("/integrations/mcp/approve", s.oauthApprove)
				r.With(auth.RequireAdmin).Post("/integrations/mcp/deny", s.oauthDeny)
				r.With(auth.RequireAdmin, auth.RequireStepUp(stepUpWindow)).Delete("/integrations/mcp/grants/{id}", s.oauthRevoke)
				r.Get("/system/services", s.listSystemServices)
				r.Get("/profiles", s.handleProfiles)
				r.Get("/security/modes", s.listSecurityModes)
				r.Get("/applications", s.listApps)
				r.Get("/applications/{id}", s.getApp)
				r.Get("/applications/{id}/diagnostics", s.getApplicationDiagnostics)
				r.Get("/applications/{id}/security", s.getAppSecurity)
				r.Get("/certificates/summary", s.listCertsSummary)
				r.Get("/certificates", s.listCerts)
				r.Get("/revisions", s.listRevisions)
				r.Get("/integrations/crowdsec", s.crowdsecStatus)
				r.Get("/integrations/crowdsec/decisions", s.crowdsecDecisions)
				r.Get("/integrations/fail2ban", s.fail2banOverview)
				r.Get("/integrations/fail2ban/jails/{jail}", s.fail2banJailStatus)
				r.Get("/settings", s.getSettings)
				r.With(auth.RequireAdmin).Get("/settings/management-identity", s.managementIdentity)
				r.Post("/notify/test", s.notifyTest)

				r.Get("/ipbl/local", s.listIPBLLocal)
				r.Get("/ipbl/sources", s.listIPBLSources)
				r.Get("/ipwl/local", s.listIPWLLocal)
				r.Get("/security/blocked", s.listBlocked)
				r.Get("/security/monitor", s.listMonitorEvents)
				r.Get("/security/policy-matches", s.listPolicyMatches)
				r.Get("/security/blocked-ua", s.listBlockedUA)
				r.Get("/geoip/lookup", s.geoipLookup)
				r.Get("/geoip/stats", s.geoipStats)
				r.Get("/geoip/providers", s.geoipListProviders)
				r.Get("/stats/haproxy", s.handleStatsHAProxy)
				r.Get("/stats/summary", s.handleStatsSummary)
				r.Get("/audit", s.listAudit)
				r.With(auth.RequireAdmin).Get("/panel-users", s.listPanelUsers)
				r.With(auth.RequireAdmin).Get("/config/export", s.exportConfigBundle)

				// Trust-boundary / outage-capable writes: stolen admin JWT must
				// not widen management ACL, rebuild the edge, or dump diagnostics
				// without a fresh password confirmation.
				r.Group(func(r chi.Router) {
					r.Use(auth.RequireStepUp(stepUpWindow))

					r.Post("/applications", s.upsertApp)
					r.Delete("/applications/{id}", s.deleteApp)
					r.Post("/applications/{id}/maintenance", s.postAppMaintenance)
					r.Put("/applications/{id}/security", s.putAppSecurity)
					r.Patch("/applications/{id}/security", s.patchAppSecurity)
					r.Post("/applications/{id}/security/mode", s.postAppSecurityMode)
					r.Post("/certificates", s.upsertCert)
					r.Delete("/certificates/{id}", s.deleteCert)
					r.Post("/certificates/{id}/request-issue", s.requestCertIssue)

					r.Post("/apply", s.apply)
					r.Post("/revisions/{id}/rollback", s.postRevisionRollback)

					r.Post("/integrations/crowdsec/decisions", s.crowdsecAddDecision)
					r.Delete("/integrations/crowdsec/decisions/{id}", s.crowdsecDeleteDecision)
					r.Post("/integrations/fail2ban/unban", s.fail2banUnban)

					r.Put("/settings", s.putSettings)
					r.Patch("/settings", s.patchSettings)
					// Its own step-up group already; kept here with the other
					// settings writes so a stolen token cannot replace the TLS
					// cert that intercepts the confirm password itself.
					r.Put("/settings/management-tls", s.putManagementTLS)
					r.With(auth.RequireAdmin).Put("/settings/management-identity", s.managementIdentity)
					r.With(auth.RequireAdmin).Delete("/settings/management-identity", s.managementIdentity)

					r.Post("/ipbl/local", s.upsertIPBLLocal)
					r.Delete("/ipbl/local/{id}", s.deleteIPBLLocal)
					r.Post("/ipbl/sources", s.upsertIPBLSource)
					r.Delete("/ipbl/sources/{id}", s.deleteIPBLSource)
					r.Post("/ipbl/sync", s.syncIPBL)

					r.Post("/ipwl/local", s.upsertIPWLLocal)
					r.Delete("/ipwl/local/{id}", s.deleteIPWLLocal)

					r.Post("/security/blocked-ua", s.addBlockedUA)
					r.Delete("/security/blocked-ua/{id}", s.deleteBlockedUA)

					r.Post("/geoip/reload", s.geoipReload)
					r.Post("/geoip/database", s.geoipUploadDatabase)

					r.Group(func(r chi.Router) {
						r.Use(auth.RequireAdmin)
						r.Post("/panel-users", s.createPanelUser)
						r.Patch("/panel-users/{username}", s.patchPanelUser)
						r.Post("/panel-users/{username}/reset-password", s.resetPanelUserPassword)
						r.Delete("/panel-users/{username}", s.deletePanelUser)
						r.Delete("/panel-users/{username}/totp", s.resetPanelUserTOTP)
						r.Post("/diagnostics/bundle", s.postDiagnosticsBundle)
						r.Post("/config/import", s.importConfigBundle)
					})

					r.Post("/auth/totp/setup", s.totpSetup)
					r.Post("/auth/totp/disable", s.totpDisable)
				})

				r.Post("/auth/totp/enable", s.totpEnable)

				s.mountHostRoutes(r)
			})
		})
	})
	return r
}

// metricsToken locks /metrics behind a dedicated bearer token when Prometheus
// is enabled. Prometheus cannot present a session JWT, hence a separate static
// token rather than the normal auth middleware. Without a configured token,
// scrapes fail closed (management CIDR alone is not enough).
var metricsToken = auth.LoadStaticToken("EASY_WAF_METRICS_TOKEN", 16)

func (s *Server) metricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !s.Eng.Settings().PrometheusEnabled || s.Prom == nil {
			http.NotFound(w, r)
			return
		}
		if !metricsToken.Enabled() {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "metrics token required"})
			return
		}
		raw := auth.AuthorizationCredential(r.Header.Get("Authorization"))
		if !metricsToken.Matches(raw) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		s.Prom.Handler().ServeHTTP(w, r)
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"state_dir": s.Eng.StateDir,
		"version":   easywaf.Version(),
		"timezone":  hosttime.CurrentTimezone(),
	})
}

// profileJSON is the API shape of profiles.Profile, which has no JSON tags
// and used to come out with PascalCase keys and nanosecond durations.
type profileJSON struct {
	Name                string             `json:"name"`
	Description         string             `json:"description"`
	RateLimitRPS        int                `json:"rate_limit_rps"`
	RateLimitBurst      int                `json:"rate_limit_burst"`
	ConnectTimeoutMS    int64              `json:"connect_timeout_ms"`
	ServerTimeoutMS     int64              `json:"server_timeout_ms"`
	HTTPKeepAlive       bool               `json:"http_keep_alive"`
	BlockPaths          []string           `json:"block_paths"`
	ExtraBlockedMethods []string           `json:"extra_blocked_methods"`
	GeoDefaultDeny      bool               `json:"geo_default_deny"`
	Notes               string             `json:"notes,omitempty"`
	MaxBodyBytes        int64              `json:"max_body_bytes"`
	BlockMultipart      bool               `json:"block_multipart"`
	PathPolicy          *config.PathPolicy `json:"path_policy,omitempty"`
}

func (s *Server) handleProfiles(w http.ResponseWriter, _ *http.Request) {
	out := map[string]profileJSON{}
	for k, v := range profiles.All() {
		row := profileJSON{
			Name:                string(v.Name),
			Description:         v.Description,
			RateLimitRPS:        v.RateLimitRPS,
			RateLimitBurst:      v.RateLimitBurst,
			ConnectTimeoutMS:    v.ConnectTimeout.Milliseconds(),
			ServerTimeoutMS:     v.ServerTimeout.Milliseconds(),
			HTTPKeepAlive:       v.HTTPKeepAlive,
			BlockPaths:          nonNil(v.BlockPaths),
			ExtraBlockedMethods: nonNil(v.ExtraBlockedMethods),
			GeoDefaultDeny:      v.GeoDefaultDeny,
			Notes:               v.Notes,
			MaxBodyBytes:        v.MaxBodyBytes,
			BlockMultipart:      v.BlockMultipart,
		}
		if k == profiles.HAMCP {
			preset := profiles.HAMCPPathPolicy()
			row.PathPolicy = &preset
		}
		out[string(k)] = row
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listApps(w http.ResponseWriter, r *http.Request) {
	apps, err := s.Eng.Store.ListApplications(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(apps))
}

func (s *Server) getApp(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	a, ok := s.loadApplication(w, r, id)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) upsertApp(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var payload struct {
		config.Application
		Enabled            *bool      `json:"enabled"`
		Maintenance        *bool      `json:"maintenance"`
		CompressionEnabled *bool      `json:"compression_enabled"`
		BackendH2          *bool      `json:"backend_h2"`
		HealthPath         *string    `json:"health_path"`
		PathPrefix         *string    `json:"path_prefix"`
		ExpectedUpdatedAt  *time.Time `json:"expected_updated_at"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a := payload.Application
	if payload.HealthPath != nil {
		a.HealthPath = strings.TrimSpace(*payload.HealthPath)
	}
	if payload.PathPrefix != nil {
		a.PathPrefix = *payload.PathPrefix
	}
	var present map[string]json.RawMessage
	_ = json.Unmarshal(raw, &present)
	if _, err := profiles.Resolve(a.Profile); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	config.NormalizeListenMode(&a)
	normalizeRequestSecurity(&a.Security)
	if config.ListenModeRequiresCertificate(a.ListenMode) && strings.TrimSpace(a.CertificateID) == "" {
		http.Error(w, "certificate_id is required for listen_mode "+a.ListenMode, http.StatusBadRequest)
		return
	}
	if err := validateAppHostnames(&a); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if payload.ExpectedUpdatedAt != nil && (a.ID == "" || payload.ExpectedUpdatedAt.IsZero()) {
		http.Error(w, "expected_updated_at requires an application id and a nonzero timestamp", http.StatusBadRequest)
		return
	}

	r, releaseMutation, ok := s.beginApplicationMutation(w, r)
	if !ok {
		return
	}
	defer releaseMutation()

	var old config.Application
	haveOld := false
	if strings.TrimSpace(a.ID) != "" {
		prev, err := s.Eng.Store.GetApplication(r.Context(), a.ID)
		if err == nil {
			old = prev
			haveOld = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			writeInternalError(w, err)
			return
		}
	}
	if expected := payload.ExpectedUpdatedAt; expected != nil && (!haveOld || !old.UpdatedAt.Equal(*expected)) {
		writeApplicationChanged(w)
		return
	}

	if haveOld && strings.TrimSpace(a.BackendTLSVerify) == "" {
		a.BackendTLSVerify = old.BackendTLSVerify
		a.BackendTLSCAFile = old.BackendTLSCAFile
		a.BackendTLSServerName = old.BackendTLSServerName
	}
	if haveOld && a.MaintenanceBypassCIDRs == nil {
		a.MaintenanceBypassCIDRs = old.MaintenanceBypassCIDRs
	}
	if payload.Maintenance != nil {
		a.Maintenance = *payload.Maintenance
	} else if haveOld {
		a.Maintenance = old.Maintenance
	}
	if payload.CompressionEnabled != nil {
		a.CompressionEnabled = *payload.CompressionEnabled
	} else if haveOld {
		a.CompressionEnabled = old.CompressionEnabled
	}
	if payload.BackendH2 != nil {
		a.BackendH2 = *payload.BackendH2
	} else if haveOld {
		a.BackendH2 = old.BackendH2
	}
	// An older client that does not know forward auth must not switch it off.
	if _, ok := present["forward_auth_url"]; haveOld && !ok {
		a.ForwardAuthURL = old.ForwardAuthURL
	}
	if haveOld && a.ForwardAuthBypassCIDRs == nil {
		a.ForwardAuthBypassCIDRs = old.ForwardAuthBypassCIDRs
	}
	if haveOld && a.BackendServers == nil {
		a.BackendServers = old.BackendServers
		a.BackendBalance = old.BackendBalance
	}
	config.NormalizeBackendTLS(&a)
	if err := validateBackendTLS(s.Eng.StateDir, &a); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if haveOld {
		// The row keeps its original created_at (the upsert never updates
		// it); report that rather than whatever the client sent or omitted.
		a.CreatedAt = old.CreatedAt
		a.Enabled = old.Enabled
		if payload.HealthPath == nil {
			a.HealthPath = old.HealthPath
		}
		if payload.PathPrefix == nil {
			a.PathPrefix = old.PathPrefix
		}
	}
	if payload.Enabled != nil {
		a.Enabled = *payload.Enabled
	}
	if strings.TrimSpace(a.ID) == "" {
		a.ID = uuid.NewString()
	}
	var previousPolicy *config.PathPolicy
	if haveOld {
		previousPolicy = old.PathPolicy
	}
	a.PathPolicy = profiles.ResolvePathPolicy(a.Profile, a.PathPolicy, previousPolicy)
	if err := config.ValidatePathPolicy(a.PathPolicy); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	policyJSON, supplied := present["policy_rules"]
	if supplied && strings.TrimSpace(string(policyJSON)) == "null" {
		http.Error(w, "policy_rules must be an array", http.StatusBadRequest)
		return
	}
	if haveOld && !supplied {
		a.PolicyRules = old.PolicyRules
	}
	if err := config.ValidatePublicationRules(a.PolicyRules); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	chJSON, chSupplied := present["custom_response_headers"]
	if chSupplied && strings.TrimSpace(string(chJSON)) == "null" {
		http.Error(w, "custom_response_headers must be an array", http.StatusBadRequest)
		return
	}
	if haveOld && !chSupplied {
		a.CustomResponseHeaders = old.CustomResponseHeaders
	}
	if err := config.ValidateCustomResponseHeaders(a.CustomResponseHeaders); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	restoreTokens, err := config.SyncEdgeTokens(s.Eng.StateDir, a.ID, a.PathPolicy, previousPolicy)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Eng.Store.UpsertApplication(r.Context(), &a); err != nil {
		_ = restoreTokens()
		writeInternalError(w, err)
		return
	}
	undoDB := s.restoreApplication(old)
	if !haveOld {
		newID := a.ID
		undoDB = func(ctx context.Context) error { return s.Eng.Store.DeleteApplication(ctx, newID) }
	}
	undo := func(ctx context.Context) error {
		if err := undoDB(ctx); err != nil {
			return err
		}
		return restoreTokens()
	}
	if err := s.applyOrUndo(r.Context(), w, "api-application", undo); err != nil {
		writeApplyRejected(w, err)
		return
	}
	if haveOld && old.ListenMode != a.ListenMode {
		detail := map[string]any{
			"app_id":   a.ID,
			"app_name": a.Name,
			"from":     old.ListenMode,
			"to":       a.ListenMode,
		}
		if a.ListenMode == "http_only" || old.ListenMode == "http_only" {
			detail["severity"] = "warn"
		}
		_ = s.Eng.Store.AppendAudit(r.Context(), "app_listen_mode_changed", detail)
	}
	if a.BackendHTTPS && a.BackendTLSVerify == config.BackendTLSVerifyNone {
		_ = s.Eng.Store.AppendAudit(r.Context(), "backend_tls_verify_disabled", map[string]any{
			"app_id":   a.ID,
			"app_name": a.Name,
			"warning":  "HTTPS backend certificate verification is disabled (legacy override)",
		})
		writeJSON(w, http.StatusOK, struct {
			config.Application
			Warning string `json:"warning,omitempty"`
		}{
			Application: a,
			Warning:     "HTTPS backend TLS verification is disabled (legacy override); prefer backend_tls_verify=required with a system or managed CA",
		})
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) deleteApp(w http.ResponseWriter, r *http.Request) {
	r, old, releaseMutation, ok := s.beginExistingApplicationMutation(w, r)
	if !ok {
		return
	}
	defer releaseMutation()
	if err := s.Eng.Store.DeleteApplication(r.Context(), old.ID); err != nil {
		writeInternalError(w, err)
		return
	}
	if err := s.applyOrUndo(r.Context(), w, "api-application-delete", s.restoreApplication(old)); err != nil {
		writeApplyRejected(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listCerts(w http.ResponseWriter, r *http.Request) {
	c, err := s.Eng.Store.ListCertificates(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(c))
}

func (s *Server) listCertsSummary(w http.ResponseWriter, r *http.Request) {
	certs, err := s.Eng.Store.ListCertificates(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	resp := BuildCertificateSummaryResponse(certs, time.Now().UTC())
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) deleteCert(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	n, err := s.Eng.Store.CountApplicationsByCertificateID(r.Context(), id)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	if n > 0 {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": fmt.Sprintf("%d application(s) still reference this certificate; detach or delete them first", n),
		})
		return
	}
	if err := s.Eng.Store.DeleteCertificate(r.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeInternalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type certificateUpsertRequest struct {
	ID                    string   `json:"id"`
	PrimaryDomain         string   `json:"primary_domain"`
	SAN                   []string `json:"san,omitempty"`
	Mode                  string   `json:"mode"`
	DNSProvider           string   `json:"dns_provider,omitempty"`
	DNSCredentialsEnvFile string   `json:"dns_credentials_env_file,omitempty"`
	Staging               bool     `json:"staging"`
	// Manual certificates may point at operator-provided PEMs. For ACME
	// certificates these fields are ignored on create and preserved on update;
	// only the worker may replace generated paths.
	PEMCrtPath    string `json:"pem_crt_path,omitempty"`
	PEMKeyPath    string `json:"pem_key_path,omitempty"`
	FullchainPath string `json:"fullchain_path,omitempty"`
}

func (s *Server) upsertCert(w http.ResponseWriter, r *http.Request) {
	var body certificateUpsertRequest
	if err := decodeJSONRequest(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if strings.TrimSpace(body.PrimaryDomain) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "primary_domain required"})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	switch mode {
	case "http-01", "dns-01", "self-signed", "manual":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be http-01, dns-01, self-signed or manual"})
		return
	}
	requested := config.Certificate{
		ID:                    body.ID,
		PrimaryDomain:         body.PrimaryDomain,
		SAN:                   body.SAN,
		Mode:                  mode,
		DNSProvider:           body.DNSProvider,
		DNSCredentialsEnvFile: body.DNSCredentialsEnvFile,
		Staging:               body.Staging,
		PEMCrtPath:            body.PEMCrtPath,
		PEMKeyPath:            body.PEMKeyPath,
		FullchainPath:         body.FullchainPath,
	}
	// Paths as well as the ID: they are written into the crt-list, where a
	// newline is a second entry and an SNI filter on it can capture every vhost.
	if err := config.ValidateCertificateRenderSafety(&requested); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	c := requested
	normalizeDNSProvider(&c)
	if err := validateCertificateDNS(s.Eng.StateDir, c); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.Eng.Store.UpsertCertificateMetadata(r.Context(), &c); err != nil {
		writeInternalError(w, err)
		return
	}
	stored, err := s.findCertificate(r.Context(), c.ID)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stored)
}

func (s *Server) apply(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, longOpWriteDeadline)
	var body struct {
		Label string `json:"label"`
	}
	if err := decodeJSONRequest(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeClientError(w, http.StatusBadRequest, "invalid json", err)
		return
	}
	if err := config.ValidateRevisionLabel(body.Label); err != nil {
		writeClientError(w, http.StatusBadRequest, "invalid label", err)
		return
	}
	ctx, cancel := applyContext(r.Context())
	defer cancel()
	if err := s.Eng.Apply(ctx, body.Label); err != nil {
		if s.Prom != nil {
			s.Prom.IncApplyError()
		}
		writeApplyRejected(w, err)
		return
	}
	if s.Prom != nil {
		s.Prom.IncApply()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
}

// crowdsecLAPIClient uses /etc/easy-waf/easy-waf.env (systemd EnvironmentFile) when set,
// so a stale DB key after install/bootstrap does not cause 403 until settings are re-saved.
//
// A LAPI URL the destination policy rejects is reported as an error. It used
// to be indistinguishable from no URL at all: the status said "not
// configured" and the decision list was an empty 200, hiding the problem.
func (s *Server) crowdsecLAPIClient() (crowdsec.Client, error) {
	url := strings.TrimSpace(s.Eng.Settings().CrowdSecLAPIURL)
	if v := strings.TrimSpace(os.Getenv("CROWDSEC_LAPI_URL")); v != "" {
		url = v
	}
	if url == "" {
		url = "http://127.0.0.1:8080/"
	}
	if _, err := crowdsec.ValidateLAPIURL(url, nil); err != nil {
		return crowdsec.Client{}, fmt.Errorf("crowdsec lapi url rejected: %w", err)
	}
	key := strings.TrimSpace(s.Eng.Settings().CrowdSecLAPIKey)
	if v := strings.TrimSpace(os.Getenv("CROWDSEC_LAPI_KEY")); v != "" {
		key = v
	}
	return crowdsec.Client{BaseURL: url, APIKey: key}, nil
}

func (s *Server) crowdsecStatus(w http.ResponseWriter, r *http.Request) {
	c, err := s.crowdsecLAPIClient()
	if err != nil {
		writeJSON(w, http.StatusOK, crowdsec.Status{Reachable: false, LastMessage: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, c.Ping(r.Context()))
}

func (s *Server) crowdsecDecisions(w http.ResponseWriter, r *http.Request) {
	c, err := s.crowdsecLAPIClient()
	if err != nil {
		writeCrowdsecDecisionError(w, err)
		return
	}
	raw, err := c.DecisionsSample(r.Context())
	if err != nil {
		writeCrowdsecDecisionError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// settingsAPIJSON is the JSON shape for settings API responses: never exposes CrowdSecLAPIKey (json:"-"),
// or notification bearer credentials/webhook URLs, adding *_set booleans instead.
type settingsAPIJSON struct {
	config.GlobalSettings
	CrowdSecLAPIKeySet bool `json:"crowdsec_lapi_key_set"`
	// Shadow credential fields so stored tokens/webhook URLs are never returned.
	NotifyWebhookURL           string `json:"notify_webhook_url,omitempty"`
	NotifyWebhookURLSet        bool   `json:"notify_webhook_url_set"`
	NotifyTelegramBotToken     string `json:"notify_telegram_bot_token,omitempty"`
	NotifyTelegramBotTokenSet  bool   `json:"notify_telegram_bot_token_set"`
	NotifyNtfyToken            string `json:"notify_ntfy_token,omitempty"`
	NotifyNtfyTokenSet         bool   `json:"notify_ntfy_token_set"`
	NotifyDiscordWebhookURL    string `json:"notify_discord_webhook_url,omitempty"`
	NotifyDiscordWebhookURLSet bool   `json:"notify_discord_webhook_url_set"`
}

func (s *Server) writeSettingsResponse(w http.ResponseWriter, code int, gs config.GlobalSettings) {
	writeJSON(w, code, settingsAPIJSON{
		GlobalSettings:     gs,
		CrowdSecLAPIKeySet: strings.TrimSpace(gs.CrowdSecLAPIKey) != "",

		NotifyWebhookURLSet:        strings.TrimSpace(gs.NotifyWebhookURL) != "",
		NotifyTelegramBotTokenSet:  strings.TrimSpace(gs.NotifyTelegramBotToken) != "",
		NotifyNtfyTokenSet:         strings.TrimSpace(gs.NotifyNtfyToken) != "",
		NotifyDiscordWebhookURLSet: strings.TrimSpace(gs.NotifyDiscordWebhookURL) != "",
	})
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	s.writeSettingsResponse(w, http.StatusOK, s.Eng.Settings())
}

func (s *Server) putManagementTLS(w http.ResponseWriter, r *http.Request) {
	if s.MgmtTLS == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "HTTPS management is disabled (EASY_WAF_MANAGEMENT_HTTPS=0)"})
		return
	}
	var body struct {
		CertificatePEM string `json:"certificate_pem"`
		PrivateKeyPEM  string `json:"private_key_pem"`
	}
	if err := decodeJSONRequest(r, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(body.CertificatePEM) == "" || strings.TrimSpace(body.PrivateKeyPEM) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "certificate_pem and private_key_pem required"})
		return
	}
	if err := s.MgmtTLS.Store(s.MgmtTLSCertPath, s.MgmtTLSKeyPath, []byte(body.CertificatePEM), []byte(body.PrivateKeyPEM)); err != nil {
		if errors.Is(err, mgmttls.ErrInvalidPEMPair) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) patchSettings(w http.ResponseWriter, r *http.Request) {
	s.mergeAndPersistSettings(w, r)
}

func (s *Server) putSettings(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Allow", "GET, PATCH")
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
		"error": "use PATCH /api/v1/settings",
	})
}

// mergeAndPersistSettings reads the body as a JSON object and merges it over current settings.
// Omitted keys keep existing values (PATCH semantics).
func (s *Server) mergeAndPersistSettings(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSONBody(w, r)
	if !ok {
		return
	}
	// Merge over the stored settings, not this process's copy, so a change
	// made meanwhile (admin CLI, another API instance) is not overwritten.
	var badRequest bool
	gs, err := s.Eng.UpdateSettings(r.Context(), func(cur config.GlobalSettings) (config.GlobalSettings, error) {
		gs, err := config.ApplySettingsJSONPatch(cur, body)
		if err == nil {
			if gs.CrowdSecLAPIKey == "" {
				gs.CrowdSecLAPIKey = cur.CrowdSecLAPIKey
			}
			if gs.ACMEEmail == "" {
				gs.ACMEEmail = cur.ACMEEmail
			}
			if gs.ManagementAllowedCIDRs == nil {
				gs.ManagementAllowedCIDRs = cur.ManagementAllowedCIDRs
			}
			err = ValidateManagementCIDRs(gs.ManagementAllowedCIDRs)
		}
		if err == nil {
			err = validateGeoIPSettings(gs)
		}
		if err == nil {
			err = validateRuntimeSettings(gs)
		}
		badRequest = err != nil
		return gs, err
	})
	if err != nil {
		if badRequest {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeInternalError(w, err)
		return
	}
	s.writeSettingsResponse(w, http.StatusOK, gs)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// maybeAutoApply renders and reloads HAProxy after API mutations so the edge matches the database.
// Set EASY_WAF_NO_AUTO_APPLY=1 to skip (e.g. DB-only tooling); use POST /api/v1/apply manually instead.
func (s *Server) maybeAutoApply(ctx context.Context, label string) (bool, error) {
	if envflag.Enabled("EASY_WAF_NO_AUTO_APPLY") {
		return false, nil
	}
	ctx, cancel := applyContext(ctx)
	defer cancel()
	if err := s.Eng.Apply(ctx, label); err != nil {
		if s.Prom != nil {
			s.Prom.IncApplyError()
		}
		return false, err
	}
	if s.Prom != nil {
		s.Prom.IncApply()
	}
	return true, nil
}

func (s *Server) listIPBLLocal(w http.ResponseWriter, r *http.Request) {
	list, err := s.Eng.Store.ListIPBLLocal(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(list))
}

func (s *Server) upsertIPBLLocal(w http.ResponseWriter, r *http.Request) {
	e := config.IPBLLocalEntry{Enabled: true} // an omitted "enabled" means on
	if err := decodeJSONRequest(r, &e); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Validated like the allowlist: an invalid entry used to be stored and
	// then silently dropped from the map.
	e.CIDR = strings.TrimSpace(e.CIDR)
	if e.CIDR == "" {
		http.Error(w, "cidr required", http.StatusBadRequest)
		return
	}
	if err := validateIPOrCIDR(e.CIDR); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Eng.Store.UpsertIPBLLocal(r.Context(), &e); err != nil {
		writeInternalError(w, err)
		return
	}
	// The stored row, not the request: created_at is the server's.
	list, err := s.Eng.Store.ListIPBLLocal(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	for _, stored := range list {
		if stored.ID == e.ID {
			writeJSON(w, http.StatusOK, stored)
			return
		}
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) deleteIPBLLocal(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.Eng.Store.DeleteIPBLLocal(r.Context(), id); err != nil {
		writeDeleteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ipblSourceRequest is the write contract for an external feed source.
// AuthToken distinguishes absent (keep the stored token) from empty (clear
// it); the stored token is never readable back.
type ipblSourceRequest struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	URL            string  `json:"url"`
	Enabled        *bool   `json:"enabled"`
	RefreshSeconds int     `json:"refresh_seconds"`
	DropPrivate    bool    `json:"drop_private"`
	AuthToken      *string `json:"auth_token"`
}

// ipblSourceResponse is the read contract: auth_token_set reports whether a
// token is stored; the token itself never leaves the server.
type ipblSourceResponse struct {
	CachedEntries  *int       `json:"cached_entries,omitempty"`
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	URL            string     `json:"url"`
	Enabled        bool       `json:"enabled"`
	RefreshSeconds int        `json:"refresh_seconds"`
	DropPrivate    bool       `json:"drop_private"`
	AuthTokenSet   bool       `json:"auth_token_set"`
	LastFetchAt    *time.Time `json:"last_fetch_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

func ipblSourceView(e config.IPBLExternalSource) ipblSourceResponse {
	return ipblSourceResponse{
		ID:             e.ID,
		Name:           e.Name,
		URL:            e.URL,
		Enabled:        e.Enabled,
		RefreshSeconds: e.RefreshSeconds,
		DropPrivate:    e.DropPrivate,
		AuthTokenSet:   e.AuthToken != "",
		LastFetchAt:    e.LastFetchAt,
		LastError:      e.LastError,
		CreatedAt:      e.CreatedAt,
		UpdatedAt:      e.UpdatedAt,
	}
}

func (s *Server) listIPBLSources(w http.ResponseWriter, r *http.Request) {
	list, err := s.Eng.Store.ListIPBLExternalSources(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	out := make([]ipblSourceResponse, 0, len(list))
	catalog := r.URL.Query().Get("catalog") == "1"
	for _, e := range list {
		view := ipblSourceView(e)
		if catalog {
			view.CachedEntries = ipbl.CachedEntryCount(s.Eng.StateDir, e)
		}
		out = append(out, view)
	}
	if catalog {
		writeJSON(w, http.StatusOK, map[string]any{"sources": out, "presets": config.FeedPresets()})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) upsertIPBLSource(w http.ResponseWriter, r *http.Request) {
	var req ipblSourceRequest
	if err := decodeJSONRequest(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	e := config.IPBLExternalSource{ // an omitted "enabled" means on
		ID:             strings.TrimSpace(req.ID),
		Name:           strings.TrimSpace(req.Name),
		URL:            strings.TrimSpace(req.URL),
		Enabled:        req.Enabled == nil || *req.Enabled,
		RefreshSeconds: req.RefreshSeconds,
		DropPrivate:    req.DropPrivate,
	}
	if e.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if e.ID != "" {
		if err := config.ValidateResourceID("ipbl source", e.ID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if e.RefreshSeconds < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "refresh_seconds must be >= 0"})
		return
	}
	allowed := ipbl.ParseFeedAllowedPrefixes(s.Eng.Settings())
	if _, err := ipbl.ValidateFeedURLContext(r.Context(), e.URL, allowed); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.AuthToken != nil {
		token := strings.TrimSpace(*req.AuthToken)
		if err := config.ValidateIPBLFeedToken(token); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		e.AuthToken = token
	} else if e.ID != "" {
		// The field was omitted: keep the stored token. The lookup also
		// guards the upsert from silently re-enabling a token the operator
		// meant to replace blindly.
		existing, err := s.Eng.Store.ListIPBLExternalSources(r.Context())
		if err != nil {
			writeInternalError(w, err)
			return
		}
		for _, cur := range existing {
			if cur.ID == e.ID {
				e.AuthToken = cur.AuthToken
				break
			}
		}
	}
	if err := s.Eng.Store.UpsertIPBLExternalSource(r.Context(), &e); err != nil {
		writeInternalError(w, err)
		return
	}
	// Answer with the stored row: the fetch status is the server's, not
	// whatever the request carried.
	srcs, err := s.Eng.Store.ListIPBLExternalSources(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	for _, src := range srcs {
		if src.ID == e.ID {
			writeJSON(w, http.StatusOK, ipblSourceView(src))
			return
		}
	}
	writeJSON(w, http.StatusOK, ipblSourceView(e))
}

func (s *Server) deleteIPBLSource(w http.ResponseWriter, r *http.Request) {
	err := s.Eng.Store.DeleteIPBLExternalSource(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) syncIPBL(w http.ResponseWriter, r *http.Request) {
	extendWriteDeadline(w, longOpWriteDeadline)
	// A failing feed does not fail the sync (it falls back or is skipped and
	// its last_error says why), so what is left is a server-side failure.
	res, err := s.Eng.SyncIPBL(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) geoipLookup(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ip query parameter required"})
		return
	}
	if net.ParseIP(ip) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ip"})
		return
	}
	nocache := r.URL.Query().Get("nocache") == "1"
	probe := strings.TrimSpace(r.URL.Query().Get("probe_mmdb_path"))
	if nocache || probe != "" {
		if p, ok := auth.PrincipalFrom(r.Context()); !ok || p.Role != config.RoleAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
			return
		}
	}
	if nocache && s.Eng.GeoIP().Cache != nil {
		s.Eng.GeoIP().Cache.Delete(ip)
	}
	g := s.Eng.Settings()
	if probe != "" {
		if err := s.allowlistedGeoIPMMDBPath(probe); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		g.GeoIPMMDBPath = probe
		g.GeoIPProvider = "maxmind"
	}
	cc, cached, err := s.Eng.GeoIP().Lookup(r.Context(), g, ip)
	if err != nil {
		writeClientError(w, http.StatusBadGateway, "internal error", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip, "country": cc, "cached": cached})
}

func (s *Server) geoipStats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.geoIPCacheStats())
}

func (s *Server) geoIPCacheStats() geoip.Stats {
	if s.Eng.GeoIP() == nil || s.Eng.GeoIP().Cache == nil {
		return geoip.Stats{}
	}
	return s.Eng.GeoIP().Cache.Stats()
}

func (s *Server) listIPWLLocal(w http.ResponseWriter, r *http.Request) {
	list, err := s.Eng.Store.ListIPWLLocal(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(list))
}

func (s *Server) upsertIPWLLocal(w http.ResponseWriter, r *http.Request) {
	var e config.IPWLLocalEntry
	if err := decodeJSONRequest(r, &e); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	e.CIDR = strings.TrimSpace(e.CIDR)
	if e.CIDR == "" {
		http.Error(w, "cidr required", http.StatusBadRequest)
		return
	}
	if err := validateIPOrCIDR(e.CIDR); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Eng.Store.UpsertIPWLLocal(r.Context(), &e); err != nil {
		writeInternalError(w, err)
		return
	}
	// The stored row, not the request: created_at is the server's.
	list, err := s.Eng.Store.ListIPWLLocal(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	for _, stored := range list {
		if stored.ID == e.ID {
			writeJSON(w, http.StatusOK, stored)
			return
		}
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) deleteIPWLLocal(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.Eng.Store.DeleteIPWLLocal(r.Context(), id); err != nil {
		writeDeleteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listBlockedUA(w http.ResponseWriter, r *http.Request) {
	list, err := s.Eng.Store.ListBlockedUserAgents(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nonNil(list))
}

func (s *Server) addBlockedUA(w http.ResponseWriter, r *http.Request) {
	var e config.BlockedUserAgent
	if err := decodeJSONRequest(r, &e); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	e.Pattern = strings.TrimSpace(e.Pattern)
	if e.Pattern == "" {
		http.Error(w, "pattern required", http.StatusBadRequest)
		return
	}
	// One pattern is one map line; an embedded newline would make it two.
	if strings.ContainsFunc(e.Pattern, unicode.IsControl) {
		http.Error(w, "pattern must not contain control characters", http.StatusBadRequest)
		return
	}
	e.ID = ""
	if err := s.Eng.Store.UpsertBlockedUserAgent(r.Context(), &e); err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) deleteBlockedUA(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.Eng.Store.DeleteBlockedUserAgent(r.Context(), id); err != nil {
		writeDeleteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validateGeoIPSettings(gs config.GlobalSettings) error {
	p := strings.ToLower(strings.TrimSpace(gs.GeoIPDefaultPolicy))
	if p != "" && p != "allow" && p != "deny" {
		return fmt.Errorf("geoip_default_policy must be allow or deny")
	}
	pr := strings.ToLower(strings.TrimSpace(gs.GeoIPProvider))
	if pr != "" && pr != "ipinfo" && pr != "maxmind" {
		return fmt.Errorf("geoip_provider must be ipinfo or maxmind")
	}
	if gs.GeoIPEnabled && pr == "maxmind" && strings.TrimSpace(gs.GeoIPMMDBPath) == "" {
		return fmt.Errorf("geoip_mmdb_path is required when GeoIP is enabled and provider is maxmind")
	}
	return nil
}

func validateIPOrCIDR(s string) error {
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("invalid ip or cidr")
	}
	return nil
}

// resolveRequestIssueMode decides the ACME challenge a re-issue should use, and
// reports whether the request is acceptable.
//
// An omitted mode keeps a stored ACME mode instead of overwriting it. It used to
// fall back to "http-01" unconditionally, and the UI's Issue and Renew buttons
// both post an empty body — so renewing a dns-01 certificate through the UI
// rewrote the row to http-01, and the next acmed pass attempted the wrong
// challenge for a domain that may not be reachable over HTTP at all.
//
// A certificate that is not on an ACME mode yet (manual, self-signed, uploaded)
// still defaults to http-01: that is what makes the button mean "start issuing
// this with ACME".
func resolveRequestIssueMode(requested, stored string) (string, bool) {
	mode := strings.ToLower(strings.TrimSpace(requested))
	if mode == "" {
		switch s := strings.ToLower(strings.TrimSpace(stored)); s {
		case "http-01", "dns-01":
			mode = s
		default:
			mode = "http-01"
		}
	}
	if mode != "http-01" && mode != "dns-01" {
		return "", false
	}
	return mode, true
}

func (s *Server) requestCertIssue(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Mode                  string `json:"mode"`
		DNSProvider           string `json:"dns_provider"`
		DNSCredentialsEnvFile string `json:"dns_credentials_env_file"`
	}
	// An empty body keeps the stored settings (the UI's Issue and Renew
	// buttons rely on that); a malformed one is an error, not "use defaults".
	if err := decodeJSONRequest(r, &body); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	found, err := s.findCertificate(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	mode, ok := resolveRequestIssueMode(body.Mode, found.Mode)
	if !ok {
		http.Error(w, "mode must be http-01 or dns-01", http.StatusBadRequest)
		return
	}
	found.ACMEStatus = "pending"
	found.Mode = mode
	if body.DNSProvider != "" {
		found.DNSProvider = body.DNSProvider
	}
	if body.DNSCredentialsEnvFile != "" {
		found.DNSCredentialsEnvFile = body.DNSCredentialsEnvFile
	}
	normalizeDNSProvider(found)
	if err := validateCertificateDNS(s.Eng.StateDir, *found); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Eng.Store.RequestCertificateACME(r.Context(), found); err != nil {
		if errors.Is(err, store.ErrCertificateChanged) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, found)
}
