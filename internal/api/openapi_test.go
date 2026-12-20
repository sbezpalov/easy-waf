// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"go.yaml.in/yaml/v4"

	"github.com/easy-waf/easy-waf/internal/auth"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/engine"
)

type openAPIDoc struct {
	OpenAPI string                    `yaml:"openapi"`
	Info    map[string]any            `yaml:"info"`
	Paths   map[string]map[string]any `yaml:"paths"`
}

func TestOpenAPICoversAllMountedRoutes(t *testing.T) {
	specBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read docs/openapi.yaml: %v", err)
	}
	var doc openAPIDoc
	if err := yaml.Unmarshal(specBytes, &doc); err != nil {
		t.Fatalf("parse docs/openapi.yaml: %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Fatalf("openapi version = %q, want 3.1.x", doc.OpenAPI)
	}

	version, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSpace(string(version)); doc.Info["version"] != want {
		t.Errorf("OpenAPI info.version = %v, want %q from VERSION", doc.Info["version"], want)
	}

	specRoutes := map[string]struct{}{}
	httpMethods := map[string]struct{}{
		"get": {}, "post": {}, "put": {}, "patch": {}, "delete": {}, "head": {}, "options": {},
	}
	for path, ops := range doc.Paths {
		for k := range ops {
			lower := strings.ToLower(k)
			if _, ok := httpMethods[lower]; ok {
				specRoutes[strings.ToUpper(lower)+" "+path] = struct{}{}
			}
		}
	}

	specText := string(specBytes)
	for _, forbidden := range []string{"X-Step-Up-Token", "stepUpHeader"} {
		if strings.Contains(specText, forbidden) {
			t.Errorf("docs/openapi.yaml still contains removed %q security scheme", forbidden)
		}
	}
	for _, required := range []string{"X-Requested-With", "SettingsResponse", "notify_webhook_url_set"} {
		if !strings.Contains(specText, required) {
			t.Errorf("docs/openapi.yaml missing required %q contract documentation", required)
		}
	}

	jwtSecret := []byte("test-openapi-jwt-secret-key-012345")
	t.Setenv("EASY_WAF_MCP_API_TOKEN", "openapi-contract-test-mcp-token-0123456789abcdef")
	srv := &Server{
		Eng:         engine.New("", nil, config.GlobalSettings{}),
		JWTSecret:   jwtSecret,
		MCPAPIToken: auth.LoadMCPAPIToken(jwtSecret),
	}

	routerRoutes := map[string]struct{}{}
	err = chi.Walk(srv.Router(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(route, "/")
		if route == "" {
			route = "/"
		}
		if route == "/metrics" {
			if method == http.MethodGet {
				routerRoutes[http.MethodGet+" "+route] = struct{}{}
			}
			return nil
		}
		if route == "/mcp" {
			if method == "*" {
				routerRoutes[http.MethodGet+" /mcp"] = struct{}{}
				routerRoutes[http.MethodPost+" /mcp"] = struct{}{}
				routerRoutes[http.MethodDelete+" /mcp"] = struct{}{}
				return nil
			}
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodDelete:
				routerRoutes[method+" /mcp"] = struct{}{}
			}
			return nil
		}
		routerRoutes[method+" "+route] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("chi.Walk: %v", err)
	}

	var missingFromSpec, extraInSpec []string
	for k := range routerRoutes {
		if _, ok := specRoutes[k]; !ok {
			missingFromSpec = append(missingFromSpec, k)
		}
	}
	for k := range specRoutes {
		if _, ok := routerRoutes[k]; !ok {
			extraInSpec = append(extraInSpec, k)
		}
	}
	sort.Strings(missingFromSpec)
	sort.Strings(extraInSpec)
	if len(missingFromSpec) > 0 || len(extraInSpec) > 0 {
		t.Fatalf("OpenAPI route drift detected:\n  missing in docs/openapi.yaml (%d): %s\n  not mounted on Server.Router() (%d): %s",
			len(missingFromSpec), formatRouteList(missingFromSpec),
			len(extraInSpec), formatRouteList(extraInSpec))
	}
}

func formatRouteList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return fmt.Sprintf("[%s]", strings.Join(items, ", "))
}
