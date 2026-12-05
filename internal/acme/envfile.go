// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"runtime"
	"strings"
)

const maxEnvFileBytes = 64 << 10

var forbiddenEnvOverrideKeys = map[string]struct{}{
	"DATABASE_URL":           {},
	"PGPASSWORD":             {},
	"PGHOST":                 {},
	"PGUSER":                 {},
	"PGPORT":                 {},
	"PGDATABASE":             {},
	"EASY_WAF_JWT_SECRET":    {},
	"EASY_WAF_ADMIN_TOKEN":   {},
	"EASY_WAF_MCP_API_TOKEN": {},
	"EASY_WAF_MCP_TOKEN":     {},
	"EASY_WAF_METRICS_TOKEN": {},
	"EASY_WAF_STATE_DIR":     {},
	"CROWDSEC_LAPI_KEY":      {},
	"GEOIP_IPINFO_TOKEN":     {},
	"PATH":                   {},
	"HTTP_PROXY":             {},
	"HTTPS_PROXY":            {},
	"ALL_PROXY":              {},
	"NO_PROXY":               {},
	"SSL_CERT_FILE":          {},
	"SSL_CERT_DIR":           {},
	"GODEBUG":                {},
	"GOTRACEBACK":            {},
}

func isForbiddenEnvFilePath(p string) bool {
	cleaned := pathpkg.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	if cleaned == "/etc/easy-waf/easy-waf.env" {
		return true
	}
	base := strings.ToLower(pathpkg.Base(cleaned))
	return base == "jwt.secret" || base == "enrollment.secret"
}

func isForbiddenEnvOverrideKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return true
	}
	if _, ok := forbiddenEnvOverrideKeys[upper]; ok {
		return true
	}
	return strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_")
}

func stripOuterQuotePair(val string) string {
	if len(val) >= 2 {
		if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
			return val[1 : len(val)-1]
		}
	}
	return val
}

// ApplyEnvFromFile parses KEY=value lines (shell-style, # comments) and sets os.Getenv.
// Cleanup restores previous values for those keys. Path must be readable only by the ACME worker user.
func ApplyEnvFromFile(path string) (cleanup func(), err error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("dns: credentials env file path is empty")
	}
	if isForbiddenEnvFilePath(path) {
		return nil, fmt.Errorf("dns: credentials env file %s cannot reference appliance secrets", path)
	}
	m, err := parseEnvFile(path)
	if err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("dns: no variables in env file %s", path)
	}
	prev := make(map[string]string, len(m))
	for k := range m {
		prev[k] = os.Getenv(k)
	}
	applied := make([]string, 0, len(m))
	for k, v := range m {
		if e := os.Setenv(k, v); e != nil {
			for _, kk := range applied {
				restoreOne(kk, prev[kk])
			}
			return nil, fmt.Errorf("setenv %s: %w", k, e)
		}
		applied = append(applied, k)
	}
	return func() {
		for _, k := range applied {
			restoreOne(k, prev[k])
		}
	}, nil
}

func restoreOne(k, old string) {
	if old == "" {
		_ = os.Unsetenv(k)
	} else {
		_ = os.Setenv(k, old)
	}
}

func parseEnvFile(path string) (map[string]string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("dns: credentials env file %s must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("dns: credentials env file %s must be a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o004 != 0 {
		return nil, fmt.Errorf("dns: credentials env file %s must not be world-readable", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxEnvFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxEnvFileBytes {
		return nil, fmt.Errorf("dns: credentials env file exceeds %d bytes", maxEnvFileBytes)
	}

	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		if key == "" {
			continue
		}
		if isForbiddenEnvOverrideKey(key) {
			return nil, fmt.Errorf("dns: forbidden env key %q in %s", key, path)
		}
		val := stripOuterQuotePair(strings.TrimSpace(line[idx+1:]))
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
