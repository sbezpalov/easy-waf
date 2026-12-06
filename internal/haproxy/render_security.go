// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package haproxy

import (
	"fmt"
	"strings"

	"github.com/easy-waf/easy-waf/internal/config"
)

type appSecCtx struct {
	Root     RenderInput
	App      AppRender
	HostACL  string
	SkipACME bool
}

func appSec(root RenderInput, a AppRender, hostACL string, skipACME bool) appSecCtx {
	return appSecCtx{Root: root, App: a, HostACL: hostACL, SkipACME: skipACME}
}

// exactPaths and dirPrefixes together match a configured path and what is below
// it. A bare prefix would also match its neighbours: /upload would allow /upload.php.
func exactPaths(paths []string) string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, strings.TrimRight(p, "/"))
	}
	return strings.Join(out, " ")
}

func dirPrefixes(paths []string) string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, strings.TrimRight(p, "/")+"/")
	}
	return strings.Join(out, " ")
}

func acmeSuffix(skip bool) string {
	if skip {
		return " !acme"
	}
	return ""
}

// backendTLSOptions is the TLS part of the server line for host. Without a
// backend_tls_server_name each server is verified against its own host.
func backendTLSOptions(app config.Application, host string) string {
	h2 := ""
	if app.BackendH2 {
		if app.BackendHTTPS {
			h2 = " alpn h2,http/1.1"
		} else {
			h2 = " proto h2"
		}
	}
	if !app.BackendHTTPS {
		return h2
	}
	config.NormalizeBackendTLS(&app)
	if app.BackendTLSVerify == config.BackendTLSVerifyNone {
		return " ssl verify none" + h2
	}
	ca := strings.TrimSpace(app.BackendTLSCAFile)
	if ca == "" {
		ca = config.DefaultSystemCABundle
	}
	verifyHost := strings.TrimSpace(app.BackendTLSServerName)
	if verifyHost == "" {
		verifyHost = strings.Trim(host, "[]")
	}
	if backendHostIsLiteralIP(verifyHost) {
		// RFC 6066 §3 forbids IP literals in SNI; verifyhost still validates the certificate SAN/CN.
		return fmt.Sprintf(" ssl verify required ca-file %s verifyhost %s%s", ca, verifyHost, h2)
	}
	return fmt.Sprintf(" ssl verify required ca-file %s sni str(%s) check-sni %s verifyhost %s%s", ca, verifyHost, verifyHost, verifyHost, h2)
}
