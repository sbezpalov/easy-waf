// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestStageASemanticShellAndTruthfulDashboard(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	required := []string{
		`class="skip-link" href="#main-content"`,
		`<header class="app-header">`,
		`<nav class="sidebar-nav" id="sidebar-nav" aria-label="Control plane">`,
		`<main class="app-content" id="main-content" tabindex="-1">`,
		`aria-expanded="false" aria-controls="app-sidebar"`,
		`a.setAttribute('aria-current', 'page')`,
		`Edge changes`,
		`Events &amp; audit`,
		`id="btn-dashboard-refresh" data-viewer-action="true"`,
		`id="dash-loaded-at" aria-live="polite">Not loaded`,
		`id="apps-loaded-at" aria-live="polite">Not loaded`,
		`id="certs-loaded-at" aria-live="polite">Not loaded`,
		`id="f2b-loaded-at" aria-live="polite">Not loaded`,
		`id="settings-loaded-at" aria-live="polite">Not loaded`,
		`id="security-loaded-at" aria-live="polite">Not loaded`,
		`id="crowdsec-loaded-at" aria-live="polite">Not loaded`,
		`id="network-loaded-at" aria-live="polite">Not loaded`,
		`id="about-loaded-at" aria-live="polite">Not loaded`,
		`id="edge-loaded-at" aria-live="polite">Not loaded`,
		`id="users-loaded-at" aria-live="polite">Not loaded`,
		`id="mcp-loaded-at" aria-live="polite">Not loaded`,
		`id="events-loaded-at" aria-live="polite">Not loaded`,
		`id="system-loaded-at" aria-live="polite">Not loaded`,
		`id="btn-system-refresh" data-viewer-action="true"`,
		`<form id="host-name-form" class="form-stack">`,
		`<label for="host-name">Ubuntu hostname</label>`,
		`aria-describedby="host-name-hint host-name-status"`,
		`<form id="mgmt-name-form" class="form-stack">`,
		`<label for="mgmt-name">Management DNS name</label>`,
		`aria-describedby="mgmt-name-hint mgmt-name-status"`,
		`<form id="system-timezone-form" class="form-stack">`,
		`aria-describedby="system-timezone-hint system-timezone-status"`,
		`<label for="pu-new-name">Username</label>`,
		`aria-describedby="pu-new-name-hint"`,
		`<label for="pu-new-role">Role</label>`,
		`aria-describedby="pu-new-role-hint"`,
		`<label for="users-new-name">New username</label>`,
		`aria-describedby="users-new-name-hint users-msg"`,
		`<label for="acme-email">ACME email</label>`,
		`aria-describedby="acme-email-hint certs-settings-msg"`,
		`<label for="acme-staging">`,
		`<label for="tls-cert">Certificate PEM</label>`,
		`aria-describedby="tls-cert-hint tls-msg"`,
		`<label for="tls-key">Private key PEM</label>`,
		`aria-describedby="tls-key-hint tls-msg"`,
		`<label for="f2b-unban-jail">Jail</label>`,
		`aria-describedby="f2b-unban-jail-hint f2b-unban-msg"`,
		`<label for="f2b-unban-ip">IP</label>`,
		`aria-describedby="f2b-unban-ip-hint f2b-unban-msg"`,
		`<label for="totp-code">Authentication code</label>`,
		`aria-describedby="totp-code-hint totp-status"`,
		`for="prometheus-enabled"`,
		`aria-describedby="prometheus-enabled-hint"`,
		`for="firewall-zabbix-agent"`,
		`aria-describedby="firewall-zabbix-agent-hint zabbix-firewall-status"`,
		`<label for="notify-webhook-url">Webhook URL</label>`,
		`<label for="notify-telegram-chat">Telegram chat ID</label>`,
		`<label for="notify-telegram-token">Telegram bot token</label>`,
		`<label for="notify-ntfy-url">ntfy topic URL</label>`,
		`<label for="notify-ntfy-token">ntfy access token (optional)</label>`,
		`<label for="notify-discord-url">Discord webhook URL</label>`,
		`<label for="notify-spike-threshold">Blocked-requests spike alert</label>`,
		`for="app-monitor-only"`,
		`for="app-normalize-uri"`,
		`<label for="mcp-local-only">`,
		`aria-describedby="mcp-network-help mcp-network-status"`,
		`<label for="mcp-approval-lifetime">Approval duration</label>`,
		`aria-describedby="mcp-approval-lifetime-hint"`,
		`<label for="cs-lapi-url">LAPI base URL</label>`,
		`aria-describedby="cs-lapi-url-hint cs-settings-msg"`,
		`<label for="cs-lapi-key">LAPI key</label>`,
		`aria-describedby="cs-lapi-key-hint cs-settings-msg"`,
		`<label for="cs-spoe-path">SPOE config path</label>`,
		`aria-describedby="cs-spoe-path-hint cs-settings-msg"`,
		`<label for="cs-engine-name">SPOE engine name</label>`,
		`aria-describedby="cs-engine-name-hint cs-settings-msg"`,
		`<label for="cs-allow-ip">IP</label>`,
		`aria-describedby="cs-allow-ip-hint cs-allow-msg"`,
		`<label for="cs-allow-reason">Reason</label>`,
		`aria-describedby="cs-allow-reason-hint cs-allow-msg"`,
		`<label for="cs-ban-ip">IP</label>`,
		`aria-describedby="cs-ban-ip-hint cs-ban-msg"`,
		`<label for="cs-ban-duration">Duration</label>`,
		`aria-describedby="cs-ban-duration-hint cs-ban-msg"`,
		`<label for="cs-ban-reason">Reason</label>`,
		`aria-describedby="cs-ban-reason-hint cs-ban-msg"`,
		`for="waf-basic-enabled"`,
		`aria-describedby="waf-basic-enabled-hint waf-security-msg"`,
		`for="edge-listen-ipv6"`,
		`aria-describedby="edge-listen-ipv6-hint edge-network-msg"`,
		`for="edge-http3"`,
		`aria-describedby="edge-http3-hint edge-network-msg"`,
		`for="edge-security-headers"`,
		`aria-describedby="edge-security-headers-hint edge-network-msg"`,
		`for="edge-hsts-subdomains"`,
		`aria-describedby="edge-hsts-subdomains-hint edge-network-msg"`,
		`<label for="edge-trusted-proxies">Trusted proxies (IP or CIDR, one per line)</label>`,
		`aria-describedby="edge-trusted-proxies-hint edge-network-msg"`,
		`<label for="edge-tcp-services">TCP services</label>`,
		`aria-describedby="edge-tcp-services-hint edge-network-msg"`,
		`<label for="edge-tls-passthrough">TLS passthrough on :443</label>`,
		`aria-describedby="edge-tls-passthrough-hint edge-network-msg"`,
		`<label for="edge-real-ip-header">Client IP header</label>`,
		`aria-describedby="edge-real-ip-header-hint edge-network-msg"`,
		`<label for="edge-proxy-protocol">PROXY protocol sources (IP or CIDR, one per line)</label>`,
		`aria-describedby="edge-proxy-protocol-hint edge-network-msg"`,
		`<label for="ipbl-cidr">CIDR or IP</label>`,
		`aria-describedby="ipbl-cidr-hint ipbl-msg"`,
		`<label for="ipbl-note">Note</label>`,
		`aria-describedby="ipbl-note-hint ipbl-msg"`,
		`<label for="ipbl-fetch-allowed-cidrs">Trusted CIDRs</label>`,
		`aria-describedby="ipbl-fetch-allowed-cidrs-hint ipbl-fetch-cidrs-msg"`,
		`for="ipwl-enabled"`,
		`aria-describedby="ipwl-enabled-hint ipwl-msg"`,
		`<label for="ipwl-cidr">CIDR or IP</label>`,
		`aria-describedby="ipwl-cidr-hint ipwl-msg"`,
		`<label for="ipwl-comment">Comment</label>`,
		`aria-describedby="ipwl-comment-hint ipwl-msg"`,
		`for="ua-block-empty"`,
		`aria-describedby="ua-block-empty-hint ua-msg"`,
		`for="ua-blocklist-enabled"`,
		`aria-describedby="ua-blocklist-enabled-hint ua-msg"`,
		`<label for="ua-pattern">User-Agent substring</label>`,
		`aria-describedby="ua-pattern-hint ua-msg"`,
		`<label for="ua-comment">Comment</label>`,
		`aria-describedby="ua-comment-hint ua-msg"`,
		`for="geoip-enabled"`,
		`aria-describedby="geoip-enabled-hint security-geo-msg"`,
		`<label for="geoip-provider">Provider</label>`,
		`aria-describedby="geoip-provider-hint security-geo-msg"`,
		`<label for="geoip-policy">Policy</label>`,
		`aria-describedby="geoip-policy-hint security-geo-msg"`,
		`<label for="geoip-mmdb-path">MMDB path</label>`,
		`aria-describedby="geoip-mmdb-path-hint security-geo-msg"`,
		`<label for="geoip-mmdb-file">Upload database</label>`,
		`aria-describedby="geoip-mmdb-file-hint security-geo-msg"`,
		`<label for="geoip-countries">Country codes (ISO alpha-2, comma-separated)</label>`,
		`aria-describedby="geoip-countries-hint security-geo-msg"`,
		`<label for="geoip-lookup-ip">IP address</label>`,
		`aria-describedby="geoip-lookup-ip-hint geoip-lookup-out"`,
		`id="geoip-maxmind-row" class="form-stack hidden"`,
		`id="geoip-upload-row" class="form-stack hidden"`,
		`<label for="blocked-period">Period</label>`,
		`aria-describedby="blocked-period-hint blocked-err blocked-total"`,
		`id="btn-blocked-more" data-viewer-action="true" disabled>Load more</button>`,
		`<label for="monitor-period">Period</label>`,
		`aria-describedby="monitor-period-hint monitor-err monitor-total"`,
		`id="btn-monitor-more" data-viewer-action="true" disabled>Load more</button>`,
		`const BLOCKED_PAGE = 50;`,
		`params.set('before_time', blockedBeforeTime)`,
		`params.set('before_seq', String(blockedBeforeSeq))`,
		`document.getElementById('btn-blocked-more').onclick = () => { loadBlocked(false); }`,
		`<form id="policy-matches-filter" class="form-stack">`,
		`<label for="policy-matches-host">Public hostname</label>`,
		`aria-describedby="policy-matches-host-hint policy-matches-status"`,
		`<label for="policy-matches-period">Period</label>`,
		`aria-describedby="policy-matches-period-hint policy-matches-status"`,
		`<label for="host-journal-unit">Service</label>`,
		`aria-describedby="host-journal-unit-hint host-journal-status"`,
		`<label for="host-journal-since">Time window</label>`,
		`aria-describedby="host-journal-since-hint host-journal-status"`,
		`<label for="host-journal-priority">Priority</label>`,
		`aria-describedby="host-journal-priority-hint host-journal-status"`,
		`<label for="host-journal-lines">Maximum lines</label>`,
		`aria-describedby="host-journal-lines-hint host-journal-status"`,
		`<label for="audit-filter-action">Action filter</label>`,
		`aria-describedby="audit-filter-action-hint audit-err"`,
		`for="audit-auto-refresh"`,
		`aria-describedby="audit-auto-refresh-hint audit-err"`,
		`for="behttps"`,
		`aria-describedby="behttps-hint"`,
		`for="ws"`,
		`aria-describedby="ws-hint"`,
		`for="app-cert-staging"`,
		`aria-describedby="app-cert-staging-hint app-cert-create-status"`,
		`<label for="backend-servers">More backend servers</label>`,
		`aria-describedby="backend-servers-hint"`,
		`<label for="backend-balance">Load balancing</label>`,
		`aria-describedby="backend-balance-hint"`,
		`<label for="app-health-path">Backend health check path</label>`,
		`aria-describedby="app-health-path-help"`,
		`for="app-maint"`,
		`aria-describedby="app-maint-hint"`,
		`<label for="app-maint-bypass">Maintenance bypass</label>`,
		`aria-describedby="app-maint-bypass-hint"`,
		`<label for="app-fwd-auth">Forward auth URL</label>`,
		`aria-describedby="app-fwd-auth-hint"`,
		`<label for="app-fwd-auth-bypass">Forward auth bypass</label>`,
		`aria-describedby="app-fwd-auth-bypass-hint"`,
		`for="app-compression"`,
		`aria-describedby="app-compression-hint"`,
		`for="app-backend-h2"`,
		`aria-describedby="app-backend-h2-hint"`,
		`<label for="app-custom-headers">Custom response headers`,
		`aria-describedby="app-custom-headers-hint"`,
		`id="btn-config-export"`,
		`<label for="config-import-json">Bundle JSON</label>`,
		`aria-describedby="config-import-hint config-bundle-msg"`,
		`id="btn-config-dryrun"`,
		`id="btn-config-import"`,
		`<label for="path-mode">Mode</label>`,
		`aria-describedby="path-mode-hint"`,
		`<label for="path-client-timeout">Client timeout, seconds (0 = edge default)</label>`,
		`aria-describedby="path-client-timeout-hint"`,
		`<label for="path-server-timeout">Server timeout, seconds (0 = profile)</label>`,
		`aria-describedby="path-server-timeout-hint"`,
		`<label for="path-allow">Allowed prefixes, one per line</label>`,
		`aria-describedby="path-allow-hint"`,
		`<label for="body-max-mib">Max body, MiB (0 = no limit)</label>`,
		`aria-describedby="body-max-mib-hint"`,
		`<label for="body-multipart">Multipart</label>`,
		`aria-describedby="body-multipart-hint"`,
		`<label for="body-mp-paths">Paths that may receive multipart (one per line)</label>`,
		`aria-describedby="body-mp-paths-hint"`,
		`aria-describedby="net-netplan-hint net-netplan-source net-netplan-msg"`,
		`aria-describedby="net-firewall-rules-hint net-firewall-load-status net-firewall-msg"`,
		`Saved preset modes:`,
		`LAPI reachable`,
		`Configured state`,
		`HAProxy backends (runtime)`,
		`/api/v1/edge/status`,
		`Saved and applied match`,
		`Apply relationship unknown`,
		`Process and backend health are separate`,
		`Unknown values are not replaced with zero.`,
		`:focus-visible`,
		`@media (prefers-reduced-motion: reduce)`,
		`minmax(min(100%, 15rem), 1fr)`,
		`.role-viewer main button:not([data-viewer-action="true"])`,
	}
	for _, want := range required {
		if !strings.Contains(html, want) {
			t.Errorf("Stage A UI missing %q", want)
		}
	}
	forbidden := []string{`Protected presets`, `● connected`, `○ disconnected`, `Applied state after a reload remains unknown without a persistent edge-status contract.`}
	for _, bad := range forbidden {
		if strings.Contains(html, bad) {
			t.Errorf("Stage A UI still contains misleading wording %q", bad)
		}
	}
}

func TestStageAActionHierarchy(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	required := []string{
		`type="button" id="btn-waf-security-save"`,
		`type="button" id="btn-edge-network-save"`,
		`type="button" id="btn-ipbl-fetch-cidrs-save"`,
		`type="button" id="btn-geoip-settings-save"`,
		`type="submit" id="btn-sys-timezone-save"`,
		`type="button" id="btn-sys-apt-upgrade"`,
		`type="button" id="btn-zabbix-firewall-apply"`,
		`type="button" id="btn-notify-save"`,
		`type="submit" id="btn-policy-matches-refresh"`,
		`type="button" id="btn-host-journal-load"`,
		`class="btn-app-edit" data-id=`,
		`class="danger" id="btn-cs-ban"`,
		`class="danger" id="mcp-deny"`,
		`class="danger hidden" id="btn-totp-disable"`,
		`class="danger" id="btn-sys-apt-autoremove"`,
		`class="danger" id="btn-sys-apt-clear-log"`,
		`class="danger" id="btn-sys-reboot"`,
		`class="danger" id="btn-sys-shutdown"`,
		`class="danger pu-del" data-user=`,
		`class="danger users-del" data-user=`,
		`class="danger" data-cert-action="delete"`,
		`class="danger btn-rollback" data-id=`,
		`class="danger" data-ipbl-del=`,
		`class="danger" data-ipwl-del=`,
		`class="danger" data-ua-del=`,
		`class="danger pub-remove"`,
		`class="danger btn-pr-remove"`,
		`class="danger btn-rp-remove"`,
		`class="danger btn-app-delete admin-only"`,
		`button.btn-app-delete { border: 1px solid #f85149; }`,
	}
	for _, want := range required {
		if !strings.Contains(html, want) {
			t.Errorf("action hierarchy missing %q", want)
		}
	}
}

func TestStageAWidePanelsUseNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.panel--wide { max-width: 100%; }`) {
		t.Error("wide-panel modifier is missing")
	}
	for _, inline := range []string{`style="max-width:100%`, `;max-width:100%`} {
		if strings.Contains(html, inline) {
			t.Errorf("wide panel still uses inline style %q", inline)
		}
	}
}

func TestStageAReservedMessagesUseNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.msg--reserved { min-height: 1rem; }`) {
		t.Error("reserved-message modifier is missing")
	}
	if strings.Contains(html, `min-height:1rem`) {
		t.Error("status message still uses an inline reserved height")
	}
}

func TestStageAFlushNotesUseNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.dash-note--flush { margin-top: 0; }`) {
		t.Error("flush-note modifier is missing")
	}
	if strings.Contains(html, `style="margin-top:0"`) {
		t.Error("descriptive note still uses an inline top margin")
	}
}

func TestStageASectionSpacingUsesNamedClasses(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.panel--spaced { margin-top: var(--space-4); }`,
		`.subsection-heading { margin-top: 1.25rem; }`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("section spacing class missing %q", want)
		}
	}
	for _, inline := range []string{
		`class="panel panel--wide" style="margin-top:1rem"`,
		`style="max-width:42rem;margin-top:1rem"`,
		`<h3 style="margin-top:1.25rem">`,
	} {
		if strings.Contains(html, inline) {
			t.Errorf("section spacing still uses inline style %q", inline)
		}
	}
}

func TestStageAPublicationSpacingUsesNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.publication-block--spaced { margin-top: var(--space-3); }`) {
		t.Error("publication spacing modifier is missing")
	}
	if strings.Contains(html, `style="margin-top:var(--space-3)"`) {
		t.Error("publication block still uses an inline top margin")
	}
}

func TestStageAScrollingPanelsUseNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.panel--scroll { overflow-x: auto; }`) {
		t.Error("scrolling-panel modifier is missing")
	}
	if strings.Contains(html, `style="overflow-x:auto"`) {
		t.Error("panel still uses inline horizontal overflow")
	}
}

func TestStageADashboardValuesUseNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	required := []string{
		`.dash-note--value { color: var(--color-text); }`,
		`id="dash-sec-line" class="dash-note dash-note--value"`,
		`id="dash-http-line" class="dash-note dash-note--value"`,
		`id="dash-edge-state" class="dash-note dash-note--value"`,
		`id="dash-last-apply" class="dash-note dash-note--value"`,
		`id="dash-revision-line" class="dash-note dash-note--value"`,
	}
	for _, want := range required {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard value styling missing %q", want)
		}
	}
}

func TestStageACompactStatusSpacingUsesNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.msg--compact { margin-top: 0.35rem; }`) {
		t.Error("compact-status modifier is missing")
	}
	for _, inline := range []string{
		`class="msg msg--reserved" style="margin-top:0.35rem"`,
		`class="msg" style="margin-top:0.35rem"`,
		`class="dash-note" style="margin-top:0.35rem"`,
		`class="dash-note dash-note--value" style="margin-top:0.35rem"`,
	} {
		if strings.Contains(html, inline) {
			t.Errorf("compact status or note still uses inline style %q", inline)
		}
	}
}

func TestStageAOutputsUseNamedClasses(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	required := []string{
		`.code-output {`,
		`.code-output--lookup { max-height: 8rem; }`,
		`.code-output--apt {`,
		`.code-output--crowdsec {`,
		`.package-list-output { overflow: auto; max-height: 22rem; white-space: pre-wrap; overflow-wrap: anywhere; }`,
		`id="geoip-lookup-out" class="code-output code-output--lookup"`,
		`id="sys-apt-output" class="code-output code-output--apt"`,
		`id="crowdsec-out" class="code-output code-output--crowdsec"`,
		`id="sys-apt-packages" class="package-list-output"`,
	}
	for _, want := range required {
		if !strings.Contains(html, want) {
			t.Errorf("output styling missing %q", want)
		}
	}
}

func TestStageANarrowPanelsUseNamedModifier(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.panel--narrow { max-width: 42rem; }`) {
		t.Error("narrow-panel modifier is missing")
	}
	for _, inline := range []string{`style="max-width:42rem`, `;max-width:42rem`} {
		if strings.Contains(html, inline) {
			t.Errorf("narrow panel still uses inline style %q", inline)
		}
	}
}

func TestStageARowModifiersReplaceInlineLayout(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.row--compact { gap: var(--space-2); }`,
		`.row--tight { gap: var(--space-1); }`,
		`.row--start { align-items: flex-start; }`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("row modifier missing %q", want)
		}
	}
	for _, inline := range []string{
		`style="gap:0.25rem;flex-wrap:wrap"`,
		`style="flex-wrap:wrap;gap:1rem"`,
		`style="align-items:center;flex-wrap:wrap;gap:0.5rem"`,
		`style="flex-wrap:wrap;gap:0.5rem"`,
		`style="flex-wrap:wrap;gap:1.5rem;align-items:flex-start"`,
		`style="margin-top:0.75rem;align-items:center"`,
		`style="flex-wrap:wrap;gap:0.5rem;align-items:flex-start"`,
		`style="flex-wrap:wrap;align-items:flex-start;gap:0.5rem"`,
		`style="align-items:flex-start"`,
		`style="margin:0;align-items:center;gap:0.5rem"`,
	} {
		if strings.Contains(html, inline) {
			t.Errorf("row still uses inline layout %q", inline)
		}
	}
}

func TestStageASectionGapReplacesInlineMargin(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.section-gap { margin-top: var(--space-3); }`) {
		t.Error("section-gap class is missing")
	}
	if strings.Contains(html, `style="margin-top:0.75rem"`) {
		t.Error("section still uses an inline 0.75rem top margin")
	}
}

func TestStageASmallSectionGapReplacesInlineMargin(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `.section-gap-sm { margin-top: var(--space-2); }`) {
		t.Error("small section-gap class is missing")
	}
	if strings.Contains(html, `style="margin-top:0.5rem"`) {
		t.Error("section still uses an inline 0.5rem top margin")
	}
}

func TestStageALargeSectionGapsReplaceInlineMargins(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.section-gap-lg { margin-top: var(--space-4); }`,
		`.section-gap-xl { margin-top: var(--space-6); }`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("large section-gap class missing %q", want)
		}
	}
	for _, inline := range []string{`style="margin-top:1rem"`, `style="margin-top:1.5rem"`} {
		if strings.Contains(html, inline) {
			t.Errorf("section still uses inline margin %q", inline)
		}
	}
}

func TestStageAResidualBlockSpacingUsesClasses(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.section-gap-bottom { margin-bottom: var(--space-3); }`,
		`.table-scroll--compact { margin-top: 0.35rem; }`,
		`<div id="users-table" class="table-scroll table-scroll--compact"></div>`,
		`<div id="sys-disk-panel" class="section-gap-bottom">`,
		`<div class="panel panel--narrow section-gap-bottom">`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("residual block spacing contract missing %q", want)
		}
	}
	for _, inline := range []string{`style="margin-bottom:0.75rem"`, `style="margin-top:0.35rem"`} {
		if strings.Contains(html, inline) {
			t.Errorf("block still uses inline margin %q", inline)
		}
	}
}

func TestStageAShorthandMarginsUseNamedClasses(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.msg--form { margin: var(--space-2) 0 0; }`,
		`.msg--form-compact { margin: 0.35rem 0 0; }`,
		`.form-subheading { margin: 0.9rem 0 0.3rem; }`,
		`.summary-heading { margin: 0.3rem 0; }`,
		`id="waf-security-msg" role="status" class="msg msg--form"`,
		`id="edge-network-msg" role="status" class="msg msg--form"`,
		`id="ipbl-fetch-cidrs-msg" role="status" class="msg msg--form-compact"`,
		`id="security-geo-msg" role="status" class="msg msg--reserved msg--form-compact"`,
		`<h4 class="form-subheading">Response headers</h4>`,
		`<h4 class="form-subheading">Real client IP behind a proxy</h4>`,
		`<h4 class="summary-heading">By rule</h4>`,
		`<h4 class="summary-heading">Top clients</h4>`,
		`<h4 class="summary-heading">Top hosts</h4>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("shorthand-margin class contract missing %q", want)
		}
	}
	for _, inline := range []string{
		`style="margin:0.5rem 0 0"`,
		`style="margin:0.35rem 0 0"`,
		`style="margin:0.9rem 0 0.3rem"`,
		`style="margin:0.3rem 0"`,
	} {
		if strings.Contains(html, inline) {
			t.Errorf("element still uses inline shorthand margin %q", inline)
		}
	}
}

func TestStageAStaticPresentationStylesUseClasses(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.row--spaced { gap: var(--space-6); }`,
		`.panel--wrap { overflow-wrap: anywhere; }`,
		`.dash-stat--small { font-size: var(--text-md); }`,
		`.dash-note--tight { margin-top: var(--space-1); }`,
		`.dash-note--preline { white-space: pre-line; }`,
		`.net-overview { color: var(--color-text); white-space: pre-wrap; max-height: 50vh; overflow: auto; }`,
		`<div id="profiles-doc" class="dash-note dash-note--value">`,
		`<p id="geoip-providers-note" class="dash-note dash-note--tight"></p>`,
		`aria-label="Network overview" class="msg dash-note net-overview">`,
		`<div class="row row--start row--spaced">`,
		`<section class="panel panel--wide panel--wrap" aria-labelledby="about-build-title">`,
		`<p id="profile-help" class="dash-note dash-note--preline" aria-live="polite">`,
		`<div class="dash-stat dash-stat--small" id="dash-version">`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("static presentation class contract missing %q", want)
		}
	}
	for _, inline := range []string{
		`style="color:#e6edf3"`,
		`style="margin-top:0.25rem"`,
		`style="white-space:pre-wrap;max-height:50vh;overflow:auto"`,
		`style="gap:1.5rem"`,
		`style="overflow-wrap:anywhere"`,
		`style="white-space:pre-line"`,
		`style="font-size:1rem"`,
	} {
		if strings.Contains(html, inline) {
			t.Errorf("element still uses static inline presentation %q", inline)
		}
	}
}

func TestStageAJavaScriptTemplatesUseNamedClasses(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.revision-preview { font-size: 11px; max-width: 14rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }`,
		`.row--table-actions { gap: 0.35rem; flex-wrap: wrap; }`,
		`.backend-servers { font-size: 0.85rem; }`,
		`.disk-mount { margin-bottom: var(--space-2); }`,
		`.disk-mount-label { font-size: 13px; }`,
		`.path-rule { margin-top: var(--space-2); }`,
		`.rp-row { margin-top: var(--space-2); max-width: 100%; }`,
		`.rp-prefix { min-width: 8rem; }`,
		`.rp-cidr-field { flex: 1; }`,
		`.rp-cidrs { width: 100%; min-width: 14rem; font-family: monospace; font-size: 12px; }`,
		`.app-badge--maintenance { background: #9a6700; color: #fff; }`,
		`.app-card-actions { margin: 0; gap: 0.35rem; }`,
		`.app-card-mode { margin: 0; }`,
		`.app-mode-label { font-size: 0.82rem; color: var(--muted); }`,
		`.app-mode-sel { font-size: 0.85rem; }`,
		`class="rp-cidr-field"`,
		`<td class="revision-preview" title=`,
		`<div class="disk-mount">`,
		`<div class="disk-mount-label">`,
		`<td class="row row--table-actions">`,
		`</td><td class="backend-servers">`,
		`class="app-badge app-badge--maintenance"`,
		`class="row app-card-actions"`,
		`class="row row--compact app-card-mode"`,
		`class="app-mode-label"`,
		`class="disk-bar${barCls ? ' ' + barCls : ''}" max="100" value="${clampedPct}"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("JavaScript template class contract missing %q", want)
		}
	}
	for _, inline := range []string{
		`style="font-size:11px;max-width:14rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"`,
		`style="gap:0.35rem;flex-wrap:wrap"`,
		`style="font-size:0.85rem"`,
		`style="margin-bottom:0.5rem"`,
		`style="font-size:13px"`,
		`style="min-width:8rem"`,
		`style="flex:1"`,
		`style="width:100%;min-width:14rem;font-family:monospace;font-size:12px"`,
		`style="background:#9a6700;color:#fff"`,
		`style="margin:0;gap:0.35rem"`,
		`style="margin:0"`,
		`style="font-size:0.82rem;color:var(--muted)"`,
		`wrap.style.marginTop = '0.5rem'`,
		`wrap.style.maxWidth = '100%'`,
	} {
		if strings.Contains(html, inline) {
			t.Errorf("JavaScript template still uses static inline style %q", inline)
		}
	}
}

func TestStageADirectStyleAssignmentsUseClasses(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.ssh-keys-editor { width: 100%; font-family: ui-monospace, monospace; font-size: 12px; }`,
		`.audit-details { max-width: 28rem; word-break: break-word; font-size: 0.8rem; }`,
		`ta.className = 'ssh-keys-editor';`,
		`c4.className = 'audit-details';`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("direct-style class contract missing %q", want)
		}
	}
	for _, inline := range []string{
		`ta.style.width = '100%'`,
		`ta.style.fontFamily = 'ui-monospace, monospace'`,
		`ta.style.fontSize = '12px'`,
		`c4.style.maxWidth = '28rem'`,
		`c4.style.wordBreak = 'break-word'`,
		`c4.style.fontSize = '0.8rem'`,
		`out.style.display = 'block'`,
	} {
		if strings.Contains(html, inline) {
			t.Errorf("renderer still uses direct inline style %q", inline)
		}
	}
}

func TestStageAInlineStylesRemoved(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, forbidden := range []string{"style=", ".style."} {
		if strings.Contains(html, forbidden) {
			t.Errorf("generated page still contains inline styling %q", forbidden)
		}
	}
	for _, want := range []string{
		`<progress class="disk-bar${barCls ? ' ' + barCls : ''}" max="100" value="${clampedPct}"`,
		`.disk-bar::-webkit-progress-value`,
		`.disk-bar::-moz-progress-bar`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("native disk progress contract missing %q", want)
		}
	}
}

func TestStageADashboardConfigurationGrid(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.dashboard-section-grid {`,
		`grid-template-columns: repeat(auto-fit, minmax(min(100%, 26rem), 1fr));`,
		`.dashboard-section-grid > .panel { margin: 0; }`,
		`<div class="dashboard-section-grid panel--spaced">`,
		`<div id="dash-sec-overview-wrap" class="panel panel--wide">`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("Dashboard configuration grid contract missing %q", want)
		}
	}
	grid := strings.Index(html, `<div class="dashboard-section-grid panel--spaced">`)
	policy := strings.Index(html, `<div id="dash-sec-overview-wrap"`)
	edge := strings.Index(html, `<h3>Edge configuration state</h3>`)
	warnings := strings.Index(html, `<div id="dash-cert-warn"`)
	if grid < 0 || policy <= grid || edge <= policy || warnings <= edge {
		t.Error("Dashboard configuration panels are not grouped ahead of their warnings")
	}
}

func TestStageADashboardOperationsGrid(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	services := strings.Index(html, `<h3>Core services (systemd)</h3>`)
	diagnostics := strings.Index(html, `<h3>Support diagnostics</h3>`)
	runtime := strings.Index(html, `<h3>HAProxy backends (runtime)</h3>`)
	if services < 0 || diagnostics <= services || runtime <= diagnostics {
		t.Fatal("Dashboard services and diagnostics are not ordered ahead of runtime")
	}
	firstGrid := strings.Index(html, `<div class="dashboard-section-grid panel--spaced">`)
	operationsStart := strings.LastIndex(html[:services], `<div class="dashboard-section-grid panel--spaced">`)
	if firstGrid < 0 || operationsStart <= firstGrid {
		t.Error("Dashboard services and diagnostics must share a second adaptive section grid")
	}
	runtimePanel := strings.LastIndex(html[:runtime], `<div class="panel panel--wide panel--spaced">`)
	if runtimePanel < 0 {
		t.Error("Dashboard runtime table must remain full width with its section gap")
	}
}

func TestStageANumericTableCells(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`th.numeric-cell, td.numeric-cell { text-align: right; font-variant-numeric: tabular-nums; }`,
		`<th class="numeric-cell">Days left</th>`,
		`'<td class="numeric-cell">' + (c.days_remaining == null`,
		`<th class="numeric-cell">Status</th>`,
		`'</code></td><td class="numeric-cell">' +` + "\n" + `      ev.status`,
		`<th class="numeric-cell">HTTP status</th>`,
		`'</td><td>' + matches + '</td><td class="numeric-cell">' + esc(String(event.status))`,
		`<th class="numeric-cell">Sessions</th>`,
		`esc(backend.health || 'Unknown') + '</td><td class="numeric-cell">' +`,
		`<th class="numeric-cell">Banned</th>`,
		`<td class="numeric-cell">' + ips.length`,
		`<th class="numeric-cell">UID</th>`,
		`<th class="numeric-cell">Keys</th>`,
		`<td class="numeric-cell">${esc(u.uid || '—')}</td>`,
		`<td class="numeric-cell">${esc(keyLabel)}</td>`,
		`<th class="numeric-cell">ID</th>`,
		`'<tr><td class="numeric-cell"><code>' + esc(id)`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("numeric table cell contract missing %q", want)
		}
	}
	if got := strings.Count(html, `<td class="numeric-cell">' + c.count`); got != 3 {
		t.Errorf("blocked summary numeric count cells = %d, want 3", got)
	}
}

func TestStageAProgressiveDisclosure(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`:where(a, button, input, select, textarea, summary, [tabindex]):focus-visible`,
		`.section-help {`,
		`<details id="security-geoip-provider-help" class="section-help">`,
		`<details id="app-path-profile-help" class="section-help">`,
		`<details id="app-publication-rules-help" class="section-help">`,
		`<details id="app-restricted-paths-help" class="section-help">`,
		`<details id="app-request-bodies-help" class="section-help">`,
		`<summary>GeoIP provider setup</summary>`,
		`<summary>Home Assistant API restriction warning</summary>`,
		`GEOIP_IPINFO_TOKEN`,
		`Pass ends this list and continues with the remaining security checks.`,
		`can block the web UI, Companion and external API clients`,
		`it does not replace patching`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("progressive disclosure contract missing %q", want)
		}
	}
	for _, formerLead := range []string{
		`<p><small>When enabled, Sync / Apply resolve blacklist CIDRs to countries.`,
		`<p><small>Leave this on <strong>profile default</strong>`,
		`<p><small>Rules run from top to bottom.`,
		`<p><small>Optionally limit a URL prefix to specific IPs/CIDRs.`,
		`<p><small>Leave empty to use the profile.`,
	} {
		if strings.Contains(html, formerLead) {
			t.Errorf("dense instructional lead remains %q", formerLead)
		}
	}
}

func TestStageASectionNavigation(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`.section-nav {`,
		`.section-scroll-target { scroll-margin-top: var(--space-4); }`,
		`<nav class="section-nav" aria-label="Security sections">`,
		`<nav class="section-nav" aria-label="Events and audit sections">`,
		`document.querySelectorAll('[data-scroll-target]')`,
		`class="secondary admin-only" data-scroll-target="host-journal-title" data-viewer-action="true"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("section navigation contract missing %q", want)
		}
	}
	for _, target := range []string{
		"security-profiles-title",
		"security-waf-title",
		"security-edge-title",
		"security-blacklist-title",
		"security-allowlist-title",
		"security-bot-title",
		"security-geoip-title",
		"blocked-requests-title",
		"policy-matches-title",
		"host-journal-title",
		"audit-log-title",
	} {
		for _, want := range []string{
			`data-scroll-target="` + target + `" data-viewer-action="true"`,
			`<h3 id="` + target + `" class="section-scroll-target" tabindex="-1">`,
		} {
			if !strings.Contains(html, want) {
				t.Errorf("section navigation target %q missing %q", target, want)
			}
		}
	}
}

func TestStageASectionNavigationBehavior(t *testing.T) {
	runStageANodeTest(t, `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  function scrollToSection(');
const end = page.indexOf('  function markPendingApply(', start);
assert.ok(start >= 0 && end > start, 'section navigation handler is missing');
let click;
let scrollOptions;
let focusOptions;
const target = {
  scrollIntoView(options) { scrollOptions = options; },
  focus(options) { focusOptions = options; }
};
const button = {
  dataset: {scrollTarget: 'security-geoip-title'},
  addEventListener(type, handler) {
    assert.equal(type, 'click');
    click = handler;
  }
};
const document = {
  getElementById(id) { return id === 'security-geoip-title' ? target : null; },
  querySelectorAll(selector) {
    assert.equal(selector, '[data-scroll-target]');
    return [button];
  }
};
const window = {location: {hash: '#security'}};
const context = vm.createContext({document, window});
vm.runInContext(page.slice(start, end), context);
context.initSectionNavigation();
assert.equal(typeof click, 'function');
assert.equal(click(), true);
assert.equal(scrollOptions.block, 'start');
assert.equal(scrollOptions.behavior, undefined);
assert.equal(focusOptions.preventScroll, true);
assert.equal(window.location.hash, '#security');
button.dataset.scrollTarget = 'missing-section';
assert.equal(click(), false);
assert.equal(context.scrollToSection('missing-section'), false);
assert.equal(window.location.hash, '#security');
`)
}

func TestStageADashboardFailureDoesNotBecomeZero(t *testing.T) {
	runStageANodeTest(t, stageADashboardTest)
}

func TestStageASessionExpiryAndViewerWriteGate(t *testing.T) {
	runStageANodeTest(t, stageASessionTest)
}

func TestAPIMessagePreservesErrorSource(t *testing.T) {
	runStageANodeTest(t, `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  async function apiMessage(');
const end = page.indexOf('  function confirmDialog(', start);
assert.ok(start >= 0 && end > start);
const context = vm.createContext({});
vm.runInContext(page.slice(start, end), context);
async function run() {
  const denied = 'CrowdSec LAPI denied access. Check the configured API key and permissions.';
  const cases = [
    [403, '', 'HTTP 403'],
    [403, 'Access forbidden', 'Access forbidden'],
    [403, '{"error":"read_only"}', 'Read-only account: ask an admin to make this change.'],
    [403, '{"error":"step_up_required"}', 'Cancelled: this operation needs your password.'],
    [502, JSON.stringify({error: denied}), denied]
  ];
  for (const [status, body, expected] of cases) {
    assert.equal(await context.apiMessage({status, text: async () => body}), expected);
  }
}
run().catch(error => {console.error(error); process.exitCode = 1});
`)
}

func runStageANodeTest(t *testing.T, script string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required for UI interaction tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", script)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Stage A UI interaction: %v\n%s", err, output)
	}
}

const stageADashboardTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  async function dashboardRequest(');
const end = page.indexOf("  document.getElementById('btn-settings-load').onclick", start);
assert.ok(start >= 0 && end > start, 'missing dashboard loader');

function makeElement(id) {
  const classes = new Set(), attrs = {};
  return {id, textContent: '', innerHTML: '', dataset: {}, disabled: false,
    setAttribute(name, value) {attrs[name] = value},
    removeAttribute(name) {delete attrs[name]},
    getAttribute(name) {return attrs[name]},
    classList: {add: value => classes.add(value), remove: value => classes.delete(value),
      toggle: (value, on) => on ? classes.add(value) : classes.delete(value), contains: value => classes.has(value)}};
}

function response(body, status = 200) {
  return {ok: status >= 200 && status < 300, status,
    json: async () => body,
    text: async () => typeof body === 'string' ? body : JSON.stringify(body)};
}

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return {promise, resolve};
}

async function scenario(mode) {
  const ids = ['dash-apps-stat', 'dash-certs-stat', 'dash-certs-sub', 'dash-cs-stat', 'dash-cs-sub',
    'dash-ipbl-stat', 'dash-req-rate', 'dash-active-sessions', 'dash-sec-line', 'dash-http-line',
    'dash-edge-state', 'dash-edge-generation', 'dash-edge-runtime', 'dash-revision-line', 'dash-last-apply', 'dash-backends', 'dash-services', 'dash-haproxy-table',
    'dash-haproxy-err', 'dash-attention-list', 'dash-status', 'dash-cert-warn', 'dash-sec-warn',
    'dash-http-warn', 'dash-loaded-at', 'view-app', 'dash-state-dir', 'dash-version', 'header-version',
    'btn-dashboard-refresh'];
  const elements = Object.fromEntries(ids.map(id => [id, makeElement(id)]));
  const successful = {
    '/api/v1/status': {version: 'fixture'},
    '/api/v1/edge/status': {saved_generation: 7, applied_generation: 7, pending: false,
      last_apply: {outcome: 'success', at: '2026-11-17T10:00:00Z', revision_sha: 'abcdef0123456789'},
      runtime: {state: 'known', checked_at: '2026-11-17T10:01:00Z', revision_sha: 'abcdef0123456789'}},
    '/api/v1/applications': [],
    '/api/v1/certificates/summary': {valid: 0, expiring_soon: 0, expired: 0, failed: 0, total: 0, certificates: []},
    '/api/v1/revisions?limit=30': [],
    '/api/v1/integrations/crowdsec': {reachable: true, last_message: 'probe ok'},
    '/api/v1/integrations/crowdsec/decisions': null,
    '/api/v1/ipbl/local': [],
    '/api/v1/ipbl/sources': [],
    '/api/v1/system/services': {services: []},
    '/api/v1/stats/summary': {req_rate: 0, active_sessions: 0},
    '/api/v1/stats/haproxy': {backends: []}
  };
  let panel = 'dashboard';
  let poll;
  let holdSummary;
  let heldCalls = 0;
  let pollRuntimeError = false;
  let disconnected = mode === 'offline';
  let clock = '14:00:00';
  let simulateTimeout = mode === 'timeout';
  let timeoutID = 0;
  const timeouts = new Map();
  const timedOutSignals = [];
  function waitForAbort(signal) {
    timedOutSignals.push(signal);
    return new Promise((_, reject) => {
      signal.addEventListener('abort', () => reject(Error('fixture aborted')), {once: true});
    });
  }
  const context = {console, document: {getElementById: id => elements[id]}, sessionExpired: false,
    Date: class extends Date { static now() { return Date.parse('2026-01-01T' + clock + 'Z'); } },
    fetch: async (path, options) => {
      if (pollRuntimeError && path === '/api/v1/stats/haproxy') {
        return response({backends: null, error: 'Runtime poll unavailable'});
      }
      if (simulateTimeout && path === '/api/v1/certificates/summary') return waitForAbort(options.signal);
      if (simulateTimeout && path === '/api/v1/stats/haproxy') {
        return {...response(null), json: () => waitForAbort(options.signal)};
      }
      if (holdSummary && path === '/api/v1/stats/summary') {
        heldCalls++;
        holdSummary.signal = options.signal;
        return holdSummary.promise;
      }
      if (disconnected) throw Error('fixture offline');
      if (mode === 'decisions_denied' && path === '/api/v1/integrations/crowdsec/decisions') {
        return response({error: 'CrowdSec LAPI denied access. Check the configured API key and permissions.'}, 502);
      }
      if ((mode === 'stats_error' || mode === 'summary_error') && path === '/api/v1/stats/summary') {
        return response({req_rate: 0, active_sessions: 0, error: 'Stats socket unavailable'});
      }
      if ((mode === 'stats_error' || mode === 'runtime_error') && path === '/api/v1/stats/haproxy') {
        return response({backends: null, error: 'Stats socket unavailable'});
      }
      if (mode === 'summary_error' && path === '/api/v1/stats/haproxy') {
        return response({backends: [{name: 'be_fixture', status: 'UP', health: 'healthy', sessions_cur: 2}]});
      }
      return response(successful[path]);
    },
    hdr: () => ({}), panelFromHash: () => panel, AbortController,
    setInterval: callback => { poll = callback; return 1; },
    clearInterval: () => { poll = null; },
    esc: value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;'),
    statusBadge: (label, tone) => '<badge data-tone="' + tone + '">' + label + '</badge>',
    alertView: (tone, title, message) => '<alert data-tone="' + tone + '">' + title + ': ' + message + '</alert>',
    stateView: (state, message) => '<state data-state="' + state + '">' + message + '</state>',
    renderApplicationVersion: value => { elements['dash-version'].textContent = value || 'Unknown'; },
    renderPersistentEdgeStatus: status => status != null,
    formatHostTime: value => typeof value === 'number' ? new Date(value).toISOString().slice(11, 19) : value,
    apiMessage: async r => (await r.json()).error, shortSha: value => String(value || '').slice(0, 8),
    withBusy: async (_button, fn) => fn(),
    setTimeout: (callback, delay) => { timeouts.set(++timeoutID, {callback, delay}); return timeoutID; },
    clearTimeout: id => { timeouts.delete(id); }};
  vm.createContext(context);
  const statusHelperStart = page.indexOf('  function setStatusMessage(');
  assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
  vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
  const countStart = page.indexOf('  function decisionsCount(');
  const countEnd = page.indexOf('  let dashStatsTimer', countStart);
  const timerEnd = page.indexOf('  const AUDIT_PAGE', countEnd);
  vm.runInContext(page.slice(countStart, countEnd), context);
  vm.runInContext(page.slice(countEnd, timerEnd), context);
  vm.runInContext(page.slice(start, end), context);
  const refresh = context.loadDashboard();
  if (mode === 'timeout') {
    await new Promise(setImmediate);
    assert.equal(timedOutSignals.length, 2, 'slow headers and slow body must run in parallel');
    assert.equal(timeouts.size, 2, 'only the stalled requests should still have timers');
    for (const {callback, delay} of timeouts.values()) {
      assert.equal(delay, 10000);
      callback();
    }
    await refresh;
    assert.equal(timeouts.size, 0);
    assert.ok(timedOutSignals.every(signal => signal.aborted));
    assert.equal(elements['dash-apps-stat'].textContent, '0 / 0');
    assert.equal(elements['dash-req-rate'].textContent, '0.0');
    assert.match(elements['dash-haproxy-table'].innerHTML, /data-state="offline"/);
    assert.match(elements['dash-attention-list'].innerHTML, /Certificate summary \(timed out\)/);
    assert.match(elements['dash-attention-list'].innerHTML, /HAProxy runtime \(timed out\)/);
    assert.equal(elements['dash-status'].dataset.state, 'error');
    assert.equal(typeof poll, 'function', 'periodic refresh must resume after a timeout');
    simulateTimeout = false;
    await poll();
    assert.match(elements['dash-haproxy-table'].innerHTML, /data-state="empty"/);
    assert.equal(elements['dash-haproxy-err'].textContent, '');
    assert.match(elements['dash-attention-list'].innerHTML, /Certificate summary \(timed out\)/);
    assert.doesNotMatch(elements['dash-attention-list'].innerHTML, /HAProxy runtime \(timed out\)/);
    assert.equal(elements['dash-status'].dataset.state, 'error');
    assert.equal(timeouts.size, 0);
    return;
  }
  await refresh;
  if (mode === 'traffic_poll') {
    assert.equal(elements['dash-loaded-at'].textContent, 'Loaded at 14:00:00');
    clock = '14:00:10';
    pollRuntimeError = true;
    await poll();
    assert.equal(elements['dash-status'].dataset.state, 'error');
    assert.match(elements['dash-attention-list'].innerHTML, /HAProxy runtime \(Runtime poll unavailable\)/);
    assert.equal(elements['dash-loaded-at'].textContent, 'Partial data at 14:00:00');
    clock = '14:00:20';
    pollRuntimeError = false;
    await poll();
    assert.equal(elements['dash-status'].dataset.state, 'ready');
    assert.doesNotMatch(elements['dash-attention-list'].innerHTML, /HAProxy runtime \(Runtime poll unavailable\)/);
    assert.equal(elements['dash-loaded-at'].textContent, 'Loaded at 14:00:00');
    return;
  }
  if (mode === 'overlap') {
    const oldSummary = holdSummary = deferred();
    const oldPoll = poll();
    void poll();
    assert.equal(heldCalls, 1, 'poll must skip a tick while the previous read is pending');
    holdSummary = null;
    successful['/api/v1/stats/summary'] = {req_rate: 9, active_sessions: 2};
    await context.loadDashboard();
    assert.equal(oldSummary.signal.aborted, true, 'manual refresh must abort the old poll');
    oldSummary.resolve(response({req_rate: 99, active_sessions: 99}));
    await oldPoll;
    assert.equal(elements['dash-req-rate'].textContent, '9.0');
    assert.equal(elements['dash-active-sessions'].textContent, '2');

    const unfinished = holdSummary = deferred();
    const pendingPoll = poll();
    panel = 'apps';
    context.stopDashStatsTimer();
    assert.equal(poll, null);
    assert.equal(unfinished.signal.aborted, true, 'leaving the dashboard must abort the active read');
    unfinished.resolve(response({req_rate: 99, active_sessions: 99}));
    await pendingPoll;
    assert.notEqual(elements['dash-req-rate'].textContent, '99.0');
    return;
  }
  if (mode === 'offline') {
    assert.equal(elements['dash-apps-stat'].textContent, 'Unknown');
    assert.equal(elements['dash-ipbl-stat'].textContent, 'Unknown');
    assert.equal(elements['dash-req-rate'].textContent, 'Unknown');
    assert.equal(elements['dash-loaded-at'].textContent, 'Not loaded');
    assert.equal(elements['dash-status'].dataset.state, 'offline');
    assert.equal(elements['dash-status'].getAttribute('role'), 'alert');
    assert.match(elements['dash-attention-list'].innerHTML, /incomplete/);
    assert.doesNotMatch(elements['dash-ipbl-stat'].textContent, /0/);
    disconnected = false;
    clock = '14:00:10';
    await poll();
    assert.equal(elements['dash-status'].dataset.state, 'error');
    assert.equal(elements['dash-loaded-at'].textContent, 'HAProxy loaded at 14:00:10');
    assert.equal(elements['dash-apps-stat'].textContent, 'Unknown');
    assert.equal(elements['dash-req-rate'].textContent, '0.0');
  } else {
    assert.equal(elements['dash-apps-stat'].textContent, '0 / 0');
    assert.equal(elements['dash-ipbl-stat'].textContent, '0 · 0');
    assert.match(elements['dash-cs-stat'].innerHTML, /LAPI reachable/);
    assert.match(elements['dash-edge-state'].innerHTML, /Saved and applied match/);
    assert.match(elements['dash-edge-runtime'].textContent, /Process and backend health are separate/);
    assert.match(elements['dash-loaded-at'].textContent, mode === 'success' ? /^Loaded at / : /^Partial data at /);
    if (mode === 'decisions_denied') {
      assert.match(elements['dash-cs-stat'].innerHTML, /warning.*LAPI reachable/);
      assert.match(elements['dash-cs-sub'].textContent, /Decisions unavailable/);
      assert.match(elements['dash-attention-list'].innerHTML, /configured API key and permissions/);
      assert.equal(elements['dash-status'].dataset.state, 'error');
      assert.equal(elements['dash-status'].getAttribute('role'), 'alert');
    } else if (mode === 'success') {
      assert.match(elements['dash-cs-sub'].textContent, /sample decisions: 0/);
      assert.equal(elements['dash-status'].dataset.state, 'ready');
      assert.equal(elements['dash-status'].getAttribute('role'), 'status');
      assert.equal(elements['dash-haproxy-err'].getAttribute('data-state'), undefined);
      assert.equal(elements['dash-req-rate'].textContent, '0.0');
      assert.equal(elements['dash-active-sessions'].textContent, '0');
      assert.match(elements['dash-haproxy-table'].innerHTML, /data-state="empty"/);
    } else {
      const summaryFailed = mode !== 'runtime_error';
      const runtimeFailed = mode !== 'summary_error';
      assert.equal(elements['dash-status'].dataset.state, 'error');
      assert.equal(elements['dash-status'].getAttribute('role'), 'alert');
      assert.equal(elements['dash-req-rate'].textContent, summaryFailed ? 'Unknown' : '0.0');
      assert.equal(elements['dash-active-sessions'].textContent, summaryFailed ? 'Unknown' : '0');
      assert.match(elements['dash-haproxy-table'].innerHTML, runtimeFailed ? /data-state="offline"/ : /be_fixture/);
      assert.match(elements['dash-haproxy-err'].textContent, /Stats socket unavailable/);
      assert.equal(elements['dash-haproxy-err'].getAttribute('data-state'), 'error');
      assert.equal(elements['dash-haproxy-err'].getAttribute('role'), 'alert');
      assert.match(elements['dash-attention-list'].innerHTML, /Dashboard data is incomplete/);
    }
  }
}
(async () => {
  for (const mode of ['offline', 'success', 'decisions_denied', 'stats_error', 'summary_error', 'runtime_error', 'overlap', 'timeout', 'traffic_poll']) {
    await scenario(mode);
  }
})()
  .catch(error => {console.error(error); process.exitCode = 1});
`

const stageASessionTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  const nativeFetch = window.fetch.bind(window);');
const end = page.indexOf('  const HASH_TO_PANEL = {', start);
assert.ok(start >= 0 && end > start, 'missing centralized request handling');

async function sessionScenario() {
  let token = 'fixture-token', nativeCalls = 0, loginShown = false;
  const elements = {'login-err': {textContent: ''}, 'login-pass': {value: 'secret', focus() {this.focused = true}}};
  const classList = {remove() {}, add() {}, contains() {return false}};
  const context = {Request, Response, Headers, URL, console,
    window: {location: {origin: 'https://fixture'}, fetch: async () => { nativeCalls++; return new Response('{}', {status: 401}); }},
    document: {body: {classList}, getElementById: id => elements[id]},
    sessionGeneration: 0, getTok: () => token, setTok: value => {token = value}, hdr: () => ({}),
    stopDashStatsTimer() {}, stopAuditRefreshTimer() {}, closeMobileNav() {},
    show: (id, on) => { if (id === 'view-login' && on) loginShown = true }};
  vm.createContext(context);
  vm.runInContext(page.slice(start, end), context);
  const result = await context.window.fetch('/api/v1/applications', {headers: {Authorization: 'Bearer fixture'}});
  assert.equal(result.status, 401);
  assert.equal(nativeCalls, 1);
  assert.equal(token, '');
  assert.equal(loginShown, true);
  assert.match(elements['login-err'].textContent, /session expired/i);
  assert.equal(elements['login-pass'].focused, true);
}

async function viewerScenario() {
  let token = 'fixture-token', nativeCalls = 0;
  const context = {Request, Response, Headers, URL, console,
    window: {location: {origin: 'https://fixture'}, fetch: async () => { nativeCalls++; return new Response('{}', {status: 200}); }},
    document: {body: {classList: {remove() {}}}, getElementById: () => null},
    sessionGeneration: 0, getTok: () => token, setTok: value => {token = value}, hdr: () => ({}),
    stopDashStatsTimer() {}, stopAuditRefreshTimer() {}, closeMobileNav() {}, show() {}};
  vm.createContext(context);
  vm.runInContext(page.slice(start, end), context);
  vm.runInContext("currentRole = 'viewer'", context);
  const denied = await context.window.fetch('/api/v1/settings', {method: 'PATCH'});
  assert.equal(denied.status, 403);
  assert.equal((await denied.json()).error, 'read_only');
  assert.equal(nativeCalls, 0, 'viewer write must not reach the network');
  assert.equal((await context.window.fetch('/api/v1/status')).status, 200);
  assert.equal((await context.window.fetch('/api/v1/auth/logout', {method: 'POST'})).status, 200);
  assert.equal(nativeCalls, 2, 'read and self-service logout remain available');
}
(async () => { await sessionScenario(); await viewerScenario(); })()
  .catch(error => {console.error(error); process.exitCode = 1});
`

func TestDashboardDiagnosticsFeedback(t *testing.T) {
	runStageANodeTest(t, dashboardDiagnosticsFeedbackTest)
}

const dashboardDiagnosticsFeedbackTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  const btnDiag =');
const end = page.indexOf('  const btnNewApp =', start);
assert.ok(start >= 0 && end > start, 'diagnostics download control is missing');
const attrs = {};
const msg = {textContent: '', setAttribute(name, value) {attrs[name] = value},
  removeAttribute(name) {delete attrs[name]}, getAttribute(name) {return attrs[name]}};
const anchor = {click() {this.clicked = true}, remove() {this.removed = true}};
const button = {};
const notices = [];
let responder;
const context = {
  document: {getElementById: id => id === 'dash-diag-msg' ? msg : button,
    createElement: () => anchor, body: {appendChild() {}}},
  confirmDialog: async () => true,
  withBusy: async (_button, fn) => fn(),
  hdr: () => ({}), toast: (...args) => notices.push(args),
  apiMessage: async response => 'api-error-' + response.status,
  setTok() {}, refreshSession() {},
  URL: {createObjectURL: () => 'blob:fixture', revokeObjectURL() {}},
  fetch: () => responder()
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
vm.runInContext(page.slice(start, end), context);

async function run() {
  responder = async () => ({ok: true, status: 200, blob: async () => ({}),
    headers: {get: () => 'attachment; filename="fixture.tar.gz"'}});
  await context.document.getElementById('btn-diagnostics-download').onclick();
  assert.equal(anchor.download, 'fixture.tar.gz');
  assert.equal(anchor.clicked, true);
  assert.equal(msg.textContent, 'Download started.');
  assert.equal(msg.getAttribute('data-state'), 'success');
  assert.equal(msg.getAttribute('role'), 'status');

  responder = async () => ({ok: false, status: 503});
  await context.document.getElementById('btn-diagnostics-download').onclick();
  assert.equal(msg.textContent, 'api-error-503');
  assert.equal(msg.getAttribute('data-state'), 'error');
  assert.equal(msg.getAttribute('role'), 'alert');
  assert.deepEqual(notices.at(-1), ['api-error-503', 'err']);

  responder = async () => {throw Error('network unavailable')};
  await context.document.getElementById('btn-diagnostics-download').onclick();
  assert.equal(msg.textContent, 'network unavailable');
  assert.equal(msg.getAttribute('data-state'), 'error');
  assert.equal(msg.getAttribute('role'), 'alert');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
