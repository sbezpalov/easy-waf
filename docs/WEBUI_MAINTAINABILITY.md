# Web UI maintainability plan

Status: **active phased refactor**. Phase 1 added a deterministic, manifest-based
Go generator. Phase 2 is complete: shared CSS and every routed screen have
separate source. Phase 3a extracts the existing JavaScript into a source file;
Phase 3b starts responsibility-based separation with the shared leaf renderers,
still without changing the delivered `dist/index.html` bytes. This document
does not authorize a runtime, dependency, CSP, API, or permission change.

## Problem

`internal/webui/dist/index.html` currently contains the markup, styles, API
client, state, renderers and interactions for every management screen. The
single file is intentionally dependency-free and easy to embed, but its size
makes otherwise local changes expensive to review and increases regression
risk. Several interaction tests also locate JavaScript regions by source
markers, so an unplanned split would make both production behavior and tests
fragile at the same time.

## Security constraints

The source layout may change only while all of these runtime properties remain
true:

- `embed.FS` contains every served UI asset; no CDN, remote script, dynamic
  import, `eval`, `new Function` or runtime package loader is introduced.
- The delivered page has exactly one plain inline `<script>` block.
- `internal/webui/csp.go` derives the exact SHA-256 allowlist from that embedded
  block. `script-src 'unsafe-inline'` and a broad `script-src 'self'` are not
  acceptable substitutes.
- `connect-src 'self'`, `form-action 'self'`, `frame-ancestors 'none'`,
  `object-src 'none'` and the existing security headers remain unchanged.
- Generated output is deterministic across Windows and macOS checkouts,
  including the browser's CRLF-to-LF script normalization used by the CSP hash.
- The change does not broaden viewer/admin capabilities or add a host-broker
  operation.

An external `app.js` is therefore not the first step. Serving it under a broad
same-origin script policy would weaken the current exact-script guarantee. A
different external-script CSP design would require a separate security review
and browser-compatibility decision.

## Proposed target

Keep `internal/webui/dist/index.html` as committed, reviewable generated output.
Introduce source-only files under `internal/webui/src/` and a small Go generator
owned by this repository. The generator concatenates stable sections into the
same delivery shape:

```text
internal/webui/src/
  shell.html
  styles/
    tokens.css
    shell.css
    components.css
    screens.css
  scripts/
    api.js
    state.js
    primitives.js
    applications.js
    protection.js
    host.js
    observe.js
  screens/
    dashboard.html
    applications.html
    ...
        |
        | deterministic Go generator
        v
internal/webui/dist/index.html
  one inline style block
  one inline script block
```

The source files are not served. File order is an explicit manifest rather than
a directory glob, and the generator rejects missing, duplicate or unexpected
sections. It performs no template evaluation of untrusted input.

### Current implementation

The current phased source layout is:

```text
internal/webui/src/
  document-before-tokens.html
  styles/
    tokens.css
    application.css
  document-before-screens.html
  screens/
    dashboard.html
    applications.html
    certificates.html
    security.html
    crowdsec.html
    fail2ban.html
    system.html
    mcp.html
    network.html
    users.html
    edge-changes.html
    settings.html
    events-audit.html
    about.html
  document-before-script.html
  scripts/
    renderers.js
    edge-status.js
    clipboard.js
    publication-form.js
    users.js
    totp.js
    shell-auth.js
    application-editor.js
    users-admin.js
    revisions.js
    geoip-settings.js
    certificates.js
    events-audit.js
    dashboard.js
    crowdsec-status.js
    fail2ban.js
    crowdsec-actions.js
    management-tls.js
    security-lists.js
    applications.js
    host-users.js
    host-rollback.js
    mcp.js
    application.js
    system-panel.js
    apt-updates.js
    network-tab.js
    system-identity.js
  document-after-script.html
```

`internal/webui/generate.go` invokes the repository-owned generator with
`go generate ./internal/webui`. The manifest is explicit, source newlines are
normalized to LF, and `generator_test.go` requires the assembled bytes to equal
the committed `dist/index.html`. Phase 3a separates the JavaScript from the
document wrapper. Phase 3b extracts responsibility-owned regions, starting with
shared leaf renderers, persistent edge status, clipboard controls, the
publication form helpers, the panel users table and its user-creation handler,
the edge revisions table with rollback, the GeoIP settings handlers, the
CrowdSec status table and decision actions around the Fail2Ban overview, the
management TLS certificate installation, the Security screen list editors
(blacklist, allowlist, blocked User-Agent), the application publication form
wiring and its save handler, the host local-users table with its SSH key
editor dialog, the host safety-window rollback machinery (capability
persistence, countdown banner, status polling with retry, keep-changes
confirm), the MCP Gateway panel (approved connections, consent flow, network
restrictions, service status), the system panel (backup
status, time zone editor, disk usage), the package updates stream with the
services table and the power controls, the network overview with the
netplan and firewall editors behind the rollback guard, the system identity
and hostname editors with the certificate download, and the TOTP self-setup
handlers. The transitional before/after application fragments are retired:
shared state and helpers now live in their owner modules (`renderers.js`,
`geoip-settings.js`, `totp.js`), so every module owns its region outright.
The generator continues to emit one inline script. The legacy
`whitespace=-trailing-space` exception for `application.js` is gone with the
retired fragments: the only remaining pre-existing end-of-line spaces moved
into `security-lists.js`, which the shared `internal/webui/src/**` attribute
already covers. Source partials also
retain separator blank lines at their boundaries; the scoped
`whitespace=-blank-at-eof` attribute prevents Git from treating those required
generated bytes as errors.

## Verify the deployed bundle

The API binary embeds `dist/index.html`. A source checkout and an appliance
package can report the same release version while carrying different UI
bundles, as happened in the [PVE deployment](release-evidence/1.6.1-pve-gui-dd27d74.md).

1. In the candidate checkout, run `go test ./internal/webui/...` to verify
   that the embedded bundle matches the generated source.
2. Download the appliance's management page in a fresh request over trusted
   HTTPS. Compare the SHA-256 of the downloaded HTML with the candidate's
   `internal/webui/dist/index.html`. Use `Get-FileHash -Algorithm SHA256` on
   Windows, `shasum -a 256` on macOS, or `sha256sum` on Ubuntu.
3. If the hashes differ, check the package provenance and the executable
   used by the running `easy-waf-api` service. Once the expected package
   is running, repeat the hash comparison and reload the browser panel.

## Delivery phases

### 0. Characterize the current bundle

Keep the existing cross-screen browser matrix, long-value fixtures, keyboard
report, CSP tests and full Go suite as the baseline. No source move happens in
this phase.

### 1. Add a byte-stable generator

**Implemented:** the first generated output is byte-identical to the preceding
committed page, and CSS tokens are the first independently owned source region.

Move one inert region at a time into `src/`, starting with CSS tokens. Generate
`dist/index.html` and require:

```text
go generate ./internal/webui/...
git diff --exit-code -- internal/webui/dist/index.html
```

The first generator commit must produce a page that is byte-identical to its
parent. This makes rollback a source-layout revert rather than a behavior
change.

### 2. Split markup by screen

**Implemented:** Phase 2a extracts Dashboard, Applications and Certificates;
Phase 2b adds Security, CrowdSec and Fail2Ban; Phase 2c adds System, Network and
Users; Phase 2d adds Edge changes, Settings and Events & audit. Every routed
screen now has an independent source partial.

Extract static screen sections without changing IDs, hash routes, order,
labels, classes or visible text. Every routed screen (14 partials in total)
now has its own source file under `internal/webui/src/screens/`. Do not
combine this phase with navigation redesign.

### 3. Split JavaScript by responsibility

**In progress:** Phase 3a extracts the unchanged monolithic JavaScript source
from its document wrapper. Phase 3b isolates `statusBadge`, `alertView`,
`stateView`, and `tableState` as the first leaf-renderer module, then separates
persistent edge status into `markPendingApply`, `renderPersistentEdgeStatus`,
and `refreshEdgeStatus`. The clipboard module owns `copyBtn` and the delegated
copy handler, with behavior coverage for escaping and clipboard outcomes. The
publication form module owns the form collapse/title helpers and the body-policy
and backend-server serialization pair, also covered by a Node regression test.
The users module owns `loadPanelUsers` with the role-change, password-reset,
2FA-reset and delete handlers; the companion `users-admin.js` owns the
user-creation handler with the one-time temporary password dialog. The
revisions module owns `shortSha`, `esc`, `loadRevisions` and the rollback
confirm flow with pending-apply status refresh, with the apps-refresh
and apply handlers moving with it. The GeoIP settings module owns the GeoIP,
ACME/Zabbix status, shared settings drafts, and edge network helpers (with the
GeoIP/Settings/ACME/CrowdSec/WAF/Edge-network save and upload handlers currently
still residing in `dashboard.js`). The Fail2Ban
module owns the jail overview, the delegated unban flow and the manual unban
form. CrowdSec is split by bundle position into `crowdsec-status.js` (decisions
table and the certs dashboard button) and `crowdsec-actions.js` (ping, allow,
ban and the delegated remove), sandwiching the Fail2Ban module. The management TLS module owns the
certificate installation handler with its generation guard, field clearing and
reconnect notice, plus the form reset that also clears the system identity
section. The security lists module owns the three Security screen list editors:
the IP blacklist (fetch CIDRs, local table with delegated delete, sync, add),
the IP allowlist (table, add, enable toggle) and the blocked User-Agent table
with its protective-rule confirm flow. The applications module owns the
publication form wiring (listen-mode, certificate and security-mode listeners,
certificate create panel, draft review) and the save handler with the
reverse-proxy-only danger confirm, conflict reload and API-unavailable
fallback. The host users module owns the local users table (sorting, protected
accounts without a delete button), the SSH key editor dialog with comment and
blank-line filtering, and the user create/delete flows with username validation
and the destructive delete confirm; its head also carries the host
critical-units constants used by the apt services table and the rollback
capability state owned by the host rollback module. The host rollback module owns the safety-window machinery: the capability persisted in session
storage, the countdown banner with expiry transition, pending-change polling
with 503 retry and single connectivity warning, the keep-changes commit and the
apply-with-rollback flow behind the review confirm. The MCP panel module owns
the approved-connections list with revoke and duration changes, the OAuth
consent approve/deny flow, the local-only network restriction toggle and the
service status refresh. The system identity module owns the hostname and
management-identity forms (parallel load with stale-read protection, rename
confirm, certificate generate/renew/remove with the SHA-256 precondition
header, PEM download) behind the TLS-generation session guard. The network
module owns the host overview renderer, the managed netplan and firewall
editor loads with changed-on-host detection, and the apply buttons routed
through the rollback machinery. The system panel module owns the backup
service status label, the host time zone select with its save form and
journal snapshot reset, and the disk usage panel with the reclaim hints
that drive the apt clean button. The apt updates module owns the single
interaction guard around the package streams (check, upgrade, autoremove
preview and clean), the ndjson log consumption with size limits, the
reconnect-to-running-upgrade attach, the services table with the
critical-unit danger confirm, and the reboot/shutdown power controls. The `totp.js`
module owns the shared `totpGeneration` state and status helpers (with the
`btn-totp-*` self-setup click handlers currently still residing in
`application-editor.js`), while shell navigation, session/role capabilities, and
auth bindings live in `shell-auth.js` and publication rules, path policies,
profiles, application cards, and diagnostics live in `application-editor.js`.
`certificates.js`, `events-audit.js`, and `dashboard.js` own certificate
summaries, events/journal/audit views, and dashboard polling plus settings/ACME/
notification save handlers (with dashboard polling timers remaining across
`certificates.js` and `events-audit.js` pending final responsibility cleanup).
Generation still produces exactly one plain inline script.

Concatenate source modules into the existing single script in a fixed order.
First isolate leaf renderers, then screen loaders, then shared state/API code.
Global names and initialization order remain explicit until a separately
reviewed module design exists. Replace source-range tests with behavior tests as
each region moves; do not delete coverage merely because markers change.

### 4. Reduce inline styles

Move repeated presentation into generated CSS classes. Inline style attributes
and direct `style` assignments are now absent from the source and generated
page; the computed disk percentage uses the native `<progress>` value instead.
The CSP now allowlists the single generated style block by its exact SHA-256
hash and no longer includes `style-src 'unsafe-inline'`. Style hashes use the
same browser newline normalization as script hashes, so Windows checkouts do
not change the effective policy.

### 5. Consider external assets separately

External CSS can be evaluated after the generated-source workflow is stable.
External JavaScript remains a separate security decision with CSP/SRI and
browser-support analysis; it is not required for maintainability.

## Required gates per phase

- Generator unit tests: deterministic output, manifest ordering, duplicate and
  missing section rejection, CRLF/LF equivalence where applicable.
- `TestInlineScriptHash`, `TestPageHasNoInlineEventHandlers`, security-header
  tests and an assertion that the built page still has exactly one script.
- Full Go test, vet, lint, Linux build and repository policy checks.
- Synthetic browser matrix at 390/768/1440 pixels plus 200% reflow equivalent;
  zero critical console/network failures and no page-level overflow.
- Keyboard focus, dialogs, viewer write gate, session expiry, publication,
  rollback and long-running package-operation tests.
- Generated `dist/index.html` is committed so release builds do not depend on a
  generator being installed at package-build time.

## Rollback

Each phase is a separate commit. Revert the current phase and regenerate the
previous committed `dist/index.html`; no database, API or appliance state
rollback is involved. If CSP output, generated bytes or browser behavior differ
unexpectedly, stop the split and keep the last committed monolith.

## Exit criteria

- A screen change normally touches one screen source file plus focused tests.
- Shared primitives have one implementation and behavior-level coverage.
- Generated output and CSP are reproducible on Windows and macOS.
- No runtime dependency, remote asset, permission expansion or security-policy
  weakening was introduced to obtain the source split.
