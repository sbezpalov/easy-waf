# Web UI UX audit

Initial static source audit of the management panel: all 13 screens in
`internal/webui/src/screens/`, the document shell, `styles/tokens.css`,
`styles/application.css`, and the behavior modules in `src/scripts/`.
Every original finding cites its source. Completed fixes were subsequently
reviewed in a browser at 390 px and 1440 px against a read-only mock API.
The sign-in / enrollment / password screens were already redesigned in commit
`6ec9ea2` and are excluded except where they share global patterns.

## Inventory

| Metric | Value |
|---|---|
| Screens | 13 (`dashboard`, `applications`, `certificates`, `security`, `crowdsec`, `fail2ban`, `system`, `network`, `users`, `edge-changes`, `settings`, `events-audit`, `mcp`, `about`) |
| Inline `style="…"` attributes in screen markup | 196 (worst: `security.html` 36, `crowdsec.html` 26, `applications.html` 21, `dashboard.html` 19) |
| `stateView(...)` loading/empty/error helper | Defined in `renderers.js`, adopted only in `geoip-settings.js` (11 calls) and `totp.js` (5 calls) |
| Form layout systems in use | 3: `.row` + wrapping `<label>`, `.form-field` grid (publication flow), `.journal-controls` |
| Responsive breakpoints | 2 (`768px`, `420px`), plus `prefers-reduced-motion` |
| `panel max-width` default | `52rem`, overridden inline to `100%` in ~30 places |

## P0 — confirmed defects

### F1. Destructive button renders as a positive green action

`screens/system.html:22`: `<button type="button" class="danger" id="mgmt-identity-remove">Remove DNS identity</button>`.
`application.css` has no `button.danger` rule (only `button.modal-ok-danger`
and `button.btn-app-delete`), so the button inherits the default green accent
background. A destructive action must not share the primary-action color.

## P1 — consistency and semantics

### F2. One amber class carries every message semantics

Nearly every screen reports outcomes into `<p class="warn">` (`*-msg`,
`*-status`): success, failure, and progress all render in the same warning
amber. Live-region roles are inconsistent too: some messages have
`role="status"`, some `role="alert"`, some none. Introduce one semantic
message component (`info` / `success` / `warning` / `error`, mapped to
existing tokens) or route feedback through the existing toast host, and set
`role`/`aria-live` by severity.

### F3. Page header pattern exists only on Dashboard

`dashboard.html` uses `.page-header` with title, description, freshness
(`aria-live`) and a Refresh action. All other screens place Refresh buttons
in ad-hoc `.row`s, and none show when their data was loaded. Generalize the
Dashboard header as the shared screen header, including the freshness slot.

### F4. Loading/empty/error states are not systematic

`stateView` is used only by GeoIP settings and auth code. Application cards,
panel users, local accounts, revisions, CrowdSec decisions, Fail2Ban jails,
blocked requests, and the audit log render bare containers with no empty
state and per-screen ad-hoc error text. Adopt `stateView` (already styled,
with `data-state` semantics) as the default for every list/table region.

### F5. Read-only mode is explained only on Dashboard

`viewer-banner` exists only in `dashboard.html`; `totp.js` toggles just that
one element. On every other tab a viewer simply sees controls disappear with
no explanation. Move the banner into the shared shell (next to the header or
at the top of `#main-content`).

### F6. Decorative glyphs in screen titles are announced by screen readers

Screen `<h2>` titles carry raw unicode glyphs (`◇ ▤ ◎ ⚑ ⛔ ▦ ⇄ ☺ ⚙ ✎ ◈`)
without `aria-hidden`, unlike the sidebar links that already hide theirs.
The same glyph `◇` denotes both Applications and MCP. Either drop the glyphs
(titles already have text) or wrap them in `aria-hidden="true"` spans and
make the set unique per screen.

### F7. Three competing form layout systems

Most screens use `.row` flex rows with inputs wrapped in labels, the
publication flow uses `.form-field` grid with explicit `for`/`id` and
hint/error slots, and the journal uses `.journal-controls`. Label
association, spacing, and control widths differ per screen; many widths are
inline styles. Standardize on the `.form-field` pattern (it already has the
best accessibility contract) and port the remaining forms to it screen by
screen.

### F8. No primary/secondary action hierarchy inside a screen

Security alone shows many green primary buttons at once (Save WAF toggle,
Save edge network, Add to blacklist, Add to allowlist, Add pattern, Save
GeoIP settings, plus list editors). Within each panel exactly one action
should be primary; everything else secondary. Dangerous actions use the
danger style (see F1).

## P2 — layout, scrolling, responsive

### F9. Inline styles instead of layout classes

196 inline styles across screens, including ~30 `max-width:100%` panel
overrides that prove the `.panel` default (`52rem`) is wrong for full-width
sections. Replace with named classes (`panel--wide`, `mono-input`,
`actions-row`, …). This is the same work as Phase 4 of
`docs/WEBUI_MAINTAINABILITY.md`; schedule them together.

### F10. Long ungrouped vertical scroll on key screens

Dashboard stacks seven full-width panels (attention, overview cards, saved
policy, edge state, services, diagnostics, backends, published apps) with no
grouping or anchors; Events & audit stacks four large sections; Security is
one 163-line column. On wide screens use two-column section grids where the
content allows it, keep the "needs attention" signal first, and consider
in-page anchors for the longest screens.

### F11. Touch targets exclude secondary buttons and inputs

The `768px` media query raises `min-height` to `--touch-target` only for
`.app-content button:not(.secondary)` (plus a few shell buttons). Most
on-screen actions are `.secondary`, so they stay at 36 px, below the 44 px
touch recommendation; inputs stay at 36 px as well. Include secondary
buttons and form controls in the touch-target rule.

### F12. Table overflow handling is uneven

Some panels set `overflow-x:auto` inline, `.table-scroll` is used once
(`about.html`), and several dynamic tables (`#users-table`, `#pu-table`,
`#revisions-table`, dashboard runtime tables) have no scroll wrapper at all.
Wide tables such as Blocked requests (6 columns) will clip or stretch the
layout on narrow screens. Wrap every data table in `.table-scroll` by
default.

### F13. Dense instructional copy competes with the controls

Security and the application advanced section place long multi-sentence
technical paragraphs before the controls they describe. Move secondary
explanations into `<details>` blocks or per-field `field-hint`s, keeping one
short lead sentence per section.

### F14. Data table readability

Numeric columns (days left, counts, rates) are left-aligned, headers are not
sticky, and only the audit log has incremental loading ("Load more").
Right-align numeric columns and give the blocked-requests table a row limit
consistent with the audit log.

## P3 — minor

- No print stylesheet (events/audit exports would benefit; low priority).
- Dark-only color scheme is a deliberate appliance choice; document it, no
  action needed.
- `about.html` uses an unstyled `<dl>`; acceptable, revisit with the shared
  typography pass.

## Roadmap

| Step | Contents | Verification |
|---|---|---|
| UX-0 quick wins — **done** | F1 danger rule (`85c7d7c`), F6 glyph hiding (`bea1c68`), F11 touch targets (`6c01a7b`), F12 table wrappers (`c4545bb`), F5 global viewer banner (`380f0bf`) | `go generate`, webui node behavior tests, stage contract tests — all green |
| UX-1a security lists feedback — **done** | F2 shared semantic message helper; security lists use info/success/warning/error colors and severity-appropriate live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1b CrowdSec feedback — **done** | F2 connection settings, decisions, allow and ban actions use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1c Fail2Ban feedback — **done** | F2 jail loading, daemon status, validation and unban outcomes use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1d Edge changes feedback — **done** | F2 rollback results and refresh behavior use semantic colors and live-region roles without losing feedback after list reloads | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1e Users feedback — **done** | F2 local-account creation, deletion, validation and SSH key updates use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1f Applications feedback — **done** | F2 application-list feedback uses the shared message component and clears stale semantic state on refresh | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1g Management TLS feedback — **done** | F2 installation progress, success, rejection and unknown outcomes use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1h ACME and certificate inventory feedback — **done** | F2 ACME readiness, settings validation/save and certificate inventory use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1i Security settings feedback — **done** | F2 WAF, edge network, shared settings loading and GeoIP save/upload use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1j General settings feedback — **done** | F2 shared settings loading, Prometheus, Zabbix firewall and notification saves use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1k Power and host rollback feedback — **done** | F2 reboot/shutdown and shared Netplan/firewall apply outcomes use semantic colors and live-region roles; pending confirmation remains a warning | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1l APT feedback — **done** | F2 package checks, upgrades, cleanup, reconnection and interrupted streams distinguish progress, success, uncertain outcomes and confirmed errors | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1m Network feedback — **done** | F2 network and managed firewall loading, unreadable configuration and editor conflicts use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1n Events, TOTP and Dashboard feedback — **done** | F2 blocked requests, publication matches, audit, service journal, TOTP state, diagnostics and HAProxy status use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1o System, About and MCP feedback — **done** | F2 host identity, time zone, backup, product information, MCP network and service states use semantic colors and live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1p Edge and certificate feedback — **done** | F2 is complete: edge protection, credential copy and certificate states use semantic colors and severity-appropriate live-region roles | `go generate`, webui node behavior tests, `go vet` — all green |
| UX-1q MCP grant states — **done** | F4 approved connections use `stateView` for loading, empty, unavailable and error states; populated rows preserve grant controls and stale-response guards | `go generate`, MCP behavior tests, webui tests, `go vet` — all green |
| UX-1r Disk states — **done** | F4 disk mounts use `stateView` for loading, empty and error states; failed or invalid responses clear stale reclaim facts and cannot enable cache cleanup | `go generate`, disk and APT behavior tests, webui tests, `go vet` — all green |
| UX-1s Application list states — **done** | F4 application cards handle request and malformed-response failures; the shared `tableState` compatibility adapter now renders `stateView` semantics for every existing caller | `go generate`, application and renderer behavior tests, webui tests, `go vet` — all green |
| UX-1t Panel user states — **done** | F4 panel users use shared loading, empty and error states; network and malformed-response failures are handled without losing existing account controls | `go generate`, panel-user behavior tests, webui tests, `go vet` — all green |
| UX-1u Events list states — **done** | F4 blocked requests and audit render loading, empty and error states inside valid table rows while preserving generation guards, cursors and retry behavior | `go generate`, journal behavior tests, webui tests, `go vet` — all green |
| UX-1v Publication match states — **done** | F4 publication rule matches render shared loading, empty and error states inside valid table rows; malformed responses and request failures no longer silently clear results | `go generate`, journal behavior tests, webui tests, `go vet` — all green |
| UX-1w Certificate and component states — **done** | F4 is complete: certificate inventory and About components render shared loading, empty and error states; malformed About responses no longer leave an unexplained empty table | `go generate`, certificate/About behavior tests, webui tests, `go vet` — all green |
| UX-2a Primary screen headers — **done** | F3 Applications, Certificates and Fail2Ban adopt the Dashboard header pattern with freshness and one primary refresh action; duplicate controls are removed | header contract and loading/success/error behavior tests, webui tests, `go vet` — all green |
| UX-2b Settings screen headers — **done** | F3 Settings, Security and CrowdSec share the standard header and freshness driven by the common settings loader; duplicate load actions are removed | shared loading/success/error behavior tests, webui tests, `go vet` — all green |
| UX-2c Network and About headers — **done** | F3 Network and About gain standard headers, read-only refresh actions and truthful freshness; Network distinguishes full, partial and failed loads | network/About behavior and rollback regression tests, webui tests, `go vet` — all green |
| UX-2d Edge changes header — **done** | F3 Edge changes gains a shared header and read-only refresh action; combined freshness reflects revision and edge-status results, including malformed responses | revision behavior and header contract tests, webui tests, `go vet` — all green |
| UX-2e Users header — **done** | F3 Users gains a shared header and one role-aware refresh action; freshness aggregates panel and local account loads, while malformed local-account responses remain errors | panel/host-user behavior and header contract tests, webui tests, `go vet` — all green |
| UX-2f MCP header — **done** | F3 MCP gains a shared header and read-only refresh action; service, network and connection results drive freshness without stale parallel updates | MCP service/network/consent behavior and header contract tests, webui tests, `go vet` — all green |
| UX-2g Events header — **done** | F3 Events gains a shared header and read-only refresh action; blocked requests, publication matches and audit results drive freshness, while the filtered service journal remains an explicit action | journal/audit behavior and header contract tests, webui tests, `go vet` — all green |
| UX-2h System header — **done** | F3 is complete: System gains a shared header and read-only refresh action; identity, time zone, backup, services and disk results drive freshness, while APT and power operations remain explicit actions | System/identity/APT behavior and header contract tests, webui tests, `go vet` — all green |
| UX-2i System forms — **done** | F7 hostname, management DNS and time zone forms adopt `form-field` with explicit labels, associated hints/statuses and shared stack/action layout; submit behavior is unchanged | System form contract and identity/time zone behavior tests, webui tests, `go vet` — all green |
| UX-2j Users forms — **done** | F7 panel-user and local-account creation adopt explicit labels, associated hints and shared grid/stack/action layout; local usernames expose the existing 32-character limit | Users form contract and panel/local-account behavior tests, webui tests, `go vet` — all green |
| UX-2k Certificate and Fail2Ban forms — **done** | F7 ACME, management TLS and unban controls adopt explicit labels, associated hints/statuses and shared form layout; PEM typography uses named classes and checkboxes keep intrinsic width | ACME/TLS/Fail2Ban behavior and form contract tests, webui tests, `go vet` — all green |
| UX-2l Settings and MCP forms — **done** | F7 TOTP, monitoring, notifications, MCP network access and approval lifetime adopt explicit labels, associated hints/statuses and shared form layout; checkbox and compact-number styling use named classes | Settings/TOTP/MCP behavior and form contract tests, webui tests, `go vet` — all green |
| UX-2m CrowdSec forms — **done** | F7 LAPI/SPOE settings, manual allow and ban controls adopt explicit labels, associated hints/statuses and shared form layout; existing actions and API behavior are unchanged | CrowdSec/ACME behavior and form contract tests, webui tests, `go vet` — all green |
| UX-2n Security forms — **done** | F7 WAF, edge network, IP lists, bot protection and GeoIP controls adopt explicit labels, associated hints/statuses and shared form layout; MaxMind visibility and all existing actions remain unchanged | Security/GeoIP/ACME behavior and form contract tests, webui tests, `go vet` — all green |
| UX-2o Events forms — **done** | F7 blocked-request, publication-match, service-journal and audit filters adopt explicit labels, associated hints/statuses and shared form layout; the separate journal-controls layout is retired | journal/audit behavior and form contract tests, webui tests, `go vet` — all green |
| UX-2p Application and Network forms — **done** | F7 is complete: routing, certificate, advanced policy, Netplan and nftables controls use explicit labels, associated hints/statuses and shared field layout; no unassociated wrapping labels remain | application/publication/Network behavior and form contract tests, webui tests, `go vet` — all green |
| UX-2q Action hierarchy — **done** | F8 panel submit actions use primary styling, destructive operations use danger styling, and application deletion keeps readable contrast; selectors and behavior are unchanged | action-class contract, webui tests, `go vet` — all green |
| UX-2r Wide panel classes — **done** | F9 replaces the repeated full-width inline override on 34 panels with `panel--wide`; unrelated declarations remain intact | wide-panel contract, webui tests, `go vet` — all green |
| UX-2s Reserved status classes — **done** | F9 replaces inline reserved heights on 17 status messages with `msg--reserved`; semantic states and live regions are unchanged | status-class contract, webui tests, `go vet` — all green |
| UX-2t Flush note classes — **done** | F9 replaces inline top-margin resets on 15 explanatory notes with `dash-note--flush`; text, visibility and status semantics are unchanged | note-class contract, webui tests, `go vet` — all green |
| UX-2u Section spacing classes — **done** | F9 moves repeated panel and subsection top margins into `panel--spaced` and `subsection-heading`; distinct spacing values remain visually unchanged | spacing-class contract, webui tests, `go vet` — all green |
| UX-2v Publication spacing classes — **done** | F9 moves the three repeated certificate-form margins into `publication-block--spaced`; conditional DNS/manual fields and issuance actions are unchanged | publication spacing contract, webui tests, `go vet` — all green |
| UX-2w Scrolling panel classes — **done** | F9 replaces inline horizontal overflow on five panels with `panel--scroll`; existing table wrappers and scrolling behavior are unchanged | scrolling-panel contract, webui tests, `go vet` — all green |
| UX-2x Dashboard value classes — **done** | F9 replaces inline text colors on five Dashboard values with `dash-note--value`; the separate Security profile description is left unchanged | dashboard-value contract, webui tests, `go vet` — all green |
| UX-2y Compact status classes — **done** | F9 moves eight status margins into `msg--compact` and removes two inline duplicates of the base `dash-note` margin; output and table spacing remain separate | compact-status contract, webui tests, `go vet` — all green |
| UX-2z Diagnostic output classes — **done** | F9 replaces four inline `<pre>` styles with shared `code-output` variants and a separate package-list class; dimensions, wrapping and colors remain equivalent | output-class contract, APT/GeoIP/CrowdSec behavior tests, webui tests, `go vet` — all green |
| UX-2aa Narrow panel classes — **done** | F9 replaces the repeated 42rem inline width on four Security and Settings panels with `panel--narrow`; individual vertical margins are preserved | narrow-panel contract, webui tests, `go vet` — all green |
| UX-2ab Row layout classes — **done** | F9 extracts repeated action/table row gaps and alignment into `row--compact`, `row--tight` and `row--start`; redundant declarations are removed from 11 rows | row-layout contract, dynamic-row behavior tests, webui tests, `go vet` — all green |
| UX-2ac Section gap class — **done** | F9 replaces six repeated 0.75rem inline margins with `section-gap` across panels, the application form, a table and audit actions | section-gap contract, journal/audit behavior tests, webui tests, `go vet` — all green |
| UX-2ad Small section gap class — **done** | F9 replaces five inline 0.5rem top margins with `section-gap-sm`; shorthand margins that reset other sides remain unchanged | small-section-gap contract, application/System behavior tests, webui tests, `go vet` — all green |
| UX-2ae Large section gap classes — **done** | F9 replaces three 1rem margins and the 1.5rem Dashboard overview margin with `section-gap-lg` and `section-gap-xl`, using existing spacing tokens | large-section-gap contract, webui tests, `go vet` — all green |
| UX-2af Residual block spacing classes — **done** | F9 replaces the Users table 0.35rem top margin with `table-scroll--compact` and the shared 0.75rem bottom margins in System and Settings with `section-gap-bottom` | residual-block-spacing contract, webui tests, `go vet` — all green |
| UX-2ag Shorthand margin classes — **done** | F9 moves nine repeated Security and Events/Audit shorthand margins into `msg--form`, `msg--form-compact`, `form-subheading` and `summary-heading`, preserving every margin side | shorthand-margin contract, webui tests, `go vet` — all green |
| UX-2ah Static presentation classes — **done** | F9 removes the seven remaining static inline attributes from screen templates across Security, Dashboard, Network, Events/Audit, About and Applications, reusing existing design tokens and `dash-note--value` | static-presentation contract, webui tests, `go vet` — all green |
| UX-2ai JavaScript template classes — **done** | F9 extracts thirteen static style attributes and three direct style assignments from application, certificate, revision and disk renderers; the clamped computed disk width remained inline until UX-4a | JavaScript-template contract, webui tests, `go vet` — all green |
| UX-2aj Direct style assignment removal — **done** | F9 moves SSH key editor and Audit detail styling into classes and removes three redundant APT `display` assignments; no direct `.style.*` assignments remain in script sources | direct-style contract, APT/host-user behavior tests, webui tests, `go vet` — all green |
| UX-2 shared structure — **done** | F1–F9 are complete; static markup and renderer styles use named classes, with the computed disk-bar width subsequently removed by UX-4a | behavior and class contracts, full webui tests, `go vet` — all green |
| UX-3a Dashboard configuration grid — **done** | F10 pairs saved application policy and edge configuration state in an auto-fit two-column grid that collapses without overflow; Needs attention, Overview and all element IDs remain unchanged | Dashboard grid contract, webui tests, `go vet` — all green |
| UX-3b Dashboard operations grid — **done** | F10 pairs Core services with Support diagnostics using the same responsive grid; HAProxy runtime and Published applications remain full-width with their existing separation | Dashboard operations contract, diagnostics/runtime behavior tests, webui tests, `go vet` — all green |
| UX-3c Long-screen section navigation — **done** | F10 adds keyboard-accessible, URL-neutral section navigation to Security and Events/Audit; targets receive focus without smooth motion, and Service journal navigation remains admin-only | section-navigation contract and Node behavior tests, full webui tests, `go vet` — all green |
| UX-3d Progressive disclosure — **done** | F13 moves GeoIP provider setup and four Advanced policy explanations into native `<details>` blocks with concise leads; the Home Assistant API warning remains explicit and `<summary>` has a visible keyboard focus outline | progressive-disclosure contract, application and security behavior tests, full webui tests, `go vet` — all green |
| UX-3e-a Numeric table alignment — **done** | F14 right-aligns certificate days, blocked-request counts and statuses, publication HTTP statuses, HAProxy sessions, Fail2Ban counts, CrowdSec IDs and local-user UID/key counts with tabular numerals | numeric-cell contract and full webui behavior tests, `go vet` — all green |
| UX-3e-b Blocked request pagination — **done** | F14 loads 50 blocked requests per page with a timestamp/sequence keyset cursor; equal timestamps do not skip events, summaries cover the full journal sample, and failed append requests preserve loaded rows for retry | API pagination and invalid-cursor tests, Node interaction tests, full webui/API tests, `go vet` — all green |
| UX-3 screen restructure — **done** | F10 Dashboard/Security/Events grouping, F13 progressive disclosure and F14 table readability are complete | browser review at 390/1440 px confirmed responsive grids, internal table scrolling, numeric alignment and no page overflow or JavaScript/CSP errors |
| UX-4a Inline-style removal — **done** | Phase 4 reaches zero inline style attributes and direct assignments: disk usage now uses a native accessible `<progress>` with a clamped `value`, while WebKit and Firefox styling remains in generated CSS | disk behavior and zero-inline-style contracts, full webui tests, `go vet` — all green |
| UX-4b CSP style hardening — **done** | `style-src 'unsafe-inline'` is removed; the single generated style block has an exact SHA-256 allowlist derived from embedded assets, with the same CRLF/LF normalization as scripts | hash/normalization and security-policy tests, full webui/API tests, `go vet` — all green |
| UX-4c Service table reflow — **done** | System services use an internal horizontal scroll container with a readable minimum table width; unit names stay on one line and all six 44 px actions remain reachable on narrow screens | APT behavior tests, webui tests, `go vet`, and 390 px browser review of scrolling, unit wrapping and disk progress |

Completed earlier: sign-in/enrollment/password redesign (`6ec9ea2`), the
module split and transitional-fragment retirement documented in
`docs/WEBUI_MAINTAINABILITY.md`.
