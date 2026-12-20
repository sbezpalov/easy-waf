# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Credit Sergey Bezpalov in NOTICE, documentation and CLI output. Add `--about` and keep the machine-readable version line unchanged.
- Check the license and notices in both release tarballs and Debian packages against their source files.

## [1.7.0] - 2026-12-20

### Installation and upgrades

- **VERSION** is `1.7.0` on `main` for this release.
- The offline ISOs install Easy Home WAF on an existing Ubuntu 24.04 LTS
  system. Choose amd64 or arm64 and verify the checksum and Sigstore bundle
  before mounting. Ubuntu 26.04 images remain development candidates.
- Back up the appliance before upgrading. New enrollments enable Spamhaus
  DROP by default. Review external feeds under Security.

### Added

- Connect MCP clients over management HTTPS with OAuth, time-limited or
  persistent approvals, revocation and a LAN-only default.
- Preview per-application detections in Monitor only mode, inspect events,
  and configure response headers and URI normalization.
- Export declarative configuration, preview imports, and monitor HAProxy
  response classes, denials and backend latency.
- Select external blocklists from a catalog and configure authenticated feeds.

### Changed

- Offline installs use isolated APT indexes and skip host APT hooks.
- Feed downloads also trust the bundled INCO Enterprise Root. This trust
  applies only to the feed client.

### Security

- Update Go to 1.27.5 and golang.org/x/net to v0.64.0 to address excessive CPU use during IDNA conversion (GO-2026-7051). Source builds now require Go 1.27.5 or newer.

## [1.6.1] - 2026-11-24

### Upgrade notes

- Installer reruns and firewall repair preserve an existing managed Zabbix
  rule when `EASY_WAF_NFT_ZABBIX_AGENT` is unset. Set it to `0` or `1` to
  override that state. Clean installs leave passive Zabbix access disabled.

- Authenticated GeoIP lookup failures now fail the post-upgrade smoke test.
  Provider errors, authentication failures and network failures are no longer
  silently reported as skipped coverage; optional MMDB upload remains optional.

- IPinfo rate-limit waits now respect request cancellation and deadlines.
  Canceled lookups leave promptly without delaying live requests or reserving
  later request slots; the configured minimum interval still applies.

- Take a matched database/state/config backup before upgrading and retain the
  previous package. Use APT for a package-managed appliance; use the script
  upgrade path only for an installation without a package. See
  [the upgrade procedure](docs/ACCEPTANCE.md#install-and-upgrade).
- `install.sh` returns the first systemd error if enabling or starting the
  control-plane services fails. `upgrade.sh` also reports failed broker
  restarts or rejected API/ACME restart requests. API and ACME restarts after
  an unpackaged upgrade are asynchronous. Check service readiness and run
  appliance smoke before accepting the upgrade.
- Before its final startup step, the installer verifies local PostgreSQL
  provisioning and synchronizes settings and migrations using `DATABASE_URL`.
  A failed sync stops startup. An installation staged with service startup
  disabled can defer that sync until PostgreSQL is configured.
- The local password rotation stages a private configuration before changing
  the role password. It retains a recovery file if it cannot confirm the change
  or publish the new configuration. That temporary file stays out of backups.
- Installer reruns preserve local CrowdSec keys that LAPI accepts. Missing
  or rejected keys are replaced individually. The installer stops credential
  setup on a transport error or unexpected HTTP response.
- The full installer starts the enabled daily backup timer after provisioning
  a packaged appliance. Smoke requires an enabled timer to be active with a
  scheduled run or a backup in progress, and respects a disabled or masked timer.
- Smoke bounds management HTTP transfers and fails on incomplete responses
  even when the server sends HTTP 200. The GeoIP database upload has a longer
  transfer deadline than ordinary probes.
- Smoke passes bearer headers to curl through private temporary storage.
  Local PostgreSQL password changes pass SQL through stdin to `psql`.
- Backup and restore now abort before database work if they cannot confirm
  the required services have stopped. A backup can return a failure after
  saving a complete archive if a writer could not resume. A restore can return
  a failure after replacing data if Apply or a service start failed. Keep the
  archive and inspect the reported stage before retrying. See
  [backup and restore](docs/BACKUP_RESTORE.md).
- Before restoring an archive created by an older script with an alternate
  `EASY_WAF_ENV_FILE`, verify the database named in its archived
  `etc/easy-waf.env`. The current backup and restore commands use Python 3
  with libpq, and the Debian package declares the Python dependency.
- API startup applies migrations through 029. Migration 028 tracks saved
  and applied edge configuration. Migration 029 adds ordered publication
  rules and initializes existing applications with an empty rule list.
  Binaries that support only schema 028 or older refuse to start against
  the upgraded database. To roll back, use the matching package and archive, and
  [restore into an empty database](docs/BACKUP_RESTORE.md#restoring-an-older-schema-after-an-upgrade).
  Revision rollback changes edge artifacts, not saved applications/settings;
  a later Apply or API startup reconciliation can replace that runtime rollback.
- Review existing publication restrictions before exposing Home Assistant. One
  normal HA publication serves UI, Companion and API; use `ha-mcp` only when
  deliberately restricting exposure to MCP. Configure HA to trust the actual
  proxy address; see [Home Assistant](docs/HOME_ASSISTANT.md).

### Changed

- **Zabbix agent visibility.** System discovers locally defined Zabbix Agent and
  Agent 2 services and offers the existing service controls. About reports the
  installed package version for either agent when present.

- **Host time zone.** Administrators can choose an installed IANA zone in
  System. The panel and host journals use the selected zone for display.
  Machine-readable event timestamps and safety deadlines keep their format.

- **Clearer publication and apply status.** The dashboard distinguishes missing
  data from service failures. The application flow guides first publication,
  shows whether saved changes reached HAProxy, and reports application-specific
  diagnostics.
- **Stable edge generations on restart.** Rewriting an unchanged settings value
  no longer advances the saved generation. A changed value still advances it.
- **Safer appliance controls.** Network and firewall rollback status survives
  a page reload. The panel shows a scoped service journal and improves keyboard
  focus and accessible labels for high-risk actions.
- **Remove unused OpenPGP advisory.** Update `golang.org/x/crypto` to v0.59.0, where deprecated OpenPGP is split out of the parent module, with its required x/sys, x/sync and x/text versions. The unsafe standalone OpenPGP module is not added.
- **ACME contact validation.** Settings reject malformed, list and display-name contacts before persistence; the standalone Save ACME button checks its email field before sending. Rejected updates preserve saved configuration.
- **Visible ACME configuration gaps.** Certificates warns when a missing contact pauses issuance/renewal or global staging selects untrusted certificates. The saved-state notice updates after load/save and remains unknown on settings-load failures.
- **Release metadata preflight.** Tag/version and exact, unique, nonempty changelog notes are checked before Go setup, package builds and signing. Version punctuation is matched literally; missing notes never fall back to Unreleased. Portable extractor and workflow regressions run in `make verify`.
- **Release source revision.** About shows the source commit and its date for official release builds. Packaging verifies that every binary was built from the clean tagged revision before signing.
- **Portable CrowdSec E2E.** The nightly LAPI/SPOA/HAProxy launcher normalizes host mounts and preserves container paths under Windows Git Bash, and joins the ShellCheck gate.
- **Reliable body-policy E2E.** A failed case container or empty/truncated result stream now fails the nightly check instead of reporting success. Git Bash keeps container paths intact and normalizes the host bind path. A Docker-free regression matrix runs in `make verify`.
- **Clear rollback feedback.** Revision rollback explains that saved applications/settings are unchanged and a later Apply or restart can replace the restored edge configuration. Success and error messages remain visible while the revision list refreshes.
- **Serialized backup and restore.** Restore shares backup's nonblocking directory lock through service startup, preventing timer/manual backup races and overlapping restores. Missing or empty backup env is rejected before stopping the control plane.
- **Packaged restore command.** Debian appliances include `easy-waf-restore` and its shared parser, so matched backups can be restored without a source checkout. The operator symlink resolves the script's libraries from any working directory.
- **Complete packaged edge recovery.** APT upgrades queue a cold restart of active HAProxy when installing its managed drop-in, applying service policy and recreating stats listeners lost by older reload hooks. Stopped edges and unowned drop-ins are left alone.

- **Portable Linux verification.** HAProxy golden validation resolves its certificate/SPOE/map fixtures independently of the validator's working directory. OVF shell scripts retain LF in Windows checkouts and source archives and join the shell line-ending gate.

- **Stable profile selection.** Slow profile-catalog responses preserve the current application draft, and superseded responses cannot replace newer options or help text.

- **Keyboard-safe confirmations.** Confirmation dialogs support Escape cancellation, keep Tab navigation inside their actions and restore focus to the invoking control. Destructive confirmations initially focus Cancel.

- **Exclusive backup quiescence.** Manual and timer backups now share a nonblocking lock until writer restart and cleanup. An overlapping run fails before service or database access, preventing one backup from resuming writers while another still captures the database and files.

- **Complete diagnostic key masking.** Root support archives now mask exact/prefix secret marker keys and whitespace around assignments consistently with the API collector, closing leaks such as `TOKEN`, `PASSWORD_HINT` and spaced CrowdSec credentials.
- **Data-only backup E2E input.** The opt-in backup/reset/restore driver imports only its literal database DSN. Appliance env entries cannot execute shell code, export unrelated credentials or change its selected state and recovery variables; mocked success/failure regressions cover this behavior.
- **Bounded installer configuration import.** Settings sync and nftables repair read only their required environment keys as data, preserving literal credentials and explicit empty values. Sync cannot change the installer's own variables; repair also accepts `EASY_WAF_ENV_FILE` for an explicitly selected configuration.
- **Data-only diagnostic configuration.** Root support collection reads the database DSN literally and no longer executes or exports arbitrary appliance environment entries. Package and source installations resolve the collector's shared parser through the operator symlink.
- **Data-only smoke configuration.** Appliance smoke checks no longer execute the environment file as shell code. Legacy tokens remain literal, and doctor receives the selected env/state paths explicitly; test-control flags come from the invoking environment.
- **Explicit installer source-build permission.** A known release with missing `curl` now fails before touching build tools unless `EASY_WAF_BUILD_FROM_SOURCE=1` is set; missing download capability no longer silently enters the development-build path.
- **Complete tarball staging.** Installer/download paths validate and stage all required binaries before promotion, reject corrupt or incomplete archives and no longer suppress extraction errors. Existing incomplete local distributions cannot silently satisfy acquisition.
- **Unambiguous artifact checksums.** Verification requires one exact-case artifact entry with a valid SHA-256 digest; duplicate, conflicting and malformed records fail closed instead of selecting the first match.
- **Release-specific signature trust.** Download verification now requires the exact release-workflow identity for the requested version tag, rather than accepting any `v*` signing tag from that repository. Unversioned URLs require an explicit checksum-only override.
- **Release validation gate.** Tag builds call same-commit CI with read-only permissions. A release goes public once both signed offline ISOs are verified and all package assets match the signed checksum manifest.
- **Expired certificate priority.** Eligible expired certificates are claimed before still-valid renewals and other due work, without bypassing retry backoff or active claims; remaining work retains FIFO ordering.
- **Concurrent certificate requests.** Issue/renew requests now update only issuance options and retry state with a row-version check. Concurrent completion/deletion returns HTTP 409 instead of overwriting generated PEM metadata or recreating a deleted certificate.
- **ACME queue admission.** A synchronous worker claims only the certificate it can start now, preventing long issuance from stranding preclaimed rows until the stale-claim window expires.
- **Visible legacy ACME recovery errors.** Marker inspection and cleanup failures now keep reconciliation in its retry path; invalid file types and symlinks cannot masquerade as absent or completed work.
- **Isolated ACME recovery results.** Lost-claim certificate/key pairs use unique private directories and matching-pair validation, preventing simultaneous attempts from overwriting each other's recovery material.
- **Crash-consistent ACME publication.** Validated PEM pairs use immutable private generations, and ready metadata commits with a PostgreSQL apply token. Restart/failure retries acknowledge only the generations seen before apply; concurrent renewals and failed acknowledgements cannot lose work. Migration 027 retains existing paths and legacy-marker recovery; old/unreferenced generations are preserved for recovery.
- **Stable ACME account identity.** First issuance publishes a complete private account key without replacing an existing file. Concurrent workers use the same winning key; interrupted staging cannot expose a partial canonical PEM, and corrupt existing keys fail explicitly without automatic rotation.
- **Owned ACME attempts.** Each issuance runs in a bounded child of the existing worker, so deadline/cancellation cannot abandon an active Lego request or restore DNS variables while issuance still runs. The parent joins and validates its private result; child self-deadline and first/second service-signal handling preserve shutdown policy. Forced termination reports possible incomplete CA/DNS cleanup rather than claiming a rolled-back attempt.
- **ACME heartbeat finalization.** The worker now joins an in-flight claim heartbeat before finalizing issuance, preventing concurrent claim-stamp updates from causing a valid result to be discarded. Stop is idempotent, and running database touches settle within their existing query budget.
- **Reliable local database test gate.** `make test` now serializes packages like CI, preventing shared PostgreSQL settings/revision fixtures from corrupting each other's expectations. Development docs give the same native Go command for Windows and macOS and distinguish skipped database tests from integration coverage.
- **Unambiguous broker stream results.** Live observation and saved-log download now reject duplicate/case-folded fields, null metadata and invalid UTF-8 before interpreting completion or forwarding data. A failed result cannot become a successful download through a second spelling of `code`; valid legacy events and future metadata remain supported.
- **Verified browser package streams.** The panel rejects malformed, oversized or incomplete NDJSON instead of displaying success, completes on a verified exit without waiting for EOF, and releases its reader on all paths. Nonzero reconnect outcomes stay visible without an error string; live output keeps a bounded tail with an explicit truncation notice.
- **Single package interaction in the panel.** Update checks, cache cleanup and live/reconnected package streams share control ownership through completion and error handling. Reopening System avoids duplicate observation; disk/list replies cannot re-enable busy cleanup or overwrite a newer operation's log.
- **Faithful package status.** Invalid or ambiguous broker status now fails explicitly instead of becoming an inactive operation. The panel warns on unavailable status, shows fresh failed/unknown outcomes and ignores stale polls after newer requests/actions; valid older status replies remain supported, without mutation fallback or numeric precision loss.
- **Bounded saved-log downloads.** The API fetches saved APT logs in bounded read-only chunks, validates completion in private temporary storage and serves plain text with a declared length. Two-download admission, size/time limits and cleanup replace whole-log JSON allocation; partial worker failures remain HTTP 500. Legacy broker JSON aliases remain available.
- **Local diagnostic process cleanup.** API command waits now bound inherited output pipes and retain cancellation/deadline causes. Linux/macOS diagnostic helpers run in a dedicated group and are cleaned after completion; Windows keeps native parent cancellation with bounded pipe waits. Broker/APT reuse the same process policy without changing successful package-service startup.
- **APT survives broker restarts.** A private root `easy-waf-apt.service` owns package execution, logs and results independently of the management broker. Self-upgrade refreshes both services after reserving execution and package locks; removal drains the APT owner without blocking its own dpkg. Existing HTTP routes are unchanged; unavailable worker fails explicitly. The real systemd E2E covers broker stop/SIGKILL, API identity isolation and own-package removal.
- **VERSION** is `1.6.1` on `main` so clone/install scripts no longer advertise a stale `1.6.0` package while Unreleased changes accumulate.

### Security

- GeoIP uploads bound decompression of archive metadata and ancillary files
  as well as the database itself. The API returns HTTP 413 when the archive
  exceeds the budget.

- **Private release mirror URLs.** The downloader keeps URLs that may contain
  credentials out of curl arguments and download logs.

- **Owned backup staging.** Root backups no longer write to or unconditionally delete a predictable `<output>.partial` path. Private staging preserves linked targets and unrelated files; publication replaces the final pathname only after packing succeeds, with private permissions already set.

- **Private diagnostic archive publication.** The root collector constructs archives privately and sets permissions before publication. Replacing an output no longer follows its final symlink or truncates a hardlinked target; archive creation failures preserve the previous output.

- **Private PostgreSQL connection settings.** Backup, restore, root diagnostics
  and the acceptance driver keep credentials out of PostgreSQL client arguments.
  Root diagnostic archives keep a static message and exit code on SQL failure
  and discard raw errors and partial output. The admin CLI and Go components
  report connection-setting parse failures without exposing the input.
- **Private backup acceptance tokens.** The acceptance driver passes session and
  confirmation headers to curl through files and removes them when retaining a
  recovery archive.

- **Multiline diagnostic secrets.** API process snapshots mask entries before flattening, and root/API file copies redact complete quoted or continued sensitive values. Continuation text no longer leaks into support archives; non-secret process newlines are escaped to preserve entry boundaries.

- **Bearer scheme is case-insensitive.** Session and metrics authentication accept `bearer` as well as `Bearer`, per RFC 6750. A header with no scheme still works.
- **Unparseable client addresses are rate-limited.** Login, enrollment, password change, password confirmation and TOTP enable no longer skip the limiter when `RemoteAddr` does not parse. Those requests share one bucket.
- **Settings writes do not return database errors.** A failed persist is `500` with `internal error`. Validation errors stay `400` and still name the field.
- **TOTP enrollment is rate-limited.** `POST /api/v1/auth/totp/enable` uses the same per-IP window as login, so a stolen session cannot walk the 6-digit space while a setup secret is pending.
- **Management API sandbox matches the ACME worker.** `easy-waf-api.service` now drops devices, kernel, clock and hostname privileges and limits address families to UNIX, IPv4 and IPv6. `/run` stays writable for D-Bus.
- **Bounded subprocess output.** Root broker and local API commands share a 4 MiB combined stdout/stderr capture policy. Excess output is drained to let commands finish, then reported as incomplete; nonzero child exits and execution/cancellation errors remain visible. Tracked APT mutation output keeps its separate live/log policies.
- **Bounded host-management requests.** Broker and APT worker cap admitted connections at 32 and privileged request JSON at 64 KiB. Saved APT logs stream through bounded JSON chunks instead of whole-log allocation in the package owner, retaining the existing response and Unicode semantics.
- **TLS hardening on :443.** The generated config sets TLS 1.2 as the minimum, ECDHE AEAD ciphers only (Mozilla "intermediate" without DHE) and disables session tickets. Clients from before roughly 2014 can no longer connect.
- **Built with Go 1.27.4.** It fixes GO-2026-6859 in `net/http`, which `govulncheck` reports as reachable from the API, the ACME worker and the CrowdSec client. `go.mod` and the installer's Go bootstrap (`EASY_WAF_BOOTSTRAP_GO_VERSION`, with its checksums) move to 1.27.4.

### Added

- **Zabbix agent firewall toggle.** Settings → Monitoring can allow passive
  checks on **TCP 10050** from RFC1918 and loopback for an existing Zabbix
  agent. The panel shows the rule in the managed file and uses a 90-second
  safety window when applying it. See [Monitoring](docs/MONITORING.md).

- **Ordered publication rules.** An application can match the request path,
  method, client network and header. Count records a match and continues,
  Block returns 403, and Pass ends the ordered list and resumes the remaining
  security checks. Events & audit shows matched rules, including Count on
  successful requests. See [Application API](docs/API.md#publication-rules).
- **Product and component versions.** Overview → About shows the running
  version, build details, installed package versions and the connected
  PostgreSQL version. It includes the Apache 2.0 terms and attribution.
  The Easy WAF command-line binaries accept `--version`.

- **OpenClaw Gateway profile.** Publish the Control UI over HTTPS with
  WebSocket and Gateway authentication. HAProxy rebuilds the forwarded
  client address for the Gateway. See the [OpenClaw configuration guide](docs/OPENCLAW.md).
- **Features previously previewed in 1.7.0-rc.1.** This stable candidate includes profile/application body-size and multipart controls, `php-app`, certificate-attention status and the nightly body/CrowdSec scenarios described in that prerelease. Body controls use headers; they do not inspect bodies or replace backend patching.
- **`make dev-up`.** Starts the development PostgreSQL from `docker-compose.yml` and prints `DATABASE_URL`. Docker Compose v2 is the only extra tool; nothing reads a private machine path or an `easy-waf` GitHub organization.
- **`make test-integration`.** Runs the PostgreSQL-backed packages against `DATABASE_URL`, or starts the Compose database when that variable is empty.
- **`make lint` and `make vuln` build their tools with the Go version in `go.mod`.** `go run` of golangci-lint v2.15.0 otherwise compiles it with Go 1.26, and that binary refuses a Go 1.27 module.
- **HTTP/3.** `http3` adds QUIC listeners on UDP 443 and an `Alt-Svc` header (Security → Edge network). The default nftables ruleset now also allows UDP 443; an existing managed ruleset needs that rule added by hand.
- **TLS passthrough on :443.** `tls_passthrough` sends TLS connections for listed SNI names (exact or `*.domain`) to their own TLS servers without decrypting them, optionally with PROXY protocol v2 and a source allowlist; all other HTTPS keeps going through the WAF with the real client address (Security → Edge network → TLS passthrough).
- **Forward auth in front of applications.** Per-application `forward_auth_url` (e.g. Authelia `/api/authz/forward-auth`): every request is checked before it reaches the servers, fail closed, sign-in redirects passed through, `Remote-User`/`Remote-Groups`/`Remote-Email`/`Remote-Name` forwarded, optional bypass sources. ADR 0005 accepted (option C). Migration `025_forward_auth.sql`; ships `/usr/share/easy-waf/haproxy/forward-auth.lua`.
- **Two-factor sign-in (TOTP).** Optional per panel user (Settings → Two-factor sign-in): authenticator-app codes at login, 10 one-time recovery codes stored as hashes, admin reset in Users → Panel users and `easy-waf-admin disable-totp` on the console. ADR 0004 accepted (option C). Migration `024_user_totp.sql`.
- **TCP services.** `tcp_services` publishes raw TCP ports (MQTT, RTSP, ...) through HAProxy `mode tcp`, with an optional source allowlist, the IP blacklist and a health check (Security → Edge network → TCP services). Open each port in the host firewall.
- **Panel roles.** Panel users are `admin` or `viewer` (read-only: no writes, no host management, no diagnostics bundle; enforced by the API). Users → Panel users creates users with a one-time temporary password, changes roles, resets passwords and deletes users (`/api/v1/panel-users`, step-up, audited; the last admin is protected). Existing users stay admins. Migration `023_user_roles.sql`.
- **Maintenance mode.** Per application, `maintenance` returns a 503 maintenance page (`Retry-After: 600`) without reaching the servers, except from `maintenance_bypass_cidrs`. Applications → **Maintenance** toggles it (`POST /api/v1/applications/{id}/maintenance`, audited). Migration `022_maintenance.sql`.
- **Error pages.** Responses HAProxy makes itself (403, 404, 429, 502, 503, 504 and others) get short neutral HTML pages instead of HAProxy's built-in bodies, which named the proxy.
- **Several backend servers per application.** `backend_servers` adds servers next to `backend_host` (load balanced with `backend_balance`: round robin, least connections or source IP), and `backup: true` makes one a failover target used only while the others are down. Applications → More backend servers. Migration `021_backend_servers.sql`.
- **Scheduled backups.** `easy-waf-backup.timer` runs `backup.sh --dir /var/backups/easy-waf --keep 7` daily and keeps the 7 newest archives (`EASY_WAF_BACKUP_DIR`, `EASY_WAF_BACKUP_KEEP` in `easy-waf.env`). The package enables it once; `easy-waf-backup` is now on `PATH`. `backup.sh` packs privately and publishes only after success; a failed run preserves the previous archive.
- **Notifications.** Telegram next to the webhook, and new events: failed HAProxy apply, backend server down/up, and a spike of blocked requests (`notify_blocked_spike_threshold` per 5 minutes). Settings → Notifications, with **Send test** (`POST /api/v1/notify/test`). The Telegram token is never returned by the API.
- **CrowdSec block page.** A CrowdSec decision now returns a short HTML 403 page that names CrowdSec and shows the visitor's address, instead of a bare 403. Captcha decisions still get this page; there is no captcha challenge.
- **Blocked requests view.** Logs / Audit shows what the edge refused over the last hour, day or week: counts by rule, top clients (with country and a one-click blacklist) and hosts, and the latest requests. `GET /api/v1/security/blocked` reads the HAProxy journal through `easy-waf-hostd`; the frontends now log `{host|rule}` in httplog so each refusal names its rule.
- **Security response headers.** `security_headers_enabled` (on by default, also for existing installs) adds `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin` when the backend sent none, and removes `Server` and `X-Powered-By`.
- **IPv6 edge listeners.** `listen_ipv6` (Security → Edge network) adds `[::]:80` and `[::]:443` binds next to the IPv4 ones. It is off by default, and the API refuses it on a host with IPv6 disabled, where HAProxy could not bind on reload.
- **Real client IP behind a proxy.** `trusted_proxy_cidrs` with `real_ip_header` (`X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`) restores the client address with `http-request set-src` before IP lists, GeoIP, CrowdSec and rate limits; only listed sources may set it. `proxy_protocol_cidrs` requires PROXY protocol from a load balancer or NGFW while other sources connect directly. The Edge network panel can fill Cloudflare's ranges.
- **Production offline bundle.** Releases build signed Ubuntu 24.04 `amd64` and `arm64` ISO images containing a local APT repository, the Easy WAF package and the complete appliance dependency closure. The installer verifies the internal manifest, rejects the wrong OS/architecture, checks free space and prevents configured online APT sources from affecting resolution. See [docs/OFFLINE_BUNDLE.md](docs/OFFLINE_BUNDLE.md) and ADR 0007.

- **Path exposure on an application.** `path_policy` can allowlist URL prefixes (everything else is 404), require a header or a write-only edge token (401, secret kept out of the database, the config and httplog, and stripped before the backend), set per-path server timeouts, and add a stick-table rate limit for a prefix. Profile block lists and `restricted_paths` are unchanged. HAProxy 2.8 cannot change `timeout client` per request, so a requested client timeout raises it for that frontend and sets `timeout http-request 10s`.
- **Profile `ha-mcp`** and the guide [docs/HA-MCP.md](docs/HA-MCP.md) for publishing a Home Assistant MCP endpoint.
- **Certificate webhook.** `notify_webhook_url` receives one JSON POST a day from `easy-waf-acmed` when a certificate failed or has fewer than 21 days left. Redirects are not followed, link-local addresses are refused, and the URL is not logged.
- **Acceptance checklist** for the checks that need a real host or the public Let's Encrypt: [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md), `scripts/acceptance-checklist.sh`.
- **arm64 release artifacts.** A `v*` tag builds `linux/arm64` and `linux/amd64` tarballs and `.deb` packages. `install.sh` downloads the architecture of the machine. One `SHA256SUMS` is signed, as before.
- **VM image notes.** `packaging/ovf` states the GPL source for the Ubuntu HAProxy and Fail2Ban packages, forbids baking GeoLite2, and `check-image-contents.sh` checks a tree you mount. The disk image is still built on a hypervisor.
- **ADR 0003** proposes an edge-only container and does not add one.
- **ADR 0004** is accepted and shipped: optional TOTP, hashed recovery codes, admin reset and `easy-waf-admin disable-totp`. Host step-up stays a password confirmation.
- **ADR 0005** is accepted and shipped: per-application forward auth, fail closed, panel excluded.
- **ADR 0006** (proposed): Easy Home WAF stays an edge and a reverse proxy. Optional Coraza/CRS through coraza-spoa is described, including fail-open when the sidecar is down and fail-closed on a rule match, and is not implemented.

### Fixed

- **CrowdSec offline startup.** The installer retries a failed agent restart
  after validating the snapshot configuration. A persistent restart error
  stops the install and retains the verified snapshot receipt.

- **Firewall on a fresh installation.** The installer creates the managed
  nftables directory with mode `0755` even under a restrictive process umask,
  so the management API can read its rules. Existing directory permissions are
  preserved.

- **Confirming firewall and network changes.** Confirmation keeps a change
  when systemd has already discarded the inactive rollback service after
  its timer was stopped. An active or queued rollback still prevents confirmation.

- **Offline installation with an unsynchronized clock.** The installer can
  load the verified local APT repository when the appliance clock predates the
  ISO. System APT sources retain their usual date checks.

- **Firewall changes replace managed nftables tables atomically.** Deleted
  rules take effect in the kernel, and unrelated tables are preserved. The
  firewall editor loads the managed file. Reapplying from the Zabbix panel
  also removes stale kernel rules left by older versions.

- **Offline ISO installation.** The bundle contains the local DEB manifest
  required by the installer. The installer checks the DEB checksum, name,
  version and architecture before provisioning and uses temporary APT
  settings and indexes. The release build compares both copies of the DEB
  in the extracted ISO with the verified release package before signing.
  Prepare a separate CrowdSec Hub snapshot for a fresh full-profile
  installation with the public ISO. See
  [Offline bundle](docs/OFFLINE_BUNDLE.md).
- **HAProxy forwarding headers.** The `X-Forwarded-For` option is scoped to
  HTTP and HTTPS frontends, with the IPv4 loopback exception.
- **Offline ISO build.** Relative paths to local DEB files, including the path
  supplied by the release workflow, are converted to absolute paths before APT
  resolves dependencies.
- **Package installation failure.** The installer stops when APT fails to
  install a verified DEB. A retry with unpackaged binaries also stops if
  dpkg still manages Easy WAF.
- **Privileged confirmation.** Clicking Confirm submits the password form
  when applying HAProxy changes or confirming other privileged actions.
- **Consistent backup and restore targets.** The archive records the same
  database selection used for its dump. Restore uses the restored env file
  for database restore and edge Apply. The acceptance driver checks that
  its test application is in the selected database before backup or reset.
- **Consistent admin database selection.** Administration commands read the
  last `DATABASE_URL` assignment from the appliance env file, including quoted
  values. An explicit empty assignment stops fallback to the shell environment.

- **Publication controls and Home Assistant guidance.** Application cards now offer confirmed deletion through the existing atomic API. The form explains selected profile defaults and MCP-only exposure. New forms no longer silently add a LAN-only `/api` rule, which blocked external HA clients; existing restrictions are preserved. The Home Assistant profile permits its `/config` settings route while other profiles retain the probe block.

- **Complete, temporary upgrade staging.** Script upgrades now stage all required binaries before invoking the installer, preserve caller directories, and remove temporary data on success or failure. Release archives use fixed-filename streaming instead of extracting arbitrary archive entries; flat, nested and single-wrapper layouts remain supported.

- **Visible running version.** The panel header and Dashboard report the version embedded from root `VERSION`, without requiring an environment override. Every Go command supports `--version` (also `-version`) without starting services or connecting to PostgreSQL; API diagnostics use the same built version.

- **Panel static assets and guidance.** The embedded panel now serves a favicon, avoiding a browser console 404. Applications guidance distinguishes automatic Apply from changes awaiting manual Apply.

- **Application Apply feedback.** Save, security-mode and maintenance actions now report whether automatic Apply completed or the saved change needs manual Apply. Successful application mutation responses carry the outcome without changing their JSON; the panel updates pending indicators accordingly and remains conservative with older servers.

- **HAProxy runtime stats survive reload.** Reload no longer unlinks the live stats socket before HAProxy reuses its listener. Dashboard metrics remain reachable after Apply; appliance smoke now rejects HTTP 200 responses containing collector errors.

- **UI CSP across line endings.** Inline script hashes now follow browser HTML newline normalization. CRLF assets from Windows builds no longer block the UI script and leave the sign-in form unresponsive; embedded HTML is also pinned to LF in Git.

- **Restore preserves HAProxy access.** Archive extraction retains safe group read/traverse permissions inside its private staging directory. Restore no longer strips edge permissions that the unprivileged HAProxy process needs to reload; archived private secret modes stay private.

- **HAProxy validation from private directories.** Apply and drop-in repair now validate from a neutral working directory while preserving relative input paths. Running from a private operator checkout no longer breaks HAProxy's identity transition or falsely falls back to a root master.

- **Unattended conffile adoption.** Installer and CrowdSec APT/dpkg paths now preserve existing operator conffiles explicitly, including files created by older script installations. Upgrades no longer stop at a conffile prompt despite `DEBIAN_FRONTEND=noninteractive`; real offline APT regressions cover adoption, packaged upgrades, fresh defaults and SPOA configuration.

- **Factory reset reads `DATABASE_URL` from `-env-file`.** `factory-reset` and `reset-appliance` no longer ignore the env file they document and demand a process environment variable.
- **Bootstrap writes the credentials report before wiping.** If the report path cannot be created, configuration tables and the state directory are left in place. The new database password is already in the env file.
- **`doctor` reports a certificate directory with no readable chain.** A missing or non-PEM `fullchain.pem` is a warning instead of a silent skip.
- **Saved APT log downloads keep the context deadline.** A socket deadline copied from the context could surface as a bare I/O timeout before `ctx.Err` was visible, so callers could not tell cancellation from a transport failure.
- **Legacy ACME marker permission test skips root.** Mode `000` does not hide a file from root, which is how CI runs. The dangling-symlink case still runs there.
- **APT stream tests do not read the host dpkg lock.** The pipe-drain test forced the advisory lock hint off. Opening `/var/lib/dpkg/lock-frontend` requires root, so a normal development user was told apt was locked and the event count failed.
- **Bounded host commands.** Synchronous broker commands now have execution budgets (two minutes normally, 30 minutes for APT), bounded output-pipe waits and Linux/macOS process-group cleanup. Cancellation/deadline causes survive rollback wrappers and stderr warnings. Non-Linux broker peers are rejected by default, and development builds no longer look up the Linux service account at startup.
- **Streaming APT completion.** Reap apt-get concurrently with output capture and bound post-exit pipe draining, so inherited stdout/stderr cannot keep a finished transaction permanently active. Preserve cancellation/deadline causes and clean up failed Linux/macOS process groups while retaining successful service startup.
- **APT heartbeat ownership.** Serialize heartbeat and command output callbacks, and wait for the heartbeat to stop before completing the stream. This prevents races in disconnect handling and heartbeat writes after the final exit event or action-log closure.
- **APT follower replay.** Pin each follower to its original run, log and result; drain final output before exit, retain partial appended lines and replay in bounded batches. Starting another action cannot truncate the old follower's log or replace its exit code. Saved logs stop at 64 MiB and persistence failures are reported without interrupting package execution. Windows development supports replacing logs while old readers remain open.
- **Recovered APT identity.** Bind Linux recovery to boot ID and process start time, exclude zombies/dead processes and keep the observed process pinned when its PID file changes. Validate legacy apt-get executables and bound/strictly parse bookkeeping. Verification failures retain the reservation with an explicit error instead of silently starting another stream action.
- **APT mutation single-flight.** Synchronous update, upgrade and cache-clean commands now share streaming APT's reservation, tracked executor, saved logs and recovery. Concurrent mutations fail before execution, including when recovery is uncertain. JSON compatibility retains bounded output/diagnostics; operation-aware status keeps the panel from attaching an upgrade stream to a known synchronous action. Read-only previews/cache size and stream followers remain available.
- **Failed host confirmation.** Errors stopping the network/firewall rollback units or deleting the pending backup now trigger an immediate safety rollback. A failed recovery reports both errors and retains recovery data; cancellation does not suppress the attempt.
- **Interrupted host rollback.** A failed network/firewall revert now retains a recovery-only backup that startup or an explicit retry can resume. Commit and new mutations cannot discard that backup or falsely confirm a partly restored configuration.
- **Late network/firewall confirmation.** A commit after automatic rollback, or with an unknown token, now fails instead of falsely reporting that changes were kept. Small root-owned receipts preserve retries of a successful confirmation until another safe apply starts.
- **Network/firewall confirmation window.** `expires_at` now follows the deadline recorded when hostd arms rollback, so a slow apply consumes the safety window instead of granting extra time in the UI. Expired responses no longer restart a countdown or advertise time to keep changes.
- UI: saving Security → Edge network with any TCP service line failed (lines were split on spaces).
- **HSTS no longer breaks plain HTTP.** It was sent with `includeSubDomains` on every HTTPS response, so an `http_and_https` host lost its HTTP side, and so did any plain-HTTP host below a published one. HSTS now skips `http_and_https` hosts, and `includeSubDomains` is opt-in (`hsts_include_subdomains`).
- **Offline bundle build.** The package closure comes from APT's solver on an empty package status. Virtual names such as `dbus-system-bus` and `libgnutls30` are downloaded as the concrete provider APT selects.
- **Offline bundle checksums.** `SHA256SUMS` is written outside the ISO tree and then moved in, so the list no longer names a `SHA256SUMS.tmp` that is gone after the rename and makes `install.sh --verify-only` fail.

### Documentation

- Documented UDP 443 for the edge, the package's polkit and HAProxy drop-in,
  the retired direct firewall endpoints in the Russian API reference, and
  the Zabbix monitoring options.

- **Docs match the tree.** Release notes list amd64 and arm64 (the published 1.6.0 release stays amd64-only). Acceptance counts match the AC table. The product name in the CrowdSec, Fail2Ban, GeoIP and monitoring pages is Easy Home WAF. English remains the canonical documentation language.
- **Test certificates are generated, not stored.** `go test ./internal/haproxy` writes throwaway bundles for the golden configs. The private keys are gitignored.
- **README** says what Easy Home WAF is not, how the module path relates to the current git remote, and compares capabilities without performance numbers. Panel screenshots are left for a running appliance.

## [1.7.0-rc.1] - 2026-11-01

Release candidate for a pilot on one real host. It is not marked as the latest
release, and `main` stays on 1.6.0 for anyone installing from a clone. To install it:
`sudo EASY_WAF_RELEASE_VERSION=1.7.0-rc.1 bash scripts/install.sh`.

### Added

- **Nightly end-to-end runs in CI.** The body policy and CrowdSec container tests run nightly and on demand, in `.github/workflows/e2e.yml`.
- **Body limit and multipart block, per profile and per application.** `max_body_bytes_override`, `block_multipart_override` and `multipart_allowed_paths` in application security, with fields in the UI, return 413, 411 and 415 at the edge. These work from headers: bodies are still not inspected. They narrow what reaches a vulnerable parser, such as the PHP flaws CVE-2026-109618 and CVE-2026-109619, and do not replace patching.
- **Certificates that need attention are visible without Prometheus.** A failed issuance or renewal, or fewer than 21 days left, now shows on the dashboard and in a daily warning in the `easy-waf-acmed` journal. Nothing is sent to you yet. `GET /certificates/summary` gains `attention`.
- **Profile `php-app`:** `balanced` plus a multipart block and a 32 MiB limit. No existing profile changes, so applications nobody touched behave as before.

### Upgrade notes

The package version is `1.7.0~rc.1`, so the final `1.7.0` replaces it normally. A release that does not know `php-app` cannot render it. Before rolling back, move applications to another profile.

## [1.6.0] - 2026-11-01

A stolen session token no longer reaches the operations that run as root.
**Read the upgrade note if a script uses a session token on `/api/v1/host/*`.**

### Security

- **Operations that run as root on the host need the password again.** A session could change the network, firewall, services, packages, power state, host users and the management certificate with nothing but its token. These `/api/v1/host/*` routes and `PUT /settings/management-tls` now return `403 step_up_required` until the session confirms its password through `POST /api/v1/auth/confirm`, which holds for 5 minutes. The UI asks for the password and repeats the request. Reads, commits of a pending network or firewall change and host diagnostics are unaffected, and so is `EASY_WAF_ADMIN_TOKEN`.

### Upgrade notes

Scripts that use a session token on these routes must confirm first; see [API.md](docs/API.md).

## [1.5.2] - 2026-11-01

### Fixed

- **Apply hung on a host where polkit was installed along with easy-waf.** dbus had not read polkitd's bus policy, so polkitd exited with `Lost the name org.freedesktop.PolicyKit1`, and the reload of HAProxy never completed. `POST /api/v1/apply` got no response until dbus was reloaded or the host rebooted. `install.sh` and the package now reload dbus. A host that is already affected needs `sudo systemctl reload dbus` once, or a reboot.

## [1.5.1] - 2026-11-01

Fixes found by installing 1.5.0 on a clean Ubuntu 24.04 and upgrading 1.4.2 to
it. The one that matters: **HAProxy's master process still ran as root** on both
paths. Upgrade from 1.5.0 if you can.

### Fixed

- **HAProxy's master process stayed root after an install or upgrade**, despite the 1.5.0 note saying otherwise. The drop-in script called `easy-waf-admin apply-edge` as root, which left `haproxy.cfg` and the map files `root:root 0640`. The check that follows then failed as the `haproxy` user, and the script fell back to the root layout. `apply-edge` now continues as the owner of the state directory once it has read `easy-waf.env`. On a host already running the unprivileged unit, the same root-owned files made `sudo easy-waf-admin apply-edge` fail its reload and would have stopped HAProxy at its next restart.
- **`scripts/smoke-appliance.sh` could not run.** It never created its temporary directory and stopped at the first check that used it. It now also fails when the HAProxy master is not running as `haproxy`.
- **The package depends on `polkitd`.** Without the daemon, `easy-waf` cannot reload HAProxy, so every Apply fails.

### Upgrade notes

`install.sh` and `upgrade.sh` switch HAProxy to the unprivileged master. After a `.deb` upgrade, run `sudo bash scripts/fix-haproxy-easy-waf-dropin.sh` yourself. Either way, check that its output has no `cannot validate` warning, then confirm with `scripts/smoke-appliance.sh`, or that `ps -o user= -C haproxy` shows only `haproxy`.

## [1.5.0] - 2026-11-01

An architecture review of the control plane, the host broker and the data layer,
and the fixes it led to. Three matter most: **CrowdSec decisions were never
enforced**, **HAProxy ran as root** on a stock appliance, and **a certificate
whose issuance or renewal failed once was never retried**, so it expired
silently. Built with Go 1.27.3, which also closes 55 reachable vulnerabilities.

**Read the upgrade notes below first: CrowdSec starts blocking, and some API
responses changed.** `install.sh` / `upgrade.sh` apply everything; a `.deb`
upgrade leaves the nftables guard and the bouncer's loopback binding to you.

**Upgrade note.** Run `sudo bash scripts/fix-haproxy-easy-waf-dropin.sh` (install.sh and
upgrade.sh do it for you; a `.deb` upgrade does not). It switches HAProxy to run as the
`haproxy` user and first checks, as that user, that every file the config references is
readable; if one is not (typically a manually installed PEM), it keeps the old layout and
tells you what to `chgrp easy-waf` / `chmod 0640`. Until then the new `user haproxy` /
`group haproxy` lines still drop the workers to `haproxy`. The API reconciles the edge when
it starts, so the new config goes live on the first restart without a manual Apply. Existing
databases adopt `schema_migrations` on first start (every migration file runs once more,
as it did on every start before). The first API start after the upgrade also applies and
reloads HAProxy once even if nothing changed: it has no record yet of which certificates
HAProxy loaded.

**DNS credential files.** If one is `root:easy-waf 0640`, as `ACME.md` used to suggest, make it `easy-waf:easy-waf 0600`; `haproxy` can read it otherwise. `easy-waf-admin` needs `sudo` for anything reading `easy-waf.env`.

**CrowdSec starts blocking after this upgrade.** Every application with CrowdSec enabled (the default) begins refusing addresses LAPI has a decision for, the community blocklist included. Review `cscli decisions list` first, and allowlist your own addresses. Upgrades through `install.sh` / `upgrade.sh` also bind the bouncer to loopback; after a `.deb` upgrade set `listen_tcp: 127.0.0.1:9000` in `/etc/crowdsec/bouncers/crowdsec-spoa-bouncer.yaml` by hand and restart `crowdsec-spoa-bouncer`. `/etc/haproxy/crowdsec.cfg` must define the `crowdsec-http-no-body` group (bouncer 0.3.1 and 0.4.0 do), otherwise the apply is refused.

### Security

- **CrowdSec decisions are enforced.** The generated config only asked the bouncer and never acted on the answer, so a banned address kept its access; against the real vendor SPOE file it was not even valid (`unknown SPOE group`, `unknown backend`), and tests hid that behind a stub and by commenting SPOE out. HAProxy now gets `backend crowdsec-spoa`, the vendor's `crowdsec-http-no-body` group and a 403 for any remediation other than `allow` (ban and captcha alike), proven by `scripts/test-crowdsec-e2e.sh`. The check fails open if the bouncer is down. The bouncer is bound to `127.0.0.1:9000` instead of the package's `0.0.0.0:9000`.
- **Built with Go 1.27.3 and current dependencies.** Go 1.22 is long out of support: `govulncheck` reported 55 vulnerabilities the code actually reaches, mostly in `net/http` and `crypto/tls`, plus `lego`, `pgx`, `golang-jwt`, `go-jose`, `x/net` and `x/text`. It now reports none, and CI fails if one appears. Building from source needs Go 1.27.
- **The supply chain is pinned and signed.** Releases sign `SHA256SUMS` with cosign (keyless), and the installer enforces it where `cosign` is installed. The Go toolchain it downloads is checked against a pinned SHA-256 (it was unpacked as root unverified), and CrowdSec's repository is added directly with a pinned key instead of piping a script into a root shell. GitHub Actions are pinned by commit, and `golangci-lint` is installed by version rather than through a script from its `master` branch.
- **The UI's Content-Security-Policy restricts scripts** to the one inline block, by hash: the session token reaches the root broker, so an injection must not run.
- **The ipinfo token travels in a header**; as a query parameter it ended up in error messages, and from there in responses and logs.
- **Audit records are mirrored to the journal.** The application's database role can rewrite `audit_log`; the `easy-waf` account cannot touch the journal.
- **`easy-waf.env` is root-only (`root:root 0600`).** It was `root:easy-waf 0640`, and `haproxy` is in group `easy-waf`, so code execution in the internet-facing process could read `DATABASE_URL` and the API tokens. systemd reads the file as root, so services are unaffected. The API's diagnostics bundle now shows its own masked environment instead, `easy-waf-admin doctor` warns about loose permissions, and `restore.sh` also stops leaving DNS credential files readable by the group.
- **`dns_credentials_env_file` is limited to `/etc/easy-waf/` and the state directory's `secrets/`.** `easy-waf-acmed` loads that file into its own environment, and the API accepted any path, so a certificate could name any file acmed can read. `dns_provider` must be one acmed supports (stored lower-case). Both are checked for `dns-01` certificates only, so a stored value does not block an `http-01` issuance.
- **HAProxy no longer runs as root.** Ubuntu's `haproxy.service` has no `User=` and relies on `user`/`group` in its config, which the generated config lacked, so every worker, the process facing the internet, kept root. The config now drops to `haproxy`, and the drop-in runs the whole unit as `haproxy` with only `CAP_NET_BIND_SERVICE`, so the master, which parses a file the `easy-waf` account writes, is not root either. Map files are written `0640` so the `haproxy` user (group `easy-waf`) can read them.
- **`easy-waf-hostd` rejects nftables rulesets that use `include`.** It runs `nft -c -f` as root on API-supplied rulesets and returns nft's errors, which quote the lines nft cannot parse, so `include "/etc/shadow"` read any root-only file back. Ruleset backups, which live in an `easy-waf`-owned directory, are checked too.
- **SSH keys and `userdel` refuse more root-equivalent accounts:** members of `docker`, `lxd`, `incus-admin`, `libvirt`, `disk`, `easy-waf` and `haproxy` besides `root`/`sudo`/`admin`/`wheel`, accounts a sudoers rule names (by user, group or `ALL`), and anything the broker cannot verify.
- **The firewall cannot be switched off through the appliance:** `stop`/`disable` of `nftables.service` are refused by the broker and the API.
- **No ruleset can open the management ports.** The API can replace the managed nftables ruleset, so a separate root-owned guard table (`/etc/nftables/easy-waf-guard.nft`) keeps them limited to the configured networks, and the broker reloads it after every ruleset it loads. Other ports stay the ruleset's business. Run `install.sh` or `scripts/fix-nftables-edge.sh` to get it: a `.deb` upgrade does not touch nftables.
- **`easy-waf-acmed` is sandboxed** (it had no systemd hardening while running as the API's account).

### Fixed

- **Applications no longer lose security toggles sent without `"mode"`**: the whole block was replaced with the balanced defaults. Only an empty block gets the defaults now; otherwise the mode is detected from the toggles.
- **Deleting an unknown application is a 404.** It answered 204 after a full HAProxy apply that recorded an empty revision. Deleting an unknown blocklist entry, allowlist entry or blocked user agent is a 404 too. Application lookups also report a database error as 500 instead of "not found".
- **API errors carry the right status.** A failed `POST /apply` or revision rollback is 422 (503 when it timed out waiting for the apply lock), as for the auto-applying mutations, instead of 400; a password over bcrypt's 72-byte limit is 400 instead of 500; bodies over the settings/security limit (1 MiB) and oversized GeoIP uploads are 413 instead of a confusing 400; a failed IPBL sync and failures to write management TLS files or the GeoIP directory are 500 instead of 400; adding a CrowdSec decision with a missing or invalid IP is always 400, even when the LAPI URL is also wrong.
- **Malformed request bodies are rejected** by `POST /certificates/{id}/request-issue` and `POST /geoip/reload`, which used to carry on with defaults. An empty body still keeps the stored settings.
- **Responses show what was stored**: `POST /certificates`, `POST /ipbl/local`, `POST /ipbl/sources` and `POST /ipwl/local` answer with the stored row, and an application update reports its original `created_at`. A client can no longer forge or clear an IPBL source's `last_fetch_at` / `last_error`.
- **`POST /ipbl/local` validates the address** like the allowlist; an invalid entry was stored and silently left out of the map. An omitted `enabled` now means on for blocklist entries and sources (it created them disabled). A blocked user-agent pattern may not contain control characters.
- **A rejected CrowdSec LAPI URL is reported** as rejected; the status said "not configured" and the decision list was an empty 200. A decision list over 1 MiB is an error rather than truncated JSON served with 200.
- **A successful password change resets the per-IP login limiter**, and no longer panics if the account cannot be re-read afterwards.
- **Audit `user` / `action` filters match `%` and `_` literally**; they were SQL wildcards.
- **The dashboard stats handlers no longer race** creating their collector.
- **Failed ACME issuances and renewals are retried** with exponential backoff (10 min doubling to 24 h), rows stuck in `issuing` after a crash are reclaimed, and the dashboard shows them as **failed** with the error and next retry instead of "pending". Rows are claimed with `FOR UPDATE SKIP LOCKED`, PEMs are written atomically under the apply lock, and an operator edit made during issuance is no longer overwritten.
- **A local blocklist entry without a note broke every apply** (`converting NULL to string`).
- **An application HAProxy rejects is no longer saved.** It used to stay in the database and fail every later apply, ACME renewals included; the change is now undone and the API answers 422. Applies no longer depend on the client staying connected.
- **Migrations are versioned** (`schema_migrations`, one transaction each, advisory lock). They used to replay on every start from api and acmed at once, which could collide on a fresh schema, and brought back seed user agents the operator had deleted.
- **Settings are no longer raced or overwritten.** API handlers changed the engine's settings while applies read them; the API rendered from settings loaded at startup, so an `easy-waf-admin` change was rendered over and written back; a database error while loading settings silently became defaults, and at startup those defaults were saved. `POST /ipbl/sync` now takes the apply lock.
- **Confirm-or-revert network changes revert reliably.** The timer is armed before the change; a change that fails part-way is undone at once (a rejected netplan file used to stay in `/etc/netplan`); uncommitted changes are reverted when the broker starts, since a reboot cancelled the transient timer; a reused token is refused; an empty-backup nftables revert removes only the managed tables instead of `flush ruleset`.
- **`easy-waf-api` and `easy-waf-acmed` keep retrying** when PostgreSQL comes up late, instead of hitting systemd's start limit and staying down.
- **The login lockout lasts its full 15 minutes.** It was only checked while the triggering attempts were inside the 5-minute counting window, so a locked-out address was let back in after 5 minutes.
- **A failing external blacklist feed keeps its last good entries** for up to 7 days instead of vanishing from the map on the next apply; the source's last error says which copy is in use. A feed the fetch policy refuses (SSRF guard, `ipbl_fetch_allowed_cidrs`) gets no fallback, a DNS failure does, and the next apply or sync drops the copies of disabled or deleted sources (see `docs/IPBL.md`).
- **GeoIP reloads can no longer crash the API.** A lookup could read a MaxMind database that a concurrent reload or settings change had just unmapped (`fatal error: fault`).
- **Changing the GeoIP provider, database path or cache TTL takes effect at once**; countries cached from the previous database were served until they expired, and the TTL from startup stayed in force. Saving unrelated settings no longer reopens the MMDB.
- **Dashboard backend server counts work with HAProxy 3.x**, which lists server rows before their backend; every backend showed no servers.
- **Request deadlines cover the wait for the apply lock**, the undo after a failed apply has its own deadline, and `easy-waf-acmed` stops claiming work on SIGTERM (an issuance already running continues until systemd's stop timeout; a second signal ends it at once). Issuances in one batch end before their claim goes stale, so another worker can no longer order the same certificate twice. A certificate stored without its HAProxy apply succeeding (apply error, stop, crash) is applied by acmed on a later tick or its next start.
- **The startup reconcile notices renewed certificates.** It compared only the config and map files, so a certificate renewed in place whose apply failed was never loaded until an unrelated apply. The engine now records the hashes of the PEMs HAProxy loaded (no key material; rollbacks still never restore old keys) and treats a difference as a change.

### Changed

- **API responses are more consistent.** Empty lists are `[]` instead of `null`; `GET /profiles` uses snake_case keys and milliseconds (`connect_timeout_ms`, `server_timeout_ms`) instead of Go field names and nanoseconds; `POST /ipbl/sync` returns `local_lines`, `external_lines`, `total_lines`, `map_path` and no longer the whole merged list (`all_cidrs`); `GET /revisions` includes each revision's `label`; `GET /auth/status` reports the real enrollment file path. Clients that read the old keys need updating.
- **GeoIP cache eviction is O(1)** (it scanned all 50,000 entries per insert under a lock) and a render resolves each blacklist address once for the global and all per-application GeoIP maps.
- **ipinfo lookups for the configured settings share one client and its 1 request/s limit** across renders and API lookups (each call used to get its own); a manual lookup may wait behind a render's lookups. Probes with other settings still use their own client.
- **Concurrent dashboard/Prometheus stats requests share one HAProxy socket read** instead of each reading and parsing `show stat`.
- **The audit log pages without counting.** `GET /api/v1/audit` ran an exact `COUNT(*)` on every page and every 15 s auto-refresh (67–590 ms on 2M rows, measured); it now returns `has_more` and `next_before_id` (pass it back as `before_id` for constant-time paging at any depth) and includes `total` only with `include_total=1`. `offset` still works. The panel shows "Showing N (more available)" instead of "N of M".

### Added

- **First-run enrollment in the UI.** A fresh appliance offered a default `admin/admin` that does not exist, and creating the first account took `curl`.
- **`DELETE /api/v1/ipbl/sources/{id}`** removes an external blocklist source; there was no way to.
- **[REST API reference](docs/API.md)** ([Russian](docs/API.ru.md)) covering every endpoint.
- **`GET /health/ready`** returns 503 when PostgreSQL is unreachable (`/health` stays a liveness probe).
- **CI runs the integration tests against PostgreSQL 16**; the store, engine and auth tests used to skip there.

## [1.4.2] - 2026-09-15

Five defects the documentation pass turned up, and the documentation pass itself.

The one that matters: **a stock appliance was not validating or reloading
HAProxy.** `configs/defaults/easy-waf.env.example` shipped
`EASY_WAF_SKIP_RELOAD=0` and `EASY_WAF_SKIP_VALIDATE=0` *uncommented*, and the
code read any non-empty value as "set" — so `0` switched both off. Apply wrote a
configuration that was never checked with `haproxy -c` and never loaded by the
running HAProxy, and reported success. The lines have been there since the first
commit. Upgrading fixes it without editing anything: `0` now means off.

**Upgrade note.** Nothing to do by hand. After upgrading, an apply will do what it
always said it did — which on an affected appliance means HAProxy picks up
everything that accumulated in the database since the last manual reload. Look at
the generated config first if that gap is large:
`easy-waf-admin apply-edge` after `haproxy -c -f /var/lib/easy-waf/haproxy/haproxy.cfg`.
Whether this bit you at all is recorded: an apply that skipped the reload wrote
`"skipped_reload": true` into its audit detail.

### Fixed

- **`EASY_WAF_SKIP_VALIDATE`, `EASY_WAF_SKIP_RELOAD`, `EASY_WAF_ACME_SKIP_APPLY` and `EASY_WAF_NO_AUTO_APPLY` are parsed as booleans.** They were read with `os.Getenv(...) != ""`, which makes `0` mean *on* — the opposite of what the shipped env file, and every reader of it, intended. They now go through `internal/envflag`: `1`/`true`/`yes`/`on` enable, `0`/`false`/`off`/empty/unset disable, and a value that is neither is treated as **off** and logged once, because a typo must not be the thing that disables a safety check. `easy-waf.env.example` no longer sets any of them, and says why.
- **A re-issue with no `mode` keeps the certificate's mode instead of forcing `http-01`.** The UI's Issue and Renew buttons both `POST` an empty body, so renewing a DNS-01 certificate through the UI rewrote the row to `http-01` and the next `easy-waf-acmed` pass attempted a challenge the domain may not answer. A certificate not yet on an ACME mode still starts on `http-01`; an explicit mode that is neither `http-01` nor `dns-01` is now rejected with 400 rather than stored.
- **The rendered `bk_acme` backend follows a setting instead of a hardcoded address.** `EASY_WAF_ACME_INTERNAL_HTTP` moved the HTTP-01 listener while the generated config kept `server acme 127.0.0.1:8089`, so using the variable as documented silently broke HTTP-01. The address is now the global setting **`acme_internal_http`** (default `127.0.0.1:8089`, `ip:port`, validated on write *and* at render like every other interpolated value), which both the listener and the renderer read — the rendered config is a function of the database, as it has to be when three binaries render it. The environment variable still switches the helper off, and `easy-waf-api` now logs a warning if it is used to move the listener away from what the backend dials.
- **`easy-waf-admin doctor` checks the stats socket that exists.** It probed a hardcoded `/run/haproxy/admin.sock`, which has not been the default since the socket was renamed, and the whole check sat behind "if the file exists" — so on a stock appliance it silently reported nothing. It now reads the path out of the generated `haproxy.cfg`, falls back to the current default, and reports a missing socket as a warning instead of saying nothing.
- **Diagnostics bundles collect `easy-waf-hostd`.** Both the API bundle and `scripts/diagnostics.sh` gathered status and journals for the API, acmed and HAProxy but not the root broker — so a bundle taken after a failed host update, firewall apply or user change was missing the one unit that could explain it.

### Changed

- **The build-time specification is gone, and the status matrix stands on its own.** The root `prompts.md` was the prompt the project was built from: fully executed (Done 20, Partial 1, Missing 0) and, by 1.4.1, contradicted by the result — it prescribed a `/web`, `/templates`, `/tests` layout that does not exist, and an acceptance criterion of "SELinux remains enabled" on an appliance that targets Ubuntu with AppArmor and nftables. A reader arriving at the repository met a stale map competing with the real documentation. What was worth keeping — the requirements, the acceptance criteria AC-01 … AC-10, and where each one is implemented — is [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md), formerly `docs/PROMPTS_ALIGNMENT.md`, now written to be read on its own rather than as a diff against a document that no longer exists. `AGENTS.md`, `README.md`, `README.ru.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/SECURITY.ru.md` and `docs/adr/README.md` point at it.
- **The fallback reporting channel in [`SECURITY.md`](SECURITY.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) is one that exists.** Both pointed at "the email address in the repository owner's GitHub profile", which that profile does not publish — a dead end for anyone who cannot use private advisories. They now point at the profile's contact links. GitHub private vulnerability reporting remains the primary channel.
- **Attribution now travels with the code.** `NOTICE` names the original author rather than only "Easy Home WAF contributors", and every Go source file carries a two-line `Copyright` / `SPDX-License-Identifier: Apache-2.0` header. Apache-2.0 §4(c) obliges a derivative to keep `NOTICE`, so that file is where authorship survives a fork — and the per-file header is what survives when somebody copies a single file rather than the repository. Both READMEs now state the obligations in a sentence, including §6: the licence grants no rights to the project's name.
- **CI and release workflows run on current actions** — `actions/checkout` v7, `actions/setup-go` v7, `softprops/action-gh-release` v3.
- **Documentation caught up with the code, and four instructions that would have failed an operator are corrected.** A pass over every document against `HEAD` found the reference guides had drifted furthest — `docs/ACME.md`, `docs/DNS01.md`, `docs/HOST-API.md`, `docs/DIAGNOSTICS.md`, `docs/DNS.md`, `docs/FAIL2BAN.md` and `docs/VM-REQUIREMENTS.md` had not been revised since May while the appliance grew a root broker, GeoIP, and packaging. The four that were actively wrong: the DNS-01 credentials file is **readable by `easy-waf`**, not root-only as `docs/ACME.md` said (`easy-waf-acmed` runs as that user and opens the file itself, so a file only root can read fails every issuance — `docs/DNS01.md` had this right all along); `POST /certificates/{id}/request-issue` with an empty body rewrote the stored row to `http-01` (fixed above); `EASY_WAF_ACME_INTERNAL_HTTP` could not move the HTTP-01 listener, because the rendered HAProxy backend hardcoded `127.0.0.1:8089` (fixed above); and the "separate `crt` + `key`" PEM layout does not exist — a certificate resolves to exactly one file on the `crt-list` line. Alongside those: secrets live under the **state** directory, not `/etc/easy-waf/secrets`; `easy-waf-hostd` is now named everywhere the other two daemons are (release tarball, OVF checklist, `systemctl enable`, VM sizing); `/var/log/easy-waf/` never existed; and `upgrade.sh` re-runs the whole installer rather than swapping a binary.
- **`docs/IMPLEMENTATION_STATUS.md` now adds up.** Its summary counts were carried over from the retired spec unchanged and did not match the tables under them — Done 20 against 36 actual, and the acceptance criteria were not summarised at all. Three rows had unclosed `**` markers left by the retirement edit, which GitHub rendered literally. The UI row still said 8 tabs against the 11 in `internal/webui/dist/index.html`. The capability tables keep their `see 7.*` pointers into the feature sections and now also name the package or script that implements each row, so a reader can go straight to the code.
- **Contributor guidance states the two rules the repository now enforces socially rather than in CI** — every new `.go` file carries the `Copyright` / `SPDX-License-Identifier` header, and dependency updates land as reviewed commits because there is no Dependabot. Both in [`CONTRIBUTING.md`](CONTRIBUTING.md); the header rule is also in `AGENTS.md`, which is what the AI tooling reads.

## [1.4.1] - 2026-08-23

A correctness release: the licence the project ships was not the licence it
claimed, and the packaging change that started distributing it landed after the
1.4.0 tag. No code changes, no migration, nothing to do on an appliance beyond
installing the newer package if you want the terms alongside the software.

### Fixed

- **`LICENSE` now contains the Apache-2.0 text.** It held the boilerplate *header* — the "Licensed under the Apache License… You may obtain a copy at ‹URL›" notice meant for the top of a source file — and not the licence itself. Apache-2.0 §4(a) requires giving every recipient a copy of the License, GitHub's detector does not recognise a stub, and `NOTICE` pointed at it for "the full license text" that was not there. The file is now the canonical text, verbatim and unmodified, which is also what licence scanners expect; the copyright line stays in `NOTICE`, where it belongs.
- **`LICENSE` and `NOTICE` ship in the package** and in the release tarball (`packaging/nfpm.yaml`, `release.yml`) — installed to `/usr/share/doc/easy-waf/`. An appliance that has the software should have the terms it is under without going back to the repository.

### Added

- **[ADR 0002](docs/adr/0002-mcp-server.md): an MCP server for management and diagnostic verbs.** Proposed, no code — the record exists so the design is settled before anything opens a second way into the control plane. The decision is a separate `easy-waf-mcpd` process on its own loopback port that **calls the REST API as an ordinary client**, so there is still exactly one authorization path and one set of validators; an MCP server holding its own database handle would bypass every check that lives in the API handler, which is the bug class 1.2.1 and 1.4.0 were both spent on. Off unless switched on, read-only by default, its own 32-character credential, audited as a distinct actor, and — the part that answers prompt injection — **no mutating verb executes on its own authority**: `apply` returns a pending change with a rendered diff and the revision it was computed against, and a human confirms that specific change. Binding permission to a diff rather than to a time window is the difference between a control and a formality; a static flag is ambient authority and a short-lived token only narrows the window the injection arrives in. The env flag stays as a kill switch, not as authorization. The two remaining open questions — per-verb scopes, and identity of the caller — carry explicit triggers rather than being left to be remembered, and the one piece that would be expensive to retrofit is decided now: the audit actor is a (kind, name) pair from the start, so a second caller is a column that already exists rather than a migration against a live appliance. And everything that reaches `easy-waf-hostd` — netplan, nftables, systemd, packages, accounts, SSH keys — permanently out of scope, because the broker exists precisely because the API is assumed compromised.

## [1.4.0] - 2026-08-16

### Security

Found by a pre-publication review of the code a stranger sees first. Nothing here is known to have been exploited, and all of it needs a foothold in `easy-waf-api` or a write path into the database that is not the API — which is exactly what the broker's threat model assumes.

- **Three symlink primitives in `easy-waf-hostd` gave a compromised `easy-waf-api` root file access.** `/var/lib/easy-waf` is owned by the unprivileged `easy-waf` account, so anything under it can be replaced with a symlink; the broker runs as root and resolved those paths normally. Reading a rollback backup could be pointed at `/etc/shadow`, whose contents were then copied into `/etc/nftables/easy-waf.nft` at mode 0644 — readable by the same account. Opening a staged file anchored on `/var/lib/easy-waf/staging`, a directory that account can replace, so `RESOLVE_BENEATH` protected a descriptor that had already escaped; the file's contents came back through the `nft -c` parse error. And `os.Create` on the apt action log truncated whatever the symlink pointed at. All three now resolve through the state directory itself — the one component `/var/lib` being root-owned makes unswappable — with `openat2` and `RESOLVE_NO_SYMLINKS`, the technique already used for `authorized_keys` in 1.2.1. New `internal/hostd/statefile*.go`, with tests that assert the primitive works before asserting the broker refuses it.
- **Three fields reached the generated HAProxy configuration without render-time validation**, defeating the point of `ValidateApplicationRenderSafety`: `backend_tls_ca_file` (a newline adds directives to the `server` line — another server, a header, `verify none` on the very connection the field protects), the certificate path fields (a crt-list is one entry per line and an entry may carry an SNI filter, so `*` on an injected line captures certificate selection for every vhost), and every path and identifier in `GlobalSettings` (a newline in `crowdsec_engine_name` plants a bare `http-request allow` that short-circuits every deny after it). All three are now checked in `haproxy.Render`, with the character class shared by the API handler so the two cannot drift.
- **`public_host` accepted uppercase and `_`, and both were silent security failures.** HAProxy matches the Host header with `hdr(host) -i`, so `shop.example.com` and `SHOP.example.com` were two rows whose ACLs both fired on the same request — one application's allow rule short-circuiting another's IP blacklist, GeoIP and WAF denies. And `_` collided with the `.`→`_` identifier mapping, so `a.b.com` and `a_b.com` produced one `bk_a_b_com`; HAProxy rejects duplicate proxy names, which wedged every apply until a row was deleted. Neither character is legal in a DNS hostname. Both are now rejected, and `checkIdentifierCollisions` names both applications if a collision is ever reachable again instead of leaving a duplicate-proxy error and a stuck apply.
- **`easy-waf-admin reset-appliance -bootstrap-credentials` generated a token the API always rejected.** It produced 19 characters against `MinLegacyTokenLen = 24`, so the documented emergency-recovery path wrote a credential to `/etc/easy-waf/easy-waf.env` and `/root/easy-waf-bootstrap-credentials.txt` that could never authenticate — while the startup log said legacy token auth was enabled. It now generates against the constant, so the two cannot drift again.
- **`EASY_WAF_JWT_SECRET` had no minimum length, and `ParseJWT` enforced none at all.** Every other shared secret here fails closed below a floor; the one that yields full management access had none, and the asymmetry was the wrong way round — `SignJWT` refused to sign below 16 bytes while verification accepted anything, so a short operator-set value produced an appliance nobody could log into but anybody who guessed the secret could forge sessions for, with no password check, no rate limit and no failed-login audit record. Minimum is now 32 characters, checked where it is loaded and again on both sign and verify.
- **`scripts/smoke-appliance.sh` wrote scratch files to predictable `/tmp` paths as root.** `postinst` tells the operator to run it after every upgrade; a local user who pre-creates `/tmp/.smoke-body.<pid>` as a symlink — the PID range is small enough to cover exhaustively — got root to write an HTTP response body, or `haproxy -c` output they can influence, into a file of their choosing. Now `mktemp -d` with a cleanup trap.
- **`scripts/restore.sh` had a path-traversal guard that failed open.** `tar -tzf … | grep -q` under `set -o pipefail`: grep exits at the first match, tar dies of SIGPIPE, the pipeline reports failure, the `if` is false — and the archive with the `../` member is extracted anyway. Reproduced with an archive whose first member is `../escaped` followed by padding. The listing is now matched with a here-string, which keeps the producer out of `PIPESTATUS`.

Documentation follows the code: the `public_host` constraint is in [ARCHITECTURE.md](docs/ARCHITECTURE.md), the state-directory symlink rule and the `EASY_WAF_JWT_SECRET` minimum are in [docs/SECURITY.md](docs/SECURITY.md), the `restore.sh` and smoke-test fixes are under its supply-chain section, [ADMIN-CLI.md](docs/ADMIN-CLI.md) has the corrected bootstrap token length, and [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) gains an entry for the "unsafe to render" apply failure an upgraded appliance may hit.

**On upgrade:** an application whose `public_host` contains an uppercase letter or `_` will now fail `POST /apply` with a message naming the application and the field — deliberate fail-closed behaviour, same as 1.2.1 introduced for other stored values. Fix the row and apply again.

### Documentation

- **Three documents are now also in Russian**: [QUICKSTART.ru.md](docs/QUICKSTART.ru.md), [SECURITY.ru.md](docs/SECURITY.ru.md) and [TROUBLESHOOTING.ru.md](docs/TROUBLESHOOTING.ru.md) — the ones an operator reads while installing or while something is broken. English stays canonical and each translated file says so in its header, along with the version it was translated from; `CONTRIBUTING.md` states what a contributor owes when they change one of the three. Code, paths, environment variables and literal error strings are left in English on purpose, because those are what people search for.
- **Two stale claims in the English docs**, both surfaced by translating them: `docs/SECURITY.md` and `docs/DEPLOYMENT.md` still said the installer builds from source when an artifact fails verification — it stops now — and `docs/GEOIP.md` claimed the 128 MiB upload cap applies to decompressed size, which it does not for archive members that are skipped rather than installed.

### Upgrade note

This is the first release with a `.deb`, so the appliance you are upgrading was installed by the script. Back up first (`sudo bash scripts/backup.sh`), then `sudo bash scripts/install.sh` from a 1.4.0 checkout — it downloads and verifies the package, installs it, and retires the units the old script left in `/etc/systemd/system`. Afterwards, upgrades are `apt install ./easy-waf_<version>_amd64.deb`. Verify with `sudo bash scripts/smoke-appliance.sh`.

Two behaviour changes to know before you run it: the installer no longer compiles on the appliance when a release artifact fails to verify (it stops and explains; `EASY_WAF_BUILD_FROM_SOURCE=1` restores the old behaviour), and `easy-wafd` is no longer shipped — disable `easy-wafd.service` if you ever enabled it.

### Added

- **A native Debian package is now the primary way the appliance is installed and upgraded** ([ADR 0001](docs/adr/0001-packaging-and-installer.md), now accepted). Releases publish `easy-waf_<version>_amd64.deb` alongside the tarball, both covered by `SHA256SUMS`. What this changes for an operator:
  - `/etc/easy-waf/easy-waf.env` is a **dpkg conffile**. It holds `DATABASE_URL` with a password and the management listener policy, and an upgrade that overwrote it would take the appliance offline — dpkg now preserves local edits and prompts only on a genuine conflict.
  - `apt remove` and `apt purge` are defined operations, and `dpkg -l easy-waf` answers "which version is installed". `purge` deletes `/etc/easy-waf` but **not** `/var/lib/easy-waf`: it holds TLS private keys, ACME certificates, the JWT secret and the rollback history, and dpkg cannot tell a decommission from a reinstall — `postrm` prints the path and the command instead.
  - Dependencies are declared (`haproxy`, `nftables`, `ca-certificates`, `curl`; PostgreSQL and fail2ban as `Recommends`, CrowdSec as `Suggests`) rather than installed imperatively, so an external-database install is a supported shape instead of a flag.
  - Upgrades restart **only the units that were already running**, so a deliberately stopped service stays stopped.
  - Units now ship in `/lib/systemd/system`. On an appliance installed by the old script, `install.sh` renames any `/etc/systemd/system/easy-waf-*.service` to `*.replaced-by-package` — those override `/lib` and would otherwise make an upgrade look applied while systemd kept starting the previous definition.
  - `easy-wafd`, the legacy alias of `easy-waf-api`, is **not** in the package; a second enable-able copy of the control plane sharing one state directory has no upside. Existing files are left alone, and `postinst` warns if `easy-wafd.service` is enabled.
  - Build it locally with `make deb` (uses [nfpm](https://nfpm.goreleaser.com/)); the maintainer scripts in `packaging/deb/` are linted by `make verify` like the rest of the shell.
- **Documentation for opening the repository**: a root [`SECURITY.md`](SECURITY.md) (private vulnerability reporting, response expectations, what is in and out of scope), [`CONTRIBUTING.md`](CONTRIBUTING.md) (project scope, dev setup, the checks CI runs, code expectations), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), GitHub issue and pull-request templates, and rewritten `README.md` / `README.ru.md` aimed at someone meeting the project for the first time. `internal/haproxy/testdata/golden/certs/README.md` explains that the three test bundles contain throwaway private keys for RFC 2606 domains, so a secret-scanner hit there can be triaged instead of investigated.
- **Architecture decision records** in [`docs/adr/`](docs/adr/), starting with [ADR 0001](docs/adr/0001-packaging-and-installer.md): packaging — the problems with clone-and-run (a Go toolchain left on a security appliance, no dependency declaration, undefined upgrade/uninstall, an unprotected `easy-waf.env`), the options weighed, and the decision to make a native `.deb` the primary install and upgrade path. Proposed; no code yet.
- **`scripts/smoke-appliance.sh`** (`make smoke-appliance`): post-upgrade checks against a live appliance — the things CI structurally cannot prove. Services back up, `easy-waf-admin doctor`, database reachable and migrations applied, `POST /apply` followed by `haproxy -c` on the live config and HAProxy still running, plus the upgrade deltas that only bite a host which ran an older version: units not reloaded (`ProtectHome` on the broker), an `EASY_WAF_ADMIN_TOKEN` under 24 characters that 1.2.1 now ignores, and a root-owned `<state>/geoip` that blocks UI uploads. Optionally exercises the GeoLite2 upload (`EASY_WAF_SMOKE_MMDB`) and verifies that sign-out really revokes a session (`EASY_WAF_SMOKE_USER`/`_PASSWORD`). Read-mostly; non-zero exit on any failure.

### Changed

- **The installer no longer compiles on the appliance by default.** When `VERSION` names a release and neither the `.deb` nor the tarball can be downloaded and verified against `SHA256SUMS`, `scripts/install.sh` now **stops and explains**, instead of installing Go, make and git and building. That situation means the release is missing, the repository is wrong, or something other than GitHub answered — and the old response was to fetch a toolchain and leave it on a machine that terminates TLS. A development checkout (no release version) still builds without a flag; on a released version, opt in with `EASY_WAF_BUILD_FROM_SOURCE=1`, or point at artifacts you already have with `EASY_WAF_DIST_DIR`.
- **`release.yml` fails a tag whose version does not match `VERSION`.** Artifacts are named after the version, so a mismatch produced a release the installer could not find anything in.
- **`docs/DEV_HOST.md` no longer documents one specific machine.** It described a pilot host by internal IP and internal DNS name, which is free reconnaissance in a public repository and useless to everyone else. Rewritten as a generic guide to setting up a Linux development host — SSH config with placeholder addresses, Remote-SSH, and the two checks only a real Linux host can run (`haproxy -c` on the golden configurations, `smoke-appliance.sh` on a live appliance). Concrete addresses belong in `~/.ssh/config`.

### Removed

- **AI working documents (`.ai/artifacts/*`) are no longer tracked**, and the artifact directories of the other tools are ignored too. They are review plans and closure notes: useful while the work is in flight, actively misleading afterwards, since a finding closed in 1.2.1 still reads as open to whoever finds the file later.
- **`.vscode/settings.json` is no longer tracked.** Its only content was a Remote-SSH platform mapping for one developer's host alias; `docs/DEV_HOST.md` now shows where that belongs (user settings).

### Fixed

- **Release downloads pointed at the wrong repository.** `install.sh` and `download-release.sh` hardcoded `easy-waf/easy-waf`, so on a fork or after a rename every artifact request 404s and the installer quietly builds from source — which also means the `SHA256SUMS` verification added in 1.2.0 never actually ran. Both now derive `owner/name` from the origin remote of the checkout they run from (`scripts/lib/github-repo.sh`), still overridable via `EASY_WAF_GITHUB_REPO` / `GITHUB_REPOSITORY`, and fall back to the previous default.

## [1.3.0] - 2026-08-16

### Added

- **GeoLite2 database upload from the UI** (**Security → GeoIP → Upload & install**, `POST /api/v1/geoip/database`): accepts a `.mmdb` file or the `.tar.gz` MaxMind publishes, installs it into `<state>/geoip/` and hot-swaps the reader — no shell access, no `scp`, no restart. Previously the file had to be placed on the appliance by hand or by the cron script, and the UI could only point at an existing path.
  - The archive format is detected from the content, not from a file name; `.tar.gz` member paths are ignored, so a crafted archive cannot choose where bytes land.
  - The destination name comes from the database's own metadata (`GeoLite2-Country.mmdb` / `GeoLite2-City.mmdb`), never from the request.
  - The upload must open as a MaxMind database with country data and answer a lookup for `8.8.8.8` before an atomic rename installs it — **a rejected upload leaves the running database in place**.
  - Decompressed size is capped at 128 MiB, installs are serialized, and each one is recorded in the audit log as `geoip_database_uploaded`.
  - A refresh of an already-configured database (`geoip_mmdb_path` already points at the installed file) hot-swaps the reader and clears the lookup cache — `"reloaded": true`. A first install reports `"reloaded": false` with an `activate_hint`, because the runtime resolves its reader from `geoip_mmdb_path`; the UI fills the path in and prompts to save.
- `internal/geoip`: `ValidateMMDBFile`, `ExtractMMDB` and `InstallMMDB` for reuse outside the API handler.

### Changed

- `limitRequestBody` takes an exemption list so a single large-artifact route can opt out of the global 4 MiB cap while still enforcing its own limit in the handler.
- `scripts/install.sh` creates `<state>/geoip` owned by `easy-waf`, and `scripts/update-geoip-db.sh` restores that ownership when it runs as root — otherwise a root-created directory would block UI uploads.
- **Migrations are split by a real SQL scanner** instead of `strings.Split(sql, ";")`. The old splitter would have executed the first migration containing a dollar-quoted block (`DO $$ … END IF; … $$;`), a semicolon inside a string literal, or a quoted identifier as several broken fragments. The scanner tracks string literals, quoted identifiers, dollar quotes (including tagged ones), line comments and nested block comments. A test asserts the new splitter yields byte-identical statements for all 18 shipped migrations, so upgrading an existing appliance changes nothing.
- `easy-waf-hostd` copies files atomically (temp file plus rename). The previous read-then-write left a window where the live nftables ruleset or netplan configuration was truncated — during rollback, which is when it is least recoverable.
- `internal/mapfile.HasEntries` replaces the identical copies in `ipbl` and `ipwl`, so "map file is empty" cannot drift between the generators.
- `blockedua` deduplicates patterns like the other map generators; duplicate rows previously produced duplicate map lines on every apply.
- ACME account keys are generated through one policy constant; the two branches of `loadOrCreatePrivateKey` used different code paths for the same decision.

### Fixed

- **CI is green again.** Two of the three jobs had been failing since before this release series. `haproxy-config-test` could not pass anywhere except the appliance the fixtures were written for: `backend-tls-custom-ca.cfg` records the operator CA path `/etc/easy-waf/ca/lab.pem` and `haproxy -c` opens `ca-file` for real — the integration test now redirects `ca-file` at a committed certificate fixture, like it already did for the stats socket, and all 25 golden configs validate. `go test -race` reported a genuine data race on `aptActionHeartbeatInterval`, a package variable a test restored while the heartbeat goroutine still read it; it is an atomic now.
- Remaining `gosec`/`revive` findings cleared, so `golangci-lint run ./...` with the pinned v1.62.2 is clean: the nftables revert writes through `writeFileAtomic` with the same mode constant the apply path uses (atomic, no permission drift), `openatBeneath` takes `uint64` flags, and the MMDB build epoch is bounds-checked before conversion.

## [1.2.1] - 2026-08-16

### Added

- **`POST /api/v1/auth/logout`** revokes every JWT issued to the operator (increments `users.session_version`); the UI calls it before clearing the local token, so signing out is enforced server-side instead of only in the browser.
- Optional **`EASY_WAF_METRICS_TOKEN`** (≥16 characters) locks `/metrics` behind a bearer token for Prometheus, which cannot present a session JWT. Without it the endpoint remains protected only by `management_allowed_cidrs` (RFC1918 by default).

### Security

- **`easy-waf-hostd` no longer lets SSH key management escalate to root.** The broker now re-validates `authorized_keys` content itself (`hostspec.ValidateAuthorizedKeysContent`) instead of trusting the API-side check, rejecting option-bearing lines (`command=`, `environment=`, `permitopen=`) that execute code on every login, plus size and line-count limits. Accounts in a root-equivalent group (`root`, `sudo`, `admin`, `wheel`) are refused unless the operator sets `EASY_WAF_HOSTD_ALLOW_PRIVILEGED_SSH_TARGETS=1` in the root-owned `easy-waf-hostd` unit; an unreadable `/etc/group` fails closed.
- `authorized_keys` writes no longer follow symlinks: `~/.ssh` and the key file are opened relative to the home directory with `openat2` (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`), ownership and mode are applied through the descriptor, and the file is swapped in with `renameat`. The previous `install -d -o user ~/.ssh` resolved the destination as root, so a local account could redirect a root-side `chown`/write into another directory.
- Broker peer authentication fails closed: when the `easy-waf` account cannot be resolved at startup, `SO_PEERCRED` checking used to be skipped for every connection — now only root is accepted, and a non-unix connection is rejected outright.
- **Per-application HAProxy ACL tags are no longer ambiguous.** `-` and `_` both collapsed to `_`, so applications `pay-api` and `pay_api` shared one ACL name; HAProxy ORs same-named ACLs, which silently applied one application's IP blacklist, GeoIP, WAF and routing rules to the other application's host. Identifiers now preserve `-`, making the mapping injective over the validated ID charset (generated backend names change accordingly, e.g. `bk_waf_on_example_com` → `bk_waf-on_example_com`).
- Legacy `EASY_WAF_ADMIN_TOKEN` is compared as a fixed-width SHA-256 digest instead of `len(raw) == len(token)` followed by a constant-time compare, which leaked the token length; tokens shorter than 24 characters are now ignored with a startup warning rather than accepted.
- **Application fields are re-validated at render time** (`config.ValidateApplicationRenderSafety`), not only in the API handler. `public_host`, `backend_host`, `name`, paths, restricted-path CIDRs and `backend_tls_server_name` are interpolated straight into HAProxy directives, where a newline injects a rule that `haproxy -c` still accepts; the generator no longer assumes the API handler was the only way a row could be stored.
- `backend_tls_server_name` is restricted to DNS/IP characters — parentheses previously broke the generated `sni str(<name>)` expression and made the whole edge config fail to load.
- Session JWTs are parsed with `WithExpirationRequired()` and `WithIssuedAt()`: a signed token without `exp` used to be accepted and never expire.
- `POST /api/v1/auth/change-password` is rate-limited per IP like login — it verifies `current_password`, so it was an unthrottled password oracle for a session holder.
- Login no longer answers faster for unknown usernames: a dummy bcrypt comparison equalizes the timing that revealed which operator names exist.
- The login rate limiter caps its per-IP table at 10 000 entries and evicts the least recently seen address; a spray of distinct source IPs previously grew the map unboundedly between the one-minute sweeps.
- `easy-waf-hostd` rollback flushes the ruleset when the nftables backup is empty. A revert after "no managed ruleset existed" used to leave the newly applied rules live — including the automatic revert that fires when an operator locks themselves out.
- `scripts/update-geoip-db.sh` passes the MaxMind license key and the API bearer token through `curl --config -` instead of argv, where any local user could read them from `ps`.
- `scripts/restore.sh` refuses archives containing absolute or `..` paths and extracts with `--no-same-owner --no-same-permissions`, so an operator-supplied backup cannot restore attacker-chosen ownership as root.

### Changed

- `internal/host/users.ValidateSSHPublicKeys` delegates to `hostspec` so the API and the broker cannot drift apart.
- The `easy-waf-hostd` unit now sets `ProtectHome=false` with an explanation. `ProtectHome=true` makes `/home` appear empty to the service, so `PUT /host/users/{name}/ssh-keys` could never write a key — the endpoint was silently inoperative. That path is guarded by the three controls above instead of by hiding the directory; set it back to `true` if you never manage keys from the UI.

## [1.2.0] - 2026-08-15

### Added

- **`easy-waf-admin doctor`**: Comprehensive appliance diagnostic command and self-test suite (storage permissions and space, read-only PostgreSQL connectivity and security-schema checks, HAProxy edge syntax `haproxy -c`, systemd services status, GeoIP MMDB freshness, TLS certificate expiry) with human-readable and `--json` outputs.
- Comprehensive unit test suites for previously untested packages: `internal/apply`, `internal/audit`, `internal/blockedua`, `internal/mgmttls`, `internal/pemutil`, and `internal/admin`.
- `scripts/lib/release-verify.sh`: shared SHA-256 verification helper for downloaded release artifacts, with offline regression tests (`make test-release-verify`, wired into `make verify`).

### Security

- **Release artifacts are now integrity-checked before installation.** `scripts/install.sh` and `scripts/download-release.sh` fetch `SHA256SUMS` from the same GitHub release and refuse any tarball with a missing or mismatched digest (installer falls back to building from source); `EASY_WAF_RELEASE_URL` requires an explicit `EASY_WAF_RELEASE_SHA256`. Previously TLS was the only control on binaries installed to `/usr/sbin` as root. Override for mirrors without checksums: `EASY_WAF_ALLOW_UNVERIFIED_RELEASE=1`.
- Release downloads use `curl --proto '=https' --proto-redir '=https' --tlsv1.2` — no plaintext hop, including through redirects.
- Release tarballs are downloaded into `mktemp -d` instead of predictable `/tmp/easy-waf-rel.tgz`, `/tmp/easy-waf-release.tgz` and `/tmp/easy-waf.tgz`: root `curl -o` follows symlinks, so a local user could pre-create those paths and have root truncate an arbitrary file.
- `scripts/lib/db-password.sh` no longer prints the rotated PostgreSQL password to stdout (install logs are commonly redirected to files); it now verifies it can persist the value *before* `ALTER USER`, falls back to `sed` when `python3` is absent, and as a last resort stores the password in a `0600` file, logging only the path.
- Management API/UI security headers hardened in `internal/api/security_middleware.go`: added `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `X-Permitted-Cross-Domain-Policies: none`, and `Strict-Transport-Security: max-age=31536000; includeSubDomains` (on HTTPS/TLS requests).
- Standardized security-restricted file write permissions (`0o600`) across all sensitive configuration and credential files.
- Made backend TLS migration 018 repeat-safe so service restarts cannot silently change operator-selected `verify required` to `verify none`.
- Made `easy-waf-admin doctor` use a non-migrating connection and PostgreSQL read-only transaction; the installer now defaults to HTTPS-only loopback management.

### Performance

- Pre-compiled HAProxy configuration text templates (`template.Must`) in `internal/haproxy/render.go` to eliminate template parsing overhead on edge config rendering.
- Pre-allocated memory slice buffer capacities across key rendering and processing routines (`haproxy`, `ipbl`, `ipwl`, `geoip`, `admin`, `host/apt`, `metrics`).

### Fixed

- macOS (`darwin`) Unix domain socket path length limitation in runner and hostd test suites via short temp socket helper.
- Resolved all `revive`, `gocritic`, `gosec`, and `prealloc` linter warnings across core binaries and test files.

## [1.1.0] - 2026-07-11

### Added

- System → Updates: **live streaming log** for `apt upgrade` (`POST /api/v1/host/updates/upgrade/stream`, NDJSON via `easy-waf-hostd` `apt-upgrade-stream`)
- System → Updates: **Clean up (autoremove)** with preview (`GET …/autoremove/preview`) and live log (`POST …/autoremove/stream`); shared apt single-flight in hostd
- System → Updates: **disk usage indicator** (`GET /api/v1/host/disk`, `statfs` without root) and **Clean apt cache** (`POST …/updates/clean`, `apt-get clean` via broker)
- **Users** tab: list/create/delete local accounts; SSH authorized keys editor (`GET/POST/DELETE /host/users`, `PUT …/ssh-keys`); audit events `host_user_*`
- `GET /api/v1/host/updates/upgrade/status` and `GET …/upgrade/log`; re-attach to a running upgrade instead of rejecting with `-1`

### Fixed

- Apt-upgrade live stream: flush via `ResponseController` (lines visible during run), heartbeat while apt is silent, `DPkg::Lock::Timeout=120`, attach followers to running upgrade

### Changed

- Fail2ban status/unban routed through **`easy-waf-hostd`** (`fail2ban` opcode); retired fail2ban group/socket/sudoers access for **`easy-waf-api`**
- Replaced sudo `host-privileged.sh` helper with root unix-socket broker **`easy-waf-hostd`** (`/run/easy-waf/hostd.sock`); **`easy-waf-api`** stays hardened (`NoNewPrivileges`, `ProtectSystem=strict`)
- `scripts/lib/crowdsec-install.sh`: after `apt install crowdsec`, wait for LAPI and auto-recover from transient postinst / watcher auth failures so a clean VM finishes **`install.sh`** in one run
- `scripts/install.sh`: appliance base packages no longer install `nginx`; edge remains HAProxy-only to avoid extra attack surface and port conflicts
- Platform: **Ubuntu 24.04 LTS only** — dropped AlmaLinux/RHEL support; host firewall is **nftables** (not firewalld); docs and CI aligned to `ubuntu:24.04`
- Host management API (`/api/v1/host/*`): network, nftables, services, journal, apt, users/SSH keys

### Security

- Broker peer authentication: `easy-waf-hostd` enforces `SO_PEERCRED`, accepting connections only from uid `0` or `easy-waf`; socket is `root:easy-waf 0660` in `/run/easy-waf` (`0750`)
- Allowlisted opcode dispatch only — unknown opcodes rejected; strict argc checks and validators (`ValidToken`, `ValidStagedPath`, `ValidUsername`, `ValidJailName`, `ValidIP`, journal arg allowlist) on every privileged path
- SSRF protection for external IPBL feeds (blocks private/special-use IPs); split-DNS resolvers for ACME DNS-01 propagation checks
- Timed rollback for nftables/netplan via transient `systemd-run` timer with token-scoped backups (auto-revert unless committed)

## [1.0.0] - 2026-04-16

### Added

- Per-application security layer toggles with mode presets (full/balanced/trusted-lan/reverse-proxy-only/custom)
- CI pipeline: Ubuntu 24.04 LTS, golangci-lint, golden tests, haproxy -c integration
- HAProxy stats socket metrics (Dashboard, GET /api/v1/stats/*)
- GeoIP batch enforcement (ipinfo.io provider + LRU cache)
- IP Allowlist (whitelist) + IP Blacklist with external feeds
- Basic WAF rules (SQLi/XSS/traversal) per-app toggle
- UA bot blocking (empty UA + pattern map)
- CrowdSec non-interactive install (`EASY_WAF_INSTALL_CROWDSEC` + `AUTO_START`, apt packages)
- Audit log with UI (filter, pagination, auto-refresh)
- Certificate dashboard (summary, expiring/expired counts)
- Backup/restore with E2E test
- Rollback via UI (revision list + one-click rollback)
- Ubuntu 24.04 LTS as the sole supported platform (apt, nftables)
- Management TLS (self-signed bootstrap + hot-reload replacement)
- Dual listener HTTP 8000 + HTTPS 8443

### Fixed

- CRLF auto-cleanup in install.sh (Windows → Linux)
- systemd: no `${VAR:-default}` in ExecStart
- pg_hba.conf scram-sha-256 for easywaf on TCP localhost
- db-password.sh regex group escape
