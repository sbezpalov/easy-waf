# Operations (edge HAProxy + state)

This complements [QUICKSTART.md](QUICKSTART.md) with day‑2 tasks: inspecting generated config, manual validation, and toggles used during debugging.

**Version:** [`VERSION`](../VERSION) — **1.6.1**.

## Running version

The signed-in panel header shows the running version on every tab; Dashboard
also has a Version card. Both use authenticated `GET /api/v1/status`.
The number is embedded from root `VERSION` when Go builds the binary, including
direct `go build`; setting `EASY_WAF_VERSION` at runtime does not change it.

Each Go command accepts a standalone `--version` (or `-version`), prints its
command name and version, and exits without database, network or service setup:

```sh
easy-waf-api --version
easy-waf-acmed --version
easy-waf-hostd --version
easy-waf-admin --version
```

No root privileges are needed for these version queries. The legacy tarball
command `easy-wafd` supports the same flag; it is not installed by the DEB.

## Layout (defaults)

| Artifact | Path |
|----------|------|
| State directory | `/var/lib/easy-waf` (`EASY_WAF_STATE_DIR`) |
| Generated HAProxy config | `$STATE/haproxy/haproxy.cfg` |
| Generated TLS crt-list | `$STATE/haproxy/crt-list.txt` |
| IP block map (when used) | `$STATE/haproxy/ip_blacklist.map` (from settings) |
| Artifact revisions | `$STATE/revisions/artifacts-*/manifest.json` + checksum-verified file copies |
| Config preview / legacy rollback | `$STATE/revisions/haproxy-<sha12>.cfg` |

Settings also store `haproxy_config_path` / `haproxy_binary` — apply writes to the configured path and runs `haproxy -c` before reload.

Apply and rollback serialize through a PostgreSQL advisory lock shared by the
API and ACME worker. The generated config, crt-list, IP maps, blocked-UA map,
and GeoIP maps are treated as one revision. If validation, promotion, or reload
fails, the previous set is restored; after a failed post-promotion reload,
the restored config is reloaded when a previous live revision exists. A
revision/audit bookkeeping failure after a successful reload reports an error
and leaves the newly loaded edge in place.

A failed advisory-lock acquisition or release closes the physical PostgreSQL
session. An uncertain session lock therefore cannot remain attached to a
connection reused by the pool.
Contended lock requests retry without holding a pooled connection between
attempts, leaving capacity for the lock owner to finish its database work.

Application write requests take a shared mutation lock before reading the
previous application or changing its row and token files. They hold it through
apply and any compensation. Apply, rollback and ACME certificate-file updates
use the same gate, so another process cannot load a temporary application
change that the request later undoes. A request waiting for this gate can time
out without saving its change.

The API keeps saved changes when a failure occurs after a successful reload.
It responds with `500` and `configuration applied; check status before retrying`,
while the process log records the underlying error. Apply failure notifications
also distinguish an applied change from a rejection. Check the current status
before retrying so a missing revision/audit record is not mistaken for an
unapplied configuration.

Authenticated operators can query `GET /api/v1/edge/status` for the persistent
saved and applied generations. `pending: true` means the stored configuration is
newer than the last exactly acknowledged apply; `pending: null` means that
relationship is not yet known. The runtime SHA in this response identifies the
managed live `haproxy.cfg` only. Use the service and backend health views to
decide whether HAProxy and applications are actually healthy.

If restoring files fails, the engine does not reload the incomplete artifact
set. If restoration or the recovery reload fails, the error includes the
retained recovery manifest at `$STATE/revisions/.apply-before-*/manifest.json`.
Keep that directory and its `files/` backups until recovery is complete. Check
the reported filesystem or systemd error and validate the complete artifact
set before manually reloading HAProxy. These recovery snapshots are separate
from the revisions listed in the UI and are not automatically retried or
removed by a later Apply.

When configured artifact paths have changed since a revision was saved,
rollback also writes its HAProxy config to the currently configured path.
Its recovery snapshot covers both current and historical artifact paths, so
a failed rollback restores overwritten files and removes files it created
at previously absent historical paths.

Revision rollback changes the generated edge artifacts, not the application or
settings rows in PostgreSQL. A later Apply, application auto-Apply or API startup
reconciliation can render the saved rows again. After emergency rollback, correct
the saved settings/application and Apply them, or use a matched backup/restore
when the database and on-disk state must both return to an earlier checkpoint.
The rollback therefore sets the applied generation and `pending` field reported
by `GET /api/v1/edge/status` to `null` until that reconciliation succeeds.
The actual appliance check is recorded in [the AC-06 report](release-evidence/1.6.1-apply-rollback-74b0df7.md).

HAProxy validation and systemctl reload honor the apply caller's context,
including the API's two-minute and the ACME worker's five-minute budgets.
Recovery reload uses a fresh context with a 30-second limit so an expired
apply deadline does not suppress recovery or leave the apply lock held by
a hung systemctl client. A recovery reload that times out retains its
snapshot as described above; inspect the unit state before retrying because
terminating the systemctl client does not cancel a queued systemd job.

## Manual check before reload

The apply pipeline already runs:

```bash
haproxy -c -f /var/lib/easy-waf/haproxy/haproxy.cfg
```

To debug without applying from the API:

```bash
sudo /usr/sbin/haproxy -c -f /var/lib/easy-waf/haproxy/haproxy.cfg
```

Fix template/data issues, then use the UI **Apply** or your orchestration.

## Post-upgrade smoke test

CI proves the code builds, lints, passes unit tests and that golden configs survive `haproxy -c`. It cannot prove anything about *this* appliance: a real PostgreSQL with your migrations applied, a real HAProxy reload with your applications, the systemd units as installed, and the deltas an upgrade brings to a host that already ran an older version.

```bash
sudo bash scripts/smoke-appliance.sh
```

Run it on the pilot host first ([DEV_HOST.md](DEV_HOST.md)), then on production after each upgrade. It is read-mostly: the only default state-changing step is local `easy-waf-admin apply-edge` — the same render/validate/reload pipeline as the panel without storing a panel password for automation. Passing a database file adds a GeoIP upload and therefore requires an operator session with fresh password confirmation. Backup/restore stays out; that is the destructive [`scripts/test-backup-restore.sh`](../scripts/test-backup-restore.sh).

What it checks, and why each one is here:

| Check | Catches |
|---|---|
| `easy-waf-{hostd,api,acmed}` active; `easy-waf-admin doctor` | services that did not come back after the upgrade; storage, PostgreSQL, schema, GeoIP freshness, certificate expiry |
| `ProtectHome` on the broker unit | units not reloaded — with `ProtectHome=true`, `/home` is invisible to the broker and SSH key management silently cannot write |
| `EASY_WAF_ADMIN_TOKEN` length | 1.2.1 ignores a token under 24 characters; automation using a short one starts getting **401** |
| `GET /api/v1/status`, `/applications` | database reachable and migrations applied |
| `easy-waf-admin apply-edge` | re-validates application fields at render time and **fails closed**, naming the application — a row stored before those validators existed shows up here |
| `haproxy -c` on the live config, `haproxy` still active | a reload that failed after apply |
| `<state>/geoip` ownership | a root-owned directory (left by an older `update-geoip-db.sh` cron run) that makes UI uploads fail |
| optional `EASY_WAF_SMOKE_MMDB` + confirmed operator session | the GeoLite2 upload path end to end |
| optional `EASY_WAF_SMOKE_USER`/`_PASSWORD`/`_TOTP_CODE` | password confirmation and that sign-out really revokes the session (`/auth/me` 200 → logout → 401) |

It also prints a note when generated backend names contain `-`: 1.3.0 stopped collapsing that character, so dashboards keyed on the old HAProxy names need updating.

The legacy `EASY_WAF_ADMIN_TOKEN` remains sufficient for authenticated read checks, but it cannot pass step-up. Supply the optional operator credentials to exercise GeoIP upload; avoid placing the password literally in shell history. Exit code is non-zero if any check fails; `EASY_WAF_SMOKE_SKIP_APPLY=1` leaves the edge untouched.

## Package lifecycle: what `remove` and `purge` actually do

Before downgrading, finish any network/firewall recovery recorded as
`/var/lib/easy-waf-hostd/rollback/*.reverting` with the current broker. Older
binaries discover only `.bak` files and cannot resume a claimed rollback. See
[host recovery](HOST-API.md) for the retry procedure; keep the saved backup.

Easy Home WAF ships as a Debian package ([ADR 0001](adr/0001-packaging-and-installer.md)),
so `dpkg -l easy-waf` answers "which version is on this appliance" and removal is
a defined operation rather than a hunt for files.

| Command | Binaries and units | `/etc/easy-waf` | `/var/lib/easy-waf` | PostgreSQL | nftables |
|---|---|---|---|---|---|
| `apt install ./easy-waf_X.Y.Z_amd64.deb` | replaced | conffile preserved | untouched | untouched | untouched |
| `apt remove easy-waf` | removed; services stopped and disabled | kept | kept | untouched | untouched |
| `apt purge easy-waf` | removed | conffile deleted, directory removed **only if empty** | kept | untouched | untouched |

Three consequences worth knowing before you need them:

- **`purge` does not delete appliance state.** `/var/lib/easy-waf` holds TLS
  private keys, certificates issued through rate-limited ACME accounts, the JWT
  signing secret and the revision history used for rollback. dpkg cannot tell
  "done with this host" from "reinstalling", so `postrm` prints the path and the
  command instead of guessing. Remove it yourself when you are sure:
  `tar -czf easy-waf-state.tar.gz /var/lib/easy-waf && rm -rf /var/lib/easy-waf`.
- **The database survives everything.** The package never created the `easywaf`
  role or database, so it never drops them. Reinstalling onto the same host picks
  up the existing schema; migrations are applied by the API on start.
- **The `easy-waf` account is kept on purge**, so the remaining state does not end
  up owned by a recycled UID. Use `deluser --system easy-waf` after removing the
  state directory.
- **`purge` leaves `/etc/easy-waf` in place if anything else is in it.** `postrm`
  does a plain `rmdir`, not a recursive delete: dpkg removes the `easy-waf.env`
  conffile, and if a `.dpkg-dist` file or anything you put there survives, the
  directory stays and `postrm` says so — *"Kept /etc/easy-waf: it still contains
  files this package did not install."*

Upgrading an appliance that was installed by the script, before packaging existed:
`install.sh` renames any `/etc/systemd/system/easy-waf-*.service` it finds to
`*.replaced-by-package`. Those files override the packaged units in `/lib`, and
left in place they make an upgrade look applied while systemd keeps starting the
old definition. If you removed them by hand, run `systemctl daemon-reload`.

## Environment toggles (service unit)

| Variable | Effect |
|----------|--------|
| `EASY_WAF_SKIP_VALIDATE` | Skip `haproxy -c` during apply — **only** for broken lab environments; never in production. |
| `EASY_WAF_SKIP_RELOAD` | Write the artifact set and revision but **do not** reload HAProxy (test/debug only). |
| `EASY_WAF_ACME_SKIP_APPLY` | `easy-waf-acmed` writes the new PEMs but does not apply afterwards. |
| `EASY_WAF_NO_AUTO_APPLY` | API mutations do not apply on their own; use `POST /api/v1/apply`. |

All four are booleans: `1`, `true`, `yes`, `on` turn them **on**; `0`, `false`,
`off`, empty and unset turn them **off**. A value that is neither is treated as
off and logged — a typo must not be what disables a safety check.

> **Appliances installed before 1.4.2 need one check.** The shipped
> `easy-waf.env.example` used to carry `EASY_WAF_SKIP_RELOAD=0` and
> `EASY_WAF_SKIP_VALIDATE=0` *uncommented*, and the code read any non-empty value
> as "set" — so a stock appliance applied configuration that HAProxy never
> reloaded, and never ran `haproxy -c` against it. Upgrading to 1.4.2 fixes it
> without touching your env file, because `0` now means what it says.
>
> It is still worth looking: `grep -n 'EASY_WAF_SKIP_' /etc/easy-waf/easy-waf.env`.
> Comment both lines out — an appliance that does not need the escape hatches
> should not carry them. An apply that skipped the reload recorded
> `"skipped_reload": true` in its audit detail, which is how to tell whether this
> ever bit you.

Restart `easy-waf-api` **and `easy-waf-acmed`** after changing these in
`/etc/easy-waf/easy-waf.env` — acmed runs the same apply path after issuing a
certificate and loads the same file.

## Updating code after `git pull` (why the UI “doesn’t show changes”)

The web UI is **embedded in the `easy-waf-api` binary** at build time (`go:embed` → `internal/webui/dist`). Changes to `index.html` and new API routes **will not appear** until you rebuild the API and restart the service.

**On a packaged appliance, upgrade the package** — do not hand-install binaries.
`/usr/sbin/easy-waf-*` is owned by dpkg, so `install`-ing over it makes `dpkg -V`
dirty and the next `apt install` silently reverts your build:

```bash
sudo apt install ./easy-waf_X.Y.Z_amd64.deb   # or: sudo bash scripts/install.sh
```

Hand-installing is for a source checkout that was never packaged (as root):

```bash
cd /path/to/easy-waf
git pull
make clean && make build && make test   # or: go build -o dist/easy-waf-api ./cmd/easy-waf-api …
sudo install -m 0755 dist/easy-waf-api /usr/sbin/easy-waf-api
sudo install -m 0755 dist/easy-waf-acmed /usr/sbin/easy-waf-acmed     # if acmed changed
sudo install -m 0755 dist/easy-waf-hostd /usr/sbin/easy-waf-hostd     # if the broker changed
sudo install -m 0755 dist/easy-waf-admin /usr/sbin/easy-waf-admin     # if the CLI changed
sudo systemctl restart easy-waf-hostd.service easy-waf-api.service
# if needed: sudo systemctl restart easy-waf-acmed.service
```

Hard-refresh the browser: **Ctrl+F5** (bypass cache). An old `easy-waf-api` process keeps serving the old embed until restart.

### Dashboard: “Core services (systemd)” empty or “unavailable”

1. **Sign in to the UI** and open the **Dashboard** tab. The request uses JWT; with an expired session the dashboard may only partially load — sign in again.
2. **Check the API response on the host** using the enabled listener from `/etc/easy-waf/easy-waf.env`. The bootstrap certificate covers `127.0.0.1`, so the default local HTTPS check can verify it directly:
   ```bash
   curl --cacert /var/lib/easy-waf/secrets/management.crt -sS -X POST \
     "https://127.0.0.1:8443/api/v1/auth/login" \
     -H "Content-Type: application/json" \
     -H "X-Requested-With: XMLHttpRequest" \
     -d '{"username":"YOUR_LOGIN","password":"YOUR_PASSWORD"}'
   ```
   Copy `token` from the JSON, then:
   ```bash
   curl --cacert /var/lib/easy-waf/secrets/management.crt -sS \
     -o /tmp/svc.json -w "HTTP %{http_code}\n" \
     -H "Authorization: Bearer TOKEN" \
     "https://127.0.0.1:8443/api/v1/system/services"
   cat /tmp/svc.json
   ```
   - **404** — old `easy-waf-api` on disk without the route: rebuild and reinstall the binary, **`systemctl restart easy-waf-api`**, then **Ctrl+F5** in the browser.
   - **401 / 403** — wrong password or **required initial password change**; change the password in the UI, then refresh the dashboard.
   - **200** with a `services` array — API is fine; if the table is still missing in the browser, open DevTools → **Network** → `system/services` (cache, wrong origin, extension blocking).
3. **`easy-waf-api` unit**: current template in the repo is `packaging/systemd/easy-waf-api.service` (for `systemctl show` from the API process, **`/run`** must be in `ReadWritePaths`). After editing the unit: **`systemctl daemon-reload`** and **restart**.

Changes only in **`scripts/install.sh`** (e.g. `ensure_haproxy_systemd_enabled`) on an already installed system: either re-run the relevant fragment manually (`sudo systemctl enable haproxy.service`), or re-run the installer carefully around already configured files — see [DEPLOYMENT.md](DEPLOYMENT.md).

## Profiles vs generated rules

Security profiles (`internal/profiles`) drive per‑application behaviour in the generated config:

- **Enabled frontends `fe_http` / `fe_https`:** the same per-host security block covers paths, methods, IP lists, GeoIP, bot/User-Agent checks, basic WAF, restricted paths, and CrowdSec SPOE. ACME HTTP-01 challenges are excluded on port 80.
- **Each backend:** `timeout connect` / `timeout server`, keep-alive vs server-close, **stick-table** + `http_req_rate(10s)` vs `RateLimitBurst`, WebSocket tunnel and health checks as before.

See [SECURITY_PROFILES.md](SECURITY_PROFILES.md).

## Declarative export and dry-run import

Administrators can export control-plane configuration as a JSON bundle (`GET /api/v1/config/export`, or **Edge changes → Declarative configuration → Export configuration JSON**) and apply bundles back with step-up confirmation (`POST /api/v1/config/import?dry_run=true|false`):

- **Secrets stripped on export:** `crowdsec_lapi_key`, `notify_webhook_url`, `notify_telegram_bot_token`, `notify_ntfy_token`, `notify_discord_webhook_url`, write-only `edge_token` values, panel user credentials/TOTP secrets, and TLS private keys/certificates are excluded from exported bundles.
- **Dry-run by default:** `POST /api/v1/config/import` defaults to `dry_run=true`, validates `schema_version: 1`, settings, applications, IP lists, and User-Agent rules, checks whether referenced `certificate_id` values exist locally, and returns a diff summary + warnings without writing to PostgreSQL.
- **Preserved host secrets on import:** When imported secret fields are omitted or empty, existing stored credentials stay intact. Applying (`dry_run=false`) refuses enabled HTTPS applications that reference missing certificates so HAProxy apply cannot be broken mid-rollout, records `config_imported` in the audit log, and runs auto-apply unless `EASY_WAF_NO_AUTO_APPLY=1` is set.

## Nginx on the edge

The product does **not** require a separate Nginx in front of HAProxy for the MVP: HTTP‑01 challenges are served via HAProxy → `bk_acme` → the `easy-waf-api` loopback listener on `127.0.0.1:8089`. A standalone Nginx is optional for unrelated sites on the same host.
