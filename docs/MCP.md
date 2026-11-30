# Easy WAF management MCP

`easy-waf-mcpd` exposes Easy WAF diagnostics over Streamable HTTP at `/mcp`.
It pins MCP protocol revision `2025-11-25` and serves stateless requests.
See the [transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
and [ADR 0002](adr/0002-mcp-server.md).

| Tool | Response |
| --- | --- |
| `status` | Management API and PostgreSQL readiness |
| `doctor` | PostgreSQL readiness, edge apply state and aggregate HAProxy runtime statistics in one report |
| `edge_status` | Saved and applied generations and managed HAProxy artifact identity |
| `haproxy_check` | Runtime statistics availability, sample time and counts of frontend and backend states |
| `list_applications` | Publication names, hostnames, profiles and enabled or maintenance state |
| `describe_application` | Given an `id` from `list_applications`, check publication, DNS, TLS, applied routing and backend availability |
| `certificate_expiry` | Recorded expiry dates, days remaining and issuance status |
| `config_revisions` | The latest 30 revisions, with the live revision marked when it can be observed |
| `geoip_status` | Configured provider, enablement and cache counters |
| `why_blocked` | Given one `ip`, report saved local IP-list matches, cached country and current CrowdSec IP or range bans |
| `recent_events` | Up to 30 management attempts in the last 24 hours, with UTC timestamps, fixed categories and HTTP status codes |

`why_blocked` reports evidence from each source independently. A `null` list
count means the database lookup was unavailable. CrowdSec states distinguish
`present`, `absent`, `not_configured` and `unavailable`. GeoIP uses the
existing cache. Request-level outcomes, Fail2Ban and external IP lists are
outside this check. [CrowdSec LAPI query mode](https://docs.crowdsec.net/docs/local_api/bouncers/)

`recent_events` covers publication, certificate, edge configuration and
protection changes recorded in the management audit. It includes failed
attempts and indicates whether more matching rows exist in the window.
Request paths, source IPs, usernames, raw audit details and HAProxy traffic
are excluded.

`haproxy_check` uses the same short-lived stats sample as the dashboard.
It reports aggregate runtime states across the configured HAProxy instance
and omits proxy names, socket paths and command output. Configuration syntax
validation remains part of Apply and the operator CLI.

`doctor` reports HAProxy runtime statistics even when PostgreSQL is
unavailable. When it can read the saved configuration state, it distinguishes
pending changes, a failed or unconfirmed Apply, an unavailable or changed
artifact, and a matching applied artifact.
Use `edge_status` for revision hashes and generation details. Use the
operator CLI for host-level or configuration syntax diagnostics.

## Enable the packaged service

The package installs `easy-waf-mcpd.service` without enabling it. Before
enabling it, configure the same randomly generated `EASY_WAF_MCP_API_TOKEN`
in the management API's environment and in a root-owned `/etc/easy-waf-mcp.env`
with mode `0600`. Restart `easy-waf-api` after changing its environment.
In `easy-waf-mcp.env`, also set `EASY_WAF_MCP_LISTEN` and a distinct client token
`EASY_WAF_MCP_TOKEN`.

Install the management TLS trust certificate as `/etc/easy-waf-mcp-ca.pem`,
owned by root with mode `0644`. For the self-signed management listener, copy
the public `management.crt`.
Set `EASY_WAF_MCP_API_URL` if the management HTTPS origin differs from the
default. The unit's dynamic user can read the public certificate and has no
direct access to the appliance configuration and state directories.
Repeat the certificate copy and restart the MCP service when the trusted
certificate changes. Keep these two service files with your private appliance
backups. Restore the environment file with its root ownership and mode `0600`.

Enable with `sudo systemctl enable --now easy-waf-mcpd.service` and check
`systemctl status easy-waf-mcpd.service`. To disable the packaged service,
use `sudo systemctl disable --now easy-waf-mcpd.service`. Before downgrading
to a release without MCP, disable the service first.

When migrating a script-installed unit to the package, the installer
preserves existing persistent or runtime enablement. It queues a restart
only when MCP was already active.

The post-install and upgrade smoke test checks for the absence of a TCP
listener when the unit is disabled and inactive. For an active unit it checks
that the running binary matches the installed binary and that exactly one TCP
listener belongs to its main process, bound to loopback. This check needs root
to inspect socket ownership.

## Run from source

1. Build the daemon with `go build ./cmd/easy-waf-mcpd`.
2. Set `EASY_WAF_MCP_API_TOKEN` in the management API's environment and restart
   `easy-waf-api`. Keep the loopback source in the management ACL. Use a distinct
   random token of at least 32 characters.
3. Supply the daemon with the settings below, using a private environment file
   or your service manager, then run the binary.

| Setting | Value |
| --- | --- |
| `EASY_WAF_MCP_LISTEN` | Loopback IP and port, for example `127.0.0.1:8446`. Unset keeps the daemon off. |
| `EASY_WAF_MCP_TOKEN` | A separate random client bearer of at least 32 characters. |
| `EASY_WAF_MCP_API_TOKEN` | The same diagnostics token configured for `easy-waf-api`. |
| `EASY_WAF_MCP_API_URL` | Management HTTPS origin on a loopback IP. Default `https://127.0.0.1:8443`. |
| `EASY_WAF_MCP_API_CA_FILE` | PEM trust certificate for the management HTTPS listener. For the default self-signed certificate, use the public `management.crt`, with no private key. |

Configure your MCP client for Streamable HTTP, endpoint
`http://127.0.0.1:8446/mcp` and header `Authorization: Bearer <client token>`.

MCP tool errors from the management API include a `code` and, when the API
returned an HTTP error, `http_status`. After an upgrade or restore, use
`status` to distinguish these outcomes:

| Code | What to check locally |
| --- | --- |
| `api_certificate_rejected` | The management certificate, its IP subject alternative name and the MCP trust file |
| `api_token_rejected` | The API and MCP service copies of the diagnostics token |
| `api_access_forbidden` | Direct loopback HTTPS and the management ACL |
| `api_not_found` | The configured API origin and whether diagnostics routes are enabled. For `describe_application`, also check the application ID |
| `api_unreachable` or `api_timeout` | Whether the management API is running and reachable at the configured loopback origin |

A reachable API with PostgreSQL unavailable returns the database readiness
message from `status`. Transport and HTTP errors omit URLs and raw error
details.
For a remote client, use SSH local forwarding to the appliance's loopback
listener. The daemon accepts loopback connections with a local Host header
and refuses browser requests carrying an Origin header.

## Connect OpenClaw with OAuth

Open the panel at its management HTTPS address from the LAN or VPN. Both the
browser and Gateway must trust the certificate and its hostname. Enable MCP
diagnostics in the management API using the dedicated API token described above.
The HTTPS endpoint uses the management listener and its source network ACL.

In **Operate → MCP → Network access**, **Allow MCP only from local networks**
is enabled by default. It applies to the HTTPS MCP endpoint and OAuth
discovery, registration, authorization and token requests. Loopback, private
IPv4 (RFC 1918) and IPv6 unique local (ULA) addresses are eligible. A
VPN client needs an eligible source address that is also on the management
allowlist. The API uses the client address from its existing trusted proxy
configuration. A trusted proxy must overwrite `X-Forwarded-For` with the
actual client address.

Clearing the checkbox saves `mcp_allow_remote: true` and lets the management
allowlist determine which source networks can reach OAuth MCP. OAuth, TLS
and the management firewall still apply. The loopback bearer-token service
and application publications have their own access controls.

MCP and OAuth requests are rate limited before they reach PostgreSQL: 120
requests per one-minute sliding window, then a five-minute lockout. OAuth tool
calls are bucketed by access-token digest; discovery, registration,
authorization and token requests fall back to the client address. Calls through
the loopback daemon's diagnostics API are bucketed by loopback source address.
A limited call returns 429 with `Retry-After` and does not append an
`mcp.diagnostics` audit row.

For a private name, create an internal DNS record pointing to the management
interface. In **System → Host and management identity**, enter that name (for
example `waf.home.arpa`) and select **Generate certificate**. Download the
public certificate over an already trusted management connection and verify
its SHA-256 fingerprint. Configure the browser and the Gateway to trust it
for that connection, then open the displayed management URL. Use the same
hostname and port throughout OAuth registration, approval and tool calls.
Clients using an organizational CA can use the existing certificate upload
under **Certificates** instead. The generated identity takes precedence for
its exact DNS name until removed.

The generated certificate lasts one year. Renewal or replacing the name
creates a new certificate and requires updating client trust. The appliance
continues serving its default management certificate for loopback MCP calls
and IP-based recovery. **Rename host** separately sets Ubuntu's hostname
through `hostnamectl`. Update local DNS, monitoring and any cloud-init
hostname policy to match your deployment.

From the Gateway's host or container, check name resolution, HTTPS trust and
OAuth discovery before signing in. Replace the example management address and
PEM path with your own. If the certificate is already trusted by `curl`, omit
the `--cacert` option.

```sh
curl --fail --silent --show-error --cacert ./waf-management.pem \
  https://waf.home.arpa:8443/.well-known/oauth-protected-resource/mcp
```

Expect a JSON response whose `resource` is the HTTPS address you will save in
OpenClaw, including `/mcp`, and whose `authorization_servers` contains the same
HTTPS origin. Configure certificate trust for the Gateway process as well.

1. In **Operate → MCP**, select **Copy HTTPS address**.
2. Open **Settings → MCP** on the Gateway's own HTTPS address. Add the URL as a
   Streamable HTTP server, select OAuth, then **Sign in**. OpenClaw registers
   a browser callback for that Gateway. If browser sign-in is unavailable, run
   `openclaw mcp login easy-waf` from the installation that owns the saved server
   (replace `easy-waf` with its saved name). Follow the
   [OpenClaw sign-in guide](https://docs.openclaw.ai/cli/mcp/transports#oauth-workflow).
   If the browser is on another device and the loopback callback fails,
   use the guide's manual callback flow with the same pending MCP login.
   Keep the complete redirect URL in the OpenClaw login flow. Starting a
   new login creates a new state and PKCE verifier.
3. In Easy WAF, check the displayed callback against your Gateway address and
   approve read-only diagnostics. Once credentials are saved, run
   `openclaw mcp doctor easy-waf --probe` against that configuration to check
   tool discovery. Then call the Easy WAF `doctor` tool from the OpenClaw agent
   and check that its `database` field is `ok`.
   To decline the request, select **Deny access**. The browser returns to
   the registered callback with the OAuth error `access_denied`.
4. **Approved connections** lists grants across all management addresses of this appliance. Each entry shows the issuing address, callback, approving operator and last use.
   **Revoke access** invalidates both access and refresh tokens immediately.
   To verify a test approval was revoked, call the tool again without signing
   in. Expect OpenClaw to report that authorization is required or hide the
   tool until the Gateway signs in again.
   Choose 1, 7, 30 (default), or 90 days, or **Until revoked**. Under
   **Operate → MCP** you can change an active approval's duration without
   reconnecting the agent. A new duration starts when you save it. Upgrading
   preserves each existing expiry. Approvals survive panel sign-out and service
   restarts. The client must store the latest rotating refresh token. Expired
   approvals, unfinished setups and approvals invalidated by refresh-token reuse
   stay visible until removed. Reconnect the client to authorize a new grant.

## Connect OpenClaw through SSH

Run the SSH tunnel from the host or network namespace where the OpenClaw
Gateway runs. Replace `appliance-ssh` with your SSH host alias and keep the
tunnel running while OpenClaw uses Easy WAF.

```sh
ssh -N -T -o ExitOnForwardFailure=yes -L 127.0.0.1:8446:127.0.0.1:8446 appliance-ssh
```

Set `EASY_WAF_OPENCLAW_TOKEN` in the OpenClaw service environment to the
appliance's client bearer (`EASY_WAF_MCP_TOKEN`). Then add this entry under
`mcp.servers` in the OpenClaw configuration:

```json
{
  "easy-waf": {
    "url": "http://127.0.0.1:8446/mcp",
    "transport": "streamable-http",
    "headers": {
      "Authorization": "Bearer ${EASY_WAF_OPENCLAW_TOKEN}"
    },
    "toolFilter": {
      "include": ["status", "doctor"]
    }
  }
}
```

Run `openclaw mcp probe easy-waf` with access to the same tunnel, config
and environment. Expect `easy-waf__status` and `easy-waf__doctor`. To
check the connection through to the appliance, invoke `easy-waf__status`
from your OpenClaw agent and confirm that the management API reports the
database ready. See the [OpenClaw MCP client guide](https://docs.openclaw.ai/tools/mcp).

## Disable the service

To disable the feature, stop the daemon and remove `EASY_WAF_MCP_LISTEN`.
Remove `EASY_WAF_MCP_API_TOKEN` and restart `easy-waf-api` to remove the
diagnostics routes as well. Calls through those routes appear as
`mcp.diagnostics` in the management audit log. Select **Copy approval ID**
beside a client in **Approved connections** to match it to `grant_id` in
its OAuth diagnostics. The same ID appears in the audit path when the
approval is revoked. Audit details omit tokens and diagnostic request and
response data.
