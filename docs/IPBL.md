# IP blacklist (IPBL) and IP allowlist (IPWL)

## Model

### Blacklist

**Feed catalog.** On first operator enrollment with no configured sources, Easy WAF enables the [Spamhaus Project DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) IPv4 and IPv6 feeds. Upgrades keep existing choices. Under **Security → IP Blacklist → Feed catalog**, add missing feeds or opt into [HaGeZi TIF IPs](https://github.com/hagezi/dns-blocklists) for additional IPv4 filtering. Review potential false positives before enabling it. Presets exclude non-public addresses and refresh every 12 hours. The global external feeds switch applies to all of them. Use **Configured feeds** to disable, edit or remove a source, then apply HAProxy.

The official Spamhaus URLs for [IPv4](https://www.spamhaus.org/drop/drop_v4.json) and [IPv6](https://www.spamhaus.org/drop/drop_v6.json) use newline-delimited JSON. The importer validates the address family and final record count, preserves the timestamp and copyright in the feed cache, and falls back to the last good copy on invalid data. See the [DROP terms](https://www.spamhaus.org/blocklists/drop-fair-use-policy/). Other URLs use plain text.

The GUI requests `GET /api/v1/ipbl/sources?catalog=1` for `presets` and `sources`. Each source can include `cached_entries`, the normalized count before merging feeds. The ordinary GET still returns an array.

- **Local entries** (`ipbl_local`): administrator-defined IPv4/IPv6 or CIDR strings, editable via API (`/api/v1/ipbl/local`).
- **External sources** (`ipbl_external_sources`): HTTP(S) URLs pointing to plain-text lists (one IP, CIDR, or range per line; `#` and `;` full-line or inline comments supported). Fetched on **`POST /api/v1/ipbl/sync`** (forced download), on HAProxy apply when due, and by a background scheduler checking every minute against each source's **`refresh_seconds`** TTL (default `3600`). When due feeds are refreshed by the background scheduler and the live edge has no unrelated pending DB changes (with `EASY_WAF_NO_AUTO_APPLY` unset), the edge reconciles via `ApplyIfChanged`; otherwise updated maps are written without prematurely applying pending edits.

**Feed outages:** every successful download is also saved as that source's last good copy under `state/ipbl/feeds/<source-id>.list`. If a later download fails (DNS, network or HTTP error), the last good copy is merged instead, for at most **7 days** after it was downloaded (`ipbl.FeedMaxStale`); the source's `last_error` then says which copy is in use. After 7 days a still-failing feed contributes nothing. A feed the fetch policy refuses (SSRF guard or `ipbl_fetch_allowed_cidrs`, whether before the request, at connect time or on a redirect; or a bad URL scheme) gets no fallback: that is configuration, not an outage. A copy is used only for the URL it was downloaded from. The next apply or sync after a source is disabled or deleted, or after `ipbl_external_enabled` is turned off, deletes the copies concerned, so a source re-enabled after that starts from its next successful download. (Disabled and re-enabled with no apply or sync in between, a source keeps its copy, which is then at most 7 days old.)

**SSRF protection (default):** only **public** feed URLs are allowed, without embedded URL credentials or opaque forms. **Hard-blocked** destinations (loopback, link-local, metadata **169.254.x** and AWS IPv6 IMDS **`fd00:ec2::254`**, CGNAT **100.64.0.0/10**, unspecified) are never allowed, even via allowlist. Cross-host or scheme-change HTTP redirects strip `Authorization` headers so bearer tokens cannot leak off-origin or across subdomains.

**Trusted internal feeds (split-DNS):** set global **`ipbl_fetch_allowed_cidrs`** to the RFC1918 ranges where your feeds live (e.g. `192.168.1.0/24`). UI: **Security → IP Blacklist → Trusted internal CIDRs for feed fetch** (one CIDR per line). Checks run at URL save, sync, dial time, and on redirects.

Deprecated: **`ipbl_allow_private_fetch`** — when `true` and `ipbl_fetch_allowed_cidrs` is empty, allows all RFC1918 only (not loopback/metadata). Prefer explicit CIDRs. See [SECURITY.md](SECURITY.md) and [DNS.md](DNS.md).

**Feed ingestion details:**

- **Bearer token (`auth_token`):** feeds behind authentication (e.g. hub.mscs.ru) get the stored token as `Authorization: Bearer <token>`. The token is write-only: the API reports `auth_token_set`, never the value; config bundles neither export nor import it; on upsert an omitted `auth_token` keeps the stored one and `""` clears it. Embedded credentials in URLs are rejected; use `auth_token` instead.
- **Address ranges:** feed lines of the form `first-last` (FireHOL/Spamhaus style, e.g. `10.0.0.5-10.0.0.9`) expand into the minimal covering set of CIDRs instead of being dropped.
- **`drop_private`:** removes entries that cannot be a public client address (RFC1918, CGNAT `100.64.0.0/10`, loopback, link-local, documentation ranges `192.0.2.0/24`/`198.51.100.0/24`/`203.0.113.0/24`, multicast, `240.0.0.0/4`, ULA/link-local v6, and friends) at ingest. Enable it for public aggregates that ship bogons (FireHOL-derived lists), so the blacklist cannot deny LAN clients. Prefixes only partially overlapping those ranges are kept. Default off: intentionally private internal feeds keep working.

**hub.mscs.ru / INCO feeds:** the MSSP hub distributes TI aggregates as plain-text feeds (`GET /feeds/ip-blocklist`, one IP/CIDR per line, `#` comments) with per-consumer bearer tokens. To subscribe: issue a token in the hub panel (`/admin/access`, scope `allowed_feeds: ["ip-blocklist"]`), then add a source with URL `https://hub.mscs.ru/feeds/ip-blocklist`, that token, and `drop_private` on. UI: **Security → IP Blacklist → External blocklist feeds**.

**TLS trust (INCO Enterprise Root):** the feed fetcher trusts the system roots **plus** the embedded public `INCO Enterprise Root` (RSA-4096, SHA-256, valid to 2033-01-27), so a hub serving an enterprise-CA certificate verifies out of the box. This trust is deliberately **scoped to feed downloads only** — the management UI, ACME, webhooks and every other client do not trust this root. The embedded PEM is pinned to the SHA-256 fingerprint published in the hub repository (`deploy/pki/README.md`): `E5:A8:44:76:A6:19:83:FF:14:44:F0:E5:BA:0D:B3:7B:BA:37:2B:14:0E:8D:BD:D1:18:E9:92:96:A6:F6:B2:37`. A tampered or replaced PEM is refused (fingerprint mismatch) and feeds fall back to system roots with a logged warning. When the enterprise root is rotated, update `internal/ipbl/inco-enterprise-ca.pem` and the pin constant in `internal/ipbl/inco_enterprise_ca.go` together.

### Allowlist (trusted sources)

- **Local entries** (`ipwl_local`): `id`, `cidr`, `comment`, `created_at`. Managed via API (`GET` / `POST` / `DELETE /api/v1/ipwl/local/…`).
- **Global flags** (in `global_settings_json`): `ip_allowlist_map_path` (default `state/haproxy/ip_allowlist.map`), `ipwl_enabled` (default `false`).

## HAProxy integration

### Blacklist

Merged deny addresses are written to `settings.ip_blacklist_map_path` (default under `/var/lib/easy-waf/haproxy/ip_blacklist.map`). When the file contains at least one non-comment line, the generated config adds:

```text
acl ipbl_black src -f /path/to/ip_blacklist.map
http-request deny deny_status 403 if ipbl_black
```

Disable external merging with global setting `ipbl_external_enabled: false` (SME “air-gapped” mode), configurable in UI under **Security → IP Blacklist → External blocklist feeds**.

### Allowlist

When **`ipwl_enabled`** is `true` and the allowlist map file has at least one valid line, every enabled application frontend (and each app backend for rate limiting) includes rules so trusted sources are not blocked by the IP blacklist or per-app HTTP rate limits:

```text
acl ipwl_white src -f /path/to/ip_allowlist.map
http-request allow if ipwl_white
```

These lines are emitted **before** the blacklist `http-request deny` and before other frontend HTTP rules that could block traffic. On backends, the rate-limit deny is applied only when the client is **not** on the allowlist (`!ipwl_white`).

The allowlist map is regenerated on **HAProxy apply** (`RenderFromStore`) and when **`POST /api/v1/ipbl/sync`** runs (same pipeline refreshes both blacklist and allowlist files).

## Caching and performance

External blacklist lists are **not** resolved per request: they are fetched during sync, validated, merged into a single file, then referenced by HAProxy from disk. The allowlist is built only from the database (`ipwl_local`).
