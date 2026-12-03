# Monitoring (Prometheus / Grafana)

The management API (`easy-waf-api`) can expose a **Prometheus text exposition** endpoint at **`GET /metrics`**.

## Security

- **Disabled by default** (`prometheus_enabled: false` in global settings).
- When enabled, **`/metrics` is not protected by a session JWT**. It requires a dedicated **`EASY_WAF_METRICS_TOKEN`** (at least 16 characters) as `Authorization: Bearer …` and is also protected by the same **`management_allowed_cidrs`** ACL as the UI and `/api/v1` (see `docs/SECURITY.md`). With no usable metrics token configured, it fails closed with **401**.
- **`/health`** remains reachable for probes regardless of CIDR list; **`/metrics`** does not bypass the ACL.
- **`/health`** only says the API process answers. **`/health/ready`** (same exemptions) also pings PostgreSQL and returns **503** `{"status":"unavailable","database":"unreachable"}` when it cannot — point load balancers and uptime checks at it. The edge keeps serving on its last applied config while the database is down; only changes and renewals stop.
- `easy-waf-api` and `easy-waf-acmed` restart every 5s without a start limit, so they come back on their own once a late or remote PostgreSQL is reachable.

Enable the toggle in the UI (**Settings → Monitoring**) or `PATCH /api/v1/settings` with `{"prometheus_enabled": true}`.

## Zabbix agent (optional, on-host)

An operator may run a **Zabbix agent** on the same appliance or host (Easy Home WAF does **not** install, configure, or package the agent). The managed nftables policy drops unexpected inbound ports, so passive checks on the default agent port need an explicit allow.

| Path | What it does |
|------|----------------|
| **Settings → Monitoring → Allow Zabbix agent port `TCP 10050`** then **Save & apply Zabbix firewall** | Sets `firewall_zabbix_agent` and patches `/etc/nftables/easy-waf.nft` with a marked rule that accepts **TCP 10050** only from **127.0.0.0/8** and **RFC1918**, then uses the same 90s apply-rollback window as Network → Firewall (**Keep changes** to commit). |
| `POST /api/v1/host/firewall/zabbix-agent` | Body `{"enabled":true}` / `{"enabled":false}` (optional `rollback_seconds` and `reapply`). Use `"reapply":true` to reload the managed firewall even when the file already has the requested setting. Requires step-up. |
| `PATCH /api/v1/settings` `{"firewall_zabbix_agent":true}` | Stores the preference only; does **not** open the port. |
| Install / upgrade / repair | With `install.sh` or `scripts/fix-nftables-edge.sh`, pass `EASY_WAF_NFT_ZABBIX_AGENT=1` to enable the marked rule or `0` to remove it. An explicit value overrides `easy-waf.env`. If neither supplies a value, the script preserves the marked rule's state. A clean install leaves it disabled by default. |

**Managed Zabbix rule** in Settings → Monitoring shows whether the managed file contains the marked rule, including rules enabled by the installer. The checkbox shows the saved preference, which remains saved after a safety rollback. Use **Keep changes** to retain a staged rule. Confirm reachability separately from the Zabbix server.

The CLI firewall repair validates and loads the managed firewall table and management guard in one nftables transaction. If nftables rejects that transaction, the repair stops before replacing the files used at boot. The repair leaves an active nftables service running and starts it if inactive.

If the kernel still has an old rule after an upgrade, set the checkbox as desired, click **Save & apply Zabbix firewall**, and confirm within the safety window. The panel reapplies the managed file even when the checkbox already matches it.

Do **not** forward TCP 10050 from the WAN. After an automatic safety rollback, re-apply if the port must stay open. Active Zabbix checks initiated from the agent outbound are unaffected by this inbound allow.

## Prometheus scrape configuration

Scrape the **management HTTPS** listener from an address allowed by `management_allowed_cidrs` (often a private network or VPN). Cleartext HTTP is disabled by default and should only be used when an explicit legacy listener is configured.

Example `prometheus.yml` fragment:

```yaml
scrape_configs:
  - job_name: easy-waf
    scrape_interval: 30s
    scheme: https
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/easy-waf.metrics-token
    static_configs:
      - targets:
          - "192.168.1.10:8443"
    tls_config:
      insecure_skip_verify: true # bootstrap self-signed cert only
```

Write only the value of `EASY_WAF_METRICS_TOKEN` to `credentials_file` and make it readable only by the Prometheus service account. Replace `insecure_skip_verify` with a trusted `ca_file` and `server_name` after installing a management certificate that covers the scrape hostname. When Prometheus runs on the appliance, `127.0.0.1:8443` is also available in both installer defaults; copy the required CA/certificate to a Prometheus-readable path instead of granting access to the Easy Home WAF secrets directory.

## Grafana

Import **`configs/grafana/easy-waf-dashboard.json`** (Dashboards → Import → Upload JSON). Adjust datasource UID if yours differs from `prometheus`.

## Certificate expiry

Renewal starts 30 days before expiry and is silent when it fails, so alert on it. Without Prometheus, the dashboard shows a warning, and `easy-waf-acmed` writes one to its journal once a day (`journalctl -u easy-waf-acmed -g WARNING`), for a certificate that failed to renew or has fewer than 21 days left. Nothing is pushed to you.

```yaml
- alert: EasyWafCertificateNotRenewing
  expr: easy_waf_certificate_days_remaining < 21
  for: 1h
  annotations:
    summary: "{{ $labels.domain }}: {{ $value }} days left and not renewed"
```

## Notifications

Settings → Notifications (or `PATCH /api/v1/settings`) sends operational events to a generic JSON webhook (`notify_webhook_url`), a Telegram chat (`notify_telegram_chat_id` + `notify_telegram_bot_token`), an ntfy topic (`notify_ntfy_url` + optional `notify_ntfy_token`), a Discord webhook (`notify_discord_webhook_url`), or any combination of those channels. **Send test** (`POST /api/v1/notify/test`) checks all configured channels.

| Event | Severity | When |
|-------|----------|------|
| `apply_failed` | critical | Any HAProxy apply fails (from the panel, a certificate renewal or a feed refresh). The edge keeps its previous configuration. |
| `backend_down` / `backend_up` | critical / info | A server's health state changes between `UP` and `DOWN` and is confirmed by two consecutive stats snapshots. Cache hits count as the original snapshot. An unavailable read, transitional status, or unconfirmed health check interrupts confirmation. |
| `blocked_spike` | warning | The frontends reached `notify_blocked_spike_threshold` refusals (`dreq`) over a five-minute observation window. The monitor tracks counter increases per frontend and starts a new window after a stats gap longer than five minutes. The alert can fire once per 30 minutes. Set the threshold to `0` to disable it. |
| `certificate_attention` | warning | Once a day from `easy-waf-acmed` (see [ACME.md](ACME.md)). |

The webhook gets `{"source":"easy-waf","host":...,"time":...,"event":...,"severity":...,"title":...,"text":...}`; `certificate_attention` keeps its backward-compatible `certificates` array alongside those unified fields. Telegram gets `title` and `text` as one message, ntfy receives `text` with `Title`/`Priority`/`Tags` headers (plus optional `Authorization: Bearer` token), and Discord receives a severity-colored embed. Backend and spike events come from `easy-waf-api` polling the HAProxy stats socket every 30 s, so they stop while the API is down. URLs and tokens are never logged.

## Metrics reference

All names use the `easy_waf_` prefix.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `easy_waf_haproxy_frontend_requests_total` | Counter | `frontend` | Increments by the delta of HAProxy `TotalReqHint` between internal 15s refreshes (approximation of new responses since last poll). |
| `easy_waf_haproxy_frontend_denied_requests_total` | Counter | `frontend` | Increments by the delta of HAProxy `dreq` between internal 15s refreshes (requests refused at the frontend). |
| `easy_waf_haproxy_frontend_req_rate` | Gauge | `frontend` | Current HAProxy frontend request rate (`rate` from `show stat`). |
| `easy_waf_haproxy_backend_sessions_current` | Gauge | `backend` | Current backend sessions (`scur`). |
| `easy_waf_haproxy_backend_up` | Gauge | `backend` | `1` for healthy or degraded backends and `0` for unavailable backends. Backends with unknown health have no sample. |
| `easy_waf_haproxy_backend_responses_total` | Counter | `backend`, `code` | Increments by the delta of backend `2xx` (`1xx`+`2xx`+`3xx`), `4xx`, and `5xx` responses between refreshes. |
| `easy_waf_haproxy_backend_response_time_ms` | Gauge | `backend` | Average HAProxy backend response time in milliseconds (`rtime` over the last 1024 requests). |
| `easy_waf_haproxy_stats_available` | Gauge | — | `1` if the latest HAProxy stats sample succeeded, otherwise `0`. |
| `easy_waf_certificate_days_remaining` | Gauge | `domain`, `mode` | Days until `NotAfter` when known (per certificate row from the summary builder). |
| `easy_waf_crowdsec_decisions_total` | Gauge | — | Number of decisions returned by the latest successful LAPI sample (requested limit 100). A successful empty sample reports `0`. The series is absent before the first sample and after a failed refresh. |
| `easy_waf_crowdsec_decision_sample_available` | Gauge | — | `1` if the latest LAPI sample succeeded, otherwise `0`. |
| `easy_waf_ipbl_entries_total` | Gauge | `type=local\|external` | **local**: enabled local CIDR rows in DB. **external**: count of **enabled external feed URLs** configured (not merged line count from downloads). |
| `easy_waf_applications_total` | Gauge | `mode` | Applications grouped by `security.mode`. |
| `easy_waf_apply_total` | Counter | — | Successful applies started by the API: `POST /api/v1/apply` and the apply after each change. Applies by `easy-waf-acmed` are not counted. |
| `easy_waf_apply_errors_total` | Counter | — | Failed applies, counted the same way. |

Internal refresh cadence for HAProxy stats, certificates, apps, CrowdSec sample, and IPBL counts: **15 seconds** (independent of scrape interval).

Frontend rates and backend health and session gauges are absent when HAProxy statistics are unavailable. The frontend request counter retains its last value and resumes with the next observed delta after recovery.
