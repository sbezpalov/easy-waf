# Product Roadmap

This roadmap tracks planned product milestones for **Easy Home WAF** beyond the published **1.6.1** appliance baseline. Implemented capabilities and acceptance evidence are tracked separately in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Tier 1 — High-ROI Quick Wins (1.7.x)

- **Done — Per-application WAF monitor-only mode & opt-in URI normalization:** Observability (`monitor_only` + `monitor:<rule>` captures, `GET /api/v1/security/monitor`, Events **Monitor-only detections** panel) and `normalize_uri` (`http-request normalize-uri` + `,url_dec` WAF ACLs) are implemented.
- **Done — Richer Prometheus metrics & Grafana dashboard:** HAProxy frontend denied request totals, per-backend HTTP status counters (`2xx`/`4xx`/`5xx`), and backend response latency (`ms`) are exported and wired into [`configs/grafana/easy-waf-dashboard.json`](../configs/grafana/easy-waf-dashboard.json).
- **Done — Unified operational alert envelope & homelab channels:** Certificate attention webhooks include additive unified `Event` fields (`host`, `time`, `severity`, `title`, `text`) alongside native **ntfy** and **Discord** channels.
- **Partial — Web UI maintainability completion:** `totp.js` and `geoip-settings.js` are split into responsibility-owned modules under `internal/webui/src/scripts/` (dev-time `tsc --checkJs --noEmit` remains planned).
- **Acceptance & docs refresh:** Complete DNS-01 acceptance (`AC-03`), add real appliance screenshots to [README.md](../README.md), and archive older candidate run logs out of [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Tier 2 — Adoption, Automation & Edge Ergonomics (1.7–1.8)

- **Edge-only Docker container image:** Ship an unprivileged container image running `easy-waf-api`, `easy-waf-acmed`, and HAProxy without `easy-waf-hostd`, as designed in [ADR 0003](adr/0003-docker-edge-only.md) (Option C).
- **Partial — Scoped, revocable API tokens & OpenAPI 3.1 specification:** A bi-directionally tested OpenAPI 3.1 contract is published at [`docs/openapi.yaml`](openapi.yaml); DB-managed permission-scoped automation tokens remain planned.
- **Partial — Day-0 guided setup wizard & declarative config export/import:** Declarative config JSON export (`GET /api/v1/config/export`, secrets stripped) and dry-run import (`POST /api/v1/config/import`) with UI controls are implemented; the Day-0 onboarding wizard remains planned.
- **Partial — Modern edge primitives:** Per-application `custom_response_headers`, gzip `compression_enabled`, and `backend_h2` (`alpn h2,http/1.1` / `proto h2`) toggles are implemented; client mTLS verification remains planned.
- **Day-2 operator UX:** Provide UI-triggered encrypted backup download / offsite push (S3 / WebDAV) and guided Netplan/nftables form editors alongside the advanced raw editor.

## Tier 3 — SME Readiness & Next-Gen WAF (2.0)

- **Optional Coraza + OWASP CRS SPOE sidecar:** Per-application opt-in body inspection with a detection-only default, bounded body buffering, and rule-ID attribution in Events, as outlined in [ADR 0006](adr/0006-coraza-crs.md) (Option C).
- **Phishing-resistant auth & supply-chain SBOMs:** Add WebAuthn/Passkeys for login and step-up confirmation, evaluate `HttpOnly` cookie sessions, and publish CycloneDX/SPDX SBOMs in release workflows.
- **Turnkey off-box log forwarding & SME lifecycle:** Add guided syslog/OTLP log shipping, a tested Ubuntu 24.04 → 26.04.1 cross-release upgrade path, and an active-passive HA blueprint (`keepalived` VRRP + replicated PostgreSQL).
