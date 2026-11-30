  let cachedSettings = null;
  let appsListCache = [];

  function parseCountryListText(s) {
    return String(s || '').split(',').map((x) => x.trim().toUpperCase()).filter(Boolean);
  }

  function syncGeoIPMaxMindRow() {
    const row = document.getElementById('geoip-maxmind-row');
    const sel = document.getElementById('geoip-provider');
    if (!row || !sel) return;
    const isMaxMind = sel.value !== 'maxmind' ? false : true;
    row.classList.toggle('hidden', !isMaxMind);
    const up = document.getElementById('geoip-upload-row');
    if (up) up.classList.toggle('hidden', !isMaxMind);
  }

  async function refreshGeoIPProvidersNote() {
    const el = document.getElementById('geoip-providers-note');
    if (!el) return;
    el.textContent = '';
    try {
      const r = await fetch('/api/v1/geoip/providers', { headers: hdr() });
      if (!r.ok) return;
      const arr = await r.json();
      const mm = Array.isArray(arr) ? arr.find((x) => x && x.name === 'maxmind') : null;
      if (mm && mm.available) {
        el.textContent = 'Providers: ipinfo (API) · maxmind — MMDB on disk OK (' + (mm.mmdb_path || '') + ').';
      } else if (mm) {
        el.textContent = 'Providers: ipinfo (API) · maxmind — set a readable geoip_mmdb_path (current: ' + (mm.mmdb_path || '(empty)') + ').';
      } else {
        el.textContent = 'Providers: (unavailable)';
      }
    } catch (_) { /* ignore */ }
  }

  function loadGeoIPFromSettings() {
    if (!cachedSettings) return;
    document.getElementById('geoip-enabled').checked = !!cachedSettings.geoip_enabled;
    const pr = (cachedSettings.geoip_provider || 'ipinfo').toLowerCase();
    document.getElementById('geoip-provider').value = pr === 'maxmind' ? 'maxmind' : 'ipinfo';
    const pol = (cachedSettings.geoip_default_policy || 'allow').toLowerCase();
    document.getElementById('geoip-policy').value = pol === 'deny' ? 'deny' : 'allow';
    const list = cachedSettings.geoip_country_list;
    document.getElementById('geoip-countries').value = Array.isArray(list) ? list.join(', ') : '';
    const mp = document.getElementById('geoip-mmdb-path');
    if (mp) mp.value = cachedSettings.geoip_mmdb_path || '';
    syncGeoIPMaxMindRow();
    void refreshGeoIPProvidersNote();
  }

  function renderACMEConfigurationStatus(settings) {
    const status = document.getElementById('acme-configuration-status');
    if (!status) return;
    if (!settings) {
      setStatusMessage(status, 'Saved ACME configuration has not loaded. Automatic renewal readiness is unknown.', 'warning');
      return;
    }
    const warnings = [];
    if (!(settings.acme_email || '').trim()) {
      warnings.push('ACME issuance and renewal are paused: set and save a contact email.');
    }
    if (settings.acme_staging) {
      warnings.push('Staging is enabled: new and renewed ACME certificates will not be trusted by browsers.');
    }
    setStatusMessage(status, 'Saved ACME configuration: ' + (warnings.length ? warnings.join(' ') :
      'Production ACME configured. Individual certificates can still select staging.'), warnings.length ? 'warning' : 'info');
  }

  let zabbixFirewallRead = 0;

  async function loadZabbixFirewallStatus() {
    const status = document.getElementById('zabbix-firewall-status');
    const read = ++zabbixFirewallRead;
    if (currentRole !== 'admin') {
      setStatusMessage(status, 'Administrator access is required to read the managed Zabbix rule.', 'warning');
      return;
    }
    setStatusMessage(status, 'Loading managed Zabbix rule…', 'info');
    let rule;
    try {
      const response = await fetch('/api/v1/host/firewall', { headers: hdr(), cache: 'no-store' });
      if (response.ok) rule = (await response.json()).zabbix_agent_rule;
    } catch (_) { /* report unavailable */ }
    if (read !== zabbixFirewallRead || currentRole !== 'admin') return;
    if (rule === true || rule === false) {
      setStatusMessage(status, rule ? 'Managed Zabbix rule: present.' : 'Managed Zabbix rule: absent.', 'info');
    } else {
      setStatusMessage(status, 'Managed Zabbix rule: unavailable.', 'error');
    }
  }

  function loadSettingsTab() {
    return Promise.all([loadSettingsPanel(), loadZabbixFirewallStatus()]);
  }

  let settingsRead = 0;
  let settingsDraftSession = -1;
  const editedSettingsFields = new Set();

  function clearSettingsDrafts() {
    editedSettingsFields.clear();
    cachedSettings = null;
    document.getElementById('cs-lapi-key').value = '';
    document.getElementById('notify-telegram-token').value = '';
  }

  function syncSettingsDraftSession() {
    if (settingsDraftSession !== sessionGeneration) {
      editedSettingsFields.clear();
      settingsDraftSession = sessionGeneration;
    }
  }

  document.addEventListener('input', ({target}) => {
    if (!target.matches(':is(#tab-certs, #tab-settings, #tab-security, #tab-crowdsec) :is(input:not([type=file]), select, textarea)')) return;
    syncSettingsDraftSession();
    editedSettingsFields.add(target);
  });

  async function loadSettingsPanel() {
    syncSettingsDraftSession();
    const read = ++settingsRead;
    const session = sessionGeneration;
    const current = () => read === settingsRead && session === sessionGeneration;
    const sm = document.getElementById('settings-msg');
    const cm = document.getElementById('certs-settings-msg');
    const csm = document.getElementById('cs-settings-msg');
    const security = document.getElementById('security-settings-status');
    for (const id of ['settings-loaded-at', 'security-loaded-at', 'crowdsec-loaded-at']) {
      document.getElementById(id).textContent = 'Loading…';
    }
    setStatusMessage(security, 'Loading saved settings…', 'info');
    setStatusMessage(sm, '');
    setStatusMessage(cm, '');
    setStatusMessage(csm, '');
    renderACMEConfigurationStatus(null);
    cachedSettings = null;
    try {
      const r = await fetch('/api/v1/settings', { headers: hdr() });
      if (!r.ok) throw new Error('Settings request failed');
      const saved = await r.json();
      if (!current()) return;
      if (typeof saved?.acme_staging !== 'boolean' ||
          (saved.acme_email !== undefined && typeof saved.acme_email !== 'string')) throw new Error('Invalid settings');
      cachedSettings = saved;
    } catch (_) {
      if (!current()) return;
      for (const id of ['settings-loaded-at', 'security-loaded-at', 'crowdsec-loaded-at']) {
        document.getElementById(id).textContent = 'Not loaded';
      }
      setStatusMessage(sm, 'Could not load settings. Use the load button on this page to retry.', 'error');
      setStatusMessage(security, 'Could not load settings. Use the load button on this page to retry.', 'error');
      setStatusMessage(cm, 'Could not load settings. Use the load button on this page to retry.', 'error');
      setStatusMessage(csm, 'Could not load settings. Use the load button on this page to retry.', 'error');
      return;
    }
    const drafts = Array.from(editedSettingsFields, field => {
      const property = field.type === 'checkbox' ? 'checked' : 'value';
      return {field, property, value: field[property]};
    });
    renderACMEConfigurationStatus(cachedSettings);
    document.getElementById('acme-email').value = cachedSettings.acme_email || '';
    document.getElementById('acme-staging').checked = !!cachedSettings.acme_staging;
    document.getElementById('waf-basic-enabled').checked = cachedSettings.waf_basic_rules_enabled !== false;
    loadIpwlToggleFromSettings();
    loadBotProtectionFromSettings();
    loadEdgeNetworkFromSettings();
    loadGeoIPFromSettings();
    loadIpblFetchCIDRsFromSettings();
    document.getElementById('cs-lapi-url').value = cachedSettings.crowdsec_lapi_url || '';
    document.getElementById('cs-lapi-key').value = '';
    document.getElementById('cs-lapi-key').placeholder = cachedSettings.crowdsec_lapi_key_set
      ? '•••• key stored — enter new key to replace'
      : 'Machine bouncer key (cscli bouncers add -o raw)';
    document.getElementById('cs-spoe-path').value = cachedSettings.spoe_config_path || '';
    document.getElementById('cs-engine-name').value = cachedSettings.crowdsec_engine_name || 'crowdsec';
    const promEl = document.getElementById('prometheus-enabled');
    if (promEl) promEl.checked = !!cachedSettings.prometheus_enabled;
    const zabbixEl = document.getElementById('firewall-zabbix-agent');
    if (zabbixEl) zabbixEl.checked = !!cachedSettings.firewall_zabbix_agent;
    const notifyEl = document.getElementById('notify-webhook-url');
    if (notifyEl) notifyEl.value = cachedSettings.notify_webhook_url || '';
    const tgChatEl = document.getElementById('notify-telegram-chat');
    if (tgChatEl) tgChatEl.value = cachedSettings.notify_telegram_chat_id || '';
    const tgTokEl = document.getElementById('notify-telegram-token');
    if (tgTokEl) {
      tgTokEl.value = '';
      tgTokEl.placeholder = cachedSettings.notify_telegram_bot_token_set
        ? '•••• token stored — enter a new one to replace'
        : '123456:ABC... from @BotFather';
    }
    const spikeEl = document.getElementById('notify-spike-threshold');
    if (spikeEl) spikeEl.value = String(cachedSettings.notify_blocked_spike_threshold || 0);
    editedSettingsFields.clear();
    for (const {field, property, value} of drafts) {
      if (field[property] === value) continue;
      field[property] = value;
      editedSettingsFields.add(field);
      if (field.id === 'geoip-provider') syncGeoIPMaxMindRow();
    }
    for (const id of ['settings-loaded-at', 'security-loaded-at', 'crowdsec-loaded-at']) {
      document.getElementById(id).textContent = 'Loaded at ' + formatHostTime(Date.now());
    }
    setStatusMessage(security, '');
    setStatusMessage(sm, 'Loaded from server.', 'success');
  }

  function loadIpwlToggleFromSettings() {
    if (!cachedSettings) return;
    document.getElementById('ipwl-enabled').checked = !!cachedSettings.ipwl_enabled;
  }

  function loadEdgeNetworkFromSettings() {
    if (!cachedSettings) return;
    document.getElementById('edge-listen-ipv6').checked = !!cachedSettings.listen_ipv6;
    document.getElementById('edge-http3').checked = !!cachedSettings.http3;
    document.getElementById('edge-security-headers').checked = cachedSettings.security_headers_enabled !== false;
    document.getElementById('edge-hsts-subdomains').checked = !!cachedSettings.hsts_include_subdomains;
    document.getElementById('edge-trusted-proxies').value = (cachedSettings.trusted_proxy_cidrs || []).join('\n');
    document.getElementById('edge-tcp-services').value = (cachedSettings.tcp_services || []).map((t) =>
      [t.name, t.listen_port, t.backend_host + ':' + t.backend_port].concat((t.allow_cidrs || []).length ? ['allow=' + t.allow_cidrs.join(',')] : [], t.enabled ? [] : ['off']).join(' ')).join('\n');
    document.getElementById('edge-tls-passthrough').value = (cachedSettings.tls_passthrough || []).map((p) =>
      [p.server_name, p.backend_host + ':' + p.backend_port].concat((p.allow_cidrs || []).length ? ['allow=' + p.allow_cidrs.join(',')] : [],
        p.send_proxy ? ['proxy'] : [], p.enabled ? [] : ['off']).join(' ')).join('\n');
    document.getElementById('edge-real-ip-header').value = cachedSettings.real_ip_header || '';
    document.getElementById('edge-proxy-protocol').value = (cachedSettings.proxy_protocol_cidrs || []).join('\n');
  }

  function edgeLines(id) {
    return document.getElementById(id).value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  }

  function edgeRows(id) {
    return document.getElementById(id).value.split('\n').map((x) => x.trim()).filter(Boolean);
  }

  // https://www.cloudflare.com/ips/ — re-check when Cloudflare announces changes.
  const CLOUDFLARE_RANGES = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
    '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
    '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
    '2a06:98c0::/29', '2c0f:f248::/32',
  ];

  function edgeNetworkPatch() {
    return {
      listen_ipv6: document.getElementById('edge-listen-ipv6').checked,
      http3: document.getElementById('edge-http3').checked,
      security_headers_enabled: document.getElementById('edge-security-headers').checked,
      hsts_include_subdomains: document.getElementById('edge-hsts-subdomains').checked,
      trusted_proxy_cidrs: edgeLines('edge-trusted-proxies'),
      tcp_services: edgeRows('edge-tcp-services').map((line) => {
        const f = line.split(/\s+/);
        const hp = /^(\S+):(\d{1,5})$/.exec(f[2] || '');
        if (f.length < 3 || !hp) throw new Error('TCP service "' + line + '": use name listen_port host:port [allow=...] [off]');
        const allow = f.find((x) => x.startsWith('allow='));
        return { name: f[0], listen_port: parseInt(f[1], 10), backend_host: hp[1], backend_port: parseInt(hp[2], 10),
          allow_cidrs: allow ? allow.slice(6).split(',').filter(Boolean) : [], enabled: !f.includes('off') };
      }),
      tls_passthrough: edgeRows('edge-tls-passthrough').map((line) => {
        const f = line.split(/\s+/);
        const hp = /^(\S+):(\d{1,5})$/.exec(f[1] || '');
        if (f.length < 2 || !hp) throw new Error('TLS passthrough "' + line + '": use server_name host:port [allow=...] [proxy] [off]');
        const allow = f.find((x) => x.startsWith('allow='));
        return { server_name: f[0], backend_host: hp[1], backend_port: parseInt(hp[2], 10), send_proxy: f.includes('proxy'),
          allow_cidrs: allow ? allow.slice(6).split(',').filter(Boolean) : [], enabled: !f.includes('off') };
      }),
      real_ip_header: document.getElementById('edge-real-ip-header').value,
      proxy_protocol_cidrs: edgeLines('edge-proxy-protocol'),
    };
  }

  function loadBotProtectionFromSettings() {
    if (!cachedSettings) return;
    document.getElementById('ua-block-empty').checked = cachedSettings.block_empty_ua !== false;
    document.getElementById('ua-blocklist-enabled').checked = !!cachedSettings.blocked_user_agents_enabled;
  }

  function loadIpblFetchCIDRsFromSettings() {
    const ta = document.getElementById('ipbl-fetch-allowed-cidrs');
    if (!ta || !cachedSettings) return;
    const list = cachedSettings.ipbl_fetch_allowed_cidrs;
    ta.value = Array.isArray(list) ? list.join('\n') : '';
  }

  function parseIpblFetchCIDRsTextarea() {
    const ta = document.getElementById('ipbl-fetch-allowed-cidrs');
    if (!ta) return [];
    return ta.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  }

  function certStatusPillHTML(status, title) {
    const cls = status === 'valid' ? 'status-valid'
      : status === 'expiring' ? 'status-expiring'
        : (status === 'expired' || status === 'failed') ? 'status-expired' : 'status-pending';
    const t = title ? ' title="' + esc(title) + '"' : '';
    return '<span class="status-pill ' + cls + '"' + t + '>' + esc(status) + '</span>';
  }

  function certFailedTitle(c) {
    if (c.status !== 'failed') return '';
    let t = c.last_error || 'ACME issuance failed';
    if (c.next_attempt_at) t += ' — automatic retry at ' + formatHostTime(c.next_attempt_at);
    return t;
  }

  let certInventoryGeneration = 0;
  async function loadCertDashboard() {
    const generation = ++certInventoryGeneration;
    const msg = document.getElementById('cert-dash-msg');
    const tbody = document.getElementById('cert-table-body');
    const freshness = document.getElementById('certs-loaded-at');
    if (!msg || !tbody) return;
    freshness.textContent = 'Loading…';
    const showState = (state, message) => {
      tbody.innerHTML = '<tr><td colspan="6">' + stateView(state, message) + '</td></tr>';
    };
    setStatusMessage(msg, 'Loading certificate inventory…', 'info');
    const counters = {total: 'total', valid: 'valid', expiring: 'expiring_soon', expired: 'expired'};
    for (const id of Object.keys(counters)) document.getElementById('cert-sum-' + id).textContent = '—';
    showState('loading', 'Loading certificate inventory…');
    let j;
    try {
      const r = await fetch('/api/v1/certificates/summary', { headers: hdr(), cache: 'no-store' });
      if (generation !== certInventoryGeneration) return;
      if (r.status === 401) {
        setTok('');
        refreshSession();
        return;
      }
      if (!r.ok) throw new Error(await apiMessage(r));
      j = await r.json();
      if (!Array.isArray(j?.certificates) || j.total !== j.certificates.length ||
          !Object.values(counters).every(key => Number.isSafeInteger(j[key]) && j[key] >= 0) ||
          !j.certificates.every(row => typeof row?.id === 'string' && row.id.length > 0)) {
        throw new Error('Invalid certificate summary.');
      }
    } catch (err) {
      if (generation !== certInventoryGeneration) return;
      freshness.textContent = 'Not loaded';
      const message = 'Certificate inventory unavailable. Use Refresh inventory to retry.' +
        (err instanceof SyntaxError ? '' : ' ' + err.message);
      showState('error', message);
      setStatusMessage(msg, message, 'error');
      return;
    }
    if (generation !== certInventoryGeneration) return;
    freshness.textContent = 'Loaded at ' + formatHostTime(Date.now());
    for (const [id, key] of Object.entries(counters)) {
      document.getElementById('cert-sum-' + id).textContent = String(j[key]);
    }
    const rows = j.certificates;
    tbody.innerHTML = '';
    if (rows.length === 0) {
      showState('empty', 'No certificates yet.');
      setStatusMessage(msg, '');
      return;
    }
    setStatusMessage(msg, '');
    rows.forEach((c) => {
      const actions = [];
      if (c.status === 'pending') {
        actions.push('<button type="button" data-cert-action="issue">Request issue</button>');
      }
      if (c.status === 'failed') {
        actions.push('<button type="button" data-cert-action="issue">Retry now</button>');
      }
      if (c.status === 'expiring' || c.status === 'expired') {
        actions.push('<button type="button" data-cert-action="renew">Renew now</button>');
      }
      actions.push('<button type="button" class="danger" data-cert-action="delete">Delete</button>');
      const tr = document.createElement('tr');
      tr.innerHTML =
        '<td><code>' + esc(c.primary_domain || '') + '</code></td>' +
        '<td><code>' + esc(c.mode || '') + '</code></td>' +
        '<td>' + certStatusPillHTML(c.status || '', certFailedTitle(c)) + '</td>' +
        '<td><code>' + esc(formatHostTime(c.not_after)) + '</code></td>' +
        '<td class="numeric-cell">' + (c.days_remaining == null ? '—' : esc(String(c.days_remaining))) + '</td>' +
        '<td class="row row--table-actions">' + actions.join(' ') + '</td>';
      tbody.appendChild(tr);
      tr.querySelectorAll('[data-cert-action]').forEach(button => {
        button.onclick = () => runCertificateAction(button, c);
      });
    });
  }

  async function runCertificateAction(button, certificate) {
    if (button.disabled) return;
    const action = button.dataset.certAction;
    const removing = action === 'delete';
    const name = certificate.primary_domain || certificate.id;
    await withBusy(button, async () => {
      if (removing && !await confirmDialog('Delete the certificate for ' + name + '?', {danger: true, okLabel: 'Delete certificate'})) return;
      const path = '/api/v1/certificates/' + encodeURIComponent(certificate.id);
      let response;
      try {
        response = await fetch(removing ? path : path + '/request-issue', removing ?
          {method: 'DELETE', headers: hdr()} : {method: 'POST', headers: hdr(), body: '{}'});
      } catch (_) { /* The server may already have processed the request. */ }
      if (!response || response.status >= 500) {
        toast('Could not confirm the result for ' + name + '. Checking the certificate inventory again.', 'warn');
      } else if (!response.ok) {
        const message = await apiMessage(response);
        const status = document.getElementById('cert-dash-msg');
        setStatusMessage(status, message, 'error');
        toast(message, 'err');
        return;
      } else {
        const outcome = removing ? 'Certificate deleted' : action === 'renew' ? 'Renewal queued' : 'Issuance queued';
        toast(outcome + ' for ' + name + '.', 'ok');
      }
      await loadCertDashboard();
    });
  }

  function decisionsCount(sample) {
    if (Array.isArray(sample)) return sample.length;
    if (Array.isArray(sample?.data)) return sample.data.length;
    if (sample === null || sample?.data === null) return 0;
    return null;
  }

  let dashStatsTimer = null;
  let dashboardController = null;

  function stopDashStatsTimer() {
    if (dashStatsTimer) {
      clearInterval(dashStatsTimer);
      dashStatsTimer = null;
    }
    dashboardController?.abort();
    dashboardController = null;
  }

  async function runDashboardLoad(load) {
    const controller = new AbortController();
    dashboardController = controller;
    try {
      await load(controller.signal);
    } finally {
      if (dashboardController === controller) dashboardController = null;
    }
  }

  function dashboardIsCurrent(signal) {
    return !signal.aborted && !sessionExpired && panelFromHash() === 'dashboard';
  }

  const AUDIT_PAGE = 50;
  let auditTimer = null;
  let auditShown = 0;
  let auditBeforeId = 0; // keyset cursor: next page holds rows with id < this
  // Bumped on every reset (filter change, auto-refresh): a "Load more" still
  // in flight from before it must not append its rows or move the cursor.
  let auditGen = 0;

  function stopAuditRefreshTimer() {
    if (auditTimer) {
      clearInterval(auditTimer);
      auditTimer = null;
    }
  }

  function syncAuditAutoRefresh() {
    stopAuditRefreshTimer();
    const cb = document.getElementById('audit-auto-refresh');
    if (cb && cb.checked && panelFromHash() === 'logs' && !document.getElementById('view-app').classList.contains('hidden')) {
      auditTimer = setInterval(() => { loadAuditPage(true); }, 15000);
    }
  }

  function formatAuditDetails(d) {
    if (d == null || d === '') return '—';
    const raw = typeof d === 'string' ? d : JSON.stringify(d);
    if (raw === 'null' || raw === '{}') return '—';
    if (typeof d === 'string') {
      try {
        return JSON.stringify(JSON.parse(d));
      } catch (_) {
        return d;
      }
    }
    return JSON.stringify(d);
  }

  const BLOCKED_RULES = {
    sensitive_path: '.git / .env', method: 'blocked method', path_allowlist: 'path not allowed',
    path_header: 'missing header / token', ip_blacklist: 'IP blacklist', geoip: 'GeoIP',
    empty_ua: 'empty User-Agent', bad_ua: 'blocked User-Agent', sqli: 'SQL injection', xss: 'XSS',
    traversal: 'path traversal', blocked_path: 'profile path block', restricted_path: 'restricted path',
    multipart: 'multipart', body_size: 'body too large', content_length: 'no Content-Length',
    crowdsec: 'CrowdSec', rate_limit: 'rate limit', unknown_host: 'unknown host',
    bad_request: 'malformed request', other: 'other',
  };
  const BLOCKED_PAGE = 50;
  let blockedGen = 0;
  let blockedShown = 0;
  let blockedBeforeTime = '';
  let blockedBeforeSeq = 0;
  let policyMatchesGen = 0;
  let hostJournalGen = 0;
  let hostJournalLoaded = false;

  function clearHostJournalSnapshot(message) {
    hostJournalGen++;
    hostJournalLoaded = false;
    const button = document.getElementById('btn-host-journal-load');
    const output = document.getElementById('host-journal-output');
    const status = document.getElementById('host-journal-status');
    if (button) button.removeAttribute('aria-busy');
    if (output) {
      output.removeAttribute('aria-busy');
      output.textContent = 'Not loaded.';
    }
    if (status) setStatusMessage(status, message || 'Choose filters and load a journal snapshot.', message ? 'warning' : 'info');
  }

  function hostJournalRequest() {
    const unit = document.getElementById('host-journal-unit').value;
    const since = document.getElementById('host-journal-since').value;
    const priority = document.getElementById('host-journal-priority').value;
    const lines = document.getElementById('host-journal-lines').value;
    const params = new URLSearchParams({unit, since, lines});
    if (priority) params.set('priority', priority);
    return {unit, since, priority, lines, query: params.toString()};
  }

  function markHostJournalFiltersChanged() {
    hostJournalGen++;
    const button = document.getElementById('btn-host-journal-load');
    const output = document.getElementById('host-journal-output');
    const status = document.getElementById('host-journal-status');
    if (button) button.removeAttribute('aria-busy');
    if (output) output.removeAttribute('aria-busy');
    if (status && hostJournalLoaded) setStatusMessage(status, 'Filters changed. Load a new snapshot to refresh the output.', 'warning');
  }

  function hostJournalLineCount(log) {
    if (!log) return 0;
    return String(log).replace(/\r\n/g, '\n').split('\n').filter((line) => line.length > 0).length;
  }

  async function loadHostJournal() {
    const button = document.getElementById('btn-host-journal-load');
    const output = document.getElementById('host-journal-output');
    const status = document.getElementById('host-journal-status');
    if (!button || !output || !status || button.getAttribute('aria-busy') === 'true' || panelFromHash() !== 'logs') return;
    const request = hostJournalRequest();
    const gen = ++hostJournalGen;
    button.setAttribute('aria-busy', 'true');
    output.setAttribute('aria-busy', 'true');
    setStatusMessage(status, 'Loading ' + request.unit + '…', 'info');
    let response, text;
    try {
      response = await fetch('/api/v1/host/journal?' + request.query, {headers: hdr()});
      text = await response.text();
    } catch (_) {
      if (gen !== hostJournalGen) return;
      output.textContent = 'Journal unavailable.';
      setStatusMessage(status, 'The journal could not be loaded because the API is unavailable.', 'error');
      button.removeAttribute('aria-busy');
      output.removeAttribute('aria-busy');
      return;
    }
    if (gen !== hostJournalGen) return;
    button.removeAttribute('aria-busy');
    output.removeAttribute('aria-busy');
    let payload = null;
    try { payload = JSON.parse(text); } catch (_) { /* invalid response handled below */ }
    if (!response.ok) {
      output.textContent = 'Journal unavailable.';
      setStatusMessage(status, payload && (payload.error || payload.message) || text || ('HTTP ' + response.status), 'error');
      return;
    }
    if (!payload || typeof payload.log !== 'string') {
      output.textContent = 'Journal unavailable.';
      setStatusMessage(status, 'The journal API returned an invalid response.', 'error');
      return;
    }
    hostJournalLoaded = true;
    const count = hostJournalLineCount(payload.log);
    if (count === 0) {
      output.textContent = 'No journal entries matched these filters.';
      setStatusMessage(status, 'Loaded ' + request.unit + ': no matching entries.', 'info');
      return;
    }
    output.textContent = payload.log;
    setStatusMessage(status, 'Loaded ' + count + ' line' + (count === 1 ? '' : 's') + ' from ' + request.unit + '. This is a read-only snapshot.', 'success');
  }

  function blockedRuleLabel(r) {
    if (r === 'policy_block') return 'Publication rule';
    return BLOCKED_RULES[r] || r;
  }

  async function blockIPFromLog(ip, button) {
    await withFocusableBusy(button, async () => {
      if (!(await confirmProtectiveRuleChange('blacklist-add', ip))) return;
      const r = await fetch('/api/v1/ipbl/local', {
        method: 'POST', headers: hdr(),
        body: JSON.stringify({ cidr: ip, note: 'from Blocked requests', enabled: true }),
      });
      if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
      markPendingApply(true);
      toast(ip + ' blacklisted. Apply HAProxy to enforce it.', 'ok');
    });
  }

  async function loadBlocked(reset = true) {
    const errEl = document.getElementById('blocked-err');
    const tbody = document.getElementById('blocked-tbody');
    const moreBtn = document.getElementById('btn-blocked-more');
    if (!tbody || panelFromHash() !== 'logs') return false;
    if (!reset && (!moreBtn || moreBtn.disabled || !blockedBeforeTime)) return false;
    if (reset) blockedGen++;
    const gen = blockedGen;
    const total = document.getElementById('blocked-total');
    const ruleRows = document.getElementById('blocked-rules');
    const ipRows = document.getElementById('blocked-ips');
    const hostRows = document.getElementById('blocked-hosts');
    const showState = (state, message) => {
      tbody.innerHTML = '<tr><td colspan="6">' + stateView(state, message) + '</td></tr>';
    };
    const fail = (message) => {
      if (reset) showState('error', message);
      else if (moreBtn) moreBtn.disabled = !blockedBeforeTime;
      setStatusMessage(errEl, message, 'error');
      return false;
    };
    setStatusMessage(errEl, '');
    if (moreBtn) moreBtn.disabled = true;
    if (reset) {
      blockedShown = 0;
      blockedBeforeTime = '';
      blockedBeforeSeq = 0;
      total.textContent = '';
      ruleRows.replaceChildren();
      ipRows.replaceChildren();
      hostRows.replaceChildren();
      showState('loading', 'Loading blocked requests…');
    }
    const period = document.getElementById('blocked-period').value;
    const params = new URLSearchParams({period, limit: String(BLOCKED_PAGE)});
    if (!reset) {
      params.set('before_time', blockedBeforeTime);
      params.set('before_seq', String(blockedBeforeSeq));
    }
    let r;
    try {
      r = await fetch('/api/v1/security/blocked?' + params.toString(), { headers: hdr() });
    } catch (e) {
      if (gen !== blockedGen) return false;
      return fail('Request failed: ' + (e && e.message ? e.message : String(e)));
    }
    if (gen !== blockedGen) return false;
    if (r.status === 401) { setTok(''); refreshSession(); return false; }
    if (!r.ok) {
      const message = await apiMessage(r);
      if (gen !== blockedGen) return false;
      return fail(message);
    }
    const data = await r.json().catch(() => null);
    if (gen !== blockedGen) return false;
    const hasMore = data?.has_more === true;
    if (!data || typeof data !== 'object' || (hasMore &&
        (typeof data.next_before_time !== 'string' || !data.next_before_time.trim() ||
        !Number.isInteger(data.next_before_seq) || data.next_before_seq <= 0))) {
      return fail('Unexpected response from the server');
    }
    const sum = data.summary || {};
    const events = Array.isArray(data.events) ? data.events : [];
    blockedShown += events.length;
    total.textContent = (sum.total || 0) + ' blocked' +
      (data.truncated ? ' (newest journal entries only)' : '') +
      '. Showing ' + blockedShown + (hasMore ? ' (more available).' : '.');
    const rows = (list, fmt) => (list || []).map(fmt).join('') || '<tr><td class="dash-note">—</td></tr>';
    ruleRows.innerHTML = rows(sum.by_rule, (c) =>
      '<tr><td>' + esc(blockedRuleLabel(c.key)) + '</td><td class="numeric-cell">' + c.count + '</td></tr>');
    ipRows.innerHTML = rows(sum.top_ips, (c) =>
      '<tr><td><code>' + esc(c.key) + '</code></td><td>' + esc(c.country || '') + '</td><td class="numeric-cell">' + c.count +
      '</td><td><button type="button" class="secondary" data-block-ip="' + esc(c.key) + '">Blacklist</button></td></tr>');
    hostRows.innerHTML = rows(sum.top_hosts, (c) =>
      '<tr><td>' + esc(c.key) + '</td><td class="numeric-cell">' + c.count + '</td></tr>');
    const pageHTML = events.map((ev) =>
      '<tr><td>' + esc(formatHostTime(ev.time)) + '</td><td><code>' + esc(ev.client_ip) + '</code></td><td>' +
      esc(ev.host || '—') + '</td><td><code>' + esc((ev.method || '') + ' ' + (ev.path || '')) + '</code></td><td class="numeric-cell">' +
      ev.status + '</td><td>' + esc(blockedRuleLabel(ev.rule)) + '</td></tr>').join('');
    tbody.innerHTML = reset ? pageHTML : tbody.innerHTML + pageHTML;
    if (reset && !events.length) {
      const empty = data.truncated ? 'No blocked requests in the available journal sample.' : 'Nothing blocked in this period.';
      showState('empty', empty);
    }
    blockedBeforeTime = hasMore ? data.next_before_time : '';
    blockedBeforeSeq = hasMore ? data.next_before_seq : 0;
    if (moreBtn) moreBtn.disabled = !hasMore;
    return true;
  }

  function policyMatchesHost() {
    return new URLSearchParams(location.hash.split('?')[1] || '').get('host') || '';
  }

  async function loadPolicyMatches() {
    if (panelFromHash() !== 'logs') return false;
    const tbody = document.getElementById('policy-matches-tbody');
    const status = document.getElementById('policy-matches-status');
    const period = document.getElementById('policy-matches-period').value;
    const gen = ++policyMatchesGen;
    const showState = (state, message) => {
      tbody.innerHTML = '<tr><td colspan="4">' + stateView(state, message) + '</td></tr>';
    };
    setStatusMessage(status, 'Loading publication rule matches…', 'info');
    showState('loading', 'Loading publication rule matches…');
    try {
      const query = new URLSearchParams({period});
      const host = policyMatchesHost();
      if (host) query.set('host', host);
      const response = await fetch('/api/v1/security/policy-matches?' + query, { headers: hdr() });
      if (gen !== policyMatchesGen) return false;
      if (response.status === 401) { setTok(''); refreshSession(); return false; }
      if (!response.ok) throw new Error(await apiMessage(response));
      const data = await response.json();
      if (gen !== policyMatchesGen) return false;
      if (!data || !Array.isArray(data.events)) throw new Error('Unexpected response from the server');
      tbody.innerHTML = data.events.map((event) => {
        const matches = event.matches.map((match) => esc(match.id) + ' (' + esc(match.action) + ')').join(', ');
        return '<tr><td>' + esc(formatHostTime(event.time)) + '</td><td>' + esc(event.host) +
          '</td><td>' + matches + '</td><td class="numeric-cell">' + esc(String(event.status)) + '</td></tr>';
      }).join('');
      if (data.events.length === 0) {
        const message = data.truncated ? 'No matches in the available journal sample.' : 'No matches in this period.';
        showState('empty', message);
        setStatusMessage(status, message, 'info');
      } else {
        setStatusMessage(status, 'Showing ' + data.events.length +
          (data.truncated ? ' most recent requests with matches.' : ' requests with matches.'), 'success');
      }
      return true;
    } catch (error) {
      if (gen === policyMatchesGen) {
        const message = error.message || 'Could not load publication rule matches.';
        showState('error', message);
        setStatusMessage(status, message, 'error');
      }
      return false;
    }
  }

  async function loadAuditPage(reset) {
    const errEl = document.getElementById('audit-err');
    const tbody = document.getElementById('audit-tbody');
    const moreBtn = document.getElementById('btn-audit-more');
    const shownEl = document.getElementById('audit-shown');
    if (!tbody || !errEl) return false;
    if (document.getElementById('view-app').classList.contains('hidden')) return false;
    if (panelFromHash() !== 'logs') return false;
    const showState = (state, message) => {
      tbody.innerHTML = '<tr><td colspan="5">' + stateView(state, message) + '</td></tr>';
    };

    const sel = document.getElementById('audit-filter-action');
    const actionVal = sel && sel.value !== 'all' ? sel.value : '';

    if (reset) auditGen++;
    const gen = auditGen;
    if (reset) {
      auditShown = 0;
      auditBeforeId = 0;
      showState('loading', 'Loading audit entries…');
    }

    setStatusMessage(errEl, '');
    // One page at a time: a double click would fetch the same cursor twice.
    if (moreBtn) moreBtn.disabled = true;
    const params = new URLSearchParams({ limit: String(AUDIT_PAGE) });
    if (!reset && auditBeforeId > 0) params.set('before_id', String(auditBeforeId));
    if (actionVal) params.set('action', actionVal);

    let r;
    try {
      r = await fetch('/api/v1/audit?' + params.toString(), { headers: hdr() });
    } catch (e) {
      // Network failure: report it and leave Load more usable for a retry.
      if (gen !== auditGen) return false;
      const message = 'Request failed: ' + (e && e.message ? e.message : String(e));
      if (reset) showState('error', message);
      else if (moreBtn) moreBtn.disabled = auditBeforeId === 0;
      setStatusMessage(errEl, message, 'error');
      return false;
    }
    if (gen !== auditGen) return false; // superseded by a reset
    if (r.status === 401) {
      setTok('');
      refreshSession();
      return false;
    }
    if (!r.ok) {
      const msg = await apiMessage(r);
      if (gen !== auditGen) return false;
      if (reset) showState('error', msg);
      else if (moreBtn) moreBtn.disabled = auditBeforeId === 0; // allow a retry
      setStatusMessage(errEl, msg, 'error');
      return false;
    }
    const data = await r.json().catch(() => null);
    if (gen !== auditGen) return false;
    if (!data || typeof data !== 'object') {
      // Unreadable reply: keep the list and cursor, allow a retry.
      if (reset) showState('error', 'Unexpected response from the server');
      else if (moreBtn) moreBtn.disabled = auditBeforeId === 0;
      setStatusMessage(errEl, 'Unexpected response from the server', 'error');
      return false;
    }
    const entries = Array.isArray(data.entries) ? data.entries : [];
    const hasMore = data.has_more === true;

    if (reset && entries.length === 0) {
      showState('empty', 'No audit entries yet.');
      auditShown = 0;
      if (shownEl) shownEl.textContent = 'Showing 0';
      if (moreBtn) moreBtn.disabled = true;
      return true;
    }
    if (reset) tbody.innerHTML = '';

    for (const e of entries) {
      const tr = document.createElement('tr');
      const c0 = document.createElement('td');
      const c1 = document.createElement('td');
      const c2 = document.createElement('td');
      const c3 = document.createElement('td');
      const c4 = document.createElement('td');
      c0.innerHTML = '<code>' + esc(formatHostTime(e.timestamp)) + '</code>';
      c1.textContent = e.user_name || '';
      c2.innerHTML = '<code>' + esc(e.action || '') + '</code>';
      c3.textContent = e.source_ip || '';
      c4.className = 'audit-details';
      const pre = document.createElement('code');
      pre.textContent = formatAuditDetails(e.details);
      c4.appendChild(pre);
      tr.appendChild(c0);
      tr.appendChild(c1);
      tr.appendChild(c2);
      tr.appendChild(c3);
      tr.appendChild(c4);
      tbody.appendChild(tr);
    }

    auditShown += entries.length;
    auditBeforeId = hasMore && typeof data.next_before_id === 'number' ? data.next_before_id : 0;
    if (shownEl) shownEl.textContent = 'Showing ' + auditShown + (hasMore ? ' (more available)' : '');
    if (moreBtn) moreBtn.disabled = !hasMore;
    return true;
  }

  let eventsPanelGeneration = 0;
  async function loadEventsTab() {
    const generation = ++eventsPanelGeneration;
    const freshness = document.getElementById('events-loaded-at');
    freshness.textContent = 'Loading…';
    const loads = [loadBlocked(), loadPolicyMatches(), loadAuditPage(true)];
    const results = await Promise.all(loads.map(load => load.catch(() => false)));
    if (generation !== eventsPanelGeneration) return;
    const loaded = results.filter(result => result === true).length;
    freshness.textContent = loaded === results.length ? 'Loaded at ' + formatHostTime(Date.now()) :
      loaded > 0 ? 'Partial data at ' + formatHostTime(Date.now()) : 'Not loaded';
  }
  document.getElementById('btn-events-refresh').onclick = loadEventsTab;

  async function dashboardRequest(path, signal, includeError = false) {
    if (signal.aborted) return { failure: 'canceled' };
    const controller = new AbortController();
    const cancel = () => controller.abort();
    signal.addEventListener('abort', cancel, { once: true });
    const timeout = setTimeout(cancel, 10000);
    let result = { failure: 'offline' };
    try {
      const response = await fetch(path, { headers: hdr(), signal: controller.signal });
      if (response.ok) {
        result = { failure: 'invalid response' };
        result = { data: await response.json() };
      } else {
        result = { failure: 'HTTP ' + response.status };
        if (includeError) result.failure = await apiMessage(response);
      }
    } catch (_) {
      // The last completed stage determines the failure when no abort occurred.
    } finally {
      clearTimeout(timeout);
      signal.removeEventListener('abort', cancel);
    }
    if (signal.aborted) return { failure: 'canceled' };
    if (controller.signal.aborted) return { failure: 'timed out' };
    return result;
  }

  function resetDashboardView() {
    document.getElementById('dash-apps-stat').textContent = 'Unknown';
    document.getElementById('dash-certs-stat').textContent = 'Unknown';
    document.getElementById('dash-certs-sub').textContent = 'API summary';
    document.getElementById('dash-cs-stat').textContent = 'Unknown';
    document.getElementById('dash-cs-sub').textContent = 'LAPI reachability probe';
    document.getElementById('dash-ipbl-stat').textContent = 'Unknown';
    document.getElementById('dash-req-rate').textContent = 'Unknown';
    document.getElementById('dash-active-sessions').textContent = 'Unknown';
    document.getElementById('dash-sec-line').textContent = 'Unknown';
    document.getElementById('dash-http-line').textContent = 'Unknown';
    document.getElementById('dash-edge-state').textContent = 'Unknown';
    document.getElementById('dash-edge-generation').textContent = 'Saved and applied generations are unknown.';
    document.getElementById('dash-edge-runtime').textContent = 'Managed runtime artifact is unknown.';
    document.getElementById('dash-revision-line').textContent = 'Unknown';
    document.getElementById('dash-last-apply').textContent = 'Unknown';
    document.getElementById('dash-backends').innerHTML = stateView('loading', 'Loading saved applications…');
    document.getElementById('dash-services').innerHTML = stateView('loading', 'Loading systemd state…');
    document.getElementById('dash-haproxy-table').innerHTML = stateView('loading', 'Loading HAProxy runtime…');
    setStatusMessage(document.getElementById('dash-haproxy-err'), '');
    document.getElementById('dash-attention-list').innerHTML = stateView('loading', 'Checking current data…');
    document.getElementById('dash-status').dataset.state = 'loading';
    document.getElementById('dash-status').setAttribute('role', 'status');
    document.getElementById('dash-status').textContent = 'Loading dashboard…';
    for (const id of ['dash-cert-warn', 'dash-sec-warn', 'dash-http-warn']) {
      const el = document.getElementById(id);
      if (el) {
        el.classList.add('hidden');
        el.textContent = '';
      }
    }
  }

  function renderDashboardEdgeStatus(edge, attention) {
    const stateEl = document.getElementById('dash-edge-state');
    const generationEl = document.getElementById('dash-edge-generation');
    const runtimeEl = document.getElementById('dash-edge-runtime');
    const lastEl = document.getElementById('dash-last-apply');
    if (!renderPersistentEdgeStatus(edge)) {
      stateEl.innerHTML = statusBadge('Unknown', 'unknown');
      generationEl.textContent = 'Saved/applied state is unavailable.';
      runtimeEl.textContent = 'Managed runtime artifact is unknown.';
      lastEl.textContent = 'Last edge operation is unknown.';
      return;
    }

    const applied = Number.isSafeInteger(edge.applied_generation) ? edge.applied_generation : null;
    if (edge.pending === true) {
      stateEl.innerHTML = statusBadge('Saved changes pending', 'warning');
      generationEl.textContent = 'Saved generation ' + edge.saved_generation +
        (applied == null ? ' · applied generation unknown' : ' · applied generation ' + applied) + '.';
      attention.push(alertView('warning', 'Saved edge changes are pending',
        'Saved generation ' + edge.saved_generation +
        (applied == null ? ' has no exact applied acknowledgement.' : ' is newer than applied generation ' + applied + '.') +
        ' Use Edge changes → Apply HAProxy.'));
    } else if (edge.pending === false) {
      stateEl.innerHTML = statusBadge('Saved and applied match', 'success');
      generationEl.textContent = 'Saved and applied generation ' + edge.saved_generation + '. This is an exact apply acknowledgement, not a health check.';
    } else {
      stateEl.innerHTML = statusBadge('Apply relationship unknown', 'unknown');
      generationEl.textContent = 'Saved generation ' + edge.saved_generation + ' · applied generation unknown.';
      attention.push(alertView('unknown', 'Applied generation is unknown',
        'Apply HAProxy or wait for startup reconciliation before treating saved state as live.'));
    }

    const runtime = edge.runtime && typeof edge.runtime === 'object' ? edge.runtime : null;
    if (runtime && runtime.state === 'known' && runtime.revision_sha) {
      runtimeEl.textContent = 'Managed haproxy.cfg observed · SHA ' + shortSha(runtime.revision_sha) +
        (runtime.checked_at ? ' · checked ' + formatHostTime(runtime.checked_at) : '') + '. Process and backend health are separate.';
    } else {
      runtimeEl.textContent = 'Managed haproxy.cfg could not be identified' +
        (runtime && runtime.checked_at ? ' at ' + formatHostTime(runtime.checked_at) : '') + '. Process and backend health are separate.';
      attention.push(alertView('unknown', 'Managed edge artifact is unknown',
        'The API could not identify the current managed haproxy.cfg. Check the state path and API logs.'));
    }

    const last = edge.last_apply && typeof edge.last_apply === 'object' ? edge.last_apply : null;
    if (!last) {
      lastEl.textContent = 'No persistent edge operation has been recorded yet.';
      return;
    }
    lastEl.textContent = (last.at ? formatHostTime(last.at) : 'Time unavailable') + ' · ' +
      String(last.outcome || 'unknown') +
      (last.revision_sha ? ' · SHA ' + shortSha(last.revision_sha) : '') +
      (last.error_code ? ' · ' + String(last.error_code) : '');
    if (last.outcome === 'failed' || last.outcome === 'unknown') {
      attention.push(alertView(last.outcome === 'failed' ? 'danger' : 'unknown', 'Last edge operation was not confirmed',
        'Outcome ' + String(last.outcome) + (last.error_code ? ' · ' + String(last.error_code) : '') + '.'));
    }
  }

  async function loadDashTraffic(signal) {
    if (document.getElementById('view-app').classList.contains('hidden')) return { success: 0, failures: [] };
    if (!dashboardIsCurrent(signal)) return { success: 0, failures: [] };
    const errEl = document.getElementById('dash-haproxy-err');
    const table = document.getElementById('dash-haproxy-table');
    const rr = document.getElementById('dash-req-rate');
    const active = document.getElementById('dash-active-sessions');
    rr.textContent = 'Unknown';
    active.textContent = 'Unknown';
    setStatusMessage(errEl, '');
    if (table) table.innerHTML = stateView('loading', 'Loading HAProxy runtime…');

    const [summaryResult, runtimeResult] = await Promise.all([
      dashboardRequest('/api/v1/stats/summary', signal),
      dashboardRequest('/api/v1/stats/haproxy', signal)
    ]);
    if (!dashboardIsCurrent(signal)) return { success: 0, failures: [] };

    const failures = [];
    let success = 0;
    const summary = summaryResult.data;
    if (summary && !summary.error) {
      success++;
      rr.textContent = summary.req_rate != null && Number.isFinite(Number(summary.req_rate))
        ? Number(summary.req_rate).toFixed(1)
        : 'Unknown';
      active.textContent = summary.active_sessions != null ? String(summary.active_sessions) : 'Unknown';
    } else {
      failures.push('HAProxy summary (' + (summaryResult.failure || summary?.error || 'invalid response') + ')');
    }

    const runtime = runtimeResult.data;
    if (runtime && !runtime.error) {
      success++;
      const backends = Array.isArray(runtime.backends) ? runtime.backends : [];
      if (!backends.length) {
        table.innerHTML = stateView('empty', 'No HAProxy backend rows were returned.');
      } else {
        const rows = backends.map((backend) => {
          const servers = (Array.isArray(backend.servers) ? backend.servers : []).map((server) => {
            const serverStatus = String(server.status || 'unknown');
            const tone = serverStatus.toUpperCase().startsWith('UP') ? 'success' : (serverStatus ? 'warning' : 'unknown');
            return esc(server.name || 'server') + ': ' + statusBadge(serverStatus || 'Unknown', tone);
          }).join(' ') || 'Unknown';
          const backendStatus = String(backend.status || 'unknown');
          const backendTone = backendStatus.toUpperCase().startsWith('UP') ? 'success' : (backendStatus ? 'warning' : 'unknown');
          return '<tr><td><code>' + esc(backend.name || '') + '</code></td><td>' +
            statusBadge(backendStatus || 'Unknown', backendTone) + '</td><td>' +
            esc(backend.health || 'Unknown') + '</td><td class="numeric-cell">' +
            (backend.sessions_cur != null ? esc(String(backend.sessions_cur)) : 'Unknown') +
            '</td><td class="backend-servers">' + servers + '</td></tr>';
        }).join('');
        table.innerHTML = '<div class="table-scroll"><table><thead><tr><th>Backend</th><th>Runtime status</th><th>Health field</th><th class="numeric-cell">Sessions</th><th>Servers</th></tr></thead><tbody>' +
          rows + '</tbody></table></div>';
      }
    } else {
      failures.push('HAProxy runtime (' + (runtimeResult.failure || runtime?.error || 'invalid response') + ')');
      table.innerHTML = stateView('offline', 'HAProxy runtime is unavailable. Use Refresh after checking the stats socket and API logs.');
    }

    if (failures.length) setStatusMessage(errEl, failures.join(' · '), 'error');
    return { success, failures };
  }

  function loadDashboard() {
    stopDashStatsTimer();
    return runDashboardLoad(renderDashboard);
  }

  async function renderDashboard(signal) {
    resetDashboardView();

    const requests = [
      ['API status', '/api/v1/status'],
      ['Edge state', '/api/v1/edge/status'],
      ['Applications', '/api/v1/applications'],
      ['Certificate summary', '/api/v1/certificates/summary'],
      ['Revision history', '/api/v1/revisions?limit=30'],
      ['CrowdSec LAPI', '/api/v1/integrations/crowdsec'],
      ['CrowdSec decisions', '/api/v1/integrations/crowdsec/decisions', true],
      ['Local IP blacklist', '/api/v1/ipbl/local'],
      ['IP blacklist sources', '/api/v1/ipbl/sources'],
      ['systemd services', '/api/v1/system/services']
    ];
    const [results, trafficResult] = await Promise.all([
      Promise.all(requests.map(([, path, includeError]) => dashboardRequest(path, signal, includeError))),
      loadDashTraffic(signal)
    ]);
    if (!dashboardIsCurrent(signal)) return;

    const failedSources = [];
    let successCount = 0;
    results.forEach((result, index) => {
      if (result.failure) failedSources.push(requests[index][0] + ' (' + result.failure + ')');
      else successCount++;
    });

    const [
      {data: status}, {data: edge}, {data: appsData}, {data: certSummary}, {data: revisions}, {data: crowdsec},
      {data: decisions, failure: decisionsFailure}, {data: localEntries}, {data: sourceEntries}, {data: servicesData}
    ] = results;

    const attention = [];
    if (status) {
      renderApplicationVersion(status.version);
      document.getElementById('dash-state-dir').textContent = status.state_dir ? 'State directory reported' : '';
    } else {
      renderApplicationVersion('');
      document.getElementById('dash-state-dir').textContent = 'Status endpoint unavailable';
    }

    let apps = null;
    renderDashboardEdgeStatus(edge, attention);
    if (Array.isArray(appsData)) {
      apps = appsData;
      const enabled = apps.filter((app) => app.enabled).length;
      document.getElementById('dash-apps-stat').textContent = enabled + ' / ' + apps.length;

      let savedPreset = 0;
      let custom = 0;
      let reverseProxyOnly = 0;
      let httpOnly = 0;
      const reverseProxyNames = [];
      const httpOnlyNames = [];
      for (const app of apps) {
        const mode = (app.security && app.security.mode) || 'balanced';
        if (mode === 'reverse-proxy-only') {
          reverseProxyOnly++;
          reverseProxyNames.push(app.name || app.public_host || app.id || 'Unnamed application');
        } else if (mode === 'custom') {
          custom++;
        } else {
          savedPreset++;
        }
        if (String(app.listen_mode || 'https_only').toLowerCase() === 'http_only') {
          httpOnly++;
          httpOnlyNames.push(app.name || app.public_host || app.id || 'Unnamed application');
        }
      }
      document.getElementById('dash-sec-line').textContent = 'Saved preset modes: ' + savedPreset +
        ' · Custom: ' + custom + ' · Reverse proxy only: ' + reverseProxyOnly;
      document.getElementById('dash-http-line').textContent = 'Saved HTTP-only listen mode: ' + httpOnly;
      if (reverseProxyOnly > 0) {
        attention.push(alertView('warning', 'Saved mode requires review',
          reverseProxyOnly + ' application(s) use reverse-proxy-only in saved configuration: ' +
          reverseProxyNames.join(', ') + '. This does not report applied state.'));
      }
      if (httpOnly > 0) {
        attention.push(alertView('warning', 'Plain HTTP is configured',
          httpOnly + ' application(s) have HTTP-only saved configuration: ' + httpOnlyNames.join(', ') + '.'));
      }

      const rows = apps.map((app) => {
        const configured = app.enabled ? statusBadge('Enabled', 'info') : statusBadge('Disabled', 'neutral');
        const mode = (app.security && app.security.mode) || 'balanced';
        return '<tr><td>' + esc(app.name || '') + '</td><td>' + esc(app.public_host || '') +
          '</td><td><code>' + esc(app.backend_host || '') + ':' + esc(String(app.backend_port || '')) +
          '</code></td><td>' + statusBadge('Saved: ' + mode, 'neutral') + '</td><td>' + configured + '</td></tr>';
      }).join('');
      document.getElementById('dash-backends').innerHTML = apps.length
        ? '<div class="table-scroll"><table><thead><tr><th>Name</th><th>Public hostname</th><th>Saved backend</th><th>Saved policy</th><th>Configured state</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : stateView('empty', 'No applications are configured.');
    } else {
      document.getElementById('dash-backends').innerHTML = stateView('error', 'Saved applications are unavailable. Use Refresh to retry.');
    }

    if (certSummary && typeof certSummary.valid === 'number') {
      const expiring = Number(certSummary.expiring_soon || 0);
      const expired = Number(certSummary.expired || 0);
      const failed = Number(certSummary.failed || 0);
      document.getElementById('dash-certs-stat').textContent = certSummary.valid + ' / ' + expiring + ' / ' + expired;
      document.getElementById('dash-certs-sub').textContent = 'valid · expiring · expired · total ' + Number(certSummary.total || 0) +
        (failed > 0 ? ' · failed ' + failed : '');
      const certAttention = (Array.isArray(certSummary.certificates) ? certSummary.certificates : []).filter((cert) => cert.attention);
      if (certAttention.length) {
        attention.push(alertView('danger', 'Certificates need attention',
          certAttention.map((cert) => (cert.primary_domain || cert.id || 'Certificate') + ': ' + cert.attention).join(', ') + '.'));
      }
    } else {
      document.getElementById('dash-certs-sub').textContent = 'Summary unavailable';
    }

    if (crowdsec && typeof crowdsec.reachable === 'boolean') {
      if (crowdsec.reachable) {
        document.getElementById('dash-cs-stat').innerHTML = statusBadge('LAPI reachable', 'success');
      } else {
        document.getElementById('dash-cs-stat').innerHTML = statusBadge('LAPI unreachable', 'danger');
        attention.push(alertView('danger', 'CrowdSec LAPI is unreachable',
          crowdsec.last_message || 'The LAPI probe failed. Check the CrowdSec integration settings and service.'));
      }
      document.getElementById('dash-cs-sub').textContent = crowdsec.last_message || 'Reachability probe completed';
    }

    if (!decisionsFailure) {
      const count = decisionsCount(decisions);
      if (count != null) {
        document.getElementById('dash-cs-sub').textContent +=
          (document.getElementById('dash-cs-sub').textContent ? ' · ' : '') + 'sample decisions: ' + count;
      }
    } else if (crowdsec && crowdsec.reachable) {
      document.getElementById('dash-cs-stat').innerHTML = statusBadge('LAPI reachable', 'warning');
      document.getElementById('dash-cs-sub').textContent += ' · Decisions unavailable';
      attention.push(alertView('warning', 'CrowdSec decisions unavailable', decisionsFailure));
    }

    if (Array.isArray(localEntries) || Array.isArray(sourceEntries)) {
      const localText = Array.isArray(localEntries) ? String(localEntries.length) : 'Unknown';
      const sourceText = Array.isArray(sourceEntries) ? String(sourceEntries.length) : 'Unknown';
      document.getElementById('dash-ipbl-stat').textContent = localText + ' · ' + sourceText;
    }

    if (Array.isArray(revisions)) {
      if (revisions.length) {
        const current = revisions.find((revision) => revision.is_current);
        document.getElementById('dash-revision-line').textContent = current
          ? 'Revision row matches managed SHA ' + shortSha(current.sha) + ' · ' + (current.created_at ? formatHostTime(current.created_at) : 'time unavailable') + '.'
          : 'No revision row matches the managed live config checksum.';
        if (!current) attention.push(alertView('unknown', 'Recorded revision does not match', 'No revision row matches the managed live config checksum. Persistent generations remain the apply source of truth.'));
      } else {
        document.getElementById('dash-revision-line').textContent = 'No revision snapshots have been recorded.';
      }
    }

    const servicesBox = document.getElementById('dash-services');
    if (servicesData && Array.isArray(servicesData.services)) {
      if (!servicesData.services.length) {
        servicesBox.innerHTML = stateView('empty', 'No systemd service rows were returned.');
      } else {
        const unhealthy = [];
        const rows = servicesData.services.map((service) => {
          const state = String(service.active_state || 'unknown');
          const tone = state === 'active' ? 'success' : (state === 'unknown' ? 'unknown' : 'warning');
          if (state !== 'active') unhealthy.push((service.label || service.unit || 'Service') + ': ' + state);
          return '<tr><td><code>' + esc(service.unit || '') + '</code></td><td>' +
            esc(service.label || '') + '</td><td>' + statusBadge(state, tone) + '</td></tr>';
        }).join('');
        servicesBox.innerHTML = '<div class="table-scroll"><table><thead><tr><th>Unit</th><th>Role</th><th>systemd ActiveState</th></tr></thead><tbody>' +
          rows + '</tbody></table></div>';
        if (unhealthy.length) attention.push(alertView('warning', 'Component state needs review', unhealthy.join(' · ')));
      }
    } else {
      servicesBox.innerHTML = stateView('error', 'systemd service state is unavailable. Use Refresh after checking API host access to systemd.');
    }

    const snapshot = { successCount, failedSources, attention, loadedAt: formatHostTime(Date.now()) };
    renderDashboardStatus(snapshot, trafficResult);
    dashStatsTimer = setInterval(() => {
      if (dashboardController) return;
      return runDashboardLoad(async (pollSignal) => {
        const result = await loadDashTraffic(pollSignal);
        if (dashboardIsCurrent(pollSignal)) renderDashboardStatus(snapshot, result);
      });
    }, 10000);
  }

  function renderDashboardStatus(snapshot, traffic) {
    const failedSources = [...snapshot.failedSources, ...traffic.failures];
    const attention = [...snapshot.attention];
    if (failedSources.length) {
      attention.unshift(alertView('unknown', 'Dashboard data is incomplete',
        failedSources.join(' · ') + '. Unknown values are not replaced with zero.'));
    }
    if (!attention.length) {
      attention.push(alertView('success', 'No attention items in loaded data',
        'All requested sources responded and no loaded item currently reports a warning.'));
    }
    const attentionEl = document.getElementById('dash-attention-list');
    const attentionHTML = attention.join('');
    if (attentionEl.innerHTML !== attentionHTML) attentionEl.innerHTML = attentionHTML;

    const statusEl = document.getElementById('dash-status');
    const loadedAt = document.getElementById('dash-loaded-at');
    let state, message, freshness;
    if (snapshot.successCount + traffic.success === 0) {
      state = 'offline';
      message = 'Dashboard unavailable. Use Refresh after checking the API and network.';
      freshness = 'Not loaded';
    } else if (failedSources.length) {
      state = 'error';
      message = 'Partial data loaded. Unavailable sources remain Unknown.';
      freshness = snapshot.successCount === 0 ? 'HAProxy loaded at ' + formatHostTime(Date.now()) :
        'Partial data at ' + snapshot.loadedAt;
    } else {
      state = 'ready';
      message = 'Dashboard data loaded.';
      freshness = 'Loaded at ' + snapshot.loadedAt;
    }
    statusEl.dataset.state = state;
    statusEl.setAttribute('role', state === 'error' || state === 'offline' ? 'alert' : 'status');
    if (statusEl.textContent !== message) statusEl.textContent = message;
    if (loadedAt.textContent !== freshness) loadedAt.textContent = freshness;
  }

  document.getElementById('btn-dashboard-refresh').onclick = () => {
    void withBusy(document.getElementById('btn-dashboard-refresh'), loadDashboard);
  };
  document.getElementById('btn-settings-load').onclick = loadSettingsTab;
  for (const id of ['btn-certs-settings-load', 'btn-security-settings-load', 'btn-cs-settings-load']) {
    document.getElementById(id).onclick = loadSettingsPanel;
  }

  const btnPromSave = document.getElementById('btn-prometheus-save');
  if (btnPromSave) {
    btnPromSave.onclick = async () => {
      const sm = document.getElementById('settings-msg');
      setStatusMessage(sm, '');
      if (!cachedSettings) {
        setStatusMessage(sm, 'Use Load from server first.', 'warning');
        return;
      }
      const patch = { prometheus_enabled: !!document.getElementById('prometheus-enabled').checked };
      const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
      if (!r.ok) {
        setStatusMessage(sm, await r.text(), 'error');
        return;
      }
      cachedSettings = await r.json();
      setStatusMessage(sm, 'Prometheus toggle saved.', 'success');
    };
  }
  const btnZabbixFw = document.getElementById('btn-zabbix-firewall-apply');
  if (btnZabbixFw) {
    btnZabbixFw.onclick = async () => {
      const sm = document.getElementById('settings-msg');
      setStatusMessage(sm, '');
      if (!cachedSettings) {
        setStatusMessage(sm, 'Use Load from server first.', 'warning');
        return;
      }
      const enabled = !!document.getElementById('firewall-zabbix-agent').checked;
      const ok = await confirmDialog(
        enabled
          ? 'Apply the managed firewall with TCP 10050 allowed for Zabbix from RFC1918 and loopback? Click “Keep changes” within 90s to retain it.'
          : 'Apply the managed firewall with the Zabbix TCP 10050 rule removed? Click “Keep changes” within 90s to retain it.',
        { danger: true, okLabel: 'Apply' }
      );
      if (!ok) return;
      const r = await fetch('/api/v1/host/firewall/zabbix-agent', {
        method: 'POST',
        headers: hdr(),
        body: JSON.stringify({ enabled, reapply: true, rollback_seconds: 90 })
      });
      if (!r.ok) {
        const __m = await apiMessage(r);
        toast(__m, 'err');
        setStatusMessage(sm, __m, 'error');
        return;
      }
      const j = await r.json();
      void loadZabbixFirewallStatus();
      try {
        const sr = await fetch('/api/v1/settings', { headers: hdr() });
        if (sr.ok) {
          cachedSettings = await sr.json();
          const zabbixEl = document.getElementById('firewall-zabbix-agent');
          if (zabbixEl) zabbixEl.checked = !!cachedSettings.firewall_zabbix_agent;
        }
      } catch (_) { /* keep local checkbox */ }
      if (j && j.status === 'unchanged') {
        const msg = enabled
          ? 'Preference saved. The managed Zabbix rule is already present.'
          : 'Preference saved. The managed Zabbix rule is already absent.';
        setStatusMessage(sm, msg, 'success');
        toast(msg, 'ok');
        return;
      }
      if (!j || !j.token || !j.operation_id || !j.expires_at) {
        clearHostRollbackCapability();
        setStatusMessage(sm, 'Applied, but the confirmation capability could not be verified. Waiting for the server safety rollback.', 'warning');
        toast('Applied, but confirmation cannot be verified. Waiting for the safety rollback.', 'err', 12000);
        await refreshHostRollbackStatus(true);
        return;
      }
      const capability = {
        kind: 'firewall',
        token: j.token,
        operation_id: j.operation_id,
        expires_at: j.expires_at,
        commit_url: '/api/v1/host/firewall/commit'
      };
      saveHostRollbackCapability(capability);
      if (!showHostRollbackBanner({
        kind: 'firewall',
        operation_id: j.operation_id,
        phase: 'pending',
        expires_at: j.expires_at,
        confirmable: true,
        total: 1
      }, capability)) {
        setStatusMessage(sm, 'Safety window expired. Verifying the current configuration.', 'warning');
        await refreshHostRollbackStatus(true);
        return;
      }
      await refreshHostRollbackStatus(false);
      toast('Applied — confirm within the safety window.', 'warn', 8000);
    };
  }
  async function saveCredentialSettings(button, patch, message, onSaved) {
    const session = sessionGeneration;
    await withFocusableBusy(button, async () => {
      let saved;
      try {
        const response = await fetch('/api/v1/settings', {method: 'PATCH', headers: hdr(), body: JSON.stringify(patch)});
        if (!response.ok) {
          const detail = await apiMessage(response);
          if (session === sessionGeneration) setStatusMessage(message, detail, 'error');
          return;
        }
        saved = await response.json();
        if (typeof saved?.acme_staging !== 'boolean') throw new Error('Invalid settings response');
      } catch (_) {
        if (session === sessionGeneration) setStatusMessage(message, 'Save outcome unknown. Load saved settings before retrying.', 'error');
        return;
      }
      if (session !== sessionGeneration) return;
      cachedSettings = saved;
      onSaved(saved);
    });
  }

  const btnNotifySave = document.getElementById('btn-notify-save');
  if (btnNotifySave) {
    btnNotifySave.onclick = async () => {
      const sm = document.getElementById('settings-msg');
      setStatusMessage(sm, '');
      if (!cachedSettings) {
        setStatusMessage(sm, 'Use Load from server first.', 'warning');
        return;
      }
      const spike = parseInt(document.getElementById('notify-spike-threshold').value || '0', 10);
      const patch = {
        notify_webhook_url: document.getElementById('notify-webhook-url').value.trim(),
        notify_telegram_chat_id: document.getElementById('notify-telegram-chat').value.trim(),
        notify_telegram_bot_token: document.getElementById('notify-telegram-token').value.trim(),
        notify_blocked_spike_threshold: Number.isFinite(spike) ? spike : 0,
      };
      await saveCredentialSettings(btnNotifySave, patch, sm, saved => {
        const tokenField = document.getElementById('notify-telegram-token');
        const hasNewDraft = tokenField.value.trim() !== patch.notify_telegram_bot_token;
        if (!hasNewDraft) tokenField.value = '';
        tokenField.placeholder = saved.notify_telegram_bot_token_set ? '•••• token stored — enter a new one to replace' : '123456:ABC... from @BotFather';
        setStatusMessage(sm, hasNewDraft ? 'Notifications saved. The token entered during save is still a draft.' : 'Notifications saved.', 'success');
      });
    };
  }
  const btnNotifyTest = document.getElementById('btn-notify-test');
  if (btnNotifyTest) {
    btnNotifyTest.onclick = async () => {
      const r = await fetch('/api/v1/notify/test', { method: 'POST', headers: hdr() });
      if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
      toast('Test notification sent.', 'ok');
    };
  }

  document.getElementById('btn-acme-settings-save').onclick = async () => {
    const msg = document.getElementById('certs-settings-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) {
      setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning');
      return;
    }
    if (!document.getElementById('acme-email').checkValidity()) {
      setStatusMessage(msg, 'Enter a valid email address.', 'warning');
      return;
    }
    const patch = {
      acme_email: document.getElementById('acme-email').value.trim(),
      acme_staging: document.getElementById('acme-staging').checked
    };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      renderACMEConfigurationStatus(cachedSettings);
      setStatusMessage(msg, 'ACME saved.', 'success');
    } else {
      setStatusMessage(msg, await r.text(), 'error');
    }
  };

  document.getElementById('btn-cs-settings-save').onclick = async () => {
    const msg = document.getElementById('cs-settings-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) {
      setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning');
      return;
    }
    const patch = {
      crowdsec_lapi_url: document.getElementById('cs-lapi-url').value.trim(),
      spoe_config_path: document.getElementById('cs-spoe-path').value.trim(),
      crowdsec_engine_name: document.getElementById('cs-engine-name').value.trim()
    };
    const keyField = document.getElementById('cs-lapi-key');
    const csKey = keyField.value.trim();
    if (csKey) patch.crowdsec_lapi_key = csKey;
    await saveCredentialSettings(document.getElementById('btn-cs-settings-save'), patch, msg, saved => {
      const hasNewDraft = keyField.value.trim() !== csKey;
      if (!hasNewDraft) keyField.value = '';
      keyField.placeholder = saved.crowdsec_lapi_key_set
        ? '•••• key stored — enter new key to replace'
        : 'Machine bouncer key (cscli bouncers add -o raw)';
      setStatusMessage(msg, hasNewDraft ? 'CrowdSec settings saved. The key entered during save is still a draft.' : 'CrowdSec settings saved.', 'success');
    });
  };

  document.getElementById('btn-waf-security-save').onclick = async () => {
    const msg = document.getElementById('waf-security-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) { setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning'); return; }
    const patch = { waf_basic_rules_enabled: document.getElementById('waf-basic-enabled').checked };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      setStatusMessage(msg, 'WAF toggle saved.', 'success');
      markPendingApply(true);
    } else {
      setStatusMessage(msg, await r.text(), 'error');
    }
  };

  document.getElementById('btn-edge-cloudflare').onclick = () => {
    const merged = Array.from(new Set(edgeLines('edge-trusted-proxies').concat(CLOUDFLARE_RANGES)));
    document.getElementById('edge-trusted-proxies').value = merged.join('\n');
    document.getElementById('edge-real-ip-header').value = 'CF-Connecting-IP';
  };

  document.getElementById('btn-edge-network-save').onclick = async () => {
    const msg = document.getElementById('edge-network-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) { setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning'); return; }
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(edgeNetworkPatch()) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadEdgeNetworkFromSettings();
      setStatusMessage(msg, 'Edge network saved. Apply HAProxy to use it.', 'success');
      markPendingApply(true);
    } else {
      setStatusMessage(msg, await r.text(), 'error');
    }
  };

  document.getElementById('btn-geoip-settings-save').onclick = async () => {
    const geoMsg = document.getElementById('security-geo-msg');
    setStatusMessage(geoMsg, '');
    if (!cachedSettings) {
      const t = 'Load saved settings on this page before saving.';
      setStatusMessage(geoMsg, t, 'warning');
      return;
    }
    const patch = {
      geoip_enabled: document.getElementById('geoip-enabled').checked,
      geoip_provider: document.getElementById('geoip-provider').value.trim().toLowerCase(),
      geoip_default_policy: document.getElementById('geoip-policy').value.trim().toLowerCase(),
      geoip_country_list: parseCountryListText(document.getElementById('geoip-countries').value),
      geoip_mmdb_path: document.getElementById('geoip-mmdb-path') ? document.getElementById('geoip-mmdb-path').value.trim() : ''
    };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadGeoIPFromSettings();
      markPendingApply(true);
      setStatusMessage(geoMsg, 'GeoIP settings saved.', 'success');
    } else {
      const err = await r.text();
      setStatusMessage(geoMsg, err, 'error');
    }
  };

  const geoipProviderEl = document.getElementById('geoip-provider');
  if (geoipProviderEl) geoipProviderEl.addEventListener('change', () => { syncGeoIPMaxMindRow(); });

  document.getElementById('btn-geoip-validate-mm').onclick = async () => {
    const out = document.getElementById('geoip-lookup-out');
    out.textContent = '';
    const pathEl = document.getElementById('geoip-mmdb-path');
    const path = pathEl ? pathEl.value.trim() : '';
    if (!path) {
      out.textContent = 'Enter MMDB path first.';
      return;
    }
    const q =
      'ip=' +
      encodeURIComponent('8.8.8.8') +
      '&nocache=1&probe_mmdb_path=' +
      encodeURIComponent(path);
    const r = await fetch('/api/v1/geoip/lookup?' + q, { headers: hdr() });
    const txt = await r.text();
    try {
      out.textContent = JSON.stringify(JSON.parse(txt), null, 2);
    } catch {
      out.textContent = txt;
    }
  };

  document.getElementById('btn-geoip-upload').onclick = async () => {
    const out = document.getElementById('geoip-lookup-out');
    const msg = document.getElementById('security-geo-msg');
    const input = document.getElementById('geoip-mmdb-file');
    const btn = document.getElementById('btn-geoip-upload');
    const file = input && input.files && input.files[0];
    out.textContent = '';
    if (!file) { setStatusMessage(msg, 'Choose a .mmdb or .tar.gz file first.', 'warning'); return; }

    const mb = (file.size / (1024 * 1024)).toFixed(1);
    setStatusMessage(msg, 'Uploading ' + file.name + ' (' + mb + ' MB)…', 'info');
    btn.disabled = true;
    try {
      // Raw body, not multipart: the server detects .mmdb vs .tar.gz from the
      // content and never trusts the file name.
      const r = await fetch('/api/v1/geoip/database', {
        method: 'POST',
        headers: hdr({ 'Content-Type': 'application/octet-stream' }),
        body: file,
      });
      const txt = await r.text();
      let data = null;
      try { data = JSON.parse(txt); } catch { /* keep raw text */ }
      out.textContent = data ? JSON.stringify(data, null, 2) : txt;
      if (!r.ok) {
        setStatusMessage(msg, 'Upload rejected — the previous database is still active.', 'error');
        return;
      }
      const pathEl = document.getElementById('geoip-mmdb-path');
      if (pathEl && data && data.path) pathEl.value = data.path;
      setStatusMessage(msg,
        'Installed ' + (data && data.database_type ? data.database_type : 'database') +
        (data && data.reloaded
          ? ' — live now, lookup cache cleared.'
          : ' — press "Save GeoIP settings" to activate this path.'),
        data && data.reloaded ? 'success' : 'warning');
      input.value = '';
      await refreshGeoIPProvidersNote();
    } catch (e) {
      setStatusMessage(msg, 'Upload failed: ' + e, 'error');
    } finally {
      btn.disabled = false;
    }
  };

  document.getElementById('btn-geoip-lookup').onclick = async () => {
    const ip = document.getElementById('geoip-lookup-ip').value.trim();
    const out = document.getElementById('geoip-lookup-out');
    out.textContent = '';
    if (!ip) { out.textContent = 'Enter an IP'; return; }
    const r = await fetch('/api/v1/geoip/lookup?ip=' + encodeURIComponent(ip), { headers: hdr() });
    const txt = await r.text();
    try { out.textContent = JSON.stringify(JSON.parse(txt), null, 2); } catch { out.textContent = txt; }
  };

