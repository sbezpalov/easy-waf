  document.getElementById('btn-pu-create').onclick = () => {
    const button = document.getElementById('btn-pu-create');
    return withFocusableBusy(button, async () => {
      const username = document.getElementById('pu-new-name').value.trim();
      const role = document.getElementById('pu-new-role').value;
      const r = await fetch('/api/v1/panel-users', { method: 'POST', headers: hdr(), body: JSON.stringify({ username, role }) });
      if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
      const j = await r.json();
      if (!j || typeof j.temporary_password !== 'string') { toast('The server returned an invalid temporary password response.', 'err'); return; }
      document.getElementById('pu-new-name').value = '';
      await oneTimeCredentialDialog(j.username, j.temporary_password, button);
      j.temporary_password = '';
      await loadPanelUsers();
      button.focus();
    });
  };

  document.getElementById('btn-apps-refresh').onclick = async () => {
    await Promise.all([loadApps(), loadProfileSelect(), loadCertOptionsForApps(), refreshEdgeStatus()]);
  };

  document.getElementById('apply').onclick = async () => {
    const btn = document.getElementById('apply');
    await withBusy(btn, async () => {
      const r = await fetch('/api/v1/apply', { method: 'POST', headers: hdr(), body: JSON.stringify({ label: 'ui' }) });
      if (r.ok) {
        toast('HAProxy config applied', 'ok');
        await refreshEdgeStatus();
        if (panelFromHash() === 'config') loadRevisions();
      } else {
        toast(await apiMessage(r), 'err');
      }
    });
  };

  function shortSha(full) {
    if (!full || full.length < 12) return full || '';
    return full.slice(0, 12);
  }

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
  }

  async function loadRevisions(preserveMessage = false) {
    const msg = document.getElementById('revisions-msg');
    const box = document.getElementById('revisions-table');
    if (!msg || !box) return;
    if (!preserveMessage) msg.textContent = '';
    tableState(box, 'loading');
    const r = await fetch('/api/v1/revisions?limit=50', { headers: hdr() });
    if (r.status === 403) { refreshSession(); return; }
    if (!r.ok) {
      tableState(box, 'error', { message: await apiMessage(r) });
      return;
    }
    const rows = await r.json();
    if (!Array.isArray(rows) || rows.length === 0) {
      tableState(box, 'empty', { message: 'No revisions yet. Run Apply after adding an application.' });
      return;
    }
    const head = '<thead><tr><th>SHA</th><th>Created</th><th>Status</th><th>Preview</th><th></th></tr></thead>';
    const body = rows.map((row) => {
      const st = row.is_current ? 'current' : 'previous';
      const rb = row.is_current ? '' : `<button type="button" class="secondary btn-rollback" data-id="${row.id}" data-sha="${esc(row.sha)}">Rollback</button>`;
      const prev = esc((row.config_snippet_preview || '').slice(0, 120));
      const dt = esc(formatHostTime(row.created_at));
      const shaFull = row.sha || '';
      return `<tr><td><code>${esc(shortSha(shaFull))}</code> ${copyBtn(shaFull)}</td><td>${dt}</td><td>${st}</td><td style="font-size:11px;max-width:14rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(row.config_snippet_preview || '')}">${prev}</td><td>${rb}</td></tr>`;
    }).join('');
    box.innerHTML = `<table>${head}<tbody>${body}</tbody></table>`;
    box.querySelectorAll('.btn-rollback').forEach((btn) => {
      btn.onclick = async () => {
        const id = btn.getAttribute('data-id');
        const sha = btn.getAttribute('data-sha');
        const okRb = await confirmDialog('Restore edge revision ' + shortSha(sha) + '?\n\nSaved applications and settings are unchanged. A later Apply or restart can replace this configuration. Review saved settings after rollback.', { danger: true, okLabel: 'Rollback' });
        if (!okRb) return;
        msg.textContent = '';
        const rr = await fetch(`/api/v1/revisions/${encodeURIComponent(id)}/rollback`, { method: 'POST', headers: hdr() });
        if (rr.ok) {
          toast('Previous edge configuration restored.', 'ok');
          markPendingApply(null);
          await refreshEdgeStatus();
          msg.textContent = 'Previous edge configuration restored. Saved applications and settings are unchanged. Their relationship to the restored edge is unknown until Apply or startup reconciliation.';
          msg.className = 'warn';
        } else {
          { const __m = await apiMessage(rr); toast(__m, 'err'); msg.textContent = __m; }
          msg.className = 'warn';
        }
        await loadRevisions(true);
      };
    });
  }

  document.getElementById('btn-revisions-refresh').onclick = () => loadRevisions();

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
      status.textContent = 'Saved ACME configuration has not loaded. Automatic renewal readiness is unknown.';
      status.className = 'warn';
      return;
    }
    const warnings = [];
    if (!(settings.acme_email || '').trim()) {
      warnings.push('ACME issuance and renewal are paused: set and save a contact email.');
    }
    if (settings.acme_staging) {
      warnings.push('Staging is enabled: new and renewed ACME certificates will not be trusted by browsers.');
    }
    status.textContent = 'Saved ACME configuration: ' + (warnings.length ? warnings.join(' ') :
      'Production ACME configured. Individual certificates can still select staging.');
    status.className = warnings.length ? 'warn' : 'dash-note';
  }

  let zabbixFirewallRead = 0;

  async function loadZabbixFirewallStatus() {
    const status = document.getElementById('zabbix-firewall-status');
    const read = ++zabbixFirewallRead;
    if (currentRole !== 'admin') {
      status.textContent = 'Administrator access is required to read the managed Zabbix rule.';
      return;
    }
    let rule;
    try {
      const response = await fetch('/api/v1/host/firewall', { headers: hdr(), cache: 'no-store' });
      if (response.ok) rule = (await response.json()).zabbix_agent_rule;
    } catch (_) { /* report unavailable */ }
    if (read !== zabbixFirewallRead || currentRole !== 'admin') return;
    status.textContent = rule === true ? 'Managed Zabbix rule: present.'
      : rule === false ? 'Managed Zabbix rule: absent.' : 'Managed Zabbix rule: unavailable.';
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
    security.textContent = 'Loading saved settings…';
    if (sm) {
      sm.textContent = '';
      sm.className = 'warn';
    }
    if (cm) {
      cm.textContent = '';
      cm.className = 'warn';
    }
    if (csm) {
      csm.textContent = '';
      csm.className = 'warn';
    }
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
      [sm, cm, csm, security].forEach((message) => {
        if (message) message.textContent = 'Could not load settings. Use the load button on this page to retry.';
      });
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
    security.textContent = '';
    if (sm) {
      sm.textContent = 'Loaded from server.';
      sm.className = 'ok';
    }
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
    if (!msg || !tbody) return;
    msg.textContent = '';
    const counters = {total: 'total', valid: 'valid', expiring: 'expiring_soon', expired: 'expired'};
    for (const id of Object.keys(counters)) document.getElementById('cert-sum-' + id).textContent = '—';
    tbody.innerHTML = '<tr><td colspan="6" class="dash-note">Loading…</td></tr>';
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
      tbody.innerHTML = '';
      msg.className = 'warn';
      msg.textContent = 'Certificate inventory unavailable. Use Refresh list to retry.' +
        (err instanceof SyntaxError ? '' : ' ' + err.message);
      return;
    }
    if (generation !== certInventoryGeneration) return;
    for (const [id, key] of Object.entries(counters)) {
      document.getElementById('cert-sum-' + id).textContent = String(j[key]);
    }
    const rows = j.certificates;
    tbody.innerHTML = '';
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td colspan="6"><span class="dash-note">No certificates yet.</span></td>';
      tbody.appendChild(tr);
      return;
    }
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
      actions.push('<button type="button" class="secondary" data-cert-action="delete">Delete</button>');
      const tr = document.createElement('tr');
      tr.innerHTML =
        '<td><code>' + esc(c.primary_domain || '') + '</code></td>' +
        '<td><code>' + esc(c.mode || '') + '</code></td>' +
        '<td>' + certStatusPillHTML(c.status || '', certFailedTitle(c)) + '</td>' +
        '<td><code>' + esc(formatHostTime(c.not_after)) + '</code></td>' +
        '<td>' + (c.days_remaining == null ? '—' : esc(String(c.days_remaining))) + '</td>' +
        '<td class="row" style="gap:0.35rem;flex-wrap:wrap">' + actions.join(' ') + '</td>';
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
        status.className = 'warn';
        status.textContent = message;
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
  let blockedGen = 0;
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
    if (status) status.textContent = message || 'Choose filters and load a journal snapshot.';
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
    if (status && hostJournalLoaded) status.textContent = 'Filters changed. Load a new snapshot to refresh the output.';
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
    status.textContent = 'Loading ' + request.unit + '…';
    let response, text;
    try {
      response = await fetch('/api/v1/host/journal?' + request.query, {headers: hdr()});
      text = await response.text();
    } catch (_) {
      if (gen !== hostJournalGen) return;
      output.textContent = 'Journal unavailable.';
      status.textContent = 'The journal could not be loaded because the API is unavailable.';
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
      status.textContent = payload && (payload.error || payload.message) || text || ('HTTP ' + response.status);
      return;
    }
    if (!payload || typeof payload.log !== 'string') {
      output.textContent = 'Journal unavailable.';
      status.textContent = 'The journal API returned an invalid response.';
      return;
    }
    hostJournalLoaded = true;
    const count = hostJournalLineCount(payload.log);
    if (count === 0) {
      output.textContent = 'No journal entries matched these filters.';
      status.textContent = 'Loaded ' + request.unit + ': no matching entries.';
      return;
    }
    output.textContent = payload.log;
    status.textContent = 'Loaded ' + count + ' line' + (count === 1 ? '' : 's') + ' from ' + request.unit + '. This is a read-only snapshot.';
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

  async function loadBlocked() {
    const errEl = document.getElementById('blocked-err');
    const tbody = document.getElementById('blocked-tbody');
    if (!tbody || panelFromHash() !== 'logs') return;
    const gen = ++blockedGen;
    const total = document.getElementById('blocked-total');
    const ruleRows = document.getElementById('blocked-rules');
    const ipRows = document.getElementById('blocked-ips');
    const hostRows = document.getElementById('blocked-hosts');
    errEl.textContent = '';
    total.textContent = '';
    ruleRows.replaceChildren();
    ipRows.replaceChildren();
    hostRows.replaceChildren();
    tbody.innerHTML = '<tr><td colspan="6" class="dash-note">Loading…</td></tr>';
    const period = document.getElementById('blocked-period').value;
    let data;
    try {
      const r = await fetch('/api/v1/security/blocked?period=' + encodeURIComponent(period), { headers: hdr() });
      if (gen !== blockedGen) return;
      if (r.status === 401) { setTok(''); refreshSession(); return; }
      if (!r.ok) {
        const message = await apiMessage(r);
        if (gen !== blockedGen) return;
        tbody.replaceChildren();
        errEl.textContent = message;
        return;
      }
      data = await r.json();
    } catch (e) {
      if (gen !== blockedGen) return;
      tbody.innerHTML = '';
      errEl.textContent = 'Request failed: ' + (e && e.message ? e.message : String(e));
      return;
    }
    if (gen !== blockedGen) return;
    const sum = data.summary || {};
    const events = Array.isArray(data.events) ? data.events : [];
    total.textContent = (sum.total || 0) + ' blocked' +
      (data.truncated ? ' (newest journal entries only)' : '') +
      (events.length < sum.total ? '. Showing the latest ' + events.length + '.' : '');
    const rows = (list, fmt) => (list || []).map(fmt).join('') || '<tr><td class="dash-note">—</td></tr>';
    ruleRows.innerHTML = rows(sum.by_rule, (c) =>
      '<tr><td>' + esc(blockedRuleLabel(c.key)) + '</td><td>' + c.count + '</td></tr>');
    ipRows.innerHTML = rows(sum.top_ips, (c) =>
      '<tr><td><code>' + esc(c.key) + '</code></td><td>' + esc(c.country || '') + '</td><td>' + c.count +
      '</td><td><button type="button" class="secondary" data-block-ip="' + esc(c.key) + '">Blacklist</button></td></tr>');
    hostRows.innerHTML = rows(sum.top_hosts, (c) =>
      '<tr><td>' + esc(c.key) + '</td><td>' + c.count + '</td></tr>');
    const empty = data.truncated ? 'No blocked requests in the available journal sample.' : 'Nothing blocked in this period.';
    tbody.innerHTML = events.map((ev) =>
      '<tr><td>' + esc(formatHostTime(ev.time)) + '</td><td><code>' + esc(ev.client_ip) + '</code></td><td>' +
      esc(ev.host || '—') + '</td><td><code>' + esc((ev.method || '') + ' ' + (ev.path || '')) + '</code></td><td>' +
      ev.status + '</td><td>' + esc(blockedRuleLabel(ev.rule)) + '</td></tr>').join('') ||
      '<tr><td colspan="6" class="dash-note">' + empty + '</td></tr>';
  }

  function policyMatchesHost() {
    return new URLSearchParams(location.hash.split('?')[1] || '').get('host') || '';
  }

  async function loadPolicyMatches() {
    if (panelFromHash() !== 'logs') return;
    const tbody = document.getElementById('policy-matches-tbody');
    const status = document.getElementById('policy-matches-status');
    const period = document.getElementById('policy-matches-period').value;
    const gen = ++policyMatchesGen;
    status.textContent = 'Loading…';
    tbody.replaceChildren();
    try {
      const query = new URLSearchParams({period});
      const host = policyMatchesHost();
      if (host) query.set('host', host);
      const response = await fetch('/api/v1/security/policy-matches?' + query, { headers: hdr() });
      if (gen !== policyMatchesGen) return;
      if (response.status === 401) { setTok(''); refreshSession(); return; }
      if (!response.ok) throw new Error(await apiMessage(response));
      const data = await response.json();
      if (gen !== policyMatchesGen) return;
      tbody.innerHTML = data.events.map((event) => {
        const matches = event.matches.map((match) => esc(match.id) + ' (' + esc(match.action) + ')').join(', ');
        return '<tr><td>' + esc(formatHostTime(event.time)) + '</td><td>' + esc(event.host) +
          '</td><td>' + matches + '</td><td>' + esc(String(event.status)) + '</td></tr>';
      }).join('');
      if (data.events.length === 0) {
        status.textContent = data.truncated ? 'No matches in the available journal sample.' : 'No matches in this period.';
      } else {
        status.textContent = 'Showing ' + data.events.length +
          (data.truncated ? ' most recent requests with matches.' : ' requests with matches.');
      }
    } catch (error) {
      if (gen === policyMatchesGen) status.textContent = error.message || 'Could not load publication rule matches.';
    }
  }

  async function loadAuditPage(reset) {
    const errEl = document.getElementById('audit-err');
    const tbody = document.getElementById('audit-tbody');
    const moreBtn = document.getElementById('btn-audit-more');
    const shownEl = document.getElementById('audit-shown');
    if (!tbody || !errEl) return;
    if (document.getElementById('view-app').classList.contains('hidden')) return;
    if (panelFromHash() !== 'logs') return;

    const sel = document.getElementById('audit-filter-action');
    const actionVal = sel && sel.value !== 'all' ? sel.value : '';

    if (reset) auditGen++;
    const gen = auditGen;
    if (reset) {
      auditShown = 0;
      auditBeforeId = 0;
      tbody.innerHTML = '<tr><td colspan="5" class="dash-note">Loading…</td></tr>';
    }

    errEl.textContent = '';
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
      if (gen !== auditGen) return;
      if (reset) tbody.innerHTML = '';
      else if (moreBtn) moreBtn.disabled = auditBeforeId === 0;
      errEl.textContent = 'Request failed: ' + (e && e.message ? e.message : String(e));
      return;
    }
    if (gen !== auditGen) return; // superseded by a reset
    if (r.status === 401) {
      setTok('');
      refreshSession();
      return;
    }
    if (!r.ok) {
      const msg = await apiMessage(r);
      if (gen !== auditGen) return;
      if (reset) tbody.innerHTML = '';
      else if (moreBtn) moreBtn.disabled = auditBeforeId === 0; // allow a retry
      errEl.textContent = msg;
      return;
    }
    const data = await r.json().catch(() => null);
    if (gen !== auditGen) return;
    if (!data || typeof data !== 'object') {
      // Unreadable reply: keep the list and cursor, allow a retry.
      if (reset) tbody.innerHTML = '';
      else if (moreBtn) moreBtn.disabled = auditBeforeId === 0;
      errEl.textContent = 'Unexpected response from the server';
      return;
    }
    const entries = Array.isArray(data.entries) ? data.entries : [];
    const hasMore = data.has_more === true;

    if (reset && entries.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="dash-note">No audit entries yet.</td></tr>';
      auditShown = 0;
      if (shownEl) shownEl.textContent = 'Showing 0';
      if (moreBtn) moreBtn.disabled = true;
      return;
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
      c4.style.maxWidth = '28rem';
      c4.style.wordBreak = 'break-word';
      c4.style.fontSize = '0.8rem';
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
  }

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
    document.getElementById('dash-haproxy-err').textContent = '';
    document.getElementById('dash-attention-list').innerHTML = stateView('loading', 'Checking current data…');
    document.getElementById('dash-status').dataset.state = 'loading';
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
    if (errEl) errEl.textContent = '';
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
            esc(backend.health || 'Unknown') + '</td><td>' +
            (backend.sessions_cur != null ? esc(String(backend.sessions_cur)) : 'Unknown') +
            '</td><td style="font-size:0.85rem">' + servers + '</td></tr>';
        }).join('');
        table.innerHTML = '<div class="table-scroll"><table><thead><tr><th>Backend</th><th>Runtime status</th><th>Health field</th><th>Sessions</th><th>Servers</th></tr></thead><tbody>' +
          rows + '</tbody></table></div>';
      }
    } else {
      failures.push('HAProxy runtime (' + (runtimeResult.failure || runtime?.error || 'invalid response') + ')');
      table.innerHTML = stateView('offline', 'HAProxy runtime is unavailable. Use Refresh after checking the stats socket and API logs.');
    }

    if (failures.length && errEl) errEl.textContent = failures.join(' · ');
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
      if (sm) {
        sm.textContent = '';
        sm.className = 'warn';
      }
      if (!cachedSettings) {
        if (sm) sm.textContent = 'Use Load from server first.';
        return;
      }
      const patch = { prometheus_enabled: !!document.getElementById('prometheus-enabled').checked };
      const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
      if (!r.ok) {
        if (sm) sm.textContent = await r.text();
        return;
      }
      cachedSettings = await r.json();
      if (sm) {
        sm.textContent = 'Prometheus toggle saved.';
        sm.className = 'ok';
      }
    };
  }
  const btnZabbixFw = document.getElementById('btn-zabbix-firewall-apply');
  if (btnZabbixFw) {
    btnZabbixFw.onclick = async () => {
      const sm = document.getElementById('settings-msg');
      if (sm) {
        sm.textContent = '';
        sm.className = 'warn';
      }
      if (!cachedSettings) {
        if (sm) sm.textContent = 'Use Load from server first.';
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
        if (sm) sm.textContent = __m;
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
        if (sm) { sm.textContent = msg; sm.className = 'ok'; }
        toast(msg, 'ok');
        return;
      }
      if (!j || !j.token || !j.operation_id || !j.expires_at) {
        clearHostRollbackCapability();
        if (sm) {
          sm.textContent = 'Applied, but the confirmation capability could not be verified. Waiting for the server safety rollback.';
          sm.className = 'warn';
        }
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
        if (sm) {
          sm.textContent = 'Safety window expired. Verifying the current configuration.';
          sm.className = 'warn';
        }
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
          if (session === sessionGeneration) message.textContent = detail;
          return;
        }
        saved = await response.json();
        if (typeof saved?.acme_staging !== 'boolean') throw new Error('Invalid settings response');
      } catch (_) {
        if (session === sessionGeneration) message.textContent = 'Save outcome unknown. Load saved settings before retrying.';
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
      if (sm) {
        sm.textContent = '';
        sm.className = 'warn';
      }
      if (!cachedSettings) {
        if (sm) sm.textContent = 'Use Load from server first.';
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
        sm.textContent = hasNewDraft ? 'Notifications saved. The token entered during save is still a draft.' : 'Notifications saved.';
        sm.className = 'ok';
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
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    if (!cachedSettings) {
      if (msg) msg.textContent = 'Load saved settings on this page before saving.';
      return;
    }
    if (!document.getElementById('acme-email').checkValidity()) {
      if (msg) msg.textContent = 'Enter a valid email address.';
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
      if (msg) {
        msg.textContent = 'ACME saved.';
        msg.className = 'ok';
      }
    } else if (msg) {
      msg.textContent = await r.text();
    }
  };

  document.getElementById('btn-cs-settings-save').onclick = async () => {
    const msg = document.getElementById('cs-settings-msg');
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    if (!cachedSettings) {
      if (msg) msg.textContent = 'Load saved settings on this page before saving.';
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
      if (msg) {
        msg.textContent = hasNewDraft ? 'CrowdSec settings saved. The key entered during save is still a draft.' : 'CrowdSec settings saved.';
        msg.className = 'ok';
      }
    });
  };

  document.getElementById('btn-waf-security-save').onclick = async () => {
    const msg = document.getElementById('waf-security-msg');
    msg.textContent = '';
    if (!cachedSettings) { msg.textContent = 'Load saved settings on this page before saving.'; return; }
    const patch = { waf_basic_rules_enabled: document.getElementById('waf-basic-enabled').checked };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      msg.textContent = 'WAF toggle saved.';
      msg.className = 'ok';
      markPendingApply(true);
    } else {
      msg.textContent = await r.text();
      msg.className = 'warn';
    }
  };

  document.getElementById('btn-edge-cloudflare').onclick = () => {
    const merged = Array.from(new Set(edgeLines('edge-trusted-proxies').concat(CLOUDFLARE_RANGES)));
    document.getElementById('edge-trusted-proxies').value = merged.join('\n');
    document.getElementById('edge-real-ip-header').value = 'CF-Connecting-IP';
  };

  document.getElementById('btn-edge-network-save').onclick = async () => {
    const msg = document.getElementById('edge-network-msg');
    msg.textContent = '';
    msg.className = 'warn';
    if (!cachedSettings) { msg.textContent = 'Load saved settings on this page before saving.'; return; }
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(edgeNetworkPatch()) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadEdgeNetworkFromSettings();
      msg.textContent = 'Edge network saved. Apply HAProxy to use it.';
      msg.className = 'ok';
      markPendingApply(true);
    } else {
      msg.textContent = await r.text();
    }
  };

  document.getElementById('btn-geoip-settings-save').onclick = async () => {
    const geoMsg = document.getElementById('security-geo-msg');
    if (geoMsg) geoMsg.textContent = '';
    if (!cachedSettings) {
      const t = 'Load saved settings on this page before saving.';
      if (geoMsg) geoMsg.textContent = t;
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
      if (geoMsg) {
        geoMsg.textContent = 'GeoIP settings saved.';
        geoMsg.className = 'ok';
      }
    } else {
      const err = await r.text();
      if (geoMsg) {
        geoMsg.textContent = err;
        geoMsg.className = 'warn';
      }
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
    if (!file) { msg.textContent = 'Choose a .mmdb or .tar.gz file first.'; return; }

    const mb = (file.size / (1024 * 1024)).toFixed(1);
    msg.textContent = 'Uploading ' + file.name + ' (' + mb + ' MB)…';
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
        msg.textContent = 'Upload rejected — the previous database is still active.';
        return;
      }
      const pathEl = document.getElementById('geoip-mmdb-path');
      if (pathEl && data && data.path) pathEl.value = data.path;
      msg.textContent =
        'Installed ' + (data && data.database_type ? data.database_type : 'database') +
        (data && data.reloaded
          ? ' — live now, lookup cache cleared.'
          : ' — press "Save GeoIP settings" to activate this path.');
      input.value = '';
      await refreshGeoIPProvidersNote();
    } catch (e) {
      msg.textContent = 'Upload failed: ' + e;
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

  document.getElementById('btn-certs').onclick = () => { loadCertDashboard(); };

  function csOut(obj) {
    document.getElementById('crowdsec-out').textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  }

  async function loadCrowdsecDecisionsTable() {
    const wrap = document.getElementById('cs-decisions-table-wrap');
    const msg = document.getElementById('cs-decisions-msg');
    if (!wrap) return;
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    tableState(wrap, 'loading');
    const r = await fetch('/api/v1/integrations/crowdsec/decisions', { headers: hdr() });
    if (r.status === 401 || r.status === 403) {
      if (r.status === 401) setTok('');
      refreshSession();
      return;
    }
    if (!r.ok) {
      tableState(wrap, 'error', { message: await apiMessage(r) });
      return;
    }
    const txt = await r.text();
    let arr = [];
    try {
      const j = JSON.parse(txt);
      if (Array.isArray(j)) arr = j;
      else if (j && Array.isArray(j.data)) arr = j.data;
    } catch (_) {
      tableState(wrap, 'error', { message: 'Invalid JSON from decisions API' });
      return;
    }
    if (!arr.length) {
      tableState(wrap, 'empty', { message: 'No active decisions (or LAPI not connected).' });
      return;
    }
    const rows = arr.map((d) => {
      const id = d.id != null ? String(d.id) : '';
      const ip = d.value != null ? String(d.value) : '';
      const typ = esc(d.type || '');
      const typRaw = (d.type || '').toLowerCase();
      const isWL = typRaw === 'whitelist';
      const btnLabel = isWL ? 'Remove' : 'Unban';
      const scen = esc(d.scenario || '');
      const dur = esc(d.duration || d.decision || '');
      const exp = esc(formatHostTime(d.expires_at || d.until));
      return (
        '<tr><td><code>' + esc(id) + '</code></td><td><code>' + esc(ip) + '</code></td><td>' + typ + '</td><td>' + scen +
        '</td><td>' + dur + '</td><td>' + exp + '</td><td><button type="button" class="secondary cs-unban" data-id="' +
        esc(id) + '" data-ip="' + esc(ip) + '" data-wl="' + (isWL ? '1' : '0') + '">' + btnLabel + '</button></td></tr>'
      );
    }).join('');
    wrap.innerHTML =
      '<table><thead><tr><th>ID</th><th>Value (IP)</th><th>Type</th><th>Scenario</th><th>Duration</th><th>Expires</th><th></th></tr></thead><tbody>' +
      rows +
      '</tbody></table>';
  }

  let fail2banGeneration = 0;
  async function loadFail2banOverview() {
    const generation = ++fail2banGeneration;
    const session = sessionGeneration;
    const current = () => generation === fail2banGeneration && session === sessionGeneration;
    const msg = document.getElementById('f2b-status-msg');
    const wrap = document.getElementById('f2b-jails-wrap');
    const jailSel = document.getElementById('f2b-unban-jail');
    const unban = document.getElementById('btn-f2b-unban');
    const placeholder = '<option value="">Select a jail</option>';
    jailSel.disabled = unban.disabled = true;
    jailSel.innerHTML = placeholder;
    msg.textContent = 'Loading Fail2Ban jails…';
    msg.className = 'warn';
    tableState(wrap, 'loading');
    let j;
    try {
      const r = await fetch('/api/v1/integrations/fail2ban', {headers: hdr()});
      if (!r.ok) throw new Error('HTTP ' + r.status);
      j = await r.json();
      if (typeof j?.status?.running !== 'boolean' || !Array.isArray(j.jails) ||
          !j.jails.every(row => typeof row?.name === 'string' && row.name &&
            (row.unavailable === true || Array.isArray(row.banned_ips)))) throw new Error('Invalid jail list');
    } catch (error) {
      if (!current()) return;
      msg.textContent = 'Jail list unavailable. Select Refresh jails to retry.';
      tableState(wrap, 'error', {message: error.message});
      return;
    }
    if (!current()) return;
    const st = j.status;
    if (msg) {
      if (st.running) {
        msg.textContent = 'Daemon: running (' + (st.message || 'pong') + ')';
        msg.className = 'ok';
      } else {
        msg.textContent = 'Daemon: ' + (st.message || 'not running');
        msg.className = 'warn';
      }
    }
    const jails = st.running ? j.jails : [];
    const available = jails.filter(row => !row.unavailable);
    if (available.length < jails.length) {
      msg.textContent += ' Some jail details are unavailable. Refresh jails to retry.';
      msg.className = 'warn';
    }
    jailSel.innerHTML = placeholder + available.map(x => '<option value="' + esc(x.name) + '">' + esc(x.name) + '</option>').join('');
    jailSel.disabled = unban.disabled = !available.length;
    if (!jails.length) {
      tableState(wrap, st.running ? 'empty' : 'error', { message: st.running ? 'No jails configured.' : 'Jail details unavailable.' });
      return;
    }
    const rows = jails.map((jail) => {
      if (jail.unavailable) return '<tr><td><code>' + esc(jail.name) + '</code></td><td colspan="2">Unavailable</td></tr>';
      const ips = Array.isArray(jail.banned_ips) ? jail.banned_ips : [];
      const ipCells = ips.length
        ? ips.map((ip) =>
            '<code>' + esc(ip) + '</code> <button type="button" class="secondary f2b-unban-row" data-jail="' +
            esc(jail.name) + '" data-ip="' + esc(ip) + '">Unban</button>'
          ).join('<br />')
        : '<span class="dash-note">none</span>';
      return '<tr><td><code>' + esc(jail.name) + '</code></td><td>' + ips.length + '</td><td>' + ipCells + '</td></tr>';
    }).join('');
    wrap.innerHTML =
      '<table><thead><tr><th>Jail</th><th>Banned</th><th>IPs</th></tr></thead><tbody>' + rows + '</tbody></table>';
  }

  document.getElementById('btn-f2b-refresh').onclick = () => { void loadFail2banOverview(); };

  (function bindFail2banUnban() {
    const wrap = document.getElementById('f2b-jails-wrap');
    if (wrap) {
      wrap.addEventListener('click', async (ev) => {
        const btn = ev.target && ev.target.closest && ev.target.closest('button.f2b-unban-row');
        if (!btn) return;
        const jail = btn.getAttribute('data-jail');
        const ip = btn.getAttribute('data-ip');
        if (!jail || !ip) return;
        await confirmFail2banUnban(btn, jail, ip);
      });
    }
  })();

  async function confirmFail2banUnban(button, jail, ip) {
    const generation = fail2banGeneration;
    const session = sessionGeneration;
    return withFocusableBusy(button, async () => {
      const ok = await confirmDialog('Unban ' + ip + ' from jail ' + jail + '?', {okLabel: 'Unban'});
      if (!ok || session !== sessionGeneration) return false;
      if (generation !== fail2banGeneration) {
        document.getElementById('f2b-unban-msg').textContent = 'The jail list changed. Review it before unbanning.';
        return false;
      }
      return postFail2banUnban(jail, ip);
    });
  }

  async function postFail2banUnban(jail, ip) {
    const msg = document.getElementById('f2b-unban-msg');
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    const session = sessionGeneration;
    const r = await fetch('/api/v1/integrations/fail2ban/unban', {
      method: 'POST',
      headers: hdr(),
      body: JSON.stringify({ jail: jail, ip: ip })
    }).catch(() => null);
    if (session !== sessionGeneration) return false;
    if (!r) {
      msg.textContent = 'Unban outcome unknown. Check the refreshed jail list before retrying.';
      await loadFail2banOverview();
      return false;
    }
    if (!r.ok) {
      if (msg) msg.textContent = await r.text().catch(() => r.statusText);
      return;
    }
    if (msg) {
      msg.textContent = 'Unban OK.';
      msg.className = 'ok';
    }
    await loadFail2banOverview();
    return true;
  }

  document.getElementById('btn-f2b-unban').onclick = async () => {
    const jailEl = document.getElementById('f2b-unban-jail');
    const ipEl = document.getElementById('f2b-unban-ip');
    const jail = jailEl ? jailEl.value : '';
    const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
    if (!jail || !ip) {
      const msg = document.getElementById('f2b-unban-msg');
      if (msg) msg.textContent = 'Select jail and enter IP.';
      return;
    }
    if (await confirmFail2banUnban(document.getElementById('btn-f2b-unban'), jail, ip) && ipEl.value.trim() === ip) ipEl.value = '';
  };

  document.getElementById('btn-cs-ping').onclick = async () => {
    const r = await fetch('/api/v1/integrations/crowdsec', { headers: hdr() });
    csOut(await r.json().catch(() => ({})));
  };
  document.getElementById('btn-cs-dec').onclick = () => {
    void loadCrowdsecDecisionsTable();
  };

  (function bindCrowdsecDecisionActions() {
    const wrap = document.getElementById('cs-decisions-table-wrap');
    if (!wrap) return;
    wrap.addEventListener('click', async (ev) => {
      const btn = ev.target && ev.target.closest && ev.target.closest('button.cs-unban');
      if (!btn) return;
      const id = btn.getAttribute('data-id');
      const ip = btn.getAttribute('data-ip') || '';
      if (!id) return;
      const isWL = btn.getAttribute('data-wl') === '1';
      const verb = isWL ? 'whitelist entry' : 'ban';
      const okRm = await confirmDialog('Remove ' + verb + ' for ' + ip + '? Decision ID: ' + id, { danger: true, okLabel: 'Remove' });
      if (!okRm) return;
      const msg = document.getElementById('cs-decisions-msg');
      if (msg) {
        msg.textContent = '';
        msg.className = 'warn';
      }
      await withBusy(btn, async () => {
        const r = await fetch('/api/v1/integrations/crowdsec/decisions/' + encodeURIComponent(id), {
          method: 'DELETE',
          headers: hdr()
        });
        if (!r.ok) {
          { const __m = await apiMessage(r); toast(__m, 'err'); if (msg) msg.textContent = __m; }
          return;
        }
        toast('Decision removed.', 'ok');
        await loadCrowdsecDecisionsTable();
      });
    });
  })();

  document.getElementById('btn-cs-allow').onclick = async () => {
    const msg = document.getElementById('cs-allow-msg');
    const ipEl = document.getElementById('cs-allow-ip');
    const reasonEl = document.getElementById('cs-allow-reason');
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
    if (!ip) {
      if (msg) msg.textContent = 'Enter an IP address.';
      return;
    }
    const reason = reasonEl && reasonEl.value.trim() ? reasonEl.value.trim() : 'manual allowlist from UI';
    const body = { ip: ip, type: 'whitelist', duration: 'permanent', reason: reason };
    const r = await fetch('/api/v1/integrations/crowdsec/decisions', {
      method: 'POST',
      headers: hdr(),
      body: JSON.stringify(body)
    });
    if (!r.ok) {
      if (msg) msg.textContent = await apiMessage(r);
      return;
    }
    if (msg) {
      msg.textContent = 'Whitelist submitted.';
      msg.className = 'ok';
    }
    if (ipEl) ipEl.value = '';
    if (reasonEl) reasonEl.value = '';
    await loadCrowdsecDecisionsTable();
  };

  document.getElementById('btn-cs-ban').onclick = async () => {
    const banBtn = document.getElementById('btn-cs-ban');
    await withBusy(banBtn, async () => {
      const msg = document.getElementById('cs-ban-msg');
      const ipEl = document.getElementById('cs-ban-ip');
      const durEl = document.getElementById('cs-ban-duration');
      const reasonEl = document.getElementById('cs-ban-reason');
      if (msg) {
        msg.textContent = '';
        msg.className = 'warn';
      }
      const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
      if (!ip) {
        if (msg) msg.textContent = 'Enter an IP address.';
        return;
      }
      const duration = durEl ? durEl.value : '24h';
      const reason = reasonEl && reasonEl.value.trim() ? reasonEl.value.trim() : 'manual ban from UI';
      const body = { ip: ip, type: 'ban', duration: duration, reason: reason };
      const r = await fetch('/api/v1/integrations/crowdsec/decisions', {
        method: 'POST',
        headers: hdr(),
        body: JSON.stringify(body)
      });
      if (!r.ok) {
        { const __m = await apiMessage(r); toast(__m, 'err'); if (msg) msg.textContent = __m; }
        return;
      }
      toast('Ban submitted.', 'ok');
      if (msg) {
        msg.textContent = 'Ban submitted.';
        msg.className = 'ok';
      }
      if (ipEl) ipEl.value = '';
      if (reasonEl) reasonEl.value = '';
      await loadCrowdsecDecisionsTable();
    });
  };

  let managementTLSGeneration = 0;
  function clearManagementTLSForm() {
    managementTLSGeneration++;
    clearSystemIdentity();
    document.getElementById('tls-cert').value = '';
    document.getElementById('tls-key').value = '';
    document.getElementById('tls-msg').textContent = '';
    document.getElementById('btn-tls-save').disabled = false;
  }

  document.getElementById('btn-tls-save').onclick = async (event) => {
    const button = event.currentTarget;
    if (button.disabled) return;
    const generation = managementTLSGeneration;
    const cert = document.getElementById('tls-cert');
    const key = document.getElementById('tls-key');
    const msg = document.getElementById('tls-msg');
    const body = {certificate_pem: cert.value, private_key_pem: key.value};
    msg.textContent = 'Installing management certificate…';
    button.disabled = true;
    try {
      const r = await fetch('/api/v1/settings/management-tls', {method: 'PUT', headers: hdr(), body: JSON.stringify(body)});
      if (!r.ok) {
        const reason = await apiMessage(r);
        if (generation === managementTLSGeneration) msg.textContent = reason;
        return;
      }
      if (generation !== managementTLSGeneration) return;
      if (cert.value === body.certificate_pem) cert.value = '';
      if (key.value === body.private_key_pem) key.value = '';
      msg.textContent = 'Management certificate installed. Reconnect over HTTPS to verify it.';
    } catch (_) {
      if (generation === managementTLSGeneration) msg.textContent = 'Could not confirm installation. Check the certificate over HTTPS before retrying.';
    } finally {
      if (generation === managementTLSGeneration) button.disabled = false;
    }
  };

  document.getElementById('btn-ipbl-fetch-cidrs-save').onclick = async () => {
    const msg = document.getElementById('ipbl-fetch-cidrs-msg');
    if (msg) msg.textContent = '';
    if (!cachedSettings) {
      if (msg) msg.textContent = 'Load saved settings on this page before saving.';
      return;
    }
    const patch = { ipbl_fetch_allowed_cidrs: parseIpblFetchCIDRsTextarea() };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadIpblFetchCIDRsFromSettings();
      if (msg) {
        msg.textContent = 'Trusted CIDRs saved.';
        msg.className = 'ok';
      }
    } else if (msg) {
      msg.textContent = await r.text();
      msg.className = 'warn';
    }
  };

  document.getElementById('btn-ipbl-load').onclick = async () => {
    const box = document.getElementById('ipbl-table');
    document.getElementById('ipbl-msg').textContent = '';
    tableState(box, 'loading');
    const r = await fetch('/api/v1/ipbl/local', { headers: hdr() });
    const txt = await r.text();
    let j = [];
    try { j = JSON.parse(txt); } catch (_) { j = {}; }
    if (!r.ok) {
      tableState(box, 'error', { message: (j && j.error) || txt || r.statusText });
      document.getElementById('ipbl-msg').textContent = (j && j.error) || txt;
      return;
    }
    const list = Array.isArray(j) ? j : [];
    if (!list.length) {
      tableState(box, 'empty', { message: 'No local blacklist entries. Add a CIDR below.' });
      return;
    }
    const escLocal = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
    const rows = list.map((e) => `<tr><td><code>${escLocal(e.cidr)}</code></td><td>${escLocal(e.note)}</td><td>${e.enabled ? 'yes' : 'no'}</td><td><button type="button" class="secondary" data-ipbl-del="${escLocal(e.id)}" data-rule-value="${escLocal(e.cidr)}">Delete</button></td></tr>`).join('');
    box.innerHTML = `<table><thead><tr><th>CIDR</th><th>Note</th><th>Enabled</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
    box.querySelectorAll('[data-ipbl-del]').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        if (!(await confirmProtectiveRuleChange('blacklist-delete', btn.getAttribute('data-rule-value')))) return;
        const id = btn.getAttribute('data-ipbl-del');
        const d = await fetch('/api/v1/ipbl/local/' + encodeURIComponent(id), { method: 'DELETE', headers: hdr() });
        if (!d.ok) { const __m = await apiMessage(d); toast(__m, 'err'); document.getElementById('ipbl-msg').textContent = __m; return; }
        markPendingApply(true);
        document.getElementById('btn-ipbl-load').click();
        document.getElementById('btn-ipbl-load').focus();
      });
    });
  };
  document.getElementById('btn-ipbl-sync').onclick = async () => {
    document.getElementById('ipbl-msg').textContent = '';
    const r = await fetch('/api/v1/ipbl/sync', { method: 'POST', headers: hdr(), body: '{}' });
    if (r.ok) {
      markPendingApply(true);
      document.getElementById('ipbl-msg').textContent = 'Sync OK (map updated).';
    } else {
      document.getElementById('ipbl-msg').textContent = await r.text();
    }
  };
  document.getElementById('btn-ipbl-add').onclick = async () => {
    document.getElementById('ipbl-msg').textContent = '';
    const body = {
      cidr: document.getElementById('ipbl-cidr').value.trim(),
      note: document.getElementById('ipbl-note').value.trim(),
      enabled: true
    };
    const r = await fetch('/api/v1/ipbl/local', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); document.getElementById('ipbl-msg').textContent = __m; return; } 
    markPendingApply(true);
    document.getElementById('ipbl-cidr').value = '';
    document.getElementById('ipbl-note').value = '';
    document.getElementById('btn-ipbl-load').click();
  };

  document.getElementById('btn-ipwl-load').onclick = async () => {
    const box = document.getElementById('ipwl-table');
    document.getElementById('ipwl-msg').textContent = '';
    tableState(box, 'loading');
    const r = await fetch('/api/v1/ipwl/local', { headers: hdr() });
    const txt = await r.text();
    let j = [];
    try { j = JSON.parse(txt); } catch (_) { j = {}; }
    if (!r.ok) {
      tableState(box, 'error', { message: (j && j.error) || txt || r.statusText });
      return;
    }
    const list = Array.isArray(j) ? j : [];
    if (!list.length) {
      tableState(box, 'empty', { message: 'No allowlist entries. Add a trusted CIDR below.' });
      return;
    }
    const escLocal = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
    const rows = list.map((e) => `<tr><td><code>${escLocal(e.cidr)}</code></td><td>${escLocal(e.comment)}</td><td><button type="button" class="secondary" data-ipwl-del="${escLocal(e.id)}" data-rule-value="${escLocal(e.cidr)}">Delete</button></td></tr>`).join('');
    box.innerHTML = `<table><thead><tr><th>CIDR</th><th>Comment</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
    box.querySelectorAll('[data-ipwl-del]').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        if (!(await confirmProtectiveRuleChange('allowlist-delete', btn.getAttribute('data-rule-value')))) return;
        const id = btn.getAttribute('data-ipwl-del');
        const d = await fetch('/api/v1/ipwl/local/' + encodeURIComponent(id), { method: 'DELETE', headers: hdr() });
        if (!d.ok) { const __m = await apiMessage(d); toast(__m, 'err'); document.getElementById('ipwl-msg').textContent = __m; return; }
        markPendingApply(true);
        document.getElementById('btn-ipwl-load').click();
        document.getElementById('btn-ipwl-load').focus();
      });
    });
  };
  document.getElementById('btn-ipwl-add').onclick = async () => {
    document.getElementById('ipwl-msg').textContent = '';
    const body = {
      cidr: document.getElementById('ipwl-cidr').value.trim(),
      comment: document.getElementById('ipwl-comment').value.trim()
    };
    const r = await fetch('/api/v1/ipwl/local', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); document.getElementById('ipwl-msg').textContent = __m; return; } 
    markPendingApply(true);
    document.getElementById('ipwl-cidr').value = '';
    document.getElementById('ipwl-comment').value = '';
    document.getElementById('btn-ipwl-load').click();
  };
  document.getElementById('btn-ipwl-settings-save').onclick = async () => {
    document.getElementById('ipwl-msg').textContent = '';
    if (!cachedSettings) { document.getElementById('ipwl-msg').textContent = 'Load saved settings on this page before saving.'; return; }
    const patch = { ipwl_enabled: document.getElementById('ipwl-enabled').checked };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      markPendingApply(true);
      document.getElementById('ipwl-msg').textContent = 'Saved. Apply HAProxy to use new allowlist toggle.';
    } else {
      document.getElementById('ipwl-msg').textContent = await r.text();
    }
  };

  document.getElementById('btn-ua-settings-save').onclick = async () => {
    document.getElementById('ua-msg').textContent = '';
    if (!cachedSettings) { document.getElementById('ua-msg').textContent = 'Load saved settings on this page before saving.'; return; }
    const patch = {
      block_empty_ua: document.getElementById('ua-block-empty').checked,
      blocked_user_agents_enabled: document.getElementById('ua-blocklist-enabled').checked
    };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadBotProtectionFromSettings();
      markPendingApply(true);
      document.getElementById('ua-msg').textContent = 'Saved. Apply HAProxy to activate UA rules.';
    } else {
      document.getElementById('ua-msg').textContent = await r.text();
    }
  };

  async function loadBlockedUATable() {
    const box = document.getElementById('ua-table');
    if (!box) return;
    document.getElementById('ua-msg').textContent = '';
    tableState(box, 'loading');
    const r = await fetch('/api/v1/security/blocked-ua', { headers: hdr() });
    const txt = await r.text();
    let j = [];
    try { j = JSON.parse(txt); } catch (_) { j = {}; }
    if (!r.ok) {
      tableState(box, 'error', { message: (j && j.error) || txt || r.statusText });
      return;
    }
    const list = Array.isArray(j) ? j : [];
    if (!list.length) {
      tableState(box, 'empty', { message: 'No blocked User-Agent patterns. Add one below, then Apply HAProxy.' });
      return;
    }
    const escLocal = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
    const rows = list.map((e) => `<tr><td><code>${escLocal(e.pattern)}</code></td><td>${escLocal(e.comment)}</td><td><button type="button" class="secondary" data-ua-del="${escLocal(e.id)}" data-rule-value="${escLocal(e.pattern)}">Delete</button></td></tr>`).join('');
    box.innerHTML = `<table><thead><tr><th>Pattern</th><th>Comment</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
    box.querySelectorAll('[data-ua-del]').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        if (!(await confirmProtectiveRuleChange('user-agent-delete', btn.getAttribute('data-rule-value')))) return;
        const id = btn.getAttribute('data-ua-del');
        const d = await fetch('/api/v1/security/blocked-ua/' + encodeURIComponent(id), { method: 'DELETE', headers: hdr() });
        if (!d.ok) { const __m = await apiMessage(d); toast(__m, 'err'); document.getElementById('ua-msg').textContent = __m; return; }
        markPendingApply(true);
        await loadBlockedUATable();
        document.getElementById('btn-ua-load').focus();
      });
    });
  }
  document.getElementById('btn-ua-load').onclick = loadBlockedUATable;
  document.getElementById('btn-ua-add').onclick = async () => {
    document.getElementById('ua-msg').textContent = '';
    const body = {
      pattern: document.getElementById('ua-pattern').value.trim(),
      comment: document.getElementById('ua-comment').value.trim()
    };
    const r = await fetch('/api/v1/security/blocked-ua', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); document.getElementById('ua-msg').textContent = __m; return; } 
    markPendingApply(true);
    document.getElementById('ua-pattern').value = '';
    document.getElementById('ua-comment').value = '';
    loadBlockedUATable();
  };

  const listenModeEl = document.getElementById('listen-mode');
  if (listenModeEl) listenModeEl.addEventListener('change', syncListenModeUI);
  document.getElementById('app-cert').addEventListener('change', () => {
    syncPublicationCertificateUI();
    updatePublicationReview();
  });
  document.getElementById('app-security-mode').addEventListener('change', syncSecurityModeHelp);
  document.getElementById('app-cert-mode').addEventListener('change', syncPublicationCertificateCreateFields);
  document.getElementById('btn-app-cert-refresh').onclick = async () => {
    await withBusy(document.getElementById('btn-app-cert-refresh'), loadCertOptionsForApps);
  };
  document.getElementById('btn-app-cert-create-toggle').onclick = () => {
    const button = document.getElementById('btn-app-cert-create-toggle');
    const panel = document.getElementById('app-cert-create-panel');
    const opening = panel.classList.contains('hidden');
    panel.classList.toggle('hidden', !opening);
    button.setAttribute('aria-expanded', String(opening));
    if (opening) {
      const domain = document.getElementById('app-cert-domain');
      if (!domain.value.trim()) domain.value = document.getElementById('host').value.trim().toLowerCase();
      domain.focus();
    }
  };
  document.getElementById('btn-app-cert-create').onclick = async () => {
    await withBusy(document.getElementById('btn-app-cert-create'), createPublicationCertificate);
  };
  document.getElementById('btn-app-review').onclick = reviewPublicationDraft;
  for (const id of ['name', 'host', 'backend', 'port']) {
    document.getElementById(id).addEventListener('input', () => {
      if (id === 'host') {
        const domain = document.getElementById('app-cert-domain');
        if (!domain.dataset.edited) domain.value = document.getElementById('host').value.trim().toLowerCase();
      }
      updatePublicationReview();
    });
  }
  document.getElementById('app-cert-domain').addEventListener('input', (event) => { event.currentTarget.dataset.edited = 'true'; });

  document.getElementById('save').onclick = async () => {
    const saveBtn = document.getElementById('save');
    await withBusy(saveBtn, async () => {
      const edit = document.getElementById('app-edit-id');
      const editId = edit.value.trim();
      if (editId && !edit.dataset.updatedAt) {
        showPublicationErrors({}, 'Open the publication from the list to load its current settings before saving.');
        return;
      }
      const draft = readPublicationBasics();
      const basicsErrors = validatePublicationBasics(draft, selectedPublicationCertificate());
      if (Object.keys(basicsErrors).length) {
        showPublicationErrors(basicsErrors);
        return;
      }
      let backendServers;
      try {
        backendServers = parseBackendServers(document.getElementById('backend-servers').value);
      } catch (e) {
        showPublicationErrors({}, e.message + ' Nothing has been submitted.');
        return;
      }
      const body = {
        name: draft.name,
        public_host: draft.public_host,
        backend_host: draft.backend_host,
        backend_port: draft.backend_port,
        backend_servers: backendServers,
        backend_balance: document.getElementById('backend-balance').value,
        forward_auth_url: document.getElementById('app-fwd-auth').value.trim(),
        forward_auth_bypass_cidrs: document.getElementById('app-fwd-auth-bypass').value.split(/[\s,]+/).filter(Boolean),
        backend_https: document.getElementById('behttps').checked,
        websocket: document.getElementById('ws').checked,
        profile: document.getElementById('profile').value,
        listen_mode: draft.listen_mode,
        certificate_id: draft.certificate_id,
        restricted_paths: collectRestrictedPaths()
      };
      const healthPath = document.getElementById('app-health-path');
      const checkPath = healthPath.value.trim();
      if (!editId || checkPath !== healthPath.defaultValue.trim()) body.health_path = checkPath;
      const maintenance = document.getElementById('app-maint');
      if (!editId || maintenance.checked !== maintenance.defaultChecked) body.maintenance = maintenance.checked;
      const bypass = document.getElementById('app-maint-bypass');
      const cidrs = bypass.value.split(/[\s,]+/).filter(Boolean);
      const savedCIDRs = bypass.defaultValue.split(/[\s,]+/).filter(Boolean);
      if (!editId || cidrs.join(',') !== savedCIDRs.join(',')) body.maintenance_bypass_cidrs = cidrs;
      const pathPolicy = collectPathPolicy();
      if (pathPolicy) body.path_policy = pathPolicy;
      body.policy_rules = collectPublicationRules();
      if (editId) {
        body.id = editId;
        body.expected_updated_at = edit.dataset.updatedAt;
        const prev = appsListCache.find((x) => x.id === editId);
        if (prev && prev.security) body.security = prev.security;
      } else {
        body.enabled = true;
      }
      const selectedMode = document.getElementById('app-security-mode').value || 'balanced';
      body.security = securityForPublication(selectedMode, body.security);
      body.security = withBodyPolicy(body.security);
      if (selectedMode === 'reverse-proxy-only') {
        const accepted = await confirmDialog(
          'Save "' + body.name + '" as Reverse Proxy Only?\n\nAll WAF-style protection layers are disabled for ' + body.public_host + '. Routing and TLS still apply. You can restore a protection preset by editing the application.',
          { danger: true, okLabel: 'Save without WAF layers' }
        );
        if (!accepted) return;
      }
      clearPublicationErrors();
      let r;
      try {
        r = await fetch('/api/v1/applications', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
      } catch (_) {
        showPublicationErrors({}, 'Application was not saved because the API is unavailable. Your input is still available.');
        return;
      }
      if (r.ok) {
        await reportApplicationSaved(r, 'Application');
        clearAppFormFields();
        setAppFormCollapsed(true);
        loadApps();
      } else if (r.status === 409) {
        showPublicationErrors({}, 'This publication changed or was deleted. Your draft is still open. Review the current settings before saving.');
        void loadApps().catch(() => {});
      } else {
        const message = await apiMessage(r);
        showPublicationErrors({}, 'Application was not saved: ' + message + '. Your input is still available.');
        toast(message, 'err');
      }
    });
  };

  const HOST_CRITICAL_UNITS = ['easy-waf-api.service', 'haproxy.service', 'postgresql.service'];
  const HOST_SERVICE_ACTIONS = ['start', 'stop', 'restart', 'reload', 'enable', 'disable'];
  const HOST_ROLLBACK_STORAGE_KEY = 'easy-waf.host-rollback-capability.v1';
  let hostRollback = { kind: null, token: null, operationID: null, commitUrl: null, phase: null, timer: null, statusRetry: null, deadline: 0, polling: false, statusUnknown: true, statusWarned: false, expiryNotified: false };

  const HOST_PROTECTED_USERNAMES = ['root', 'easy-waf'];
  const HOST_USERNAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/;

  function sshKeysEditorDialog(username, initialKeys) {
    return modalDialog({
      title: 'SSH keys for ' + String(username || ''),
      message: 'One OpenSSH public key per line (ssh-ed25519, ssh-rsa, …). Empty lines and lines beginning with # are ignored.',
      cancelValue: null,
      wide: true,
      render: ({ content, actions, addFocusable, close }) => {
        const label = document.createElement('label');
        label.setAttribute('for', 'ssh-keys-editor');
        label.textContent = 'Public keys';
        const ta = document.createElement('textarea');
        ta.id = 'ssh-keys-editor';
        ta.rows = 10;
        ta.style.width = '100%';
        ta.style.fontFamily = 'ui-monospace, monospace';
        ta.style.fontSize = '12px';
        ta.value = Array.isArray(initialKeys) ? initialKeys.join('\n') : '';
        const cancel = document.createElement('button');
        cancel.type = 'button';
        cancel.className = 'secondary';
        cancel.textContent = 'Cancel';
        const save = document.createElement('button');
        save.type = 'button';
        save.textContent = 'Save keys';
        cancel.onclick = () => close(null);
        save.onclick = () => {
          const keys = ta.value.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
          close(keys);
        };
        content.appendChild(label);
        content.appendChild(ta);
        actions.appendChild(cancel);
        actions.appendChild(save);
        addFocusable(ta);
        addFocusable(cancel);
        addFocusable(save);
        return ta;
      }
    });
  }

  async function loadUsersTable() {
    const box = document.getElementById('users-table');
    if (!box) return;
    tableState(box, 'loading');
    const r = await fetch('/api/v1/host/users', { headers: hdr() });
    if (!r.ok) {
      tableState(box, 'error', { message: await apiMessage(r) });
      return;
    }
    const j = await r.json().catch(() => ({}));
    const list = Array.isArray(j.users) ? j.users : [];
    if (!list.length) {
      tableState(box, 'empty', { message: 'No local users found.' });
      return;
    }
    list.sort((a, b) => String(a.username).localeCompare(String(b.username)));
    const rows = list.map((u) => {
      const name = String(u.username || '');
      const keys = Array.isArray(u.ssh_keys) ? u.ssh_keys : [];
      const keyLabel = keys.length ? keys.length + ' key' + (keys.length === 1 ? '' : 's') : '—';
      const protectedUser = HOST_PROTECTED_USERNAMES.includes(name);
      const delBtn = protectedUser
        ? '<span class="dash-note" title="Protected account">—</span>'
        : `<button type="button" class="secondary users-del" data-user="${esc(name)}">Delete</button>`;
      return `<tr>
        <td><code>${esc(name)}</code></td>
        <td>${esc(u.uid || '—')}</td>
        <td><code>${esc(u.home || '—')}</code></td>
        <td><code>${esc(u.shell || '—')}</code></td>
        <td>${esc(keyLabel)}</td>
        <td class="row" style="gap:0.25rem;flex-wrap:wrap">
          <button type="button" class="secondary users-ssh" data-user="${esc(name)}">SSH keys</button>
          ${delBtn}
        </td>
      </tr>`;
    }).join('');
    box.innerHTML = `<table><thead><tr><th>User</th><th>UID</th><th>Home</th><th>Shell</th><th>Keys</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table>`;
    box.querySelectorAll('.users-ssh').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, () => editUserSSHKeys(btn.getAttribute('data-user')));
    });
    box.querySelectorAll('.users-del').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, () => deleteHostUser(btn.getAttribute('data-user')));
    });
  }

  async function editUserSSHKeys(username) {
    if (!username) return;
    const r = await fetch('/api/v1/host/users', { headers: hdr() });
    if (!r.ok) {
      toast(await apiMessage(r), 'err');
      return;
    }
    const j = await r.json().catch(() => ({}));
    const list = Array.isArray(j.users) ? j.users : [];
    const ac = list.find((u) => u.username === username);
    const keys = ac && Array.isArray(ac.ssh_keys) ? ac.ssh_keys : [];
    const newKeys = await sshKeysEditorDialog(username, keys);
    if (newKeys === null) return;
    const msg = document.getElementById('users-msg');
    const put = await fetch('/api/v1/host/users/' + encodeURIComponent(username) + '/ssh-keys', {
      method: 'PUT',
      headers: hdr(),
      body: JSON.stringify({ keys: newKeys })
    });
    if (!put.ok) {
      const err = await apiMessage(put);
      toast(err, 'err');
      if (msg) {
        msg.textContent = err;
        msg.className = 'warn';
      }
      return;
    }
    toast('SSH keys updated for ' + username, 'ok');
    if (msg) {
      msg.textContent = 'SSH keys saved for ' + username + '.';
      msg.className = 'ok';
    }
    await loadUsersTable();
  }

  async function deleteHostUser(username) {
    if (!username || HOST_PROTECTED_USERNAMES.includes(username)) return;
    const ok = await confirmDialog(
      'Delete local user ' + username + '?\n\nTheir SSH access ends and the home directory is removed. Recreate the account and restore its files from backup to recover it.',
      { title: 'Delete local user and home', danger: true, okLabel: 'Delete user' }
    );
    if (!ok) return;
    const msg = document.getElementById('users-msg');
    const r = await fetch('/api/v1/host/users/' + encodeURIComponent(username), {
      method: 'DELETE',
      headers: hdr()
    });
    if (!r.ok) {
      const err = await apiMessage(r);
      toast(err, 'err');
      if (msg) {
        msg.textContent = err;
        msg.className = 'warn';
      }
      return;
    }
    toast('User ' + username + ' deleted', 'ok');
    if (msg) {
      msg.textContent = 'User ' + username + ' deleted.';
      msg.className = 'ok';
    }
    await loadUsersTable();
  }

  function loadUsersTab() {
    void loadUsersTable();
  }

  document.getElementById('btn-users-refresh').onclick = () => loadUsersTable();

  document.getElementById('btn-users-create').onclick = async () => {
    const input = document.getElementById('users-new-name');
    const msg = document.getElementById('users-msg');
    const name = (input && input.value ? input.value : '').trim().toLowerCase();
    if (!HOST_USERNAME_RE.test(name)) {
      toast('Invalid username (use lowercase letters, digits, _ - ; start with letter or _)', 'err');
      if (msg) {
        msg.textContent = 'Invalid username.';
        msg.className = 'warn';
      }
      return;
    }
    if (HOST_PROTECTED_USERNAMES.includes(name)) {
      toast('That username is reserved', 'err');
      return;
    }
    const ok = await confirmDialog('Create local user ' + name + '?', { okLabel: 'Create' });
    if (!ok) return;
    await withBusy(document.getElementById('btn-users-create'), async () => {
      const r = await fetch('/api/v1/host/users', {
        method: 'POST',
        headers: hdr(),
        body: JSON.stringify({ username: name })
      });
      if (!r.ok) {
        const err = await apiMessage(r);
        toast(err, 'err');
        if (msg) {
          msg.textContent = err;
          msg.className = 'warn';
        }
        return;
      }
      if (input) input.value = '';
      toast('User ' + name + ' created', 'ok');
      if (msg) {
        msg.textContent = 'User ' + name + ' created.';
        msg.className = 'ok';
      }
      await loadUsersTable();
    });
  };

  function updateHostRollbackApplyButtons() {
    const np = document.getElementById('btn-net-netplan-apply');
    const fw = document.getElementById('btn-net-firewall-apply');
    const busy = !!hostRollback.kind || hostRollback.statusUnknown;
    if (np) np.disabled = busy;
    if (fw) fw.disabled = busy;
  }

  function readHostRollbackCapability() {
    try {
      const value = JSON.parse(sessionStorage.getItem(HOST_ROLLBACK_STORAGE_KEY) || 'null');
      if (!value || !value.kind || !value.token || !value.operation_id || !value.expires_at || !value.commit_url) return null;
      return value;
    } catch (_) {
      return null;
    }
  }

  function saveHostRollbackCapability(value) {
    try { sessionStorage.setItem(HOST_ROLLBACK_STORAGE_KEY, JSON.stringify(value)); } catch (_) { /* browser storage unavailable */ }
  }

  function clearHostRollbackCapability() {
    try { sessionStorage.removeItem(HOST_ROLLBACK_STORAGE_KEY); } catch (_) { /* browser storage unavailable */ }
  }

  function hideHostRollbackBanner(clearCapability = false) {
    const banner = document.getElementById('host-rollback-banner');
    if (banner) banner.classList.add('hidden');
    if (hostRollback.timer) {
      clearInterval(hostRollback.timer);
      hostRollback.timer = null;
    }
    hostRollback.kind = null;
    hostRollback.token = null;
    hostRollback.operationID = null;
    hostRollback.commitUrl = null;
    hostRollback.phase = null;
    hostRollback.deadline = 0;
    if (clearCapability) {
      hostRollback.expiryNotified = false;
      clearHostRollbackCapability();
    }
    updateHostRollbackApplyButtons();
  }

  function showHostRollbackBanner(change, capability = null) {
    const previousOperationID = hostRollback.operationID;
    hideHostRollbackBanner(false);
    hostRollback.kind = change.kind;
    hostRollback.operationID = change.operation_id || null;
    if (previousOperationID !== hostRollback.operationID) hostRollback.expiryNotified = false;
    hostRollback.phase = change.phase || 'pending';
    hostRollback.deadline = change.expires_at ? new Date(change.expires_at).getTime() : 0;
    const ownsCapability = !!(capability && capability.operation_id === hostRollback.operationID && capability.kind === hostRollback.kind);
    hostRollback.token = ownsCapability && change.confirmable ? capability.token : null;
    hostRollback.commitUrl = ownsCapability && change.confirmable ? capability.commit_url : null;
    const banner = document.getElementById('host-rollback-banner');
    const title = document.getElementById('host-rollback-title');
    const message = document.getElementById('host-rollback-message');
    const keep = document.getElementById('btn-host-rollback-keep');
    if (banner) banner.classList.remove('hidden');
    if (keep) keep.classList.toggle('hidden', !hostRollback.token);
    updateHostRollbackApplyButtons();
    const tick = () => {
      const labelText = hostRollback.kind === 'netplan' ? 'Netplan' : 'Firewall';
      const extra = Number(change.total) > 1 ? ' (' + (Number(change.total) - 1) + ' other change also active)' : '';
      const capabilityHint = !hostRollback.token ? ' Confirmation is available only in the tab that started the change.' : '';
      if (hostRollback.phase === 'pending') {
        if (title) title.textContent = 'Safety window active';
        if (Number.isFinite(hostRollback.deadline) && hostRollback.deadline > 0) {
          const left = Math.max(0, Math.ceil((hostRollback.deadline - Date.now()) / 1000));
          if (message) {
            message.textContent = labelText + ' will auto-revert in ' + left + 's unless it is confirmed.' + capabilityHint + extra;
          }
          if (left <= 0) {
            hostRollback.phase = 'expired';
            hostRollback.token = null;
            hostRollback.commitUrl = null;
            clearHostRollbackCapability();
            if (keep) keep.classList.add('hidden');
            if (title) title.textContent = 'Safety window expired';
            if (message) message.textContent = labelText + ' rollback is being verified…' + extra;
            if (!hostRollback.expiryNotified) {
              hostRollback.expiryNotified = true;
              toast('Safety window expired — verifying the server-confirmed rollback state.', 'warn', 12000);
            }
          }
        } else {
          if (title) title.textContent = 'Safety window active';
          if (message) message.textContent = labelText + ' has a pending legacy safety change; the server has no persisted countdown.' + extra;
        }
      } else {
        if (title) title.textContent = hostRollback.phase === 'reverting' ? 'Rollback in progress' : 'Safety window expired';
        if (message) message.textContent = labelText + ' is no longer confirmable; waiting for the server to verify the effective configuration…' + extra;
      }
      if ((hostRollback.phase !== 'pending' || hostRollback.deadline <= 0) && !hostRollback.polling) {
        void refreshHostRollbackStatus(true);
      }
    };
    tick();
    hostRollback.timer = setInterval(tick, 1500);
    return hostRollback.phase === 'pending' && Number.isFinite(hostRollback.deadline) && hostRollback.deadline > Date.now();
  }

  async function refreshHostRollbackStatus(reloadOnSettled = false) {
    if (hostRollback.polling) return;
    clearTimeout(hostRollback.statusRetry);
    hostRollback.statusRetry = null;
    hostRollback.polling = true;
    hostRollback.statusUnknown = true;
    updateHostRollbackApplyButtons();
    try {
      const r = await fetch('/api/v1/host/changes/pending', { headers: hdr(), cache: 'no-store' });
      if (r.status === 503 && r.headers.get('Retry-After') === '1') {
        hostRollback.statusRetry = setTimeout(() => void refreshHostRollbackStatus(reloadOnSettled), 1000);
        return;
      }
      if (!r.ok) throw new Error(await apiMessage(r));
      const payload = await r.json();
      if (!payload || !Array.isArray(payload.changes)) throw new Error('Invalid rollback status response');
      const changes = payload.changes;
      hostRollback.statusUnknown = false;
      hostRollback.statusWarned = false;
      if (changes.length === 0) {
        const settledKind = hostRollback.kind;
        hideHostRollbackBanner(true);
        if (settledKind && reloadOnSettled) {
          await Promise.all([
            loadNetworkTab({ skipRollbackStatus: true }),
            refreshZabbixFirewallAfterSettlement(settledKind)
          ]);
        }
        return;
      }
      let capability = readHostRollbackCapability();
      let change = capability ? changes.find((item) => item.operation_id === capability.operation_id && item.kind === capability.kind) : null;
      if (!change && capability) {
        clearHostRollbackCapability();
        capability = null;
      }
      if (!change) {
        change = [...changes].sort((a, b) => {
          if (a.phase !== b.phase) return a.phase === 'pending' ? 1 : -1;
          const aTime = a.expires_at ? new Date(a.expires_at).getTime() : Number.POSITIVE_INFINITY;
          const bTime = b.expires_at ? new Date(b.expires_at).getTime() : Number.POSITIVE_INFINITY;
          return aTime - bTime;
        })[0];
      }
      showHostRollbackBanner({ ...change, total: changes.length }, capability);
    } catch (err) {
      if (!hostRollback.statusWarned) {
        hostRollback.statusWarned = true;
        toast('Could not verify the network/firewall safety state. Refresh after checking connectivity.', 'err', 12000);
      }
    } finally {
      hostRollback.polling = false;
      updateHostRollbackApplyButtons();
    }
  }

  function refreshZabbixFirewallAfterSettlement(kind) {
    if (kind === 'firewall' && document.getElementById('tab-settings').classList.contains('active')) {
      return loadZabbixFirewallStatus();
    }
  }

  document.getElementById('btn-host-rollback-keep').onclick = async () => {
    if (!hostRollback.token || !hostRollback.commitUrl) return;
    const r = await fetch(hostRollback.commitUrl, {
      method: 'POST',
      headers: hdr(),
      body: JSON.stringify({ token: hostRollback.token })
    });
    if (!r.ok) {
      toast(await apiMessage(r), 'err');
      await refreshHostRollbackStatus(true);
      return;
    }
    toast('Changes kept.', 'ok');
    const settledKind = hostRollback.kind;
    hideHostRollbackBanner(true);
    await Promise.all([loadNetworkTab(), refreshZabbixFirewallAfterSettlement(settledKind)]);
  };

  async function applyHostWithRollback(opts) {
    const netplan = opts.kind === 'netplan';
    const name = netplan ? 'Netplan configuration' : 'firewall rules';
    const preview = netplan ? opts.body.yaml : opts.body.ruleset;
    if (!preview.trim()) {
      opts.msgEl.textContent = 'Enter the ' + name + ' before applying.';
      return;
    }
    const ok = await confirmDialog(
      'Review the replacement configuration below. Applying it can interrupt access. Reconnect and select Keep changes within 90 seconds or the appliance will roll back.',
      { title: 'Review ' + name, preview, danger: true, okLabel: 'Apply ' + name }
    );
    if (!ok || hostRollback.kind || hostRollback.statusUnknown) return;
    const r = await fetch(opts.applyUrl, {
      method: 'POST',
      headers: hdr(),
      body: JSON.stringify(opts.body)
    });
    if (!r.ok) {
      { const __m = await apiMessage(r); toast(__m, 'err'); if (opts.msgEl) opts.msgEl.textContent = __m; }
      return;
    }
    const editor = document.getElementById(netplan ? 'net-netplan-yaml' : 'net-firewall-rules');
    if (editor) editor.defaultValue = preview;
    const j = await r.json();
    if (!j || !j.token || !j.operation_id || !j.expires_at) {
      clearHostRollbackCapability();
      if (opts.msgEl) {
        opts.msgEl.textContent = 'Applied, but the confirmation capability could not be verified. Waiting for the server safety rollback.';
        opts.msgEl.className = 'warn';
      }
      toast('Applied, but confirmation cannot be verified. Waiting for the safety rollback.', 'err', 12000);
      await refreshHostRollbackStatus(true);
      return;
    }
    const capability = {
      kind: opts.kind,
      token: j.token,
      operation_id: j.operation_id,
      expires_at: j.expires_at,
      commit_url: opts.commitUrl
    };
    saveHostRollbackCapability(capability);
    if (!showHostRollbackBanner({
      kind: opts.kind,
      operation_id: j.operation_id,
      phase: 'pending',
      expires_at: j.expires_at,
      confirmable: true,
      total: 1
    }, capability)) {
      if (opts.msgEl) {
        opts.msgEl.textContent = 'Safety window expired. Verifying the current configuration.';
        opts.msgEl.className = 'warn';
      }
      await refreshHostRollbackStatus(true);
      return;
    }
    await refreshHostRollbackStatus(false);
    toast('Applied — confirm within the safety window.', 'warn', 8000);
    if (opts.msgEl) {
      opts.msgEl.textContent = 'Applied. Click “Keep changes” before the timer ends.';
      opts.msgEl.className = 'ok';
    }
  }

  let mcpConnectionsGeneration = 0;
  const mcpPendingGrantChanges = new Map();
  async function loadMCPConnections() {
    const generation = ++mcpConnectionsGeneration;
    const viewHash = location.hash;
    const isSameView = () => location.hash === viewHash && currentRole === 'admin';
    const isCurrent = () => generation === mcpConnectionsGeneration && isSameView();
    const help = document.getElementById('mcp-connect-help');
    const endpoint = document.getElementById('mcp-endpoint');
    const copy = document.getElementById('mcp-copy');
    const grants = document.getElementById('mcp-grants');
    const refresh = document.getElementById('mcp-refresh-grants');
    const consent = document.getElementById('mcp-consent');
    consent.hidden = true;
    refresh.hidden = true;
    copy.hidden = true;
    endpoint.textContent = '';
    grants.replaceChildren();
    if (location.protocol !== 'https:') {
      help.textContent = 'Open the panel over trusted HTTPS to connect a Gateway.';
      return;
    }
    if (currentRole === 'viewer') {
      help.textContent = 'An administrator can approve and revoke diagnostic access.';
      return;
    }
    const path = '/api/v1/integrations/mcp/grants';
    refresh.hidden = false;
    refresh.disabled = true;
    grants.textContent = 'Checking approved connections…';
    try {
      let rows;
      try {
        const response = await fetch(path, {headers: hdr(), cache: 'no-store'});
        if (response.ok) rows = await response.json();
      } catch (_) { /* Listing grants is independent of a new consent request. */ }
      if (!isCurrent()) return;
      const address = new URL('/mcp', location.origin);
      try {
        const identity = await fetch('/api/v1/settings/management-identity', {headers: hdr(), cache:'no-store'});
        const data = identity.ok ? await identity.json() : null;
        if (data?.hostname) address.hostname = data.hostname;
      } catch (_) { /* The current HTTPS origin also serves MCP. */ }
      if (!isCurrent()) return;
      endpoint.textContent = address.href;
      copy.dataset.copy = endpoint.textContent;
      copy.hidden = false;
      help.textContent = 'In OpenClaw Settings → MCP, add this address, select OAuth and sign in. The Gateway must trust the management HTTPS certificate.';
      grants.textContent = '';
      const query = viewHash.split('?')[1] || '';
      if (query) {
        const params = new URLSearchParams(query);
        document.getElementById('mcp-consent-detail').textContent =
          (params.get('client_name') || 'Client') + ' requests read-only access to diagnostics. Confirm that this callback belongs to your Gateway: ' + params.get('redirect_uri');
        consent.hidden = false;
        const approve = document.getElementById('mcp-approve');
        const deny = document.getElementById('mcp-deny');
        const lifetime = document.getElementById('mcp-approval-lifetime');
        lifetime.value = '30d';
        approve.disabled = deny.disabled = false;
        const decide = async action => {
          if (!isCurrent() || approve.disabled || deny.disabled) return;
          approve.disabled = deny.disabled = refresh.disabled = true;
          try {
            const body = action === 'approve' ? {query, lifetime:lifetime.value} : {query};
            const result = await fetch('/api/v1/integrations/mcp/' + action, {method: 'POST', headers: hdr(), body: JSON.stringify(body)});
            if (!result.ok) {
              const message = await apiMessage(result);
              if (isCurrent()) toast(message, 'err');
              return;
            }
            const {redirect} = await result.json();
            if (!redirect) throw new Error();
            if (isCurrent()) location.replace(redirect);
          } catch (_) {
            if (isCurrent()) toast(action === 'deny' ? 'Could not return the denial to the client. Try again.' :
              'Could not confirm approval. Refresh connections before starting sign-in again.', 'warn');
          } finally {
            if (isCurrent()) approve.disabled = deny.disabled = refresh.disabled = false;
          }
        };
        approve.onclick = () => decide('approve');
        deny.onclick = () => decide('deny');
      }
      if (!Array.isArray(rows)) {
        grants.textContent = 'Could not load approved connections. Try refreshing.';
        return;
      }
      if (!rows.length) grants.textContent = 'No approved connections.';
      for (const row of rows) {
        const line = document.createElement('p');
        const validity = row.valid_until ? 'Expires ' + formatHostTime(row.valid_until) : 'Until revoked';
        const state = {expired:'Approval expired', reauth_required:'Refresh token reused — reconnect the client', setup_expired:'Setup code expired — reconnect the client', pending:'Awaiting client setup', connected:'Connected'};
        line.append(row.name + ' · Issuer: ' + row.issuer + ' · Callback: ' + row.redirect_uri + ' · Approved by ' + row.approved_by + ' · ' + validity + ' · ' + (state[row.status] || 'Status unavailable') + (row.last_used ? ' · Last used ' + formatHostTime(row.last_used) : '') + ' ');
        const revoke = document.createElement('button');
        revoke.type = 'button';
        revoke.className = 'secondary';
        revoke.textContent = ['expired','setup_expired','reauth_required'].includes(row.status) ? 'Remove approval' : 'Revoke access';
        let select, save;
        const syncControls = () => {
          const pending = mcpPendingGrantChanges.has(row.id);
          revoke.disabled = pending;
          if (select) {
            select.disabled = pending;
            save.disabled = pending || !select.value;
          }
        };
        const changeGrant = async (button, action) => {
          if (!isCurrent() || mcpPendingGrantChanges.has(row.id)) return;
          const pending = {syncControls};
          mcpPendingGrantChanges.set(row.id, pending);
          syncControls();
          try {
            await withBusy(button, action);
          } finally {
            mcpPendingGrantChanges.delete(row.id);
            pending.syncControls();
            // A refresh before the request completed can still show the old approval.
            if (isSameView()) await loadMCPConnections();
          }
        };
        revoke.onclick = () => changeGrant(revoke, async () => {
          try {
            const result = await fetch(path + '/' + encodeURIComponent(row.id), {method: 'DELETE', headers: hdr()});
            if (!result.ok) {
              if (!isCurrent()) return;
              const message = await apiMessage(result);
              if (isCurrent()) toast(message, 'err');
              return;
            }
            if (isCurrent()) toast('Access revoked for ' + row.name + '.', 'ok');
          } catch (_) {
            if (isCurrent()) toast('Could not confirm revocation. Checking approved connections again.', 'warn');
          }
        });
        line.append(revoke);
        if (row.status === 'connected' || row.status === 'pending') {
          select = document.getElementById('mcp-approval-lifetime').cloneNode(true);
          select.removeAttribute('id');
          select.setAttribute('aria-label','New approval duration for ' + row.name);
          const placeholder = document.createElement('option');
          placeholder.value = '';
          placeholder.textContent = 'Choose a duration';
          placeholder.disabled = true;
          select.prepend(placeholder);
          select.value = '';
          save = document.createElement('button');
          save.type = 'button';
          save.className = 'secondary';
          save.textContent = 'Change duration';
          select.onchange = syncControls;
          save.onclick = () => select.value && changeGrant(save, async () => {
            try {
              const result = await fetch(path + '/' + encodeURIComponent(row.id), {method:'PATCH',headers:hdr(),body:JSON.stringify({lifetime:select.value})});
              if (!result.ok) throw new Error(await apiMessage(result));
              if (isCurrent()) toast('Approval duration updated.', 'ok');
            } catch (err) {
              if (isCurrent()) toast('Could not confirm duration change. ' + err.message,'warn');
            }
          });
          line.append(' ', select, ' ', save);
        }
        const copyApproval = document.createElement('button');
        copyApproval.type = 'button';
        copyApproval.className = 'secondary copy-btn';
        copyApproval.textContent = 'Copy approval ID';
        copyApproval.setAttribute('aria-label', 'Copy approval ID for ' + row.name);
        copyApproval.dataset.copy = row.id;
        line.append(' ', copyApproval);
        const pending = mcpPendingGrantChanges.get(row.id);
        if (pending) pending.syncControls = syncControls;
        syncControls();
        grants.append(line);
      }
    } catch (_) {
      if (isCurrent()) {
        help.textContent = 'Verify that management HTTPS and MCP diagnostics are configured.';
        grants.textContent = 'Could not load approved connections. Try refreshing.';
      }
    } finally {
      if (isCurrent()) refresh.disabled = false;
    }
  }
  document.getElementById('mcp-refresh-grants').onclick = loadMCPConnections;

  const mcpLocalOnly = document.getElementById('mcp-local-only');
  const mcpSaveNetwork = document.getElementById('mcp-save-network');
  const mcpNetworkStatus = document.getElementById('mcp-network-status');
  let mcpSavedLocalOnly;
  let mcpNetworkBusy = false;

  function updateMCPNetworkControls() {
    const canEdit = !mcpNetworkBusy && currentRole === 'admin' && mcpSavedLocalOnly !== undefined;
    mcpLocalOnly.disabled = !canEdit;
    mcpSaveNetwork.hidden = currentRole !== 'admin';
    mcpSaveNetwork.disabled = !canEdit || mcpLocalOnly.checked === mcpSavedLocalOnly;
  }

  async function loadMCPNetwork() {
    if (mcpNetworkBusy) return;
    mcpNetworkBusy = true;
    mcpSavedLocalOnly = undefined;
    updateMCPNetworkControls();
    mcpNetworkStatus.textContent = 'Checking network access…';
    try {
      const response = await fetch('/api/v1/settings', {headers: hdr(), cache: 'no-store'});
      if (!response.ok) throw new Error();
      const {mcp_allow_remote} = await response.json();
      if (typeof mcp_allow_remote !== 'boolean') throw new Error();
      mcpLocalOnly.checked = mcpSavedLocalOnly = !mcp_allow_remote;
      mcpNetworkStatus.textContent = '';
    } catch (_) {
      mcpNetworkStatus.textContent = 'Could not load network access. Reopen MCP to retry.';
    } finally {
      mcpNetworkBusy = false;
      updateMCPNetworkControls();
    }
  }

  mcpLocalOnly.onchange = updateMCPNetworkControls;
  mcpSaveNetwork.onclick = async () => {
    if (mcpSaveNetwork.disabled) return;
    mcpNetworkBusy = true;
    updateMCPNetworkControls();
    mcpNetworkStatus.textContent = 'Saving network access…';
    try {
      const response = await fetch('/api/v1/settings', {
        method: 'PATCH', headers: hdr(), body: JSON.stringify({mcp_allow_remote: !mcpLocalOnly.checked})
      });
      if (!response.ok) throw new Error(await apiMessage(response));
      const {mcp_allow_remote} = await response.json();
      if (typeof mcp_allow_remote !== 'boolean') throw new Error();
      mcpLocalOnly.checked = mcpSavedLocalOnly = !mcp_allow_remote;
      mcpNetworkStatus.textContent = 'Network access saved.';
    } catch (err) {
      mcpNetworkStatus.textContent = 'Could not confirm the change. ' + (err.message || 'Reopen MCP to check the saved setting.');
    } finally {
      mcpNetworkBusy = false;
      updateMCPNetworkControls();
    }
  };

  async function loadMCPStatus() {
    const status = document.getElementById('mcp-service-status');
    const refresh = document.getElementById('mcp-refresh');
    if (refresh.disabled) return;
    refresh.disabled = true;
    status.textContent = 'Checking service…';
    try {
      const response = await fetch('/api/v1/integrations/mcp/status', { headers: hdr(), cache: 'no-store' });
      if (!response.ok) throw new Error();
      const { active_state } = await response.json();
      const labels = new Map([
        ['active', 'Running'], ['inactive', 'Stopped'], ['failed', 'Failed'],
        ['activating', 'Starting…'], ['deactivating', 'Stopping…'], ['reloading', 'Reloading…']
      ]);
      status.textContent = labels.get(active_state) || 'Service state unavailable';
    } catch (_) {
      status.textContent = 'Could not check the service. Try refreshing.';
    } finally {
      refresh.disabled = false;
    }
  }
  document.getElementById('mcp-refresh').onclick = loadMCPStatus;

  async function loadSystemTab() {
    void loadSystemIdentity();
    void loadHostTimezone();
    void loadBackupStatus();
    await loadSystemServicesTable();
    const aptOut = document.getElementById('sys-apt-output');
    if (aptOut && !aptOut.textContent) aptOut.textContent = 'Start a package action or show the saved package log.';
    void loadHostDiskPanel();
    void tryAttachRunningAptUpgrade();
  }

  let hostTimezoneLoadGeneration = 0;

  let backupStatusGeneration = 0;
  let lastBackupStatus = null;

  function renderBackupStatus() {
    const label = document.getElementById('system-backup-status');
    const status = lastBackupStatus;
    if (!label || !status) return;
    const when = status.finished_at ? ' at ' + formatHostTime(status.finished_at) : '';
    switch (status.state) {
      case 'running': label.textContent = 'Backup service is running.'; break;
      case 'succeeded': label.textContent = 'Last backup service run succeeded' + when + '.'; break;
      case 'failed': label.textContent = 'Last backup service run failed' + when + '. Check the appliance journal.'; break;
      default: label.textContent = 'Backup service result unavailable. Check the appliance journal for earlier runs.';
    }
  }

  async function loadBackupStatus() {
    const generation = ++backupStatusGeneration;
    const label = document.getElementById('system-backup-status');
    lastBackupStatus = null;
    label.textContent = 'Checking the backup service…';
    let result;
    try {
      const response = await fetch('/api/v1/host/backup/status', {headers: hdr(), cache: 'no-store'});
      if (response.ok) result = await response.json();
    } catch (_) { /* Keep the unavailable state on connection failure. */ }
    if (generation !== backupStatusGeneration) return;
    lastBackupStatus = result || {state: 'unavailable'};
    renderBackupStatus();
  }

  async function loadHostTimezone() {
    const select = document.getElementById('system-timezone');
    const save = document.getElementById('btn-sys-timezone-save');
    const status = document.getElementById('system-timezone-status');
    if (save.getAttribute('aria-busy') === 'true') return;
    const generation = ++hostTimezoneLoadGeneration;
    select.disabled = save.disabled = true;
    status.textContent = 'Loading host time zone…';
    try {
      const response = await fetch('/api/v1/host/timezone', {headers: hdr(), cache: 'no-store'});
      if (!response.ok) throw new Error(await apiMessage(response));
      const data = await response.json();
      if (generation !== hostTimezoneLoadGeneration) return;
      const zones = new Set([data.timezone, ...data.available]);
      select.replaceChildren(...Array.from(zones).sort().map(zone => new Option(zone, zone)));
      select.value = data.timezone;
      const supported = setHostTimezone(data.timezone);
      renderBackupStatus();
      select.disabled = save.disabled = false;
      status.textContent = supported ? '' : 'This browser displays panel times in UTC for the selected zone.';
    } catch (err) {
      if (generation === hostTimezoneLoadGeneration) {
        status.textContent = err.message || 'The host time zone could not be loaded.';
      }
    }
  }

  document.getElementById('system-timezone-form').onsubmit = (event) => {
    event.preventDefault();
    const select = document.getElementById('system-timezone');
    const save = document.getElementById('btn-sys-timezone-save');
    if (select.disabled || !select.value) return;
    const status = document.getElementById('system-timezone-status');
    return withFocusableBusy(save, async () => {
      const timezone = select.value;
      select.disabled = true;
      status.textContent = 'Saving host time zone…';
      try {
        const response = await fetch('/api/v1/host/timezone', {
          method: 'PUT', headers: hdr(), body: JSON.stringify({timezone})
        });
        if (!response.ok) throw new Error(await apiMessage(response));
        const data = await response.json();
        if (!Array.from(select.options).some(option => option.value === data.timezone)) {
          select.add(new Option(data.timezone, data.timezone));
        }
        select.value = data.timezone;
        const supported = setHostTimezone(data.timezone);
        renderBackupStatus();
        clearHostJournalSnapshot('Load a new journal snapshot to see times in the updated zone.');
        status.textContent = 'Host time zone set to ' + data.timezone + '.' +
          (supported ? '' : ' This browser displays panel times in UTC for this zone.');
      } catch (err) {
        status.textContent = err.message || 'The host time zone could not be changed.';
      } finally {
        select.disabled = false;
      }
    });
  };

  function formatBytes(n) {
    const x = Number(n);
    if (!Number.isFinite(x) || x < 0) return '0 B';
    if (x < 1024) return x + ' B';
    if (x < 1024 * 1024) return (x / 1024).toFixed(1) + ' KB';
    if (x < 1024 * 1024 * 1024) return (x / (1024 * 1024)).toFixed(1) + ' MB';
    return (x / (1024 * 1024 * 1024)).toFixed(1) + ' GB';
  }

  function diskBarClass(pct) {
    if (pct >= 90) return 'err';
    if (pct >= 80) return 'warn';
    return '';
  }

  async function loadHostDiskPanel() {
    const mountsEl = document.getElementById('sys-disk-mounts');
    const reclaimEl = document.getElementById('sys-disk-reclaim');
    const cleanBtn = document.getElementById('btn-sys-apt-clean');
    if (!mountsEl) return;
    const r = await fetch('/api/v1/host/disk', { headers: hdr() });
    if (!r.ok) {
      mountsEl.innerHTML = '<p class="warn">Disk info unavailable.</p>';
      return;
    }
    const j = await r.json().catch(() => ({}));
    const mounts = Array.isArray(j.mounts) ? j.mounts : [];
    mountsEl.innerHTML = mounts.map((m) => {
      const pct = typeof m.used_percent === 'number' ? m.used_percent : 0;
      const used = formatBytes(m.used_bytes);
      const total = formatBytes(m.total_bytes);
      const free = formatBytes(m.free_bytes);
      const barCls = diskBarClass(pct);
      const path = esc(m.path || '/');
      return `<div style="margin-bottom:0.5rem">
        <div style="font-size:13px">Disk ${path}: ${used} used of ${total} (${pct}%) · ${free} free</div>
        <div class="disk-bar-track"><div class="disk-bar-fill ${barCls}" style="width:${Math.min(100, Math.max(0, pct))}%"></div></div>
      </div>`;
    }).join('');
    const hints = [];
    const cache = Number(j.cache_bytes);
    if (Number.isFinite(cache) && cache > 0) {
      hints.push('Package cache: ' + formatBytes(cache));
    }
    const rem = j.removable_count;
    if (typeof rem === 'number' && rem > 0) {
      hints.push('Removable packages: ' + rem);
    }
    if (reclaimEl) reclaimEl.textContent = hints.join(' · ');
    if (cleanBtn) {
      aptCacheSmall = !Number.isFinite(cache) || cache < 1024 * 1024;
      cleanBtn.disabled = !!aptInteraction || aptCacheSmall;
      cleanBtn.title = aptCacheSmall ? 'Package cache is already small' : 'Remove downloaded .deb files from /var/cache/apt/archives';
    }
  }

  let aptStatusRevision = 0;
  let aptInteraction = null;
  let aptCacheSmall = false;

  function invalidateAptStatus() {
    aptStatusRevision++;
  }

  function beginAptInteraction() {
    if (aptInteraction) return null;
    const owner = {};
    aptInteraction = owner;
    setAptButtonsDisabled(true);
    return owner;
  }

  function endAptInteraction(owner) {
    if (aptInteraction !== owner) return;
    aptInteraction = null;
    setAptButtonsDisabled(false);
  }

  async function tryAttachRunningAptUpgrade() {
    if (!getTok() || aptInteraction) return;
    const revision = ++aptStatusRevision;
    const msg = document.getElementById('sys-apt-msg');
    const initialText = msg && msg.textContent;
    const isCurrent = () => revision === aptStatusRevision && (!msg || msg.textContent === initialText);
    const statusNotice = (text) => {
      if (msg && isCurrent()) {
        msg.textContent = text;
        msg.className = 'warn';
        msg.dataset.aptStatusText = text;
      }
    };
    let j;
    try {
      const st = await fetch('/api/v1/host/updates/upgrade/status', { headers: hdr(), cache: 'no-store' });
      if (!st.ok) throw new Error('Status request failed');
      j = await st.json();
      if (!j || typeof j !== 'object' || Array.isArray(j) ||
          !Object.prototype.hasOwnProperty.call(j, 'active') || typeof j.active !== 'boolean' ||
          ['error', 'action', 'run_id'].some(key => j[key] !== undefined && typeof j[key] !== 'string') ||
          (j.stream !== undefined && typeof j.stream !== 'boolean') ||
          (j.exit_code !== undefined && !Number.isSafeInteger(j.exit_code))) {
        throw new Error('Invalid package status');
      }
    } catch (_) {
      statusNotice('Cannot verify package status. Refresh status or check the saved package log.');
      return;
    }
    // A delayed poll must not replace a message from a newer user action.
    if (!isCurrent() || aptInteraction) return;
    if (!j.active) {
      const outcome = j.error || (j.exit_code === -1
        ? 'Previous package outcome is unavailable. Check the saved package log.'
        : (j.exit_code !== undefined && j.exit_code !== 0
          ? 'Previous package operation exited with code ' + j.exit_code + '. Check the saved package log.'
          : ''));
      const ownsNotice = msg && msg.dataset.aptStatusText !== undefined && msg.textContent === msg.dataset.aptStatusText;
      if (msg && (ownsNotice || (!msg.textContent && outcome))) {
        msg.textContent = outcome;
        msg.className = outcome ? 'warn' : '';
        if (outcome) msg.dataset.aptStatusText = outcome;
        else delete msg.dataset.aptStatusText;
      } else if (msg) {
        delete msg.dataset.aptStatusText;
      }
      await refreshAptPackageList();
      return;
    }
    if (j.error) {
      statusNotice(j.error);
      return;
    }
    if (typeof j.run_id !== 'string' || !/^[a-f0-9]{32}$/.test(j.run_id)) {
      statusNotice('Automatic reconnect is unavailable. Check the saved package log.');
      return;
    }
    if (msg) {
      msg.textContent = 'Following package operation…';
      msg.className = 'warn';
      delete msg.dataset.aptStatusText;
    }
    await runAptStream('/api/v1/host/updates/attach/stream?run_id=' + encodeURIComponent(j.run_id), {
      reconnect: true,
      successMsg: 'Package operation finished.',
      successToast: 'Package operation complete'
    });
  }

  async function loadSystemServicesTable() {
    const box = document.getElementById('sys-services-table');
    if (!box) return;
    tableState(box, 'loading');
    const r = await fetch('/api/v1/host/services', { headers: hdr() });
    if (!r.ok) {
      tableState(box, 'error', { message: await apiMessage(r) });
      return;
    }
    const j = await r.json();
    const list = Array.isArray(j.services) ? j.services : [];
    if (!list.length) {
      tableState(box, 'empty', { message: 'No services.' });
      return;
    }
    const actionBtns = (unit) => HOST_SERVICE_ACTIONS.map((act) =>
      `<button type="button" class="secondary sys-svc-act" data-unit="${esc(unit)}" data-action="${esc(act)}">${esc(act)}</button>`
    ).join(' ');
    const rows = list.map((s) => `<tr>
      <td><code>${esc(s.unit)}</code></td>
      <td>${esc(s.active_state || '—')}</td>
      <td>${esc(s.enabled_state || '—')}</td>
      <td class="row" style="gap:0.25rem;flex-wrap:wrap">${actionBtns(s.unit)}</td>
    </tr>`).join('');
    box.innerHTML = `<table><thead><tr><th>Unit</th><th>Active</th><th>Enabled</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table>`;
    box.querySelectorAll('.sys-svc-act').forEach((btn) => {
      btn.onclick = () => withBusy(btn, () => runHostServiceAction(btn.getAttribute('data-unit'), btn.getAttribute('data-action')));
    });
  }

  async function runHostServiceAction(unit, action) {
    let msg = `Run ${action} on ${unit}?`;
    let danger = false;
    if (HOST_CRITICAL_UNITS.includes(unit) && (action === 'stop' || action === 'disable')) {
      danger = true;
      msg = `Stopping or disabling ${unit} may take down the management UI or published traffic. Continue?`;
    } else if (action === 'stop' || action === 'disable' || action === 'restart' || action === 'reload') {
      danger = true;
      msg = `${action} ${unit}?`;
    }
    const ok = await confirmDialog(msg, danger ? { danger: true, okLabel: action } : {});
    if (!ok) return;
    const r = await fetch(`/api/v1/host/services/${encodeURIComponent(unit)}/${encodeURIComponent(action)}`, {
      method: 'POST',
      headers: hdr(),
      body: '{}'
    });
    if (!r.ok) {
      toast(await apiMessage(r), 'err');
      return;
    }
    toast(`${unit}: ${action} OK`, 'ok');
    await loadSystemServicesTable();
  }

  document.getElementById('btn-sys-services-refresh').onclick = () => loadSystemServicesTable();

  document.getElementById('btn-sys-apt-check').onclick = async () => {
    await runAptStream('/api/v1/host/updates/update/stream', {
      checking: true,
      startMsg: 'Checking for updates…',
      successMsg: 'Package indexes refreshed.',
      successToast: 'Update check complete'
    });
  };

  let aptLogStickBottom = true;

  function appendAptLog(line) {
    const out = document.getElementById('sys-apt-output');
    if (!out) return;
    out.style.display = 'block';
    const atBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 40;
    if (!atBottom) aptLogStickBottom = false;
    const text = out.textContent + (out.textContent ? '\n' : '') + line;
    const limit = 2 * 1024 * 1024; // UTF-16 code units, including the notice.
    if (text.length > limit) {
      const notice = '[Earlier live log output omitted. Check the saved package log.]\n';
      let tail = text.slice(-(limit - notice.length));
      if (/^[\uDC00-\uDFFF]/.test(tail)) tail = tail.slice(1);
      out.textContent = notice + tail;
    } else {
      out.textContent = text;
    }
    if (aptLogStickBottom || atBottom) {
      out.scrollTop = out.scrollHeight;
      aptLogStickBottom = true;
    }
  }

  function setAptButtonsDisabled(disabled) {
    if (disabled) invalidateAptStatus();
    ['btn-sys-apt-check', 'btn-sys-apt-upgrade', 'btn-sys-apt-autoremove', 'btn-sys-apt-clean',
      'btn-sys-apt-last-log'].forEach((id) => {
      const b = document.getElementById(id);
      if (b) b.disabled = !!disabled || (id === 'btn-sys-apt-clean' && aptCacheSmall);
    });
  }

  async function refreshAptPackageList() {
    const revision = aptStatusRevision;
    const packages = document.getElementById('sys-apt-packages');
    if (!packages) return;
    try {
      const r = await fetch('/api/v1/host/updates', { headers: hdr(), cache: 'no-store' });
      if (!r.ok) throw new Error('Package list request failed');
      const j = await r.json();
      if (!j || typeof j !== 'object' || Array.isArray(j) ||
          (j.output !== undefined && typeof j.output !== 'string')) throw new Error('Invalid package list');
      if (revision === aptStatusRevision) {
        packages.textContent = (j.output || '').trim() || 'No package updates available.';
        packages.scrollTop = 0;
      }
    } catch (_) {
      if (revision === aptStatusRevision) {
        packages.textContent = 'Could not load available packages. Run Check for updates to retry.';
      }
    }
  }

  document.getElementById('btn-sys-apt-clear-log').onclick = () => {
    const out = document.getElementById('sys-apt-output');
    if (out) out.textContent = '';
    aptLogStickBottom = true;
  };

  document.getElementById('btn-sys-apt-last-log').onclick = async () => {
    if (aptInteraction) return;
    const revision = aptStatusRevision;
    const out = document.getElementById('sys-apt-output');
    const r = await fetch('/api/v1/host/updates/upgrade/log', { headers: hdr() });
    if (revision !== aptStatusRevision) return;
    if (!r.ok) {
      toast(await apiMessage(r), 'err');
      return;
    }
    const text = await r.text();
    if (out && revision === aptStatusRevision) {
      out.textContent = text || '(no package log saved yet)';
      out.style.display = 'block';
    }
  };

  async function consumeAptStream(resp, opts) {
    const o = opts || {};
    const msg = document.getElementById('sys-apt-msg');
    const reader = resp.body.getReader();
    const dec = new TextDecoder('utf-8', { fatal: true });
    const recordLimit = 8 * 1024 * 1024; // Original UTF-8 bytes, excluding LF.
    let buf = '';
    let recordBytes = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) throw new Error('Package log ended without a complete exit event.');
        let start = 0;
        while (start < value.length) {
          const nl = value.indexOf(10, start);
          const end = nl < 0 ? value.length : nl;
          recordBytes += end - start;
          if (recordBytes > recordLimit) throw new Error('Package log event exceeds its size limit.');
          buf += dec.decode(value.subarray(start, end), { stream: nl < 0 });
          start = end + 1;
          if (nl < 0) continue;
          const line = buf.trim();
          buf = '';
          recordBytes = 0;
          if (!line) continue;
          let ev;
          try {
            ev = JSON.parse(line);
          } catch (_) {
            throw new Error('Invalid package log JSON event.');
          }
          if (!ev || typeof ev !== 'object' || Array.isArray(ev) ||
              !['line', 'exit'].includes(ev.type) ||
              (ev.data !== undefined && typeof ev.data !== 'string') ||
              (ev.error !== undefined && typeof ev.error !== 'string') ||
              (ev.code !== undefined && !Number.isSafeInteger(ev.code))) {
            throw new Error('Invalid package log event fields.');
          }
          if (ev.type === 'line') {
            if (ev.data !== undefined) {
              if (ev.data.includes('attaching to apt action already in progress') && msg) {
                msg.textContent = 'Reconnected to running apt action…';
                msg.className = 'warn';
              }
              appendAptLog(ev.data);
            }
          } else {
            if (!Number.isSafeInteger(ev.code) || (ev.code === 0 && ev.error)) {
              throw new Error('Invalid package log exit event.');
            }
            const exitErr = ev.error || '';
            if (!o.reconnect) finishAptStream(ev.code, exitErr, o);
            else finishAptStreamReconnect(ev.code, exitErr, o);
            return { exitCode: ev.code, exitErr };
          }
        }
      }
    } finally {
      // Cancel observation only; host package execution is independently owned.
      try { await reader.cancel(); } catch (_) { /* already errored/closed */ }
      reader.releaseLock();
    }
  }

  function finishAptStream(exitCode, exitErr, opts) {
    const o = opts || {};
    const msg = document.getElementById('sys-apt-msg');
    const successMsg = o.successMsg || 'Finished.';
    const successToast = o.successToast || 'Complete';
    if (exitCode === 0) {
      if (msg) {
        msg.textContent = successMsg;
        msg.className = 'ok';
      }
      toast(successToast, 'ok');
    } else if (exitCode === -1 && exitErr) {
      if (msg) {
        msg.textContent = exitErr;
        msg.className = 'warn';
      }
      toast(exitErr, 'warn', 8000);
    } else {
      const detail = exitErr || ('apt exit code ' + exitCode);
      if (msg) {
        msg.textContent = detail;
        msg.className = 'warn';
      }
      toast(detail, 'err', 10000);
    }
  }

  function finishAptStreamReconnect(exitCode, exitErr, opts) {
    const o = opts || {};
    const msg = document.getElementById('sys-apt-msg');
    const successMsg = o.successMsg || 'Finished.';
    const successToast = o.successToast || 'Complete';
    if (exitCode === 0) {
      if (msg) {
        msg.textContent = successMsg;
        msg.className = 'ok';
      }
      toast(successToast, 'ok');
    } else {
      const detail = exitErr || (exitCode === -1
        ? 'Package outcome is unavailable. Check the saved package log.'
        : 'apt exit code ' + exitCode);
      if (msg) {
        msg.textContent = detail;
        msg.className = 'warn';
      }
      toast(detail, exitCode === -1 ? 'warn' : 'err', 8000);
    }
  }

  async function runAptStream(streamUrl, opts) {
    const owner = beginAptInteraction();
    if (!owner) return { exitCode: -1, exitErr: 'Another package interaction is already in progress.' };
    const o = opts || {};
    const msg = document.getElementById('sys-apt-msg');
    const out = document.getElementById('sys-apt-output');
    const packages = document.getElementById('sys-apt-packages');
    aptLogStickBottom = true;
    if (packages && o.checking) packages.textContent = 'Available packages will appear after a successful check.';
    if (out && !o.reconnect) {
      out.textContent = '';
      out.style.display = 'block';
    }
    if (msg && o.startMsg) {
      msg.textContent = o.startMsg;
      msg.className = 'warn';
    }
    try {
      const resp = await fetch(streamUrl, {
        method: 'POST',
        headers: hdr({ Accept: 'application/x-ndjson' }),
        credentials: 'same-origin',
        body: '{}'
      });
      if (!resp.ok || !resp.body) {
        const detail = await apiMessage(resp);
        if (msg) {
          msg.textContent = detail;
          msg.className = 'warn';
        }
        if (!o.reconnect) toast(detail, 'err');
        return { exitCode: -1, exitErr: detail };
      }
      const result = await consumeAptStream(resp, o);
      if (result.exitCode === 0) await refreshAptPackageList();
      return result;
    } catch (e) {
      const transport = e && e.message ? e.message : 'network error';
      if (o.reconnect) {
        if (msg) {
          msg.textContent = 'Package log connection interrupted. Refresh status to reconnect.';
          msg.className = 'warn';
        }
        return { exitCode: -1, exitErr: transport };
      }
      if (msg) {
        msg.textContent =
          'Stream interrupted — apt may still be running on the host. Reopen System tab or retry to re-attach.';
        msg.className = 'warn';
      }
      toast('Stream interrupted: ' + transport, 'warn', 10000);
      return { exitCode: -1, exitErr: transport };
    } finally {
      endAptInteraction(owner);
    }
  }

  document.getElementById('btn-sys-apt-clean').onclick = async () => {
    const owner = beginAptInteraction();
    if (!owner) return;
    const msg = document.getElementById('sys-apt-msg');
    if (msg) {
      msg.textContent = 'Cleaning cache…';
      msg.className = 'warn';
    }
    try {
      const r = await fetch('/api/v1/host/updates/clean', {
        method: 'POST',
        headers: hdr(),
        body: '{}'
      });
      if (!r.ok) {
        { const __m = await apiMessage(r); toast(__m, 'err'); if (msg) msg.textContent = __m; }
        return;
      }
      const j = await r.json().catch(() => ({}));
      const freed = Number(j.freed_bytes);
      toast('Freed ' + formatBytes(Number.isFinite(freed) ? freed : 0), 'ok');
      if (msg) {
        msg.textContent = 'Apt cache cleaned.';
        msg.className = 'ok';
      }
      await loadHostDiskPanel();
    } finally {
      endAptInteraction(owner);
    }
  };

  document.getElementById('btn-sys-apt-upgrade').onclick = async () => {
    const ok = await confirmDialog(
      'Upgrading packages may restart services. Run now?',
      { danger: true, okLabel: 'Upgrade' }
    );
    if (!ok) return;
    await runAptStream('/api/v1/host/updates/upgrade/stream', {
      startMsg: 'Upgrade running…',
      successMsg: 'Upgrade finished.',
      successToast: 'Upgrade complete'
    });
  };

  document.getElementById('btn-sys-apt-autoremove').onclick = async () => {
    const prev = await fetch('/api/v1/host/updates/autoremove/preview', { headers: hdr() });
    if (!prev.ok) {
      toast(await apiMessage(prev), 'err');
      return;
    }
    const j = await prev.json().catch(() => ({}));
    const pkgs = Array.isArray(j.packages) ? j.packages : [];
    const raw = (j.output || '').trim();
    const nothing =
      pkgs.length === 0 &&
      (raw === '' ||
        (raw.toLowerCase().includes('0 to remove') && !/\bremv\b/i.test(raw)));
    if (nothing) {
      toast('Nothing to clean up', 'ok');
      return;
    }
    let confirmBody = 'The following packages will be removed:\n\n';
    if (pkgs.length) {
      confirmBody += pkgs.join('\n');
    } else {
      confirmBody += raw.length > 4000 ? raw.slice(0, 4000) + '\n…' : raw;
    }
    confirmBody += '\n\nProceed?';
    const ok = await confirmDialog(confirmBody, { danger: true, okLabel: 'Remove' });
    if (!ok) return;
    await runAptStream('/api/v1/host/updates/autoremove/stream', {
      startMsg: 'Cleaning up…',
      successMsg: 'Cleanup finished.',
      successToast: 'Cleanup complete'
    });
  };

  document.getElementById('btn-sys-reboot').onclick = async () => {
    const ok = await confirmDialog(
      'The appliance will reboot. Management UI will be unavailable during boot. Continue?',
      { danger: true, okLabel: 'Reboot' }
    );
    if (!ok) return;
    await withBusy(document.getElementById('btn-sys-reboot'), async () => {
      const r = await fetch('/api/v1/host/power/reboot', { method: 'POST', headers: hdr(), body: '{}' });
      if (!r.ok) toast(await apiMessage(r), 'err');
      else toast('Rebooting…', 'warn', 10000);
    });
  };

  document.getElementById('btn-sys-shutdown').onclick = async () => {
    const ok = await confirmDialog(
      'The appliance will power off. Physical or hypervisor access is required to turn it back on. Continue?',
      { danger: true, okLabel: 'Shutdown' }
    );
    if (!ok) return;
    await withBusy(document.getElementById('btn-sys-shutdown'), async () => {
      const r = await fetch('/api/v1/host/power/shutdown', { method: 'POST', headers: hdr(), body: '{}' });
      if (!r.ok) toast(await apiMessage(r), 'err');
      else toast('Shutting down…', 'warn', 10000);
    });
  };

  function formatNetOverview(ov) {
    const lines = [];
    if (ov.hostname) lines.push('Hostname: ' + ov.hostname);
    if (ov.ntp_synced != null && ov.ntp_synced !== '') lines.push('NTP synchronized: ' + ov.ntp_synced);
    if (Array.isArray(ov.dns) && ov.dns.length) lines.push('DNS: ' + ov.dns.join(', '));
    const links = Array.isArray(ov.links) ? ov.links : [];
    links.forEach((raw) => {
      const l = raw && typeof raw === 'object' ? raw : null;
      if (l && l.ifname) lines.push('Interface ' + l.ifname + ': ' + (l.operstate || l.state || '—'));
    });
    const addrs = Array.isArray(ov.addresses) ? ov.addresses : [];
    addrs.forEach((raw) => {
      try {
        const a = raw && typeof raw === 'object' ? raw : JSON.parse(raw);
        if (a && a.ifname && Array.isArray(a.addr_info)) {
          a.addr_info.forEach((ai) => {
            if (ai.local) lines.push('  ' + a.ifname + ' ' + (ai.family || '') + ' ' + ai.local + '/' + (ai.prefixlen || ''));
          });
        }
      } catch (_) { /* skip */ }
    });
    const routes = Array.isArray(ov.routes) ? ov.routes : [];
    routes.forEach((raw) => {
      try {
        const rt = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (rt && rt.dst !== undefined) {
          lines.push('Route: ' + (rt.dst || 'default') + ' via ' + (rt.gateway || '—') + ' dev ' + (rt.dev || '—'));
        }
      } catch (_) { /* skip */ }
    });
    return lines.length ? lines.join('\n') : '(no overview data)';
  }

  function findEasyWafNetplan(files) {
    return Array.isArray(files) ? files.find(file => file?.path === '/etc/netplan/99-easy-waf.yaml') : undefined;
  }

  let networkLoadGeneration = 0;

  function clearNetworkEditors() {
    networkLoadGeneration++;
    for (const id of ['net-netplan-yaml', 'net-firewall-rules']) {
      const editor = document.getElementById(id);
      editor.value = editor.defaultValue = '';
    }
    for (const id of ['net-overview', 'net-netplan-msg', 'net-netplan-source', 'net-firewall-msg', 'net-firewall-load-status']) {
      document.getElementById(id).textContent = '';
    }
  }

  function refreshNetworkEditor(id, saved, messageId) {
    const editor = document.getElementById(id);
    if (!editor) return;
    const dirty = editor.value !== editor.defaultValue;
    if (!dirty) editor.value = saved;
    if (dirty && editor.value !== saved && editor.defaultValue !== saved) {
      document.getElementById(messageId).textContent = 'The host configuration changed. Your edits are still in the editor. Review them before applying.';
    }
    editor.defaultValue = saved;
  }

  async function loadNetworkTab(options = {}) {
    const generation = ++networkLoadGeneration;
    const ovBox = document.getElementById('net-overview');
    if (ovBox) ovBox.textContent = 'Loading…';
    const pendingTask = options.skipRollbackStatus ? Promise.resolve() : refreshHostRollbackStatus(false);
    const firewallStatus = document.getElementById('net-firewall-load-status');
    async function loadSection(path, label, status, render) {
      try {
        const response = await fetch(path, { headers: hdr(), cache: 'no-store' });
        if (!response.ok) throw new Error(await apiMessage(response));
        const data = await response.json();
        if (generation === networkLoadGeneration) render(data);
      } catch (err) {
        if (generation === networkLoadGeneration) {
          status.textContent = label + ' could not be loaded.' + (err.message ? ' ' + err.message : '');
        }
      }
    }
    await Promise.all([
      loadSection('/api/v1/host/network', 'Network configuration', ovBox, ov => {
        ovBox.textContent = formatNetOverview(ov);
        const file = findEasyWafNetplan(ov.netplan_files);
        const source = document.getElementById('net-netplan-source');
        if (typeof file?.content === 'string' || ov.managed_netplan_state === 'absent') {
          refreshNetworkEditor('net-netplan-yaml', file?.content ?? '', 'net-netplan-msg');
          source.textContent = file ? '' : 'The managed file does not exist yet. Applying creates it.';
        } else {
          source.textContent = 'The current managed file could not be read. Applying will write the editor contents to the managed file.';
        }
      }),
      loadSection('/api/v1/host/firewall', 'Firewall configuration', firewallStatus, fw => {
        if (typeof fw.managed_ruleset !== 'string') {
          firewallStatus.textContent = 'The current managed firewall file could not be read. The editor may show an earlier configuration.';
          return;
        }
        refreshNetworkEditor('net-firewall-rules', fw.managed_ruleset, 'net-firewall-msg');
        firewallStatus.textContent = '';
      }),
      pendingTask
    ]);
    if (generation === networkLoadGeneration) updateHostRollbackApplyButtons();
  }

  document.getElementById('btn-net-netplan-apply').onclick = async () => {
    if (hostRollback.kind || hostRollback.statusUnknown) return;
    const yaml = document.getElementById('net-netplan-yaml').value;
    const msgEl = document.getElementById('net-netplan-msg');
    await applyHostWithRollback({
      kind: 'netplan',
      applyUrl: '/api/v1/host/network/netplan/apply',
      commitUrl: '/api/v1/host/network/netplan/commit',
      body: { yaml, rollback_seconds: 90 },
      msgEl
    });
  };

  document.getElementById('btn-net-firewall-apply').onclick = async () => {
    if (hostRollback.kind || hostRollback.statusUnknown) return;
    const ruleset = document.getElementById('net-firewall-rules').value;
    const msgEl = document.getElementById('net-firewall-msg');
    await applyHostWithRollback({
      kind: 'firewall',
      applyUrl: '/api/v1/host/firewall/apply-rollback',
      commitUrl: '/api/v1/host/firewall/commit',
      body: { ruleset, rollback_seconds: 90 },
      msgEl
    });
  };

  const identityField = id => document.getElementById(id);
  const identityPath = '/api/v1/settings/management-identity';
  let activeIdentity = null;
  let identityBusy = false;
  let identityRead = 0;

  function clearSystemIdentity() {
    ++identityRead;
    identityBusy = false;
    showIdentity(null);
    identityField('mgmt-identity-renew').disabled = false;
    identityField('mgmt-identity-remove').disabled = false;
    for (const id of ['host-name','mgmt-name']) {
      const field = identityField(id);
      field.value = field.defaultValue = '';
      identityField(id + '-status').textContent = '';
      identityField(id + '-save').disabled = true;
    }
  }

  function showIdentity(data) {
    activeIdentity = data;
    identityField('mgmt-identity-details').hidden = !data;
    if (!data) return;
    const url = new URL(location.origin);
    url.hostname = data.hostname;
    identityField('mgmt-identity-link').href = url.href;
    identityField('mgmt-identity-link').textContent = url.origin;
    identityField('mgmt-identity-mcp').textContent = url.origin + '/mcp';
    identityField('mgmt-identity-summary').textContent = 'Expires ' + formatHostTime(data.expires_at) + ' · SHA-256 ' + data.sha256;
  }

  async function loadSystemIdentity() {
    if (identityBusy) return;
    const read = ++identityRead;
    const session = managementTLSGeneration;
    const current = () => read === identityRead && session === managementTLSGeneration;
    async function load(path, input, status, button, named) {
      const field = identityField(input);
      const original = field.value;
      identityField(button).disabled = true;
      if (named) showIdentity(null);
      try {
        const response = await fetch(path, {headers:hdr(), cache:'no-store'});
        if (!response.ok) throw Error(await apiMessage(response));
        const data = await response.json();
        if (!current()) return;
        if (field.value === original && original === field.defaultValue) field.value = data?.hostname || '';
        field.defaultValue = data?.hostname || '';
        if (named) showIdentity(data);
        identityField(status).textContent = '';
        identityField(button).disabled = false;
      } catch (err) {
        if (current()) identityField(status).textContent = 'Could not load the current configuration. ' + err.message;
      }
    }
    await Promise.all([
      load('/api/v1/host/hostname', 'host-name', 'host-name-status', 'host-name-save', false),
      load(identityPath, 'mgmt-name', 'mgmt-name-status', 'mgmt-name-save', true)
    ]);
  }

  identityField('host-name-form').onsubmit = async event => {
    event.preventDefault();
    if (identityField('host-name-save').disabled) return;
    const field = identityField('host-name');
    const hostname = field.value.trim().toLowerCase();
    const session = managementTLSGeneration;
    if (!await confirmDialog('Rename the Ubuntu host to ' + hostname + '? Monitoring may identify it under the new name.', {okLabel:'Rename host'}) || session !== managementTLSGeneration) return;
    await withBusy(identityField('host-name-save'), async () => {
      const status = identityField('host-name-status');
      try {
        const response = await fetch('/api/v1/host/hostname', {method:'PUT', headers:hdr(), body:JSON.stringify({hostname})});
        if (!response.ok) throw Error(await apiMessage(response));
        const data = await response.json();
        if (session !== managementTLSGeneration) return;
        if (field.value.trim().toLowerCase() === hostname) field.value = data.hostname;
        field.defaultValue = data.hostname;
        status.textContent = 'Current Ubuntu hostname: ' + data.hostname;
      } catch (err) {
        if (session === managementTLSGeneration) status.textContent = 'Could not confirm the hostname change. ' + err.message;
      }
    });
  };

  async function changeIdentity(action) {
    if (identityBusy || identityField('mgmt-name-save').disabled) return;
    const field = identityField('mgmt-name');
    const hostname = action === 'save' ? field.value.trim().toLowerCase() : activeIdentity?.hostname;
    if (!hostname) return;
    const session = managementTLSGeneration;
    const remove = action === 'remove';
    const expected = activeIdentity?.sha256 || '';
    const prompt = remove ? 'Remove HTTPS identity for ' + hostname + '? Clients trusting this certificate will lose access through that name.' :
      'Generate a certificate for ' + hostname + '?' + (activeIdentity && (hostname !== activeIdentity.hostname || action === 'renew') ? ' Existing clients must trust the replacement certificate.' : '');
    if (!await confirmDialog(prompt,{danger:remove, okLabel:remove ? 'Remove identity' : 'Generate certificate'}) || session !== managementTLSGeneration || identityBusy) return;
    identityBusy = true;
    const buttons = ['mgmt-name-save','mgmt-identity-renew','mgmt-identity-remove'].map(identityField);
    buttons.forEach(b => {b.disabled = true;});
    try {
      const response = await fetch(identityPath, {method:remove ? 'DELETE' : 'PUT', headers:hdr({'X-Identity-SHA256':expected}),
        body:remove ? undefined : JSON.stringify({hostname,renew:action === 'renew'})});
      if (!response.ok) throw Error(await apiMessage(response));
      const data = remove ? null : await response.json();
      if (session !== managementTLSGeneration) return;
      showIdentity(data);
      if (field.value.trim().toLowerCase() === hostname) field.value = data?.hostname || '';
      field.defaultValue = data?.hostname || '';
      identityField('mgmt-name-status').textContent = remove ? 'DNS identity removed.' : 'Certificate ready. Download it and configure trust on each connecting client.';
    } catch (err) {
      if (session === managementTLSGeneration) identityField('mgmt-name-status').textContent = 'Could not confirm the change. Reload System before retrying. ' + err.message;
    } finally {
      if (session === managementTLSGeneration) {
        identityBusy = false;
        buttons.forEach(b => {b.disabled = false;});
      }
    }
  }
  identityField('mgmt-name-form').onsubmit = event => { event.preventDefault(); void changeIdentity('save'); };
  identityField('mgmt-identity-renew').onclick = () => changeIdentity('renew');
  identityField('mgmt-identity-remove').onclick = () => changeIdentity('remove');
  identityField('mgmt-identity-download').onclick = () => {
    if (!activeIdentity) return;
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([activeIdentity.certificate_pem], {type:'application/x-pem-file'}));
    link.href = url;
    link.download = activeIdentity.hostname + '.crt';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  refreshSession();
