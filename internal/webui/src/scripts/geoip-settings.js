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
    const ntfyTokEl = document.getElementById('notify-ntfy-token');
    if (ntfyTokEl) ntfyTokEl.value = '';
    const webhookEl = document.getElementById('notify-webhook-url');
    if (webhookEl) webhookEl.value = '';
    const discordEl = document.getElementById('notify-discord-url');
    if (discordEl) discordEl.value = '';
    const importEl = document.getElementById('config-import-json');
    if (importEl) importEl.value = '';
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
    if (notifyEl) {
      notifyEl.value = '';
      notifyEl.placeholder = cachedSettings.notify_webhook_url_set
        ? '•••• webhook URL stored — enter a new URL to replace'
        : 'https://alerts.example/easy-waf';
    }
    const tgChatEl = document.getElementById('notify-telegram-chat');
    if (tgChatEl) tgChatEl.value = cachedSettings.notify_telegram_chat_id || '';
    const tgTokEl = document.getElementById('notify-telegram-token');
    if (tgTokEl) {
      tgTokEl.value = '';
      tgTokEl.placeholder = cachedSettings.notify_telegram_bot_token_set
        ? '•••• token stored — enter a new one to replace'
        : '123456:ABC... from @BotFather';
    }
    const ntfyUrlEl = document.getElementById('notify-ntfy-url');
    if (ntfyUrlEl) ntfyUrlEl.value = cachedSettings.notify_ntfy_url || '';
    const ntfyTokEl = document.getElementById('notify-ntfy-token');
    if (ntfyTokEl) {
      ntfyTokEl.value = '';
      ntfyTokEl.placeholder = cachedSettings.notify_ntfy_token_set
        ? '•••• token stored — enter a new one to replace'
        : 'tk_... (optional Bearer token)';
    }
    const discordUrlEl = document.getElementById('notify-discord-url');
    if (discordUrlEl) {
      discordUrlEl.value = '';
      discordUrlEl.placeholder = cachedSettings.notify_discord_webhook_url_set
        ? '•••• Discord webhook stored — enter a new URL to replace'
        : 'https://discord.com/api/webhooks/...';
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
    if (!cachedSettings) return;
    const extEl = document.getElementById('ipbl-external-enabled');
    if (extEl) extEl.checked = cachedSettings.ipbl_external_enabled !== false;
    const ta = document.getElementById('ipbl-fetch-allowed-cidrs');
    if (!ta) return;
    const list = cachedSettings.ipbl_fetch_allowed_cidrs;
    ta.value = Array.isArray(list) ? list.join('\n') : '';
  }

  function parseIpblFetchCIDRsTextarea() {
    const ta = document.getElementById('ipbl-fetch-allowed-cidrs');
    if (!ta) return [];
    return ta.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  }

