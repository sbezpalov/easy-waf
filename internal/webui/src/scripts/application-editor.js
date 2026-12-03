  const publicationRulesBox = document.getElementById('publication-rules');
  const publicationRuleAdd = document.getElementById('btn-publication-rule-add');
  publicationRuleAdd.onclick = () => addPublicationRule({}).querySelector('.pub-id').focus();

  function syncPublicationOrder() {
    const rows = [...publicationRulesBox.children];
    rows.forEach((row, i) => {
      row.querySelector('legend').textContent = 'Rule ' + (i + 1);
      row.querySelector('.pub-up').disabled = i === 0;
      row.querySelector('.pub-down').disabled = i === rows.length - 1;
    });
    publicationRuleAdd.disabled = rows.length >= 16;
  }

  function fillPublicationRules(rules) {
    publicationRulesBox.replaceChildren();
    rules.forEach(addPublicationRule);
    syncPublicationOrder();
  }

  function addPublicationRule(rule) {
    const match = rule.match || {};
    const row = document.createElement('fieldset');
    row.className = 'panel';
    row.innerHTML = `
      <legend></legend>
      <div class="row row--compact row--start">
        <label>Rule ID<br /><input type="text" class="pub-id" maxlength="32" value="${esc(rule.id || '')}" placeholder="watch-api" /></label>
        <label>Action<br /><select class="pub-action"><option value="count">Count</option><option value="block">Block</option><option value="pass">Pass</option></select></label>
        <label>Path prefix<br /><input type="text" class="pub-path" value="${esc(match.path_prefix || '')}" placeholder="/api" /></label>
        <label>Methods<br /><input type="text" class="pub-methods" value="${esc((match.methods || []).join(', '))}" placeholder="GET, POST" /></label>
        <label>Source IPs or CIDRs<br /><input type="text" class="pub-sources" value="${esc((match.source_cidrs || []).join(', '))}" placeholder="192.0.2.0/24, 2001:db8::/32" /></label>
        <label>Header<br /><input type="text" class="pub-header" value="${esc(match.header || '')}" placeholder="User-Agent" /></label>
        <label>Header value prefix<br /><input type="text" class="pub-prefix" value="${esc(match.header_prefix || '')}" placeholder="Optional" /></label>
      </div>
      <div class="row section-gap-sm">
        <button type="button" class="secondary pub-up">Move up</button>
        <button type="button" class="secondary pub-down">Move down</button>
        <button type="button" class="danger pub-remove">Remove rule</button>
      </div>`;
    row.querySelector('.pub-action').value = rule.action || 'count';
    row.querySelector('.pub-up').onclick = () => {
      row.previousElementSibling.before(row);
      syncPublicationOrder();
      row.querySelector('.pub-up:not(:disabled), .pub-down:not(:disabled)').focus();
    };
    row.querySelector('.pub-down').onclick = () => {
      row.nextElementSibling.after(row);
      syncPublicationOrder();
      (row.querySelector('.pub-down:not(:disabled)') || row.querySelector('.pub-up')).focus();
    };
    row.querySelector('.pub-remove').onclick = () => {
      const next = row.nextElementSibling || row.previousElementSibling;
      row.remove();
      syncPublicationOrder();
      (next ? next.querySelector('.pub-remove') : publicationRuleAdd).focus();
    };
    publicationRulesBox.appendChild(row);
    syncPublicationOrder();
    return row;
  }

  function collectPublicationRules() {
    const list = (value) => value.split(/[\s,]+/).filter(Boolean);
    return [...publicationRulesBox.children].map((row) => {
      const value = (field) => row.querySelector('.pub-' + field).value;
      return {
        id: value('id').trim(),
        action: value('action'),
        match: {
          path_prefix: value('path').trim(),
          methods: list(value('methods').toUpperCase()),
          source_cidrs: list(value('sources')),
          header: value('header').trim(),
          header_prefix: value('prefix')
        }
      };
    });
  }

  function fillPathPolicy(policy) {
    const mode = document.getElementById('path-mode');
    const allow = document.getElementById('path-allow');
    const client = document.getElementById('path-client-timeout');
    const server = document.getElementById('path-server-timeout');
    const box = document.getElementById('path-rules');
    if (!mode || !box) return;
    box.innerHTML = '';
    if (!policy) {
      mode.value = '';
      allow.value = '';
      client.value = '0';
      server.value = '0';
      return;
    }
    mode.value = policy.mode || '';
    allow.value = (policy.allow || []).join('\n');
    client.value = String(policy.client_timeout_sec || 0);
    server.value = String(policy.server_timeout_sec || 0);
    (policy.rules || []).forEach((rule) => addPathRuleRow(rule));
  }

  function addPathRuleRow(rule) {
    const box = document.getElementById('path-rules');
    if (!box) return;
    const row = rule || {};
    const wrap = document.createElement('div');
    wrap.className = 'path-rule panel';
    const tokenNote = row.edge_token_configured ? 'A token is already stored. Leave the field empty to keep it.' : 'Optional. Stored outside the database and removed before the backend.';
    wrap.innerHTML = `
      <div class="row row--compact row--start">
        <label>Path<br /><input name="path_policy_prefix" class="pr-path" type="text" value="${esc(row.path_prefix || '')}" placeholder="/api/mcp" /></label>
        <label>Require header<br /><input name="path_policy_require_header" class="pr-header" type="text" value="${esc(row.require_header || '')}" placeholder="Authorization" /></label>
        <label>Value prefix<br /><input name="path_policy_value_prefix" class="pr-prefix" type="text" value="${esc(row.require_value_prefix || '')}" placeholder="Bearer " /></label>
        <label>Client timeout<br /><input name="path_policy_client_timeout" class="pr-client" type="number" min="0" max="86400" value="${esc(String(row.client_timeout_sec || 0))}" /></label>
        <label>Server timeout<br /><input name="path_policy_server_timeout" class="pr-server" type="number" min="0" max="86400" value="${esc(String(row.server_timeout_sec || 0))}" /></label>
        <label>Requests / 10s<br /><input name="path_policy_rate" class="pr-rate" type="number" min="0" value="${esc(String(row.rate_per_10s || 0))}" /></label>
        <label>Edge token header<br /><input name="path_policy_edge_token_header" class="pr-edge-header" type="text" value="${esc(row.edge_token_header || '')}" placeholder="X-Edge-Token" /></label>
        <label>Edge token<br /><input name="path_policy_edge_token" class="pr-edge-token" type="password" autocomplete="new-password" value="" /></label>
        <label><input name="path_policy_clear_edge_token" class="pr-edge-clear" type="checkbox" /> Clear stored token</label>
        <button type="button" class="danger btn-pr-remove">Remove</button>
      </div>
      <p class="dash-note">${esc(tokenNote)}</p>`;
    wrap.querySelector('.btn-pr-remove').onclick = () => wrap.remove();
    box.appendChild(wrap);
  }

  function collectPathPolicy() {
    const mode = document.getElementById('path-mode').value;
    const allow = document.getElementById('path-allow').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const client = parseInt(document.getElementById('path-client-timeout').value, 10) || 0;
    const server = parseInt(document.getElementById('path-server-timeout').value, 10) || 0;
    const rules = [];
    document.querySelectorAll('#path-rules .path-rule').forEach((row) => {
      const rule = {
        path_prefix: row.querySelector('.pr-path').value.trim(),
        require_header: row.querySelector('.pr-header').value.trim(),
        require_value_prefix: row.querySelector('.pr-prefix').value,
        client_timeout_sec: parseInt(row.querySelector('.pr-client').value, 10) || 0,
        server_timeout_sec: parseInt(row.querySelector('.pr-server').value, 10) || 0,
        rate_per_10s: parseInt(row.querySelector('.pr-rate').value, 10) || 0,
        edge_token_header: row.querySelector('.pr-edge-header').value.trim()
      };
      const token = row.querySelector('.pr-edge-token').value;
      if (token) rule.edge_token = token;
      if (row.querySelector('.pr-edge-clear').checked) rule.clear_edge_token = true;
      if (rule.path_prefix) rules.push(rule);
    });
    if (!mode && !allow.length && !client && !server && !rules.length) return undefined;
    const policy = {};
    if (mode) policy.mode = mode;
    if (allow.length) policy.allow = allow;
    if (client) policy.client_timeout_sec = client;
    if (server) policy.server_timeout_sec = server;
    if (rules.length) policy.rules = rules;
    return policy;
  }

  const btnPathRule = document.getElementById('btn-path-rule-add');
  if (btnPathRule) btnPathRule.onclick = () => addPathRuleRow(null);

  function addRestrictedPathRow(prefix, cidrsText) {
    const wrap = document.createElement('div');
    wrap.className = 'rp-row panel';
    wrap.innerHTML = `
      <div class="row row--start">
        <label>Path prefix<br /><input name="restricted_path_prefix" class="rp-prefix" type="text" placeholder="/api" value="${esc(prefix || '')}" /></label>
        <label class="rp-cidr-field">Allowed CIDRs (one per line)<br /><textarea name="restricted_path_allowed_cidrs" class="rp-cidrs" rows="4" placeholder="192.168.0.0/16">${esc(cidrsText || '')}</textarea></label>
        <button type="button" class="danger btn-rp-remove">Remove</button>
      </div>`;
    wrap.querySelector('.btn-rp-remove').onclick = () => wrap.remove();
    document.getElementById('restricted-rows').appendChild(wrap);
  }

  function collectRestrictedPaths() {
    const out = [];
    document.querySelectorAll('#restricted-rows .rp-row').forEach((row) => {
      const prefix = row.querySelector('.rp-prefix').value.trim();
      const raw = row.querySelector('.rp-cidrs').value;
      const cidrs = raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (prefix && cidrs.length) out.push({ path_prefix: prefix, allowed_cidrs: cidrs });
    });
    return out;
  }

  document.getElementById('btn-rp-add').onclick = () => addRestrictedPathRow('', '');

  let appProfilesCatalog = {};
  let profileSelectRequest = 0;

  function renderProfileHelp() {
    const name = document.getElementById('profile').value;
    const p = appProfilesCatalog[name];
    const help = document.getElementById('profile-help');
    if (!help) return;
    if (!p) { help.textContent = 'Profile details unavailable. Refresh the page to retry.'; return; }
    const lines = [p.description || p.Description || name];
    if (Number.isFinite(p.server_timeout_ms) && Number.isFinite(p.connect_timeout_ms)) {
      lines.push('Server timeout: ' + p.server_timeout_ms / 1000 + ' s. Connect timeout: ' + p.connect_timeout_ms / 1000 + ' s.');
    }
    if (Number.isFinite(p.rate_limit_burst)) {
      lines.push('Profile rate threshold: ' + p.rate_limit_burst + ' requests / 10 s per client IP when rate limiting is enabled. Overrides still apply.');
    }
    if (Array.isArray(p.block_paths)) lines.push('Probe paths blocked when Path ACL is enabled: ' + (p.block_paths.join(', ') || 'none') + '.');
    if (Array.isArray(p.extra_blocked_methods)) lines.push('Methods blocked when method filtering is enabled: ' + (p.extra_blocked_methods.join(', ') || 'none') + '.');
    if (Number.isFinite(p.max_body_bytes)) {
      lines.push('Default body limit: ' + (p.max_body_bytes ? p.max_body_bytes / 1048576 + ' MiB' : 'none') + '. Multipart: ' + (p.block_multipart ? 'blocked outside allowed paths' : 'allowed') + '.');
    }
    if (name === 'home-assistant') lines.push('One publication can serve the Home Assistant web UI, Companion and API. Enable WebSocket; configure trusted proxies in Home Assistant.');
    if (name === 'openclaw') lines.push('The default Gateway port is 18789. In OpenClaw, trust only the proxy address and allow the exact HTTPS origin. Keep device pairing enabled.');
    if (p.path_policy && Array.isArray(p.path_policy.allow)) {
      lines.push('Default allowed paths for a new, unset path policy: ' + p.path_policy.allow.join(', ') + '. Other paths return 404; this is not a full Home Assistant publication. Existing path rules stay in effect.');
    }
    help.textContent = lines.join('\n');
  }

  async function loadProfileSelect() {
    const sel = document.getElementById('profile');
    sel.onchange = renderProfileHelp;
    const request = ++profileSelectRequest;
    try {
      const r = await fetch('/api/v1/profiles', { headers: hdr() });
      if (request !== profileSelectRequest) return;
      if (r.status === 403) { refreshSession(); return; }
      if (!r.ok) throw new Error('profile catalogue unavailable');
      const j = await r.json();
      if (request !== profileSelectRequest) return;
      if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error('invalid profile catalogue');
      appProfilesCatalog = j;
      const keys = Object.keys(j).sort();
      const prev = sel.value;
      const escLocal = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
      sel.innerHTML = keys.map((k) => {
        const d = (j[k] && (j[k].Description || j[k].description)) || '';
        return `<option value="${escLocal(k)}" title="${escLocal(d)}">${escLocal(k)}</option>`;
      }).join('');
      if (keys.includes(prev)) sel.value = prev;
      renderProfileHelp();
    } catch (_) {
      if (request !== profileSelectRequest) return;
      const help = document.getElementById('profile-help');
      if (help) help.textContent = 'Profile details unavailable. Refresh the page to retry.';
    }
  }

  async function loadProfilesDoc() {
    const el = document.getElementById('profiles-doc');
    if (!el) return;
    el.textContent = 'Loading…';
    const r = await fetch('/api/v1/profiles', { headers: hdr() });
    if (!r.ok) { el.textContent = await r.text(); return; }
    const j = await r.json();
    const keys = Object.keys(j).sort();
    const escLocal = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
    const rows = keys.map((k) => {
      const p = j[k] || {};
      const d = escLocal((p.Description || p.description || '').trim() || '—');
      return `<tr><td><code>${escLocal(k)}</code></td><td>${d}</td></tr>`;
    }).join('');
    el.innerHTML = `<table><thead><tr><th>Profile</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  let appCertificatesCache = [];

  function certificatePublicationState(certificate) {
    if (!certificate) return 'unknown';
    const status = String(certificate.acme_status || '').toLowerCase();
    if (status === 'pending' || status === 'issuing') return 'pending';
    if (status === 'failed') return 'failed';
    const hasKey = !!String(certificate.pem_key_path || '').trim();
    const hasCertificate = !!String(certificate.fullchain_path || certificate.pem_crt_path || '').trim();
    return status === 'ready' && hasKey && hasCertificate ? 'ready' : 'unavailable';
  }

  function setCertificateStatusState(el, state) {
    if (!el) return;
    if (state) el.dataset.state = state;
    else delete el.dataset.state;
    el.setAttribute('role', state === 'failed' ? 'alert' : 'status');
    el.setAttribute('aria-live', state === 'failed' ? 'assertive' : 'polite');
  }

  function selectedPublicationCertificate() {
    const id = (document.getElementById('app-cert') || {}).value || '';
    return appCertificatesCache.find((certificate) => certificate.id === id) || null;
  }

  function syncPublicationCertificateUI() {
    const status = document.getElementById('app-cert-status');
    const listenMode = (document.getElementById('listen-mode') || {}).value || 'https_only';
    if (!status) return;
    if (listenMode === 'http_only') {
      setCertificateStatusState(status, 'ready');
      status.textContent = 'A certificate is not required for intentional HTTP-only publication.';
      return;
    }
    const certificate = selectedPublicationCertificate();
    const state = certificatePublicationState(certificate);
    setCertificateStatusState(status, state);
    if (!certificate) {
      status.textContent = 'Choose a ready certificate, or create one below. The application is not saved without it.';
    } else if (state === 'ready') {
      status.textContent = 'Ready certificate: ' + (certificate.primary_domain || certificate.id) + '. Readiness is based on stored PEM metadata; Apply performs the authoritative file and HAProxy validation.';
    } else if (state === 'pending') {
      status.textContent = 'Issuance pending for ' + (certificate.primary_domain || certificate.id) + '. Application is not saved until the certificate is ready. Refresh after the ACME worker completes.';
    } else if (state === 'failed') {
      status.textContent = 'Issuance failed for ' + (certificate.primary_domain || certificate.id) + ': ' + (certificate.last_error || 'check Certificates and the ACME worker journal') + '.';
    } else {
      status.textContent = 'Certificate material is unavailable for ' + (certificate.primary_domain || certificate.id) + '. Application is not saved until full chain and key metadata are ready.';
    }
  }

  function validatePublicationBasics(draft, certificate) {
    const errors = {};
    if (!String(draft.name || '').trim()) errors.name = 'Enter an application name.';
    const host = String(draft.public_host || '').trim();
    if (!host || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(host) || !host.includes('.')) errors.host = 'Enter a lowercase DNS hostname such as ha.example.com.';
    const backend = String(draft.backend_host || '').trim();
    if (!backend || !/^[A-Za-z0-9._:[\]-]+$/.test(backend)) errors.backend = 'Enter a backend hostname or IP address.';
    const port = Number(draft.backend_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) errors.port = 'Enter a port from 1 to 65535.';
    if (draft.listen_mode !== 'http_only') {
      if (!draft.certificate_id) errors.certificate = 'Choose a ready certificate for HTTPS.';
      else {
        const state = certificatePublicationState(certificate);
        if (state !== 'ready') errors.certificate = state === 'pending'
          ? 'Certificate issuance is pending. Refresh after the ACME worker completes.'
          : state === 'failed'
            ? 'Certificate issuance failed. Resolve it on Certificates before saving.'
            : 'Certificate full chain and key are not ready for publication.';
      }
    }
    return errors;
  }

  function clearPublicationErrors() {
    for (const key of ['name', 'host', 'backend', 'port', 'certificate']) {
      const message = document.getElementById(key + '-error');
      const field = document.getElementById('field-' + key);
      const control = document.getElementById(key === 'certificate' ? 'app-cert' : key);
      if (message) message.textContent = '';
      if (field) field.classList.remove('has-error');
      if (control) control.removeAttribute('aria-invalid');
    }
    const summary = document.getElementById('apps-form-error');
    if (summary) {
      summary.textContent = '';
      summary.classList.add('hidden');
    }
  }

  function showPublicationErrors(errors, message) {
    clearPublicationErrors();
    const keys = Object.keys(errors || {});
    for (const key of keys) {
      const target = document.getElementById(key + '-error');
      const field = document.getElementById('field-' + key);
      const control = document.getElementById(key === 'certificate' ? 'app-cert' : key);
      if (target) target.textContent = errors[key];
      if (field) field.classList.add('has-error');
      if (control) control.setAttribute('aria-invalid', 'true');
    }
    const summary = document.getElementById('apps-form-error');
    if (summary) {
      summary.textContent = message || (keys.length ? 'Review the highlighted fields. Nothing has been submitted.' : 'The application was not saved.');
      summary.classList.remove('hidden');
      summary.focus();
    }
  }

  function syncPublicationCertificateCreateFields() {
    const mode = (document.getElementById('app-cert-mode') || {}).value || 'http-01';
    const dns = document.getElementById('app-cert-dns-fields');
    const manual = document.getElementById('app-cert-manual-fields');
    const staging = document.getElementById('app-cert-staging');
    const create = document.getElementById('btn-app-cert-create');
    if (dns) dns.classList.toggle('hidden', mode !== 'dns-01');
    if (manual) manual.classList.toggle('hidden', mode !== 'manual');
    if (staging) staging.disabled = mode === 'manual';
    if (create) create.textContent = mode === 'manual' ? 'Create manual certificate metadata' : 'Create certificate & request issuance';
  }

  async function createPublicationCertificate() {
    const output = document.getElementById('app-cert-create-status');
    const domain = (document.getElementById('app-cert-domain') || {}).value.trim().toLowerCase();
    const mode = (document.getElementById('app-cert-mode') || {}).value || 'http-01';
    const fullchain = (document.getElementById('app-cert-fullchain') || {}).value.trim();
    const key = (document.getElementById('app-cert-key') || {}).value.trim();
    if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(domain) || !domain.includes('.')) {
      if (output) {
        setCertificateStatusState(output, 'failed');
        output.textContent = 'Enter a lowercase DNS hostname before creating the certificate.';
      }
      return null;
    }
    if (mode === 'manual' && (!fullchain || !key)) {
      if (output) {
        setCertificateStatusState(output, 'failed');
        output.textContent = 'Manual certificates require both full chain and private key paths.';
      }
      return null;
    }
    const body = { primary_domain: domain, mode, staging: !!(document.getElementById('app-cert-staging') || {}).checked };
    if (mode === 'dns-01') {
      body.dns_provider = (document.getElementById('app-cert-dns-provider') || {}).value;
      body.dns_credentials_env_file = (document.getElementById('app-cert-dns-env') || {}).value.trim();
    }
    if (mode === 'manual') {
      body.fullchain_path = fullchain;
      body.pem_key_path = key;
    }
    if (output) {
      setCertificateStatusState(output, 'pending');
      output.textContent = 'Creating certificate metadata…';
    }
    let createdResponse;
    try {
      createdResponse = await fetch('/api/v1/certificates', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    } catch (_) {
      if (output) {
        setCertificateStatusState(output, 'failed');
        output.textContent = 'Certificate was not created because the API is unavailable. Your input is still available.';
      }
      return null;
    }
    if (!createdResponse.ok) {
      if (output) {
        setCertificateStatusState(output, 'failed');
        output.textContent = 'Certificate was not created: ' + await apiMessage(createdResponse);
      }
      return null;
    }
    let certificate = await createdResponse.json();
    if (mode === 'http-01' || mode === 'dns-01') {
      const issueBody = mode === 'dns-01' ? { mode, dns_provider: body.dns_provider, dns_credentials_env_file: body.dns_credentials_env_file } : { mode };
      let issueResponse;
      try {
        issueResponse = await fetch('/api/v1/certificates/' + encodeURIComponent(certificate.id) + '/request-issue', { method: 'POST', headers: hdr(), body: JSON.stringify(issueBody) });
      } catch (_) {
        if (output) {
          setCertificateStatusState(output, 'failed');
          output.textContent = 'Certificate metadata was created, but the issuance request could not reach the API. Retry from Certificates.';
        }
        await loadCertOptionsForApps();
        return certificate;
      }
      if (!issueResponse.ok) {
        if (output) {
          setCertificateStatusState(output, 'failed');
          output.textContent = 'Certificate metadata was created, but issuance was not requested: ' + await apiMessage(issueResponse) + '. Retry from Certificates.';
        }
        await loadCertOptionsForApps();
        return certificate;
      }
      certificate = await issueResponse.json();
    }
    await loadCertOptionsForApps();
    const select = document.getElementById('app-cert');
    if (select) select.value = certificate.id;
    syncPublicationCertificateUI();
    if (output) {
      const state = certificatePublicationState(certificate);
      setCertificateStatusState(output, state);
      output.textContent = mode === 'manual'
        ? 'Certificate metadata created. Apply will verify the configured files.'
        : 'Issuance requested. Status is ' + state + '; refresh certificates after the ACME worker completes.';
    }
    return certificate;
  }

  async function loadCertOptionsForApps() {
    const sel = document.getElementById('app-cert');
    if (!sel) return;
    let r;
    try {
      r = await fetch('/api/v1/certificates', { headers: hdr() });
    } catch (_) {
      r = null;
    }
    if (!r || !r.ok) {
      appCertificatesCache = [];
      const status = document.getElementById('app-cert-status');
      if (status) {
        setCertificateStatusState(status, 'unavailable');
        status.textContent = 'Certificate inventory is unavailable. Refresh before saving an HTTPS publication.';
      }
      return;
    }
    const list = await r.json().catch(() => []);
    appCertificatesCache = Array.isArray(list) ? list : [];
    const cur = sel.value || sel.dataset.requestedValue || '';
    sel.innerHTML = '<option value="">— none —</option>' +
      appCertificatesCache.map((c) => {
        const state = certificatePublicationState(c);
        return '<option value="' + esc(c.id) + '">' + esc(c.primary_domain || c.id) + ' — ' + esc(state) + '</option>';
      }).join('');
    if (cur && [...sel.options].some((o) => o.value === cur)) sel.value = cur;
    delete sel.dataset.requestedValue;
    syncPublicationCertificateUI();
  }

  const PUBLICATION_SECURITY_PRESETS = {
    full: {rate_limit_enabled:true, path_acl_enabled:true, method_filter_enabled:true, basic_waf_enabled:true, bot_protection_enabled:true, ip_blacklist_enabled:true, ip_allowlist_enabled:true, geoip_enabled:true, crowdsec_enabled:true},
    balanced: {rate_limit_enabled:true, path_acl_enabled:true, method_filter_enabled:true, basic_waf_enabled:true, bot_protection_enabled:true, ip_blacklist_enabled:true, ip_allowlist_enabled:true, geoip_enabled:false, crowdsec_enabled:true},
    'trusted-lan': {rate_limit_enabled:true, path_acl_enabled:false, method_filter_enabled:true, basic_waf_enabled:false, bot_protection_enabled:false, ip_blacklist_enabled:true, ip_allowlist_enabled:true, geoip_enabled:false, crowdsec_enabled:true},
    'reverse-proxy-only': {rate_limit_enabled:false, path_acl_enabled:false, method_filter_enabled:false, basic_waf_enabled:false, bot_protection_enabled:false, ip_blacklist_enabled:false, ip_allowlist_enabled:false, geoip_enabled:false, crowdsec_enabled:false}
  };
  let appSecurityModesCatalog = [];

  function securityForPublication(mode, existing) {
    if (mode === 'custom' && existing) return { ...existing };
    const preset = PUBLICATION_SECURITY_PRESETS[mode] || PUBLICATION_SECURITY_PRESETS.balanced;
    return { ...preset, mode: PUBLICATION_SECURITY_PRESETS[mode] ? mode : 'balanced' };
  }

  function syncSecurityModeHelp() {
    const select = document.getElementById('app-security-mode');
    const help = document.getElementById('app-security-mode-help');
    if (!select || !help) return;
    const meta = appSecurityModesCatalog.find((item) => item.id === select.value);
    const fallbacks = {
      full: 'All protection layers, including GeoIP. Review the country policy before saving.',
      balanced: 'Default home posture: all layers except GeoIP.',
      'trusted-lan': 'Reduced heuristics for trusted LAN services; internet exposure needs careful review.',
      'reverse-proxy-only': 'Routing and TLS only. WAF-style protection layers are disabled.',
      custom: 'Keeps the existing custom layer configuration.'
    };
    help.textContent = (meta && meta.description) || fallbacks[select.value] || fallbacks.balanced;
    updatePublicationReview();
  }

  async function loadSecurityModesForApps() {
    const select = document.getElementById('app-security-mode');
    if (!select) return;
    const previous = select.value || 'balanced';
    const response = await fetch('/api/v1/security/modes', { headers: hdr() }).catch(() => null);
    if (response && response.ok) {
      const data = await response.json().catch(() => []);
      if (Array.isArray(data)) appSecurityModesCatalog = data;
    }
    const items = appSecurityModesCatalog.filter((item) => item && item.id && item.id !== 'custom');
    if (items.length) {
      select.innerHTML = items.map((item) => '<option value="' + esc(item.id) + '">' + esc(item.label || item.id) + '</option>').join('') +
        '<option value="custom">Custom (existing configuration)</option>';
    }
    select.value = [...select.options].some((option) => option.value === previous) ? previous : 'balanced';
    syncSecurityModeHelp();
  }

  function readPublicationBasics() {
    const listenMode = (document.getElementById('listen-mode') || {}).value || 'https_only';
    return {
      name: document.getElementById('name').value.trim(),
      public_host: document.getElementById('host').value.trim(),
      backend_host: document.getElementById('backend').value.trim(),
      backend_port: Number(document.getElementById('port').value),
      listen_mode: listenMode,
      certificate_id: listenMode === 'http_only' ? '' : document.getElementById('app-cert').value.trim()
    };
  }

  function updatePublicationReview() {
    const box = document.getElementById('app-publication-review');
    if (!box) return;
    const draft = readPublicationBasics();
    const mode = (document.getElementById('app-security-mode') || {}).value || 'balanced';
    const certificate = selectedPublicationCertificate();
    const backendHost = draft.backend_host.includes(':') && !draft.backend_host.startsWith('[')
      ? '[' + draft.backend_host + ']'
      : draft.backend_host;
    const backendTarget = backendHost ? backendHost + ':' + (draft.backend_port || '—') : 'Not entered';
    const tlsText = draft.listen_mode === 'http_only'
      ? 'HTTP only · no certificate'
      : draft.listen_mode + ' · ' + (certificate ? (certificate.primary_domain || certificate.id) + ' (' + certificatePublicationState(certificate) + ')' : 'certificate not selected');
    box.innerHTML =
      '<div><dt>Public route</dt><dd>' + esc(draft.public_host || 'Hostname not entered') + '</dd></div>' +
      '<div><dt>Backend</dt><dd><code>' + esc(backendTarget) + '</code></dd></div>' +
      '<div><dt>TLS</dt><dd>' + esc(tlsText) + '</dd></div>' +
      '<div><dt>Protection</dt><dd>' + esc(mode) + ' · saved intent</dd></div>' +
      '<div><dt>Apply behavior</dt><dd>Save auto-applies unless disabled by the operator.</dd></div>';
  }

  function reviewPublicationDraft() {
    const draft = readPublicationBasics();
    const errors = validatePublicationBasics(draft, selectedPublicationCertificate());
    updatePublicationReview();
    if (Object.keys(errors).length) {
      showPublicationErrors(errors);
      return false;
    }
    clearPublicationErrors();
    return true;
  }

  function appModeCardClass(mode) {
    if (mode === 'reverse-proxy-only') return 'app-card mode-rpo';
    if (mode === 'custom') return 'app-card mode-custom';
    return 'app-card';
  }

  function listenModeBadge(mode) {
    const m = String(mode || 'https_only').toLowerCase();
    switch (m) {
    case 'http_only':
      return '<span class="app-badge app-badge-warn" title="No TLS">HTTP</span>';
    case 'http_and_https':
      return '<span class="app-badge" title="Both protocols">HTTP+S</span>';
    default:
      return '<span class="app-badge app-badge-ok" title="TLS + redirect">HTTPS</span>';
    }
  }

  function syncListenModeUI() {
    const sel = document.getElementById('listen-mode');
    const hint = document.getElementById('listen-mode-hint');
    const warn = document.getElementById('listen-mode-warn');
    if (!sel || !hint || !warn) return;
    const mode = sel.value;
    if (mode === 'http_only') {
      hint.textContent = 'Certificate not needed for HTTP-only apps. Plain HTTP on port 80 only.';
      warn.classList.remove('hidden');
    } else if (mode === 'http_and_https') {
      hint.textContent = 'App accessible on both HTTP (:80) and HTTPS (:443). No automatic redirect. Certificate required.';
      warn.classList.add('hidden');
    } else {
      hint.textContent = (mode === 'redirect_to_https')
        ? 'Same as HTTPS only: certificate required; HTTP requests for this host redirect to HTTPS.'
        : 'Recommended for public services. Certificate required; HTTP requests redirect to HTTPS automatically.';
      warn.classList.add('hidden');
    }
    syncPublicationCertificateUI();
    updatePublicationReview();
  }

  const BADGE_TITLES = {
    '⚡Rate': 'Rate limiting (stick-table)',
    '🛡WAF': 'Basic WAF: SQLi / XSS / path traversal',
    '🤖CS': 'CrowdSec SPOE decisions',
    '🔒IPBL': 'IP blacklist (local + external feeds)',
    '✅Allow': 'IP allowlist bypass',
    '🌍Geo': 'GeoIP country filter',
    '🤖Bot': 'Bot protection (empty / known-bad User-Agent)',
    '👁Monitor': 'Monitor-only mode: heuristic WAF, GeoIP, path, body, and CrowdSec hits are logged without blocking',
    '⇄URI': 'URI normalization and URL-decoded basic WAF checks enabled'
  };

  function appSecurityBadges(sec) {
    if (!sec) return '<span class="app-badge">—</span>';
    const out = [];
    if (sec.rate_limit_enabled) out.push('⚡Rate');
    if (sec.basic_waf_enabled) out.push('🛡WAF');
    if (sec.crowdsec_enabled) out.push('🤖CS');
    if (sec.ip_blacklist_enabled) out.push('🔒IPBL');
    if (cachedSettings && cachedSettings.ipwl_enabled && sec.ip_allowlist_enabled) out.push('✅Allow');
    if (sec.geoip_enabled) out.push('🌍Geo');
    if (sec.bot_protection_enabled) out.push('🤖Bot');
    if (sec.monitor_only) out.push('👁Monitor');
    if (sec.normalize_uri) out.push('⇄URI');
    return out.length
      ? out.map((x) => '<span class="app-badge" title="' + esc(BADGE_TITLES[x] || x) + '">' + x + '</span>').join('')
      : '<span class="app-badge">(layers off)</span>';
  }

  function versionedPublicationURL(app, suffix = '') {
    if (!app || !app.updated_at) {
      toast('Refresh the publication list before changing this publication.', 'err');
      return '';
    }
    return '/api/v1/applications/' + encodeURIComponent(app.id) + suffix +
      '?expected_updated_at=' + encodeURIComponent(app.updated_at);
  }

  async function reportPublicationConflict(response) {
    if (response.status !== 409) return false;
    toast('The publication changed or was deleted. Review the current list before trying again.', 'err');
    await loadApps();
    return true;
  }

  async function deleteApplication(id, btn) {
    const app = appsListCache.find((item) => item.id === id);
    const url = versionedPublicationURL(app);
    if (!url) return;
    if (!(await confirmDialog('Delete publication "' + (app.name || app.public_host) + '" (' + app.public_host + ')?\n\nThe backend service and certificates are kept. This removes the publication from Easy Home WAF.', { danger: true, okLabel: 'Delete publication' }))) return;
    await withBusy(btn, async () => {
      const response = await fetch(url, { method: 'DELETE', headers: hdr() });
      if (await reportPublicationConflict(response)) return;
      if (!response.ok) { toast(await apiMessage(response), 'err'); return; }
      const applied = response.headers.get('X-Easy-Waf-Applied') === 'true';
      markPendingApply(!applied);
      toast(applied ? 'Application deleted and removal applied.' : 'Application deleted. Select Apply HAProxy in Edge changes to activate removal.', 'ok');
      await refreshEdgeStatus();
      if (document.getElementById('app-edit-id').value === id) {
        clearAppFormFields();
        setAppFormCollapsed(true);
      }
      await loadApps();
    });
  }

  async function setAppMaintenance(id, enabled, btn) {
    const url = versionedPublicationURL(appsListCache.find((app) => app.id === id), '/maintenance');
    if (!url) return;
    if (enabled && !(await confirmDialog('Put this application into maintenance?\n\nVisitors get a 503 maintenance page until you end it; the bypass sources set in the form still reach the app.', { okLabel: 'Start maintenance' }))) return;
    await withBusy(btn, async () => {
      const r = await fetch(url, {
        method: 'POST', headers: hdr(), body: JSON.stringify({ enabled })
      });
      if (await reportPublicationConflict(r)) return;
      if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
      await reportApplicationSaved(r, enabled ? 'Maintenance enabled' : 'Maintenance disabled');
      await loadApps();
    });
  }

  async function postAppModeChange(id, mode, selEl) {
    const app = appsListCache.find((item) => item.id === id);
    const prev = app && app.security;
    const prevMode = (prev && prev.mode) || 'balanced';
    const url = versionedPublicationURL(app, '/security/mode');
    if (!url) { selEl.value = prevMode; return; }
    if (mode === 'reverse-proxy-only') {
      const ok = await confirmDialog(
        '⚠ Switch to Reverse Proxy Only?\n\nThis DISABLES all security protections for this application:\n  • Rate limiting\n  • Basic WAF (SQLi/XSS)\n  • CrowdSec\n  • IP blacklist\n  • Bot protection\n  • GeoIP filter\n\nUse ONLY for debugging. Not suitable for production.\n\nContinue?',
        { danger: true, okLabel: 'Enable debug mode' }
      );
      if (!ok) { selEl.value = prevMode; return; }
    }
    const r = await fetch(url, {
      method: 'POST', headers: hdr(), body: JSON.stringify({ mode })
    });
    if (!r.ok) {
      selEl.value = prevMode;
      if (!(await reportPublicationConflict(r))) toast(await apiMessage(r), 'err');
      return;
    }
    await reportApplicationSaved(r, 'Security mode');
    await loadApps();
  }

  function fillAppFormFromApp(id) {
    const a = appsListCache.find((x) => x.id === id);
    if (!a) return;
    setAppFormCollapsed(false);
    setAppFormTitle(a.name || '');
    const edit = document.getElementById('app-edit-id');
    edit.value = a.id;
    edit.dataset.updatedAt = a.updated_at || '';
    document.getElementById('apps-edit-hint').classList.remove('hidden');
    document.getElementById('name').value = a.name || '';
    document.getElementById('host').value = a.public_host || '';
    document.getElementById('backend').value = a.backend_host || '';
    document.getElementById('port').value = String(a.backend_port != null ? a.backend_port : 80);
    document.getElementById('backend-servers').value = formatBackendServers(a.backend_servers);
    document.getElementById('backend-balance').value = a.backend_balance || '';
    const healthPath = document.getElementById('app-health-path');
    healthPath.defaultValue = a.health_path || '';
    healthPath.value = healthPath.defaultValue;
    fillAppMaintenance(!!a.maintenance, a.maintenance_bypass_cidrs || []);
    document.getElementById('app-fwd-auth').value = a.forward_auth_url || '';
    document.getElementById('app-fwd-auth-bypass').value = (a.forward_auth_bypass_cidrs || []).join(', ');
    document.getElementById('behttps').checked = !!a.backend_https;
    document.getElementById('ws').checked = !!a.websocket;
    document.getElementById('profile').value = a.profile || 'balanced';
    const securityMode = (a.security && a.security.mode) || 'balanced';
    document.getElementById('app-security-mode').value =
      ['full', 'balanced', 'trusted-lan', 'reverse-proxy-only', 'custom'].includes(securityMode) ? securityMode : 'custom';
    renderProfileHelp();
    const lmSel = document.getElementById('listen-mode');
    if (lmSel) {
      const lm = (a.listen_mode || 'https_only').toLowerCase();
      const allowed = new Set(['https_only', 'http_only', 'http_and_https', 'redirect_to_https']);
      lmSel.value = allowed.has(lm) ? lm : 'https_only';
    }
    document.getElementById('app-cert').dataset.requestedValue = a.certificate_id || '';
    document.getElementById('app-cert').value = a.certificate_id || '';
    syncListenModeUI();
    syncSecurityModeHelp();
    clearPublicationErrors();
    fillBodyPolicy(a.security || {});
    const monEl = document.getElementById('app-monitor-only');
    if (monEl) monEl.checked = !!(a.security && a.security.monitor_only);
    const normEl = document.getElementById('app-normalize-uri');
    if (normEl) normEl.checked = !!(a.security && a.security.normalize_uri);
    const compEl = document.getElementById('app-compression');
    if (compEl) compEl.checked = !!a.compression_enabled;
    const h2El = document.getElementById('app-backend-h2');
    if (h2El) h2El.checked = !!a.backend_h2;
    const customHdrsEl = document.getElementById('app-custom-headers');
    if (customHdrsEl) {
      customHdrsEl.value = (a.custom_response_headers || [])
        .map((h) => (h.name || '') + ': ' + (h.value || ''))
        .join('\n');
    }
    fillPathPolicy(a.path_policy || null);
    fillPublicationRules(a.policy_rules || []);
    clearRestrictedPathRows();
    (a.restricted_paths || []).forEach((rp) => addRestrictedPathRow(rp.path_prefix || '', (rp.allowed_cidrs || []).join('\n')));
    if (!(a.restricted_paths || []).length) addRestrictedPathRow('', '');
    document.getElementById('app-advanced').open = !!(
      (a.backend_servers || []).length || a.health_path || a.maintenance || a.forward_auth_url ||
      (a.restricted_paths || []).some((rp) => rp.path_prefix || (rp.allowed_cidrs || []).length) ||
      a.path_policy || a.compression_enabled || a.backend_h2 ||
      (a.custom_response_headers || []).length ||
      (a.security && (a.security.monitor_only || a.security.normalize_uri))
    );
    updatePublicationReview();
    window.location.hash = '#apps';
    const panel = document.getElementById('app-form-panel');
    if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  document.getElementById('btn-cancel-edit').onclick = () => {
    clearAppFormFields();
    setAppFormCollapsed(true);
  };

  async function loadApps() {
    const msg = document.getElementById('apps-msg');
    const box = document.getElementById('apps');
    const freshness = document.getElementById('apps-loaded-at');
    freshness.textContent = 'Loading…';
    setStatusMessage(msg, '');
    tableState(box, 'loading');
    let r, txt;
    try {
      r = await fetch('/api/v1/applications', { headers: hdr() });
      txt = await r.text();
    } catch (_) {
      freshness.textContent = 'Not loaded';
      tableState(box, 'error', { message: 'Could not load applications. Use Refresh to retry.' });
      return;
    }
    let j = [];
    try { j = JSON.parse(txt); } catch (_) { j = {}; }
    if (r.status === 403 && j.must_change_password) { refreshSession(); return; }
    if (!r.ok) {
      const errMsg = (j && typeof j === 'object' && (j.error || j.message)) || txt || r.statusText;
      freshness.textContent = 'Not loaded';
      tableState(box, 'error', { message: errMsg });
      return;
    }
    if (!cachedSettings) {
      try { await loadSettingsPanel(); } catch (_) {
        freshness.textContent = 'Not loaded';
        tableState(box, 'error', { message: 'Could not load application settings. Use Refresh to retry.' });
        return;
      }
    }
    if (!Array.isArray(j)) {
      freshness.textContent = 'Not loaded';
      tableState(box, 'error', { message: 'The applications API returned an invalid response.' });
      return;
    }
    appsListCache = j;
    freshness.textContent = 'Loaded at ' + formatHostTime(Date.now());
    if (!appsListCache.length) {
      tableState(box, 'empty', { message: 'No applications yet. Use "New application" below.' });
      return;
    }
    box.innerHTML = appsListCache.map((a) => {
      const sec = a.security || {};
      const mode = sec.mode || 'balanced';
      const ws = a.websocket ? ' <span class="app-badge">WS</span>' : '';
      const h2b = a.backend_h2 ? ' <span class="app-badge" title="HTTP/2 backend preferred">H2</span>' : '';
      const gzipb = a.compression_enabled ? ' <span class="app-badge" title="Gzip response compression enabled">GZIP</span>' : '';
      const hdrCount = (a.custom_response_headers || []).length;
      const hdrb = hdrCount ? ' <span class="app-badge" title="Custom response headers">+' + hdrCount + ' hdr</span>' : '';
      const lmb = ' ' + listenModeBadge(a.listen_mode);
      const rpoWarn = mode === 'reverse-proxy-only' ? '<div class="app-card-warn">⚠ DEBUG MODE — no WAF protections</div>' : '';
      const diagnosticsID = appDiagnosticsDOMID(a.id);
      return `<div class="${appModeCardClass(mode)}">
  <div class="app-card-head">
    <div>
      <p class="app-card-title">${esc(a.name)}</p>
      <p class="app-card-sub">${esc(a.public_host)} → <code>${esc(a.backend_host)}:${a.backend_port}</code>${(a.backend_servers || []).length ? ' <span class="app-badge">+' + a.backend_servers.length + ' server(s)</span>' : ''}${ws}${h2b}${gzipb}${hdrb}${lmb}${a.maintenance ? ' <span class="app-badge app-badge--maintenance">MAINTENANCE</span>' : ''}</p>
    </div>
    <div class="row app-card-actions">
      <button type="button" class="secondary btn-app-diagnostics" data-viewer-action="true" data-id="${esc(a.id)}" aria-expanded="false" aria-controls="${esc(diagnosticsID)}">Diagnose</button>
      <a href="#logs?host=${encodeURIComponent(a.public_host)}">Rule matches</a>
      <button type="button" class="secondary btn-app-maint" data-id="${esc(a.id)}" data-on="${a.maintenance ? '1' : ''}">${a.maintenance ? 'End maintenance' : 'Maintenance'}</button>
      <button type="button" class="btn-app-edit" data-id="${esc(a.id)}">Edit</button>
      <button type="button" class="danger btn-app-delete admin-only" data-id="${esc(a.id)}">Delete</button>
    </div>
  </div>
  <div class="row row--compact app-card-mode">
    <label class="app-mode-label">Security mode
      <select name="application_security_mode" class="app-mode-sel" data-id="${esc(a.id)}">
        <option value="full" ${mode === 'full' ? 'selected' : ''}>Full</option>
        <option value="balanced" ${mode === 'balanced' ? 'selected' : ''}>Balanced</option>
        <option value="trusted-lan" ${mode === 'trusted-lan' ? 'selected' : ''}>Trusted LAN</option>
        <option value="reverse-proxy-only" ${mode === 'reverse-proxy-only' ? 'selected' : ''}>Reverse proxy only</option>
        <option value="custom" ${mode === 'custom' ? 'selected' : ''}>Custom</option>
      </select>
    </label>
  </div>
  <div class="app-badges">${appSecurityBadges(sec)}</div>
  ${rpoWarn}
  <div class="app-diagnostics hidden" id="${esc(diagnosticsID)}" data-app-diagnostics="${esc(a.id)}" aria-live="polite"></div>
</div>`;
    }).join('');
    box.querySelectorAll('.btn-app-diagnostics').forEach((btn) => {
      btn.onclick = async () => toggleApplicationDiagnostics(btn);
    });
    box.querySelectorAll('.btn-app-edit').forEach((btn) => {
      btn.onclick = () => fillAppFormFromApp(btn.getAttribute('data-id'));
    });
    box.querySelectorAll('.btn-app-maint').forEach((btn) => {
      btn.onclick = () => setAppMaintenance(btn.getAttribute('data-id'), !btn.getAttribute('data-on'), btn);
    });
    box.querySelectorAll('.btn-app-delete').forEach((btn) => {
      btn.onclick = () => deleteApplication(btn.getAttribute('data-id'), btn);
    });
    box.querySelectorAll('.app-mode-sel').forEach((sel) => {
      sel.addEventListener('change', () => postAppModeChange(sel.getAttribute('data-id'), sel.value, sel));
    });
  }

  function appDiagnosticsDOMID(id) {
    return 'app-diagnostics-' + String(id || '').replace(/[^A-Za-z0-9_-]/g, '_');
  }

  function applicationDiagnosticPresentation(status) {
    switch (status) {
    case 'ok': return {label: 'OK', tone: 'success'};
    case 'failed': return {label: 'Failed', tone: 'danger'};
    case 'not_applicable': return {label: 'Not applicable', tone: 'neutral'};
    default: return {label: 'Unknown', tone: 'unknown'};
    }
  }

  function renderApplicationDiagnostics(payload) {
    const overall = applicationDiagnosticPresentation(payload && payload.status);
    const overallLabel = payload && payload.status === 'ok' ? 'Checks passed' :
      payload && payload.status === 'failed' ? 'Issue found' : 'Incomplete';
    const steps = payload && Array.isArray(payload.steps) ? payload.steps : [];
    const rows = steps.map((step) => {
      const state = applicationDiagnosticPresentation(step && step.status);
      const evidence = step && Array.isArray(step.evidence) ? step.evidence : [];
      const evidenceHTML = evidence.length ? '<ul class="app-diagnostic-evidence">' +
        evidence.map((fact) => '<li>' + esc(fact) + '</li>').join('') + '</ul>' : '';
      return '<li class="app-diagnostic-step" data-diagnostic-state="' + esc(step && step.status || 'unknown') + '">' +
        '<div class="app-diagnostic-step-head"><strong>' + esc(step && step.label || 'Check') + '</strong>' +
        statusBadge(state.label, state.tone) + '</div><p>' + esc(step && step.summary || 'No result was reported.') + '</p>' +
        evidenceHTML + '</li>';
    }).join('');
    const checked = payload && payload.checked_at ? formatHostTime(payload.checked_at) : 'Unknown';
    return '<div class="app-diagnostics-summary"><div><strong>Availability diagnosis</strong><p>' +
      esc(payload && payload.summary || 'Some checks could not be verified.') + '</p></div>' +
      statusBadge(overallLabel, overall.tone) + '</div>' +
      '<p class="dash-note">Server facts checked at ' + esc(checked) + '. DNS resolution does not prove that an address points to this appliance.</p>' +
      (rows ? '<ol class="app-diagnostics-list">' + rows + '</ol>' : stateView('error', 'No diagnostic steps were returned.'));
  }

  async function loadApplicationDiagnostics(id, panel) {
    panel.innerHTML = stateView('loading', 'Checking DNS, certificate material, applied edge state, and HAProxy runtime…');
    let response;
    try {
      response = await fetch('/api/v1/applications/' + encodeURIComponent(id) + '/diagnostics', {headers: hdr()});
    } catch (_) {
      panel.innerHTML = stateView('offline', 'Diagnostics are unavailable because the API could not be reached.');
      return;
    }
    const text = await response.text();
    let payload = null;
    try { payload = JSON.parse(text); } catch (_) { /* invalid response handled below */ }
    if (!response.ok) {
      panel.innerHTML = stateView('error', payload && (payload.error || payload.message) || text || ('HTTP ' + response.status));
      return;
    }
    if (!payload || !Array.isArray(payload.steps)) {
      panel.innerHTML = stateView('error', 'The diagnostics API returned an invalid response.');
      return;
    }
    panel.innerHTML = renderApplicationDiagnostics(payload);
  }

  async function toggleApplicationDiagnostics(button) {
    const panel = document.getElementById(button.getAttribute('aria-controls'));
    if (!panel) return;
    const opening = button.getAttribute('aria-expanded') !== 'true';
    if (opening && button.getAttribute('aria-busy') === 'true') return;
    button.setAttribute('aria-expanded', opening ? 'true' : 'false');
    button.textContent = opening ? 'Hide diagnostics' : 'Diagnose';
    panel.classList.toggle('hidden', !opening);
    if (!opening) return;
    button.setAttribute('aria-busy', 'true');
    try {
      await loadApplicationDiagnostics(button.getAttribute('data-id'), panel);
    } finally {
      button.removeAttribute('aria-busy');
    }
  }

  document.getElementById('btn-totp-setup').onclick = async () => {
    const generation = ++totpGeneration;
    const r = await fetch('/api/v1/auth/totp/setup', { method: 'POST', headers: hdr() });
    if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
    const j = await r.json();
    if (generation !== totpGeneration) return;
    clearTOTPSecrets();
    document.getElementById('totp-secret').textContent = j.secret;
    document.getElementById('totp-uri').href = j.otpauth_uri;
    document.getElementById('totp-setup-box').classList.remove('hidden');
  };
  document.getElementById('btn-totp-enable').onclick = async () => {
    const generation = totpGeneration;
    const code = document.getElementById('totp-code').value.trim();
    const r = await fetch('/api/v1/auth/totp/enable', { method: 'POST', headers: hdr(), body: JSON.stringify({ code }) });
    if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
    const j = await r.json();
    if (generation !== totpGeneration) return;
    clearTOTPSecrets();
    renderTOTPStatus(true);
    const pre = document.getElementById('totp-recovery');
    pre.textContent = 'Recovery codes: each works once instead of a code. Store them now; they are not shown again.\n\n' + j.recovery_codes.join('\n');
    pre.classList.remove('hidden');
    document.getElementById('btn-totp-dismiss').classList.remove('hidden');
  };
  document.getElementById('btn-totp-dismiss').onclick = () => {
    clearTOTPSecrets();
    document.getElementById('btn-totp-disable').focus();
  };
  document.getElementById('btn-totp-disable').onclick = async () => {
    const generation = totpGeneration;
    if (!(await confirmDialog('Turn off two-factor sign-in?', { danger: true, okLabel: 'Turn off' })) || generation !== totpGeneration) return;
    const r = await fetch('/api/v1/auth/totp/disable', { method: 'POST', headers: hdr() });
    if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
    if (generation !== totpGeneration) return;
    clearTOTPSecrets();
    renderTOTPStatus(false);
  };

