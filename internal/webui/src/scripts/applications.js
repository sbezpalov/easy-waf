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
    const parseCustomResponseHeaders = (text) => {
      const out = [];
      for (const rawLine of String(text || '').split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        const sep = line.indexOf(':');
        if (sep <= 0) {
          throw new Error('Custom response header "' + line + '" must use "Name: Value" syntax.');
        }
        const name = line.slice(0, sep).trim();
        const value = line.slice(sep + 1).trim();
        if (!name || !value) {
          throw new Error('Custom response header "' + line + '" requires both a header name and value.');
        }
        out.push({ name, value });
      }
      return out;
    };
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
      let customHeaders;
      try {
        const hdrsEl = document.getElementById('app-custom-headers');
        customHeaders = hdrsEl ? parseCustomResponseHeaders(hdrsEl.value) : [];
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
      const compEl = document.getElementById('app-compression');
      if (compEl) body.compression_enabled = compEl.checked;
      const h2El = document.getElementById('app-backend-h2');
      if (h2El) body.backend_h2 = h2El.checked;
      if (document.getElementById('app-custom-headers')) body.custom_response_headers = customHeaders;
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
      const monEl = document.getElementById('app-monitor-only');
      if (monEl) body.security.monitor_only = monEl.checked;
      const normEl = document.getElementById('app-normalize-uri');
      if (normEl) body.security.normalize_uri = normEl.checked;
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

