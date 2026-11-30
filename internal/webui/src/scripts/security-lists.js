  document.getElementById('btn-ipbl-fetch-cidrs-save').onclick = async () => {
    const msg = document.getElementById('ipbl-fetch-cidrs-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) {
      setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning');
      return;
    }
    const patch = { ipbl_fetch_allowed_cidrs: parseIpblFetchCIDRsTextarea() };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadIpblFetchCIDRsFromSettings();
      setStatusMessage(msg, 'Trusted CIDRs saved.', 'success');
    } else {
      setStatusMessage(msg, await r.text(), 'error');
    }
  };

  document.getElementById('btn-ipbl-load').onclick = async () => {
    const box = document.getElementById('ipbl-table');
    setStatusMessage(document.getElementById('ipbl-msg'), '');
    tableState(box, 'loading');
    const r = await fetch('/api/v1/ipbl/local', { headers: hdr() });
    const txt = await r.text();
    let j = [];
    try { j = JSON.parse(txt); } catch (_) { j = {}; }
    if (!r.ok) {
      tableState(box, 'error', { message: (j && j.error) || txt || r.statusText });
      setStatusMessage(document.getElementById('ipbl-msg'), (j && j.error) || txt, 'error');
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
        if (!d.ok) { const __m = await apiMessage(d); toast(__m, 'err'); setStatusMessage(document.getElementById('ipbl-msg'), __m, 'error'); return; }
        markPendingApply(true);
        document.getElementById('btn-ipbl-load').click();
        document.getElementById('btn-ipbl-load').focus();
      });
    });
  };
  document.getElementById('btn-ipbl-sync').onclick = async () => {
    setStatusMessage(document.getElementById('ipbl-msg'), '');
    const r = await fetch('/api/v1/ipbl/sync', { method: 'POST', headers: hdr(), body: '{}' });
    if (r.ok) {
      markPendingApply(true);
      setStatusMessage(document.getElementById('ipbl-msg'), 'Sync OK (map updated).', 'success');
    } else {
      setStatusMessage(document.getElementById('ipbl-msg'), await r.text(), 'error');
    }
  };
  document.getElementById('btn-ipbl-add').onclick = async () => {
    setStatusMessage(document.getElementById('ipbl-msg'), '');
    const body = {
      cidr: document.getElementById('ipbl-cidr').value.trim(),
      note: document.getElementById('ipbl-note').value.trim(),
      enabled: true
    };
    const r = await fetch('/api/v1/ipbl/local', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); setStatusMessage(document.getElementById('ipbl-msg'), __m, 'error'); return; }
    markPendingApply(true);
    document.getElementById('ipbl-cidr').value = '';
    document.getElementById('ipbl-note').value = '';
    document.getElementById('btn-ipbl-load').click();
  };

  document.getElementById('btn-ipwl-load').onclick = async () => {
    const box = document.getElementById('ipwl-table');
    setStatusMessage(document.getElementById('ipwl-msg'), '');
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
        if (!d.ok) { const __m = await apiMessage(d); toast(__m, 'err'); setStatusMessage(document.getElementById('ipwl-msg'), __m, 'error'); return; }
        markPendingApply(true);
        document.getElementById('btn-ipwl-load').click();
        document.getElementById('btn-ipwl-load').focus();
      });
    });
  };
  document.getElementById('btn-ipwl-add').onclick = async () => {
    setStatusMessage(document.getElementById('ipwl-msg'), '');
    const body = {
      cidr: document.getElementById('ipwl-cidr').value.trim(),
      comment: document.getElementById('ipwl-comment').value.trim()
    };
    const r = await fetch('/api/v1/ipwl/local', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); setStatusMessage(document.getElementById('ipwl-msg'), __m, 'error'); return; }
    markPendingApply(true);
    document.getElementById('ipwl-cidr').value = '';
    document.getElementById('ipwl-comment').value = '';
    document.getElementById('btn-ipwl-load').click();
  };
  document.getElementById('btn-ipwl-settings-save').onclick = async () => {
    setStatusMessage(document.getElementById('ipwl-msg'), '');
    if (!cachedSettings) { setStatusMessage(document.getElementById('ipwl-msg'), 'Load saved settings on this page before saving.', 'warning'); return; }
    const patch = { ipwl_enabled: document.getElementById('ipwl-enabled').checked };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      markPendingApply(true);
      setStatusMessage(document.getElementById('ipwl-msg'), 'Saved. Apply HAProxy to use new allowlist toggle.', 'success');
    } else {
      setStatusMessage(document.getElementById('ipwl-msg'), await r.text(), 'error');
    }
  };

  document.getElementById('btn-ua-settings-save').onclick = async () => {
    setStatusMessage(document.getElementById('ua-msg'), '');
    if (!cachedSettings) { setStatusMessage(document.getElementById('ua-msg'), 'Load saved settings on this page before saving.', 'warning'); return; }
    const patch = {
      block_empty_ua: document.getElementById('ua-block-empty').checked,
      blocked_user_agents_enabled: document.getElementById('ua-blocklist-enabled').checked
    };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadBotProtectionFromSettings();
      markPendingApply(true);
      setStatusMessage(document.getElementById('ua-msg'), 'Saved. Apply HAProxy to activate UA rules.', 'success');
    } else {
      setStatusMessage(document.getElementById('ua-msg'), await r.text(), 'error');
    }
  };

  async function loadBlockedUATable() {
    const box = document.getElementById('ua-table');
    if (!box) return;
    setStatusMessage(document.getElementById('ua-msg'), '');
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
        if (!d.ok) { const __m = await apiMessage(d); toast(__m, 'err'); setStatusMessage(document.getElementById('ua-msg'), __m, 'error'); return; }
        markPendingApply(true);
        await loadBlockedUATable();
        document.getElementById('btn-ua-load').focus();
      });
    });
  }
  document.getElementById('btn-ua-load').onclick = loadBlockedUATable;
  document.getElementById('btn-ua-add').onclick = async () => {
    setStatusMessage(document.getElementById('ua-msg'), '');
    const body = {
      pattern: document.getElementById('ua-pattern').value.trim(),
      comment: document.getElementById('ua-comment').value.trim()
    };
    const r = await fetch('/api/v1/security/blocked-ua', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); setStatusMessage(document.getElementById('ua-msg'), __m, 'error'); return; }
    markPendingApply(true);
    document.getElementById('ua-pattern').value = '';
    document.getElementById('ua-comment').value = '';
    loadBlockedUATable();
  };

