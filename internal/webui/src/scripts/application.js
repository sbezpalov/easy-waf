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
