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
    const rows = list.map((e) => `<tr><td><code>${escLocal(e.cidr)}</code></td><td>${escLocal(e.note)}</td><td>${e.enabled ? 'yes' : 'no'}</td><td><button type="button" class="danger" data-ipbl-del="${escLocal(e.id)}" data-rule-value="${escLocal(e.cidr)}">Delete</button></td></tr>`).join('');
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
    try {
      const r = await fetch('/api/v1/ipbl/sync', { method: 'POST', headers: hdr(), body: '{}' });
      if (r.ok) {
        markPendingApply(true);
        setStatusMessage(document.getElementById('ipbl-msg'), 'Sync OK (map updated).', 'success');
        if (ipblFeedsLoaded) {
          void loadIpblFeeds();
        }
      } else {
        setStatusMessage(document.getElementById('ipbl-msg'), await r.text(), 'error');
      }
    } catch (e) {
      setStatusMessage(document.getElementById('ipbl-msg'), (e && e.message) || 'Sync failed.', 'error');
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
    const rows = list.map((e) => `<tr><td><code>${escLocal(e.cidr)}</code></td><td>${escLocal(e.comment)}</td><td><button type="button" class="danger" data-ipwl-del="${escLocal(e.id)}" data-rule-value="${escLocal(e.cidr)}">Delete</button></td></tr>`).join('');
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
    const rows = list.map((e) => `<tr><td><code>${escLocal(e.pattern)}</code></td><td>${escLocal(e.comment)}</td><td><button type="button" class="danger" data-ua-del="${escLocal(e.id)}" data-rule-value="${escLocal(e.pattern)}">Delete</button></td></tr>`).join('');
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


  // --- External blocklist feeds ---
  let ipblFeeds = [];
  let ipblFeedEditId = '';
  let ipblFeedsLoaded = false;
  const ipblFeedsMsg = (text, kind) => setStatusMessage(document.getElementById('ipbl-feeds-msg'), text, kind);
  const escFeed = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

  const extSaveBtn = document.getElementById('btn-ipbl-external-save');
  if (extSaveBtn) {
    extSaveBtn.onclick = async () => {
      ipblFeedsMsg('');
      if (!cachedSettings) {
        ipblFeedsMsg('Load saved settings on this page before saving.', 'warning');
        return;
      }
      const extEl = document.getElementById('ipbl-external-enabled');
      const patch = { ipbl_external_enabled: extEl ? !!extEl.checked : true };
      try {
        const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
        if (r.ok) {
          cachedSettings = await r.json();
          loadIpblFetchCIDRsFromSettings();
          markPendingApply(true);
          ipblFeedsMsg('Saved. Sync lists or Apply HAProxy to use new external-feeds setting.', 'success');
        } else {
          ipblFeedsMsg(await r.text(), 'error');
        }
      } catch (e) {
        ipblFeedsMsg((e && e.message) || 'Save failed.', 'error');
      }
    };
  }

  function resetIpblFeedForm() {
    ipblFeedEditId = '';
    document.getElementById('ipbl-feed-name').value = '';
    document.getElementById('ipbl-feed-url').value = '';
    document.getElementById('ipbl-feed-token').value = '';
    document.getElementById('ipbl-feed-refresh').value = '';
    document.getElementById('ipbl-feed-drop-private').checked = true;
    document.getElementById('ipbl-feed-clear-token').checked = false;
  }

  function renderIpblCatalog(presets) {
    const box = document.getElementById('ipbl-catalog');
    const rows = presets.map((p, index) => {
      const saved = ipblFeeds.find(f => f.url === p.url);
      const action = saved ? statusBadge(saved.enabled ? 'Enabled' : 'Disabled', saved.enabled ? 'success' : 'neutral')
        : '<button type="button" class="secondary" data-preset="' + index + '">Add and enable</button>';
      return '<tr><td><strong>' + escFeed(p.name) + '</strong><br>' + escFeed(p.description) +
        '</td><td>' + (p.enabled ? 'Default' : 'Optional') + '</td><td>' + action + '</td></tr>';
    });
    box.innerHTML = '<table><thead><tr><th>Source</th><th>Profile</th><th>Status</th></tr></thead><tbody>' + rows.join('') + '</tbody></table>';
    box.querySelectorAll('[data-preset]').forEach(btn => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        const p = presets[Number(btn.getAttribute('data-preset'))];
        const body = {name: p.name, url: p.url, enabled: true, refresh_seconds: p.refresh_seconds, drop_private: p.drop_private};
        try {
          const r = await fetch('/api/v1/ipbl/sources', {method: 'POST', headers: hdr(), body: JSON.stringify(body)});
          if (!r.ok) { ipblFeedsMsg(await apiMessage(r), 'error'); return; }
          markPendingApply(true);
          ipblFeedsMsg('Feed added. Apply HAProxy to activate changes.', 'success');
          await loadIpblFeeds();
        } catch (e) { ipblFeedsMsg(e.message || 'Could not add feed.', 'error'); }
      });
    });
  }

  function renderIpblFeeds() {
    const box = document.getElementById('ipbl-feeds-table');
    if (!ipblFeeds.length) {
      tableState(box, 'empty', { message: 'No external feeds configured.' });
      return;
    }
    const rows = ipblFeeds.map((f) => {
      const status = f.last_error
        ? statusBadge('error', 'danger') + ' ' + escFeed(f.last_error)
        : (f.last_fetch_at ? statusBadge('fetched ' + new Date(f.last_fetch_at).toLocaleString(), 'success') : statusBadge('never fetched', 'neutral'));
      const opts = [f.enabled ? 'enabled' : 'disabled', f.drop_private ? 'drop private' : 'keep private', f.auth_token_set ? 'token set' : 'no token'].join(' · ');
      const count = Number.isInteger(f.cached_entries) ? '<br>' + f.cached_entries.toLocaleString() + ' cached entries' : '';
      return '<tr><td>' + escFeed(f.name) + '</td><td><code>' + escFeed(f.url) + '</code></td><td>' + escFeed(opts) + '</td><td>' + status + count + '</td>' +
        '<td><button type="button" class="secondary" data-feed-edit="' + escFeed(f.id) + '">Edit</button> ' +
        '<button type="button" class="secondary" data-feed-toggle="' + escFeed(f.id) + '">' + (f.enabled ? 'Disable' : 'Enable') + '</button> ' +
        '<button type="button" class="danger" data-feed-del="' + escFeed(f.id) + '" data-feed-name="' + escFeed(f.name) + '">Delete</button></td></tr>';
    }).join('');
    box.innerHTML = '<table><thead><tr><th>Name</th><th>URL</th><th>Options</th><th>Status</th><th></th></tr></thead><tbody>' + rows + '</tbody></table>';
    box.querySelectorAll('[data-feed-edit]').forEach((btn) => {
      btn.onclick = () => {
        const f = ipblFeeds.find((x) => x.id === btn.getAttribute('data-feed-edit'));
        if (!f) return;
        ipblFeedEditId = f.id;
        document.getElementById('ipbl-feed-name').value = f.name || '';
        document.getElementById('ipbl-feed-url').value = f.url || '';
        document.getElementById('ipbl-feed-token').value = '';
        document.getElementById('ipbl-feed-refresh').value = f.refresh_seconds || '';
        document.getElementById('ipbl-feed-drop-private').checked = !!f.drop_private;
        document.getElementById('ipbl-feed-clear-token').checked = false;
        ipblFeedsMsg('Editing "' + f.name + '". The stored token is kept unless a new one is entered or cleared.', 'info');
        document.getElementById('ipbl-feed-name').focus();
      };
    });
    box.querySelectorAll('[data-feed-toggle]').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        const f = ipblFeeds.find((x) => x.id === btn.getAttribute('data-feed-toggle'));
        if (!f) return;
        const body = { id: f.id, name: f.name, url: f.url, enabled: !f.enabled, refresh_seconds: f.refresh_seconds, drop_private: !!f.drop_private };
        const r = await fetch('/api/v1/ipbl/sources', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
        if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); ipblFeedsMsg(__m, 'error'); return; }
        markPendingApply(true);
        await loadIpblFeeds();
      });
    });
    box.querySelectorAll('[data-feed-del]').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        if (!(await confirmProtectiveRuleChange('feed-delete', btn.getAttribute('data-feed-name')))) return;
        const id = btn.getAttribute('data-feed-del');
        const d = await fetch('/api/v1/ipbl/sources/' + encodeURIComponent(id), { method: 'DELETE', headers: hdr() });
        if (!d.ok) { const __m = await apiMessage(d); toast(__m, 'err'); ipblFeedsMsg(__m, 'error'); return; }
        markPendingApply(true);
        if (ipblFeedEditId === id) resetIpblFeedForm();
        await loadIpblFeeds();
      });
    });
  }

  async function loadIpblFeeds() {
    const box = document.getElementById('ipbl-feeds-table');
    tableState(box, 'loading');
    try {
      document.getElementById('ipbl-catalog').innerHTML = '';
      const r = await fetch('/api/v1/ipbl/sources?catalog=1', { headers: hdr() });
      if (!r.ok) { tableState(box, 'error', { message: await apiMessage(r) }); return; }
      const txt = await r.text();
      const j = JSON.parse(txt);
      if (!Array.isArray(j.sources) || !Array.isArray(j.presets)) throw new Error('Invalid feed catalog.');
      ipblFeeds = j.sources;
      renderIpblCatalog(j.presets);
      ipblFeedsLoaded = true;
      renderIpblFeeds();
    } catch (e) {
      tableState(box, 'error', { message: (e && e.message) || 'Failed to load feeds.' });
    }
  }

  document.getElementById('btn-ipbl-feeds-load').onclick = loadIpblFeeds;
  document.getElementById('btn-ipbl-feed-reset').onclick = () => { resetIpblFeedForm(); ipblFeedsMsg(''); };
  document.getElementById('btn-ipbl-feed-save').onclick = async () => {
    ipblFeedsMsg('');
    const name = document.getElementById('ipbl-feed-name').value.trim();
    const url = document.getElementById('ipbl-feed-url').value.trim();
    if (!name || !url) { ipblFeedsMsg('Name and feed URL are required.', 'error'); return; }
    const existing = ipblFeedEditId ? ipblFeeds.find((x) => x.id === ipblFeedEditId) : null;
    const body = {
      name: name,
      url: url,
      enabled: existing ? !!existing.enabled : true,
      drop_private: document.getElementById('ipbl-feed-drop-private').checked
    };
    if (ipblFeedEditId) body.id = ipblFeedEditId;
    const refresh = parseInt(document.getElementById('ipbl-feed-refresh').value, 10);
    if (Number.isFinite(refresh) && refresh > 0) body.refresh_seconds = refresh;
    const token = document.getElementById('ipbl-feed-token').value;
    if (token !== '') body.auth_token = token;
    else if (document.getElementById('ipbl-feed-clear-token').checked) body.auth_token = '';
    try {
      const r = await fetch('/api/v1/ipbl/sources', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
      if (!r.ok) { const __m = await apiMessage(r); toast(__m, 'err'); ipblFeedsMsg(__m, 'error'); return; }
      markPendingApply(true);
      toast('Feed saved. Sync lists or Apply HAProxy to refresh the map.', 'ok');
      resetIpblFeedForm();
      await loadIpblFeeds();
    } catch (e) {
      const msgText = (e && e.message) || 'Failed to save feed.';
      toast(msgText, 'err');
      ipblFeedsMsg(msgText, 'error');
    }
  };
