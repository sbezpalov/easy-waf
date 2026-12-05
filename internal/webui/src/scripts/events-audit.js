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
    if (typeof r === 'string' && r.startsWith('monitor:')) {
      const base = r.slice('monitor:'.length);
      return 'Monitor: ' + (BLOCKED_RULES[base] || base);
    }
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
    if (typeof currentRole !== 'undefined' && currentRole === 'viewer') return false;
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

  let monitorGen = 0;
  let monitorShown = 0;
  let monitorBeforeTime = '';
  let monitorBeforeSeq = 0;

  async function loadMonitor(reset = true) {
    const errEl = document.getElementById('monitor-err');
    const tbody = document.getElementById('monitor-tbody');
    const moreBtn = document.getElementById('btn-monitor-more');
    if (!tbody || !errEl || panelFromHash() !== 'logs') return false;
    if (!reset && (!moreBtn || moreBtn.disabled || !monitorBeforeTime)) return false;
    if (reset) monitorGen++;
    const gen = monitorGen;
    const total = document.getElementById('monitor-total');
    const ruleRows = document.getElementById('monitor-rules');
    const ipRows = document.getElementById('monitor-ips');
    const hostRows = document.getElementById('monitor-hosts');
    const showState = (state, message) => {
      tbody.innerHTML = '<tr><td colspan="6">' + stateView(state, message) + '</td></tr>';
    };
    const fail = (message) => {
      if (reset) showState('error', message);
      else if (moreBtn) moreBtn.disabled = !monitorBeforeTime;
      setStatusMessage(errEl, message, 'error');
      return false;
    };
    setStatusMessage(errEl, '');
    if (moreBtn) moreBtn.disabled = true;
    if (reset) {
      monitorShown = 0;
      monitorBeforeTime = '';
      monitorBeforeSeq = 0;
      if (total) total.textContent = '';
      if (ruleRows) ruleRows.replaceChildren();
      if (ipRows) ipRows.replaceChildren();
      if (hostRows) hostRows.replaceChildren();
      showState('loading', 'Loading monitor-only detections…');
    }
    const periodEl = document.getElementById('monitor-period');
    const period = periodEl ? periodEl.value : '24h';
    const params = new URLSearchParams({ period, limit: String(BLOCKED_PAGE) });
    if (!reset) {
      params.set('before_time', monitorBeforeTime);
      params.set('before_seq', String(monitorBeforeSeq));
    }
    let r;
    try {
      r = await fetch('/api/v1/security/monitor?' + params.toString(), { headers: hdr() });
    } catch (e) {
      if (gen !== monitorGen) return false;
      return fail('Request failed: ' + (e && e.message ? e.message : String(e)));
    }
    if (gen !== monitorGen) return false;
    if (r.status === 401) { setTok(''); refreshSession(); return false; }
    if (!r.ok) {
      const message = await apiMessage(r);
      if (gen !== monitorGen) return false;
      return fail(message);
    }
    const data = await r.json().catch(() => null);
    if (gen !== monitorGen) return false;
    const hasMore = data?.has_more === true;
    if (!data || typeof data !== 'object' || (hasMore &&
        (typeof data.next_before_time !== 'string' || !data.next_before_time.trim() ||
        !Number.isInteger(data.next_before_seq) || data.next_before_seq <= 0))) {
      return fail('Unexpected response from the server');
    }
    const sum = data.summary || {};
    const events = Array.isArray(data.events) ? data.events : [];
    monitorShown += events.length;
    if (total) {
      total.textContent = (sum.total || 0) + ' detected' +
        (data.truncated ? ' (newest journal entries only)' : '') +
        '. Showing ' + monitorShown + (hasMore ? ' (more available).' : '.');
    }
    const rows = (list, fmt) => (list || []).map(fmt).join('') || '<tr><td class="dash-note">—</td></tr>';
    if (ruleRows) {
      ruleRows.innerHTML = rows(sum.by_rule, (c) =>
        '<tr><td>' + esc(blockedRuleLabel(c.key)) + '</td><td class="numeric-cell">' + esc(String(c.count)) + '</td></tr>');
    }
    if (ipRows) {
      ipRows.innerHTML = rows(sum.top_ips, (c) =>
        '<tr><td><code>' + esc(c.key) + '</code></td><td>' + esc(c.country || '') + '</td><td class="numeric-cell">' + esc(String(c.count)) +
        '</td><td><button type="button" class="secondary" data-block-ip="' + esc(c.key) + '">Blacklist</button></td></tr>');
    }
    if (hostRows) {
      hostRows.innerHTML = rows(sum.top_hosts, (c) =>
        '<tr><td>' + esc(c.key) + '</td><td class="numeric-cell">' + esc(String(c.count)) + '</td></tr>');
    }
    const pageHTML = events.map((ev) =>
      '<tr><td>' + esc(formatHostTime(ev.time)) + '</td><td><code>' + esc(ev.client_ip) + '</code></td><td>' +
      esc(ev.host || '—') + '</td><td><code>' + esc((ev.method || '') + ' ' + (ev.path || '')) + '</code></td><td class="numeric-cell">' +
      ev.status + '</td><td>' + esc(blockedRuleLabel(ev.rule)) + '</td></tr>').join('');
    tbody.innerHTML = reset ? pageHTML : tbody.innerHTML + pageHTML;
    if (reset && !events.length) {
      const empty = data.truncated ? 'No monitor-only detections in the available journal sample.' : 'No monitor-only detections in this period.';
      showState('empty', empty);
    }
    monitorBeforeTime = hasMore ? data.next_before_time : '';
    monitorBeforeSeq = hasMore ? data.next_before_seq : 0;
    if (moreBtn) moreBtn.disabled = !hasMore;
    return true;
  }

  let eventsPanelGeneration = 0;
  async function loadEventsTab() {
    const generation = ++eventsPanelGeneration;
    const freshness = document.getElementById('events-loaded-at');
    freshness.textContent = 'Loading…';
    const loads = [loadBlocked(), loadPolicyMatches()];
    if (typeof currentRole === 'undefined' || currentRole !== 'viewer') {
      loads.push(loadAuditPage(true));
    }
    if (typeof loadMonitor === 'function' && document.getElementById('monitor-tbody')) {
      loads.push(loadMonitor());
    }
    const results = await Promise.all(loads.map(load => load.catch(() => false)));
    if (generation !== eventsPanelGeneration) return;
    const loaded = results.filter(result => result === true).length;
    freshness.textContent = loaded === results.length ? 'Loaded at ' + formatHostTime(Date.now()) :
      loaded > 0 ? 'Partial data at ' + formatHostTime(Date.now()) : 'Not loaded';
  }
  document.getElementById('btn-events-refresh').onclick = loadEventsTab;

