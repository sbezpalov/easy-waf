  let totpGeneration = 0;
  function clearTOTPSecrets() {
    totpGeneration++;
    document.getElementById('totp-secret').textContent = '';
    document.getElementById('totp-uri').removeAttribute('href');
    document.getElementById('totp-code').value = '';
    document.getElementById('totp-setup-box').classList.add('hidden');
    const recovery = document.getElementById('totp-recovery');
    recovery.textContent = '';
    recovery.classList.add('hidden');
    document.getElementById('btn-totp-dismiss').classList.add('hidden');
  }

  function renderTOTPStatus(on) {
    const st = document.getElementById('totp-status');
    if (!st) return;
    setStatusMessage(st, on ? 'On: sign-in asks for a code from your authenticator app.' : 'Off: sign-in needs only the password.', on ? 'success' : 'info');
    document.getElementById('btn-totp-setup').classList.toggle('hidden', on);
    document.getElementById('btn-totp-disable').classList.toggle('hidden', !on);
    document.getElementById('totp-setup-box').classList.add('hidden');
  }

  function fillAppMaintenance(enabled, bypassCIDRs) {
    const maintenance = document.getElementById('app-maint');
    maintenance.defaultChecked = enabled;
    maintenance.checked = enabled;
    const bypass = document.getElementById('app-maint-bypass');
    bypass.defaultValue = bypassCIDRs.join(', ');
    bypass.value = bypass.defaultValue;
  }

  function clearAppFormFields() {
    const edit = document.getElementById('app-edit-id');
    edit.value = '';
    delete edit.dataset.updatedAt;
    document.getElementById('apps-edit-hint').classList.add('hidden');
    document.getElementById('name').value = '';
    document.getElementById('host').value = '';
    document.getElementById('backend').value = '';
    document.getElementById('port').value = '';
    document.getElementById('backend-servers').value = '';
    document.getElementById('backend-balance').value = '';
    const healthPath = document.getElementById('app-health-path');
    healthPath.value = '';
    healthPath.defaultValue = '';
    fillAppMaintenance(false, []);
    document.getElementById('app-fwd-auth').value = '';
    document.getElementById('app-fwd-auth-bypass').value = '';
    document.getElementById('behttps').checked = false;
    document.getElementById('ws').checked = false;
    document.getElementById('profile').value = 'balanced';
    document.getElementById('app-security-mode').value = 'balanced';
    renderProfileHelp();
    document.getElementById('app-cert').value = '';
    delete document.getElementById('app-cert').dataset.requestedValue;
    document.getElementById('app-cert-domain').value = '';
    delete document.getElementById('app-cert-domain').dataset.edited;
    document.getElementById('app-cert-mode').value = 'http-01';
    document.getElementById('app-cert-dns-provider').value = '';
    document.getElementById('app-cert-dns-env').value = '';
    document.getElementById('app-cert-fullchain').value = '';
    document.getElementById('app-cert-key').value = '';
    document.getElementById('app-cert-create-status').textContent = '';
    setCertificateStatusState(document.getElementById('app-cert-create-status'), '');
    document.getElementById('app-cert-create-panel').classList.add('hidden');
    document.getElementById('btn-app-cert-create-toggle').setAttribute('aria-expanded', 'false');
    document.getElementById('app-advanced').open = false;
    fillBodyPolicy({});
    fillPathPolicy(null);
    fillPublicationRules([]);
    const nlm = document.getElementById('listen-mode');
    if (nlm) nlm.value = 'https_only';
    syncListenModeUI();
    syncPublicationCertificateCreateFields();
    syncPublicationCertificateUI();
    syncSecurityModeHelp();
    clearPublicationErrors();
    updatePublicationReview();
    setAppFormTitle('');
    initRestrictedPathRows();
  }

  function panelFromHash() {
    const raw = (location.hash || '#dashboard').split('?')[0].toLowerCase();
    return HASH_TO_PANEL[raw] || 'dashboard';
  }

  function setActiveNav(panel) {
    document.querySelectorAll('.nav-link').forEach((a) => {
      const active = a.getAttribute('data-tab') === panel;
      a.classList.toggle('active', active);
      if (active) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
  }

  function showTabPanel(panel) {
    document.querySelectorAll('.tab-panel').forEach((el) => {
      el.classList.toggle('active', el.id === 'tab-' + panel);
    });
    setActiveNav(panel);
  }

  function openMobileNav() {
    document.body.classList.add('nav-open');
    const toggle = document.getElementById('nav-toggle');
    toggle.setAttribute('aria-expanded', 'true');
    toggle.setAttribute('aria-label', 'Close navigation');
    document.getElementById('main-content').inert = true;
    document.getElementById('nav-overlay').setAttribute('aria-hidden', 'false');
    const current = document.querySelector('.nav-link[aria-current="page"]');
    (current && current.getClientRects().length ? current : document.querySelector('.nav-link')).focus();
  }

  function closeMobileNav(restoreFocus) {
    document.body.classList.remove('nav-open');
    const toggle = document.getElementById('nav-toggle');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-label', 'Open navigation');
    document.getElementById('main-content').inert = false;
    document.getElementById('nav-overlay').setAttribute('aria-hidden', 'true');
    if (restoreFocus) toggle.focus();
  }

  window.matchMedia('(max-width: 768px)').addEventListener('change', event => {
    const sidebar = document.getElementById('app-sidebar');
    if (event.matches) closeMobileNav(sidebar.contains(document.activeElement));
    else closeMobileNav(false);
  });

  function showTabFromHash() {
    if (document.getElementById('view-app').classList.contains('hidden')) return;
    const raw = (location.hash || '#dashboard').split('?')[0].toLowerCase();
    if (!HASH_TO_PANEL[raw]) {
      location.hash = '#dashboard';
      return;
    }
    const panel = HASH_TO_PANEL[raw];
    if (panel !== 'dashboard') stopDashStatsTimer();
    if (panel !== 'logs') stopAuditRefreshTimer();
    showTabPanel(panel);
    switch (panel) {
      case 'dashboard':
        loadDashboard();
        break;
      case 'apps':
        loadApps();
        void refreshEdgeStatus();
        loadProfileSelect();
        loadSecurityModesForApps();
        void loadCertOptionsForApps().then(() => syncListenModeUI());
        syncListenModeUI();
        break;
      case 'certs':
        void (async () => {
          await loadSettingsPanel();
          loadCertDashboard();
        })();
        break;
      case 'security':
        void (async () => {
          await loadSettingsPanel();
          loadProfilesDoc();
          loadBlockedUATable();
          await refreshGeoIPProvidersNote();
        })();
        break;
      case 'crowdsec':
        void (async () => {
          await loadSettingsPanel();
          await loadCrowdsecDecisionsTable();
        })();
        break;
      case 'fail2ban':
        void loadFail2banOverview();
        break;
      case 'system':
        loadSystemTab();
        break;
      case 'mcp':
        void loadMCPStatus();
        void loadMCPNetwork();
        void loadMCPConnections();
        break;
      case 'network':
        loadNetworkTab();
        break;
      case 'users':
        if (!document.body.classList.contains('role-viewer')) loadPanelUsers();
        loadUsersTab();
        break;
      case 'config':
        loadRevisions();
        void refreshEdgeStatus();
        break;
      case 'settings':
        void loadSettingsTab();
        break;
      case 'logs':
        document.getElementById('policy-matches-host').value = policyMatchesHost();
        if (policyMatchesHost()) document.getElementById('policy-matches-title').focus();
        loadBlocked();
        loadPolicyMatches();
        loadAuditPage(true);
        syncAuditAutoRefresh();
        break;
      case 'about':
        void loadAbout();
        break;
      default:
        break;
    }
  }

  document.getElementById('nav-toggle').onclick = () => {
    if (document.body.classList.contains('nav-open')) closeMobileNav(true);
    else openMobileNav();
  };
  document.getElementById('nav-overlay').onclick = () => closeMobileNav(true);
  document.getElementById('sidebar-nav').onclick = (e) => {
    if (e.target.closest('a.nav-link')) {
      closeMobileNav(false);
      document.getElementById('main-content').focus();
    }
  };
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && document.body.classList.contains('nav-open')) {
      e.preventDefault();
      closeMobileNav(true);
    }
  });

  window.addEventListener('hashchange', () => {
    showTabFromHash();
  });

  function renderApplicationVersion(value) {
    const version = typeof value === 'string' ? value.trim() : '';
    document.getElementById('header-version').textContent = version ? 'v' + version : 'Version unavailable';
    document.getElementById('dash-version').textContent = version || 'Unknown';
  }

  async function loadApplicationVersion() {
    try {
      const response = await fetch('/api/v1/status', { headers: hdr(), cache: 'no-store' });
      const status = response.ok ? await response.json() : {};
      renderApplicationVersion(status.version);
      setHostTimezone(status.timezone);
    } catch (_) {
      renderApplicationVersion('');
    }
  }

  let hostTimeFormatter = null;
  setHostTimezone('UTC');

  function hostTimezoneFormatter(timeZone) {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone, year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZoneName: 'shortOffset'
    });
  }

  function setHostTimezone(timezone) {
    try {
      hostTimeFormatter = hostTimezoneFormatter(timezone || 'UTC');
      return true;
    } catch (_) {
      hostTimeFormatter = null;
      return false;
    }
  }

  function formatHostTime(value) {
    if (!value) return '—';
    const time = new Date(value);
    if (!Number.isFinite(time.getTime())) return String(value);
    if (!hostTimeFormatter) return time.toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
    const parts = Object.fromEntries(hostTimeFormatter.formatToParts(time).map(({type, value}) => [type, value]));
    const zone = parts.timeZoneName.replace('−', '-');
    const offset = /^GMT(?:[+-]0(?::00)?)?$/.test(zone) ? 'UTC' : zone;
    return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second} ${offset}`;
  }

  let aboutGeneration = 0;

  async function loadAbout() {
    const gen = ++aboutGeneration;
    const status = document.getElementById('about-status');
    const components = document.getElementById('about-components');
    const freshness = document.getElementById('about-loaded-at');
    freshness.textContent = 'Loading…';
    const showState = (state, message) => {
      components.innerHTML = '<tr><td colspan="3">' + stateView(state, message) + '</td></tr>';
    };
    setStatusMessage(status, 'Loading product information…', 'info');
    showState('loading', 'Loading component versions…');
    try {
      const response = await fetch('/api/v1/about', { headers: hdr() });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const data = await response.json();
      if (gen !== aboutGeneration) return;
      if (!data || !Array.isArray(data.components)) throw new Error('Invalid product information.');
      document.getElementById('about-version').textContent = data.version || 'Unavailable';
      document.getElementById('about-runtime').textContent = [data.go_version, data.platform].filter(Boolean).join(' · ') || 'Unavailable';
      document.getElementById('about-revision-label').classList.toggle('hidden', !data.revision);
      document.getElementById('about-revision-row').classList.toggle('hidden', !data.revision);
      document.getElementById('about-revision').textContent = data.revision
        ? data.revision + (data.modified ? ' (modified source)' : '') : '';
      document.getElementById('about-source-time-label').classList.toggle('hidden', !data.source_time);
      document.getElementById('about-source-time-row').classList.toggle('hidden', !data.source_time);
      const sourceTime = document.getElementById('about-source-time');
      sourceTime.dateTime = data.source_time || '';
      sourceTime.textContent = formatHostTime(sourceTime.dateTime);
      components.replaceChildren();
      if (data.components.length === 0) showState('empty', 'No component information available.');
      for (const component of data.components) {
        const row = document.createElement('tr');
        for (const value of [component.name, component.version || 'Unavailable', component.source]) {
          const cell = document.createElement('td');
          cell.textContent = value;
          row.appendChild(cell);
        }
        components.appendChild(row);
      }
      document.getElementById('about-license').textContent = data.license_text || 'License text unavailable.';
      document.getElementById('about-notice').textContent = data.notice || 'Notice text unavailable.';
      freshness.textContent = 'Loaded at ' + formatHostTime(Date.now());
      setStatusMessage(status, '');
    } catch (_) {
      if (gen === aboutGeneration) {
        freshness.textContent = 'Not loaded';
        showState('error', 'Could not load product information.');
        setStatusMessage(status, 'Could not load product information.', 'error');
      }
    }
  }

  document.getElementById('btn-about-refresh').onclick = () => { void loadAbout(); };

  const VIEWER_SAFE_ACTIONS = new Set([
    'btn-dashboard-refresh', 'btn-apps-refresh', 'btn-certs', 'btn-cs-dec', 'btn-cs-ping',
    'btn-network-refresh', 'btn-about-refresh',
    'btn-f2b-refresh', 'btn-geoip-lookup', 'btn-ipbl-load', 'btn-ipwl-load',
    'btn-revisions-refresh', 'btn-settings-load', 'btn-certs-settings-load', 'btn-security-settings-load', 'btn-cs-settings-load', 'btn-ua-load', 'btn-blocked-refresh',
    'btn-audit-refresh', 'btn-audit-more', 'btn-policy-matches-refresh'
  ]);

  function applyRoleCapabilities(role) {
    currentRole = role === 'viewer' ? 'viewer' : 'admin';
    const viewer = currentRole === 'viewer';
    document.body.classList.toggle('role-viewer', viewer);
    if (viewer && typeof clearHostJournalSnapshot === 'function') {
      clearHostJournalSnapshot('Administrator access is required for service journals.');
    }
    const banner = document.getElementById('viewer-banner');
    if (banner) banner.classList.toggle('hidden', !viewer);
    document.querySelectorAll('main button[id]').forEach((button) => {
      if (VIEWER_SAFE_ACTIONS.has(button.id)) button.setAttribute('data-viewer-action', 'true');
      else button.removeAttribute('data-viewer-action');
    });
  }

  async function refreshSession() {
    const t = getTok();
    if (!t) {
      // Without a status answer, fall back to the sign-in form.
      const st = await fetch('/api/v1/auth/status').then((r) => r.json()).catch(() => ({}));
      show('view-enroll', !!st.enrollment_required);
      show('view-login', !st.enrollment_required);
      show('view-pass', false);
      show('view-app', false);
      return;
    }
    show('view-enroll', false);
    let r;
    try {
      r = await fetch('/api/v1/auth/me', { headers: hdr() });
    } catch (_) {
      show('view-app', false);
      show('view-login', true);
      document.getElementById('login-err').textContent = 'The API is unavailable. Check the appliance and try again.';
      return;
    }
    if (r.status === 401) return;
    const me = await r.json().catch(() => ({}));
    if (!r.ok) { show('view-login', true); return; }
    sessionExpired = false;
    const hu = document.getElementById('header-user');
    if (hu) {
      hu.textContent = '';
      hu.classList.add('hidden');
    }
    if (me.must_change_password) {
      show('view-login', false); show('view-pass', true); show('view-app', false);
    } else {
      show('view-login', false); show('view-pass', false); show('view-app', true);
      if (hu && me.username) {
        hu.textContent = String(me.username) + (me.role === 'viewer' ? ' (read-only)' : '');
        hu.classList.remove('hidden');
      }
      applyRoleCapabilities(me.role);
      renderTOTPStatus(!!me.totp_enabled);
      const status = loadApplicationVersion();
      await loadSettingsPanel();
      await status;
      loadProfileSelect();
      initRestrictedPathRows();
      if (!location.hash || !HASH_TO_PANEL[location.hash.toLowerCase().split('?')[0]]) {
        location.hash = '#dashboard';
      }
      showTabFromHash();
    }
  }

  function initRestrictedPathRows() {
    const box = document.getElementById('restricted-rows');
    if (!box) return;
    box.innerHTML = '';
    addRestrictedPathRow('', '');
  }

  function clearRestrictedPathRows() {
    const box = document.getElementById('restricted-rows');
    if (!box) return;
    box.innerHTML = '';
  }

  function bindAuthForm(name, submit) {
    const form = document.getElementById(name + '-form');
    const button = document.getElementById('btn-' + name);
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (button.disabled) return;
      try {
        await withBusy(button, submit);
      } catch (_) {
        document.getElementById(name + '-err').textContent = 'Could not confirm the result. Check the connection before trying again.';
      }
    };
  }

  bindAuthForm('login', async () => {
    document.getElementById('login-err').textContent = '';
    const body = {
      username: document.getElementById('login-user').value.trim(),
      password: document.getElementById('login-pass').value,
      totp_code: document.getElementById('login-totp').value.trim()
    };
    const r = await fetch('/api/v1/auth/login', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (r.status === 429) {
      const retryAfter = r.headers.get('Retry-After') || '?';
      document.getElementById('login-err').textContent =
        'Too many login attempts. Try again in ' + retryAfter + ' seconds.';
      return;
    }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      if (j.error === 'totp_required') {
        document.getElementById('login-totp-row').classList.remove('hidden');
        document.getElementById('login-totp').focus();
        document.getElementById('login-err').textContent = 'Enter the 6-digit code from your authenticator app, or a recovery code.';
        return;
      }
      document.getElementById('login-err').textContent = j.error || r.statusText;
      return;
    }
    document.getElementById('login-totp').value = '';
    document.getElementById('login-totp-row').classList.add('hidden');
    document.getElementById('login-pass').value = '';
    setTok(j.token);
    if (j.must_change_password) {
      show('view-login', false); show('view-pass', true); show('view-app', false);
    } else {
      if (!location.hash.startsWith('#mcp?')) location.hash = '#dashboard';
      await refreshSession();
    }
  });

  const loginPassToggle = document.getElementById('btn-login-pass-toggle');
  if (loginPassToggle) {
    loginPassToggle.onclick = () => {
      const input = document.getElementById('login-pass');
      const showPassword = input.type === 'password';
      input.type = showPassword ? 'text' : 'password';
      loginPassToggle.setAttribute('aria-pressed', String(showPassword));
      loginPassToggle.setAttribute('aria-label', showPassword ? 'Hide password' : 'Show password');
      loginPassToggle.title = showPassword ? 'Hide password' : 'Show password';
      input.focus();
    };
  }

  bindAuthForm('enroll', async () => {
    const err = document.getElementById('enroll-err');
    err.textContent = '';
    const password = document.getElementById('enroll-pass').value;
    if (password !== document.getElementById('enroll-pass2').value) {
      err.textContent = 'Passwords do not match.';
      document.getElementById('enroll-pass2').focus();
      return;
    }
    const body = {
      secret: document.getElementById('enroll-secret').value.trim(),
      username: document.getElementById('enroll-user').value.trim(),
      password
    };
    const r = await fetch('/api/v1/auth/enroll', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    if (r.status === 429) {
      err.textContent = 'Too many attempts. Try again in ' + (r.headers.get('Retry-After') || '?') + ' seconds.';
      return;
    }
    if (!r.ok) {
      err.textContent = await apiMessage(r);
      return;
    }
    const j = await r.json();
    setTok(j.token);
    document.getElementById('enroll-form').reset();
    await refreshSession();
  });

  bindAuthForm('pass', async () => {
    document.getElementById('pass-err').textContent = '';
    const cur = document.getElementById('old-pass').value;
    const nw = document.getElementById('new-pass').value;
    const nw2 = document.getElementById('new-pass2').value;
    if (nw.length < 8) {
      document.getElementById('pass-err').textContent = 'New password must be at least 8 characters.';
      return;
    }
    if (nw !== nw2) {
      document.getElementById('pass-err').textContent = 'New password and confirmation do not match.';
      document.getElementById('new-pass2').focus();
      return;
    }
    const body = { current_password: cur, new_password: nw };
    const r = await fetch('/api/v1/auth/change-password', { method: 'POST', headers: hdr(), body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { document.getElementById('pass-err').textContent = j.error || await r.text(); return; }
    setTok(j.token);
    document.getElementById('old-pass').value = '';
    document.getElementById('new-pass').value = '';
    document.getElementById('new-pass2').value = '';
    if (!location.hash.startsWith('#mcp?')) location.hash = '#dashboard';
    await refreshSession();
  });

  document.getElementById('btn-logout').onclick = async () => {
    // Ask the server to revoke the session (bumps users.session_version) before
    // dropping the local copy: clearing sessionStorage alone leaves the JWT
    // valid for its full lifetime anywhere it was captured.
    try {
      await fetch('/api/v1/auth/logout', { method: 'POST', headers: hdr(), body: '{}' });
    } catch (e) {
      /* offline or already revoked — still clear the local token below */
    }
    setTok('');
    currentRole = '';
    sessionExpired = false;
    document.body.classList.remove('role-viewer');
    clearHostJournalSnapshot('Sign in as an administrator to load a journal snapshot.');
    closeMobileNav(false);
    refreshSession();
  };

  document.getElementById('btn-audit-refresh').onclick = () => { loadAuditPage(true); };
  document.getElementById('btn-blocked-refresh').onclick = () => { loadBlocked(); };
  document.getElementById('blocked-period').onchange = () => { loadBlocked(); };
  document.getElementById('policy-matches-filter').onsubmit = (event) => {
    event.preventDefault();
    const host = document.getElementById('policy-matches-host').value.trim();
    const hash = host ? '#logs?host=' + encodeURIComponent(host) : '#logs';
    if (location.hash === hash) loadPolicyMatches();
    else location.hash = hash;
  };
  document.getElementById('policy-matches-period').onchange = () => document.getElementById('policy-matches-filter').requestSubmit();
  document.getElementById('policy-matches-all').onclick = () => { document.getElementById('policy-matches-host').value = ''; };
  document.getElementById('blocked-ips').onclick = (e) => {
    const b = e.target.closest('button[data-block-ip]');
    if (b) blockIPFromLog(b.getAttribute('data-block-ip'), b);
  };
  document.getElementById('btn-audit-more').onclick = () => { loadAuditPage(false); };
  document.getElementById('audit-filter-action').onchange = () => { loadAuditPage(true); syncAuditAutoRefresh(); };
  document.getElementById('btn-host-journal-load').onclick = () => { loadHostJournal(); };
  ['host-journal-unit', 'host-journal-since', 'host-journal-priority', 'host-journal-lines'].forEach((id) => {
    document.getElementById(id).onchange = markHostJournalFiltersChanged;
  });

  const btnDiag = document.getElementById('btn-diagnostics-download');
  if (btnDiag) {
    btnDiag.onclick = async () => {
      const ok = await confirmDialog(
        'This collects system info and logs from the API host (secrets in easy-waf.env are masked).\n\nShare with support if needed.\n\nContinue?',
        { okLabel: 'Download' }
      );
      if (!ok) return;
      await withBusy(btnDiag, async () => {
        const msg = document.getElementById('dash-diag-msg');
        setStatusMessage(msg, '');
        try {
          const r = await fetch('/api/v1/diagnostics/bundle', { method: 'POST', headers: hdr(), body: '{}' });
          if (r.status === 401) {
            setTok('');
            refreshSession();
            return;
          }
          if (!r.ok) {
            const message = await apiMessage(r);
            setStatusMessage(msg, message, 'error');
            toast(message, 'err');
            return;
          }
          const blob = await r.blob();
          const cd = r.headers.get('Content-Disposition') || '';
          const m = cd.match(/filename="([^"]+)"/);
          const name = m ? m[1] : 'easy-waf-diag-api.tar.gz';
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = name;
          a.rel = 'noopener';
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
          toast('Download started.', 'ok');
          setStatusMessage(msg, 'Download started.', 'success');
        } catch (e) {
          const errMsg = e && e.message ? e.message : String(e);
          toast(errMsg, 'err');
          setStatusMessage(msg, errMsg, 'error');
        }
      });
    };
  }

  const btnNewApp = document.getElementById('btn-new-app');
  if (btnNewApp) {
    btnNewApp.onclick = () => {
      clearAppFormFields();
      setAppFormCollapsed(false);
      document.getElementById('name').focus();
    };
  }
  document.getElementById('audit-auto-refresh').onchange = () => { syncAuditAutoRefresh(); };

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
      <div class="row" style="flex-wrap:wrap;gap:0.5rem;align-items:flex-start">
        <label>Rule ID<br /><input type="text" class="pub-id" maxlength="32" value="${esc(rule.id || '')}" placeholder="watch-api" /></label>
        <label>Action<br /><select class="pub-action"><option value="count">Count</option><option value="block">Block</option><option value="pass">Pass</option></select></label>
        <label>Path prefix<br /><input type="text" class="pub-path" value="${esc(match.path_prefix || '')}" placeholder="/api" /></label>
        <label>Methods<br /><input type="text" class="pub-methods" value="${esc((match.methods || []).join(', '))}" placeholder="GET, POST" /></label>
        <label>Source IPs or CIDRs<br /><input type="text" class="pub-sources" value="${esc((match.source_cidrs || []).join(', '))}" placeholder="192.0.2.0/24, 2001:db8::/32" /></label>
        <label>Header<br /><input type="text" class="pub-header" value="${esc(match.header || '')}" placeholder="User-Agent" /></label>
        <label>Header value prefix<br /><input type="text" class="pub-prefix" value="${esc(match.header_prefix || '')}" placeholder="Optional" /></label>
      </div>
      <div class="row" style="margin-top:0.5rem">
        <button type="button" class="secondary pub-up">Move up</button>
        <button type="button" class="secondary pub-down">Move down</button>
        <button type="button" class="secondary pub-remove">Remove rule</button>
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
    wrap.style.marginTop = '0.5rem';
    const tokenNote = row.edge_token_configured ? 'A token is already stored. Leave the field empty to keep it.' : 'Optional. Stored outside the database and removed before the backend.';
    wrap.innerHTML = `
      <div class="row" style="flex-wrap:wrap;align-items:flex-start;gap:0.5rem">
        <label>Path<br /><input name="path_policy_prefix" class="pr-path" type="text" value="${esc(row.path_prefix || '')}" placeholder="/api/mcp" /></label>
        <label>Require header<br /><input name="path_policy_require_header" class="pr-header" type="text" value="${esc(row.require_header || '')}" placeholder="Authorization" /></label>
        <label>Value prefix<br /><input name="path_policy_value_prefix" class="pr-prefix" type="text" value="${esc(row.require_value_prefix || '')}" placeholder="Bearer " /></label>
        <label>Client timeout<br /><input name="path_policy_client_timeout" class="pr-client" type="number" min="0" max="86400" value="${esc(String(row.client_timeout_sec || 0))}" /></label>
        <label>Server timeout<br /><input name="path_policy_server_timeout" class="pr-server" type="number" min="0" max="86400" value="${esc(String(row.server_timeout_sec || 0))}" /></label>
        <label>Requests / 10s<br /><input name="path_policy_rate" class="pr-rate" type="number" min="0" value="${esc(String(row.rate_per_10s || 0))}" /></label>
        <label>Edge token header<br /><input name="path_policy_edge_token_header" class="pr-edge-header" type="text" value="${esc(row.edge_token_header || '')}" placeholder="X-Edge-Token" /></label>
        <label>Edge token<br /><input name="path_policy_edge_token" class="pr-edge-token" type="password" autocomplete="new-password" value="" /></label>
        <label><input name="path_policy_clear_edge_token" class="pr-edge-clear" type="checkbox" /> Clear stored token</label>
        <button type="button" class="secondary btn-pr-remove">Remove</button>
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
    wrap.style.marginTop = '0.5rem';
    wrap.style.maxWidth = '100%';
    wrap.innerHTML = `
      <div class="row" style="align-items:flex-start">
        <label>Path prefix<br /><input name="restricted_path_prefix" class="rp-prefix" type="text" placeholder="/api" value="${esc(prefix || '')}" style="min-width:8rem" /></label>
        <label style="flex:1">Allowed CIDRs (one per line)<br /><textarea name="restricted_path_allowed_cidrs" class="rp-cidrs" rows="4" style="width:100%;min-width:14rem;font-family:monospace;font-size:12px" placeholder="192.168.0.0/16">${esc(cidrsText || '')}</textarea></label>
        <button type="button" class="secondary btn-rp-remove">Remove</button>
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
    '🤖Bot': 'Bot protection (empty / known-bad User-Agent)'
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
    fillPathPolicy(a.path_policy || null);
    fillPublicationRules(a.policy_rules || []);
    clearRestrictedPathRows();
    (a.restricted_paths || []).forEach((rp) => addRestrictedPathRow(rp.path_prefix || '', (rp.allowed_cidrs || []).join('\n')));
    if (!(a.restricted_paths || []).length) addRestrictedPathRow('', '');
    document.getElementById('app-advanced').open = !!(
      (a.backend_servers || []).length || a.health_path || a.maintenance || a.forward_auth_url ||
      (a.restricted_paths || []).some((rp) => rp.path_prefix || (rp.allowed_cidrs || []).length) ||
      a.path_policy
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
      const lmb = ' ' + listenModeBadge(a.listen_mode);
      const rpoWarn = mode === 'reverse-proxy-only' ? '<div class="app-card-warn">⚠ DEBUG MODE — no WAF protections</div>' : '';
      const diagnosticsID = appDiagnosticsDOMID(a.id);
      return `<div class="${appModeCardClass(mode)}">
  <div class="app-card-head">
    <div>
      <p class="app-card-title">${esc(a.name)}</p>
      <p class="app-card-sub">${esc(a.public_host)} → <code>${esc(a.backend_host)}:${a.backend_port}</code>${(a.backend_servers || []).length ? ' <span class="app-badge">+' + a.backend_servers.length + ' server(s)</span>' : ''}${ws}${lmb}${a.maintenance ? ' <span class="app-badge" style="background:#9a6700;color:#fff">MAINTENANCE</span>' : ''}</p>
    </div>
    <div class="row" style="margin:0;gap:0.35rem">
      <button type="button" class="secondary btn-app-diagnostics" data-viewer-action="true" data-id="${esc(a.id)}" aria-expanded="false" aria-controls="${esc(diagnosticsID)}">Diagnose</button>
      <a href="#logs?host=${encodeURIComponent(a.public_host)}">Rule matches</a>
      <button type="button" class="secondary btn-app-maint" data-id="${esc(a.id)}" data-on="${a.maintenance ? '1' : ''}">${a.maintenance ? 'End maintenance' : 'Maintenance'}</button>
      <button type="button" class="secondary btn-app-edit" data-id="${esc(a.id)}">Edit</button>
      <button type="button" class="secondary btn-app-delete admin-only" data-id="${esc(a.id)}">Delete</button>
    </div>
  </div>
  <div class="row" style="margin:0;align-items:center;gap:0.5rem">
    <label style="font-size:0.82rem;color:var(--muted)">Security mode
      <select name="application_security_mode" class="app-mode-sel" data-id="${esc(a.id)}" style="font-size:0.85rem">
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

