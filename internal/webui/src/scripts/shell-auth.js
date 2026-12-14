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
    const monEl = document.getElementById('app-monitor-only');
    if (monEl) monEl.checked = false;
    const normEl = document.getElementById('app-normalize-uri');
    if (normEl) normEl.checked = false;
    const compEl = document.getElementById('app-compression');
    if (compEl) compEl.checked = false;
    const h2El = document.getElementById('app-backend-h2');
    if (h2El) h2El.checked = false;
    const customHdrsEl = document.getElementById('app-custom-headers');
    if (customHdrsEl) customHdrsEl.value = '';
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
        void loadIpblFeeds();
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
        void loadMCPTab();
        break;
      case 'network':
        loadNetworkTab();
        break;
      case 'users':
        void loadUsersTab();
        break;
      case 'config':
        void loadEdgeChanges();
        break;
      case 'settings':
        void loadSettingsTab();
        break;
      case 'logs':
        document.getElementById('policy-matches-host').value = policyMatchesHost();
        if (policyMatchesHost()) document.getElementById('policy-matches-title').focus();
        void loadEventsTab();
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
  initSectionNavigation();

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
    'btn-network-refresh', 'btn-about-refresh', 'btn-edge-refresh', 'btn-users-refresh', 'btn-mcp-refresh', 'btn-system-refresh',
    'btn-f2b-refresh', 'btn-geoip-lookup', 'btn-ipbl-load', 'btn-ipbl-feeds-load', 'btn-ipwl-load',
    'btn-revisions-refresh', 'btn-settings-load', 'btn-certs-settings-load', 'btn-security-settings-load', 'btn-cs-settings-load', 'btn-ua-load', 'btn-blocked-refresh',
    'btn-blocked-more', 'btn-monitor-refresh', 'btn-monitor-more', 'btn-policy-matches-refresh', 'btn-events-refresh',
    'btn-totp-setup', 'btn-totp-enable', 'btn-totp-disable', 'btn-totp-dismiss'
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
    if (!r.ok) { document.getElementById('pass-err').textContent = await apiMessage(r); return; }
    const j = await r.json().catch(() => ({}));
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
  document.getElementById('btn-blocked-more').onclick = () => { loadBlocked(false); };
  document.getElementById('blocked-period').onchange = () => { loadBlocked(); };
  const btnMonitorRefresh = document.getElementById('btn-monitor-refresh');
  if (btnMonitorRefresh) btnMonitorRefresh.onclick = () => { loadMonitor(); };
  const btnMonitorMore = document.getElementById('btn-monitor-more');
  if (btnMonitorMore) btnMonitorMore.onclick = () => { loadMonitor(false); };
  const monitorPeriod = document.getElementById('monitor-period');
  if (monitorPeriod) monitorPeriod.onchange = () => { loadMonitor(); };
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
  const monitorIPs = document.getElementById('monitor-ips');
  if (monitorIPs) {
    monitorIPs.onclick = (e) => {
      const b = e.target.closest('button[data-block-ip]');
      if (b) blockIPFromLog(b.getAttribute('data-block-ip'), b);
    };
  }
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

