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
    setStatusMessage(document.getElementById('dash-haproxy-err'), '');
    document.getElementById('dash-attention-list').innerHTML = stateView('loading', 'Checking current data…');
    document.getElementById('dash-status').dataset.state = 'loading';
    document.getElementById('dash-status').setAttribute('role', 'status');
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
    setStatusMessage(errEl, '');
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
            esc(backend.health || 'Unknown') + '</td><td class="numeric-cell">' +
            (backend.sessions_cur != null ? esc(String(backend.sessions_cur)) : 'Unknown') +
            '</td><td class="backend-servers">' + servers + '</td></tr>';
        }).join('');
        table.innerHTML = '<div class="table-scroll"><table><thead><tr><th>Backend</th><th>Runtime status</th><th>Health field</th><th class="numeric-cell">Sessions</th><th>Servers</th></tr></thead><tbody>' +
          rows + '</tbody></table></div>';
      }
    } else {
      failures.push('HAProxy runtime (' + (runtimeResult.failure || runtime?.error || 'invalid response') + ')');
      table.innerHTML = stateView('offline', 'HAProxy runtime is unavailable. Use Refresh after checking the stats socket and API logs.');
    }

    if (failures.length) setStatusMessage(errEl, failures.join(' · '), 'error');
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
    statusEl.setAttribute('role', state === 'error' || state === 'offline' ? 'alert' : 'status');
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
      setStatusMessage(sm, '');
      if (!cachedSettings) {
        setStatusMessage(sm, 'Use Load from server first.', 'warning');
        return;
      }
      const patch = { prometheus_enabled: !!document.getElementById('prometheus-enabled').checked };
      const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
      if (!r.ok) {
        setStatusMessage(sm, await r.text(), 'error');
        return;
      }
      cachedSettings = await r.json();
      setStatusMessage(sm, 'Prometheus toggle saved.', 'success');
    };
  }
  const btnZabbixFw = document.getElementById('btn-zabbix-firewall-apply');
  if (btnZabbixFw) {
    btnZabbixFw.onclick = async () => {
      const sm = document.getElementById('settings-msg');
      setStatusMessage(sm, '');
      if (!cachedSettings) {
        setStatusMessage(sm, 'Use Load from server first.', 'warning');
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
        setStatusMessage(sm, __m, 'error');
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
        setStatusMessage(sm, msg, 'success');
        toast(msg, 'ok');
        return;
      }
      if (!j || !j.token || !j.operation_id || !j.expires_at) {
        clearHostRollbackCapability();
        setStatusMessage(sm, 'Applied, but the confirmation capability could not be verified. Waiting for the server safety rollback.', 'warning');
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
        setStatusMessage(sm, 'Safety window expired. Verifying the current configuration.', 'warning');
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
          if (session === sessionGeneration) setStatusMessage(message, detail, 'error');
          return;
        }
        saved = await response.json();
        if (typeof saved?.acme_staging !== 'boolean') throw new Error('Invalid settings response');
      } catch (_) {
        if (session === sessionGeneration) setStatusMessage(message, 'Save outcome unknown. Load saved settings before retrying.', 'error');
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
      setStatusMessage(sm, '');
      if (!cachedSettings) {
        setStatusMessage(sm, 'Use Load from server first.', 'warning');
        return;
      }
      const spike = parseInt(document.getElementById('notify-spike-threshold').value || '0', 10);
      const webhookUrlEl = document.getElementById('notify-webhook-url');
      const ntfyUrlEl = document.getElementById('notify-ntfy-url');
      const ntfyTokEl = document.getElementById('notify-ntfy-token');
      const discordUrlEl = document.getElementById('notify-discord-url');
      const patch = {
        notify_telegram_chat_id: document.getElementById('notify-telegram-chat').value.trim(),
        notify_telegram_bot_token: document.getElementById('notify-telegram-token').value.trim(),
        notify_blocked_spike_threshold: Number.isFinite(spike) ? spike : 0,
      };
      const webhookVal = webhookUrlEl ? webhookUrlEl.value.trim() : '';
      if (webhookVal) patch.notify_webhook_url = webhookVal;
      if (ntfyUrlEl) patch.notify_ntfy_url = ntfyUrlEl.value.trim();
      if (ntfyTokEl) patch.notify_ntfy_token = ntfyTokEl.value.trim();
      const discordVal = discordUrlEl ? discordUrlEl.value.trim() : '';
      if (discordVal) patch.notify_discord_webhook_url = discordVal;
      await saveCredentialSettings(btnNotifySave, patch, sm, saved => {
        const tokenField = document.getElementById('notify-telegram-token');
        const hasNewDraft = tokenField.value.trim() !== patch.notify_telegram_bot_token;
        if (!hasNewDraft) tokenField.value = '';
        tokenField.placeholder = saved.notify_telegram_bot_token_set ? '•••• token stored — enter a new one to replace' : '123456:ABC... from @BotFather';
        let hasNtfyDraft = false;
        if (ntfyTokEl) {
          hasNtfyDraft = ntfyTokEl.value.trim() !== (patch.notify_ntfy_token || '');
          if (!hasNtfyDraft) ntfyTokEl.value = '';
          ntfyTokEl.placeholder = saved.notify_ntfy_token_set ? '•••• token stored — enter a new one to replace' : 'tk_... (optional Bearer token)';
        }
        let hasWebhookDraft = false;
        if (webhookUrlEl) {
          hasWebhookDraft = webhookUrlEl.value.trim() !== (patch.notify_webhook_url || '');
          if (!hasWebhookDraft) webhookUrlEl.value = '';
          webhookUrlEl.placeholder = saved.notify_webhook_url_set
            ? '•••• webhook URL stored — enter a new URL to replace'
            : 'https://alerts.example/easy-waf';
        }
        let hasDiscordDraft = false;
        if (discordUrlEl) {
          hasDiscordDraft = discordUrlEl.value.trim() !== (patch.notify_discord_webhook_url || '');
          if (!hasDiscordDraft) discordUrlEl.value = '';
          discordUrlEl.placeholder = saved.notify_discord_webhook_url_set
            ? '•••• Discord webhook stored — enter a new URL to replace'
            : 'https://discord.com/api/webhooks/...';
        }
        setStatusMessage(sm, (hasNewDraft || hasNtfyDraft || hasWebhookDraft || hasDiscordDraft) ? 'Notifications saved. The credential entered during save is still a draft.' : 'Notifications saved.', 'success');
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
    setStatusMessage(msg, '');
    if (!cachedSettings) {
      setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning');
      return;
    }
    if (!document.getElementById('acme-email').checkValidity()) {
      setStatusMessage(msg, 'Enter a valid email address.', 'warning');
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
      setStatusMessage(msg, 'ACME saved.', 'success');
    } else {
      setStatusMessage(msg, await r.text(), 'error');
    }
  };

  document.getElementById('btn-cs-settings-save').onclick = async () => {
    const msg = document.getElementById('cs-settings-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) {
      setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning');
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
      setStatusMessage(msg, hasNewDraft ? 'CrowdSec settings saved. The key entered during save is still a draft.' : 'CrowdSec settings saved.', 'success');
    });
  };

  document.getElementById('btn-waf-security-save').onclick = async () => {
    const msg = document.getElementById('waf-security-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) { setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning'); return; }
    const patch = { waf_basic_rules_enabled: document.getElementById('waf-basic-enabled').checked };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      setStatusMessage(msg, 'WAF toggle saved.', 'success');
      markPendingApply(true);
    } else {
      setStatusMessage(msg, await r.text(), 'error');
    }
  };

  document.getElementById('btn-edge-cloudflare').onclick = () => {
    const merged = Array.from(new Set(edgeLines('edge-trusted-proxies').concat(CLOUDFLARE_RANGES)));
    document.getElementById('edge-trusted-proxies').value = merged.join('\n');
    document.getElementById('edge-real-ip-header').value = 'CF-Connecting-IP';
  };

  document.getElementById('btn-edge-network-save').onclick = async () => {
    const msg = document.getElementById('edge-network-msg');
    setStatusMessage(msg, '');
    if (!cachedSettings) { setStatusMessage(msg, 'Load saved settings on this page before saving.', 'warning'); return; }
    try {
      const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(edgeNetworkPatch()) });
      if (r.ok) {
        cachedSettings = await r.json();
        loadEdgeNetworkFromSettings();
        setStatusMessage(msg, 'Edge network saved. Apply HAProxy to use it.', 'success');
        markPendingApply(true);
      } else {
        setStatusMessage(msg, await r.text(), 'error');
      }
    } catch (err) {
      setStatusMessage(msg, err && err.message ? err.message : String(err), 'error');
    }
  };

  document.getElementById('btn-geoip-settings-save').onclick = async () => {
    const geoMsg = document.getElementById('security-geo-msg');
    setStatusMessage(geoMsg, '');
    if (!cachedSettings) {
      const t = 'Load saved settings on this page before saving.';
      setStatusMessage(geoMsg, t, 'warning');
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
      setStatusMessage(geoMsg, 'GeoIP settings saved.', 'success');
    } else {
      const err = await r.text();
      setStatusMessage(geoMsg, err, 'error');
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
    if (!file) { setStatusMessage(msg, 'Choose a .mmdb or .tar.gz file first.', 'warning'); return; }

    const mb = (file.size / (1024 * 1024)).toFixed(1);
    setStatusMessage(msg, 'Uploading ' + file.name + ' (' + mb + ' MB)…', 'info');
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
        setStatusMessage(msg, 'Upload rejected — the previous database is still active.', 'error');
        return;
      }
      const pathEl = document.getElementById('geoip-mmdb-path');
      if (pathEl && data && data.path) pathEl.value = data.path;
      setStatusMessage(msg,
        'Installed ' + (data && data.database_type ? data.database_type : 'database') +
        (data && data.reloaded
          ? ' — live now, lookup cache cleared.'
          : ' — press "Save GeoIP settings" to activate this path.'),
        data && data.reloaded ? 'success' : 'warning');
      input.value = '';
      await refreshGeoIPProvidersNote();
    } catch (e) {
      setStatusMessage(msg, 'Upload failed: ' + e, 'error');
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

