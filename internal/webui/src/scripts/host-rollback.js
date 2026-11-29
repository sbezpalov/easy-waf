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

