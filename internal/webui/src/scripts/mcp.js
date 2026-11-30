  let mcpConnectionsGeneration = 0;
  const mcpPendingGrantChanges = new Map();
  function setMCPGrantState(grants, state, message) {
    grants.replaceChildren();
    grants.innerHTML = stateView(state, message);
    grants.setAttribute('role', state === 'error' || state === 'offline' ? 'alert' : 'status');
  }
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
      setMCPGrantState(grants, 'empty', 'Approved connections require trusted HTTPS.');
      return true;
    }
    if (currentRole === 'viewer') {
      help.textContent = 'An administrator can approve and revoke diagnostic access.';
      setMCPGrantState(grants, 'empty', 'Approved connections are available to administrators.');
      return true;
    }
    const path = '/api/v1/integrations/mcp/grants';
    refresh.hidden = false;
    refresh.disabled = true;
    setMCPGrantState(grants, 'loading', 'Checking approved connections…');
    try {
      let rows;
      try {
        const response = await fetch(path, {headers: hdr(), cache: 'no-store'});
        if (response.ok) rows = await response.json();
      } catch (_) { /* Listing grants is independent of a new consent request. */ }
      if (!isCurrent()) return false;
      const address = new URL('/mcp', location.origin);
      try {
        const identity = await fetch('/api/v1/settings/management-identity', {headers: hdr(), cache:'no-store'});
        const data = identity.ok ? await identity.json() : null;
        if (data?.hostname) address.hostname = data.hostname;
      } catch (_) { /* The current HTTPS origin also serves MCP. */ }
      if (!isCurrent()) return false;
      endpoint.textContent = address.href;
      copy.dataset.copy = endpoint.textContent;
      copy.hidden = false;
      help.textContent = 'In OpenClaw Settings → MCP, add this address, select OAuth and sign in. The Gateway must trust the management HTTPS certificate.';
      grants.replaceChildren();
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
        setMCPGrantState(grants, 'error', 'Could not load approved connections. Try refreshing.');
        return false;
      }
      if (!rows.length) setMCPGrantState(grants, 'empty', 'No approved connections.');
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
        setMCPGrantState(grants, 'error', 'Could not load approved connections. Try refreshing.');
      }
      return false;
    } finally {
      if (isCurrent()) refresh.disabled = false;
    }
    return true;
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
    if (mcpNetworkBusy) return false;
    mcpNetworkBusy = true;
    mcpSavedLocalOnly = undefined;
    updateMCPNetworkControls();
    setStatusMessage(mcpNetworkStatus, 'Checking network access…', 'info');
    try {
      const response = await fetch('/api/v1/settings', {headers: hdr(), cache: 'no-store'});
      if (!response.ok) throw new Error();
      const {mcp_allow_remote} = await response.json();
      if (typeof mcp_allow_remote !== 'boolean') throw new Error();
      mcpLocalOnly.checked = mcpSavedLocalOnly = !mcp_allow_remote;
      setStatusMessage(mcpNetworkStatus, '');
      return true;
    } catch (_) {
      setStatusMessage(mcpNetworkStatus, 'Could not load network access. Reopen MCP to retry.', 'error');
      return false;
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
    setStatusMessage(mcpNetworkStatus, 'Saving network access…', 'info');
    try {
      const response = await fetch('/api/v1/settings', {
        method: 'PATCH', headers: hdr(), body: JSON.stringify({mcp_allow_remote: !mcpLocalOnly.checked})
      });
      if (!response.ok) throw new Error(await apiMessage(response));
      const {mcp_allow_remote} = await response.json();
      if (typeof mcp_allow_remote !== 'boolean') throw new Error();
      mcpLocalOnly.checked = mcpSavedLocalOnly = !mcp_allow_remote;
      setStatusMessage(mcpNetworkStatus, 'Network access saved.', 'success');
    } catch (err) {
      setStatusMessage(mcpNetworkStatus, 'Could not confirm the change. ' + (err.message || 'Reopen MCP to check the saved setting.'), 'error');
    } finally {
      mcpNetworkBusy = false;
      updateMCPNetworkControls();
    }
  };

  async function loadMCPStatus() {
    const status = document.getElementById('mcp-service-status');
    const refresh = document.getElementById('mcp-refresh');
    if (refresh.disabled) return false;
    refresh.disabled = true;
    setStatusMessage(status, 'Checking service…', 'info');
    try {
      const response = await fetch('/api/v1/integrations/mcp/status', { headers: hdr(), cache: 'no-store' });
      if (!response.ok) throw new Error();
      const { active_state } = await response.json();
      const labels = new Map([
        ['active', 'Running'], ['inactive', 'Stopped'], ['failed', 'Failed'],
        ['activating', 'Starting…'], ['deactivating', 'Stopping…'], ['reloading', 'Reloading…']
      ]);
      const kinds = new Map([
        ['active', 'success'], ['inactive', 'warning'], ['failed', 'error'],
        ['activating', 'info'], ['deactivating', 'info'], ['reloading', 'info']
      ]);
      setStatusMessage(status, labels.get(active_state) || 'Service state unavailable', kinds.get(active_state) || 'warning');
      return true;
    } catch (_) {
      setStatusMessage(status, 'Could not check the service. Try refreshing.', 'error');
      return false;
    } finally {
      refresh.disabled = false;
    }
  }
  document.getElementById('mcp-refresh').onclick = loadMCPStatus;

  let mcpPanelGeneration = 0;
  async function loadMCPTab() {
    const generation = ++mcpPanelGeneration;
    const freshness = document.getElementById('mcp-loaded-at');
    freshness.textContent = 'Loading…';
    const results = await Promise.all([loadMCPStatus(), loadMCPNetwork(), loadMCPConnections()]);
    if (generation !== mcpPanelGeneration) return;
    const loaded = results.filter(result => result === true).length;
    freshness.textContent = loaded === results.length ? 'Loaded at ' + formatHostTime(Date.now()) :
      loaded > 0 ? 'Partial data at ' + formatHostTime(Date.now()) : 'Not loaded';
  }
  document.getElementById('btn-mcp-refresh').onclick = loadMCPTab;

