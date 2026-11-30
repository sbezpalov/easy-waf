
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
      setStatusMessage(document.getElementById(id), '');
    }
  }

  function refreshNetworkEditor(id, saved, messageId) {
    const editor = document.getElementById(id);
    if (!editor) return;
    const dirty = editor.value !== editor.defaultValue;
    if (!dirty) editor.value = saved;
    if (dirty && editor.value !== saved && editor.defaultValue !== saved) {
      setStatusMessage(document.getElementById(messageId),
        'The host configuration changed. Your edits are still in the editor. Review them before applying.', 'warning');
    }
    editor.defaultValue = saved;
  }

  async function loadNetworkTab(options = {}) {
    const generation = ++networkLoadGeneration;
    const freshness = document.getElementById('network-loaded-at');
    freshness.textContent = 'Loading…';
    const ovBox = document.getElementById('net-overview');
    const pendingTask = options.skipRollbackStatus ? Promise.resolve() : refreshHostRollbackStatus(false);
    const firewallStatus = document.getElementById('net-firewall-load-status');
    async function loadSection(path, label, status, render) {
      setStatusMessage(status, 'Loading ' + label.toLowerCase() + '…', 'info');
      try {
        const response = await fetch(path, { headers: hdr(), cache: 'no-store' });
        if (!response.ok) throw new Error(await apiMessage(response));
        const data = await response.json();
        if (generation !== networkLoadGeneration) return false;
        render(data);
        return true;
      } catch (err) {
        if (generation === networkLoadGeneration) {
          setStatusMessage(status, label + ' could not be loaded.' + (err.message ? ' ' + err.message : ''), 'error');
        }
        return false;
      }
    }
    const results = await Promise.all([
      loadSection('/api/v1/host/network', 'Network configuration', ovBox, ov => {
        setStatusMessage(ovBox, formatNetOverview(ov));
        // The overview is regular content, not an informational status message.
        ovBox.removeAttribute('data-state');
        const file = findEasyWafNetplan(ov.netplan_files);
        const source = document.getElementById('net-netplan-source');
        if (typeof file?.content === 'string' || ov.managed_netplan_state === 'absent') {
          refreshNetworkEditor('net-netplan-yaml', file?.content ?? '', 'net-netplan-msg');
          setStatusMessage(source, file ? '' : 'The managed file does not exist yet. Applying creates it.', 'info');
        } else {
          setStatusMessage(source,
            'The current managed file could not be read. Applying will write the editor contents to the managed file.', 'warning');
        }
      }),
      loadSection('/api/v1/host/firewall', 'Firewall configuration', firewallStatus, fw => {
        if (typeof fw.managed_ruleset !== 'string') {
          setStatusMessage(firewallStatus,
            'The current managed firewall file could not be read. The editor may show an earlier configuration.', 'warning');
          return;
        }
        refreshNetworkEditor('net-firewall-rules', fw.managed_ruleset, 'net-firewall-msg');
        setStatusMessage(firewallStatus, '');
      }),
      pendingTask
    ]);
    if (generation !== networkLoadGeneration) return;
    const loadedSections = results.slice(0, 2).filter(Boolean).length;
    freshness.textContent = loadedSections === 2 ? 'Loaded at ' + formatHostTime(Date.now()) :
      loadedSections === 1 ? 'Partial data at ' + formatHostTime(Date.now()) : 'Not loaded';
    updateHostRollbackApplyButtons();
  }

  document.getElementById('btn-network-refresh').onclick = () => { void loadNetworkTab(); };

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

