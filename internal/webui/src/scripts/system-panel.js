  let hostTimezoneLoadGeneration = 0;

  let backupStatusGeneration = 0;
  let lastBackupStatus = null;

  function renderBackupStatus() {
    const label = document.getElementById('system-backup-status');
    const status = lastBackupStatus;
    if (!label || !status) return;
    const when = status.finished_at ? ' at ' + formatHostTime(status.finished_at) : '';
    switch (status.state) {
      case 'running': setStatusMessage(label, 'Backup service is running.', 'info'); break;
      case 'succeeded': setStatusMessage(label, 'Last backup service run succeeded' + when + '.', 'success'); break;
      case 'failed': setStatusMessage(label, 'Last backup service run failed' + when + '. Check the appliance journal.', 'error'); break;
      default: setStatusMessage(label, 'Backup service result unavailable. Check the appliance journal for earlier runs.', 'warning');
    }
  }

  async function loadBackupStatus() {
    const generation = ++backupStatusGeneration;
    const label = document.getElementById('system-backup-status');
    lastBackupStatus = null;
    setStatusMessage(label, 'Checking the backup service…', 'info');
    let result;
    let loaded = false;
    try {
      const response = await fetch('/api/v1/host/backup/status', {headers: hdr(), cache: 'no-store'});
      if (!response.ok) throw new Error(await apiMessage(response));
      result = await response.json();
      if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('Invalid backup status');
      loaded = true;
    } catch (_) { /* Keep the unavailable state on connection failure. */ }
    if (generation !== backupStatusGeneration) return false;
    lastBackupStatus = loaded ? result : {state: 'unavailable'};
    renderBackupStatus();
    return loaded;
  }

  async function loadHostTimezone() {
    const select = document.getElementById('system-timezone');
    const save = document.getElementById('btn-sys-timezone-save');
    const status = document.getElementById('system-timezone-status');
    if (save.getAttribute('aria-busy') === 'true') return false;
    const generation = ++hostTimezoneLoadGeneration;
    select.disabled = save.disabled = true;
    setStatusMessage(status, 'Loading host time zone…', 'info');
    try {
      const response = await fetch('/api/v1/host/timezone', {headers: hdr(), cache: 'no-store'});
      if (!response.ok) throw new Error(await apiMessage(response));
      const data = await response.json();
      if (generation !== hostTimezoneLoadGeneration) return false;
      const zones = new Set([data.timezone, ...data.available]);
      select.replaceChildren(...Array.from(zones).sort().map(zone => new Option(zone, zone)));
      select.value = data.timezone;
      const supported = setHostTimezone(data.timezone);
      renderBackupStatus();
      select.disabled = save.disabled = false;
      setStatusMessage(status, supported ? '' : 'This browser displays panel times in UTC for the selected zone.', supported ? undefined : 'warning');
      return true;
    } catch (err) {
      if (generation === hostTimezoneLoadGeneration) {
        setStatusMessage(status, err.message || 'The host time zone could not be loaded.', 'error');
      }
      return false;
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
      setStatusMessage(status, 'Saving host time zone…', 'info');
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
        setStatusMessage(status, 'Host time zone set to ' + data.timezone + '.' +
          (supported ? '' : ' This browser displays panel times in UTC for this zone.'), supported ? 'success' : 'warning');
      } catch (err) {
        setStatusMessage(status, err.message || 'The host time zone could not be changed.', 'error');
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

  function setDiskPanelState(mountsEl, state, message) {
    mountsEl.innerHTML = stateView(state, message);
    mountsEl.setAttribute('role', state === 'error' || state === 'offline' ? 'alert' : 'status');
  }

  let hostDiskLoadGeneration = 0;

  async function loadHostDiskPanel() {
    const mountsEl = document.getElementById('sys-disk-mounts');
    const reclaimEl = document.getElementById('sys-disk-reclaim');
    const cleanBtn = document.getElementById('btn-sys-apt-clean');
    if (!mountsEl) return false;
    const generation = ++hostDiskLoadGeneration;
    aptCacheSmall = true;
    if (reclaimEl) reclaimEl.textContent = '';
    if (cleanBtn) {
      cleanBtn.disabled = true;
      cleanBtn.title = 'Checking package cache…';
    }
    setDiskPanelState(mountsEl, 'loading', 'Loading disk information…');
    try {
      const r = await fetch('/api/v1/host/disk', { headers: hdr() });
      if (!r.ok) throw new Error('Disk request failed');
      const j = await r.json().catch(() => null);
      if (!j || !Array.isArray(j.mounts)) throw new Error('Invalid disk response');
      if (generation !== hostDiskLoadGeneration) return false;
      const mounts = j.mounts;
      mountsEl.setAttribute('role', 'status');
      mountsEl.innerHTML = mounts.length ? mounts.map((m) => {
        const pct = typeof m.used_percent === 'number' ? m.used_percent : 0;
        const used = formatBytes(m.used_bytes);
        const total = formatBytes(m.total_bytes);
        const free = formatBytes(m.free_bytes);
        const barCls = diskBarClass(pct);
        const clampedPct = Math.min(100, Math.max(0, pct));
        const path = esc(m.path || '/');
        return `<div class="disk-mount">
          <div class="disk-mount-label">Disk ${path}: ${used} used of ${total} (${pct}%) · ${free} free</div>
          <progress class="disk-bar${barCls ? ' ' + barCls : ''}" max="100" value="${clampedPct}" aria-label="Disk ${path} usage">${clampedPct}%</progress>
        </div>`;
      }).join('') : stateView('empty', 'No disk mount information was returned.');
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
      return true;
    } catch (_) {
      if (generation !== hostDiskLoadGeneration) return false;
      setDiskPanelState(mountsEl, 'error', 'Disk info unavailable. Reopen System to retry.');
      if (cleanBtn) cleanBtn.title = 'Disk information is unavailable';
      return false;
    }
  }
