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
