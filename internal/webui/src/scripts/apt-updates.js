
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
    const msg = document.getElementById('sys-power-msg');
    setStatusMessage(msg, 'Requesting reboot…', 'info');
    await withBusy(document.getElementById('btn-sys-reboot'), async () => {
      const r = await fetch('/api/v1/host/power/reboot', { method: 'POST', headers: hdr(), body: '{}' });
      if (!r.ok) {
        const detail = await apiMessage(r);
        setStatusMessage(msg, detail, 'error');
        toast(detail, 'err');
      } else {
        setStatusMessage(msg, 'Rebooting…', 'warning');
        toast('Rebooting…', 'warn', 10000);
      }
    });
  };

  document.getElementById('btn-sys-shutdown').onclick = async () => {
    const ok = await confirmDialog(
      'The appliance will power off. Physical or hypervisor access is required to turn it back on. Continue?',
      { danger: true, okLabel: 'Shutdown' }
    );
    if (!ok) return;
    const msg = document.getElementById('sys-power-msg');
    setStatusMessage(msg, 'Requesting shutdown…', 'info');
    await withBusy(document.getElementById('btn-sys-shutdown'), async () => {
      const r = await fetch('/api/v1/host/power/shutdown', { method: 'POST', headers: hdr(), body: '{}' });
      if (!r.ok) {
        const detail = await apiMessage(r);
        setStatusMessage(msg, detail, 'error');
        toast(detail, 'err');
      } else {
        setStatusMessage(msg, 'Shutting down…', 'warning');
        toast('Shutting down…', 'warn', 10000);
      }
    });
  };
