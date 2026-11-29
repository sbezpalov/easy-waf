  let fail2banGeneration = 0;
  async function loadFail2banOverview() {
    const generation = ++fail2banGeneration;
    const session = sessionGeneration;
    const current = () => generation === fail2banGeneration && session === sessionGeneration;
    const msg = document.getElementById('f2b-status-msg');
    const wrap = document.getElementById('f2b-jails-wrap');
    const jailSel = document.getElementById('f2b-unban-jail');
    const unban = document.getElementById('btn-f2b-unban');
    const placeholder = '<option value="">Select a jail</option>';
    jailSel.disabled = unban.disabled = true;
    jailSel.innerHTML = placeholder;
    msg.textContent = 'Loading Fail2Ban jails…';
    msg.className = 'warn';
    tableState(wrap, 'loading');
    let j;
    try {
      const r = await fetch('/api/v1/integrations/fail2ban', {headers: hdr()});
      if (!r.ok) throw new Error('HTTP ' + r.status);
      j = await r.json();
      if (typeof j?.status?.running !== 'boolean' || !Array.isArray(j.jails) ||
          !j.jails.every(row => typeof row?.name === 'string' && row.name &&
            (row.unavailable === true || Array.isArray(row.banned_ips)))) throw new Error('Invalid jail list');
    } catch (error) {
      if (!current()) return;
      msg.textContent = 'Jail list unavailable. Select Refresh jails to retry.';
      tableState(wrap, 'error', {message: error.message});
      return;
    }
    if (!current()) return;
    const st = j.status;
    if (msg) {
      if (st.running) {
        msg.textContent = 'Daemon: running (' + (st.message || 'pong') + ')';
        msg.className = 'ok';
      } else {
        msg.textContent = 'Daemon: ' + (st.message || 'not running');
        msg.className = 'warn';
      }
    }
    const jails = st.running ? j.jails : [];
    const available = jails.filter(row => !row.unavailable);
    if (available.length < jails.length) {
      msg.textContent += ' Some jail details are unavailable. Refresh jails to retry.';
      msg.className = 'warn';
    }
    jailSel.innerHTML = placeholder + available.map(x => '<option value="' + esc(x.name) + '">' + esc(x.name) + '</option>').join('');
    jailSel.disabled = unban.disabled = !available.length;
    if (!jails.length) {
      tableState(wrap, st.running ? 'empty' : 'error', { message: st.running ? 'No jails configured.' : 'Jail details unavailable.' });
      return;
    }
    const rows = jails.map((jail) => {
      if (jail.unavailable) return '<tr><td><code>' + esc(jail.name) + '</code></td><td colspan="2">Unavailable</td></tr>';
      const ips = Array.isArray(jail.banned_ips) ? jail.banned_ips : [];
      const ipCells = ips.length
        ? ips.map((ip) =>
            '<code>' + esc(ip) + '</code> <button type="button" class="secondary f2b-unban-row" data-jail="' +
            esc(jail.name) + '" data-ip="' + esc(ip) + '">Unban</button>'
          ).join('<br />')
        : '<span class="dash-note">none</span>';
      return '<tr><td><code>' + esc(jail.name) + '</code></td><td>' + ips.length + '</td><td>' + ipCells + '</td></tr>';
    }).join('');
    wrap.innerHTML =
      '<table><thead><tr><th>Jail</th><th>Banned</th><th>IPs</th></tr></thead><tbody>' + rows + '</tbody></table>';
  }

  document.getElementById('btn-f2b-refresh').onclick = () => { void loadFail2banOverview(); };

  (function bindFail2banUnban() {
    const wrap = document.getElementById('f2b-jails-wrap');
    if (wrap) {
      wrap.addEventListener('click', async (ev) => {
        const btn = ev.target && ev.target.closest && ev.target.closest('button.f2b-unban-row');
        if (!btn) return;
        const jail = btn.getAttribute('data-jail');
        const ip = btn.getAttribute('data-ip');
        if (!jail || !ip) return;
        await confirmFail2banUnban(btn, jail, ip);
      });
    }
  })();

  async function confirmFail2banUnban(button, jail, ip) {
    const generation = fail2banGeneration;
    const session = sessionGeneration;
    return withFocusableBusy(button, async () => {
      const ok = await confirmDialog('Unban ' + ip + ' from jail ' + jail + '?', {okLabel: 'Unban'});
      if (!ok || session !== sessionGeneration) return false;
      if (generation !== fail2banGeneration) {
        document.getElementById('f2b-unban-msg').textContent = 'The jail list changed. Review it before unbanning.';
        return false;
      }
      return postFail2banUnban(jail, ip);
    });
  }

  async function postFail2banUnban(jail, ip) {
    const msg = document.getElementById('f2b-unban-msg');
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    const session = sessionGeneration;
    const r = await fetch('/api/v1/integrations/fail2ban/unban', {
      method: 'POST',
      headers: hdr(),
      body: JSON.stringify({ jail: jail, ip: ip })
    }).catch(() => null);
    if (session !== sessionGeneration) return false;
    if (!r) {
      msg.textContent = 'Unban outcome unknown. Check the refreshed jail list before retrying.';
      await loadFail2banOverview();
      return false;
    }
    if (!r.ok) {
      if (msg) msg.textContent = await r.text().catch(() => r.statusText);
      return;
    }
    if (msg) {
      msg.textContent = 'Unban OK.';
      msg.className = 'ok';
    }
    await loadFail2banOverview();
    return true;
  }

  document.getElementById('btn-f2b-unban').onclick = async () => {
    const jailEl = document.getElementById('f2b-unban-jail');
    const ipEl = document.getElementById('f2b-unban-ip');
    const jail = jailEl ? jailEl.value : '';
    const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
    if (!jail || !ip) {
      const msg = document.getElementById('f2b-unban-msg');
      if (msg) msg.textContent = 'Select jail and enter IP.';
      return;
    }
    if (await confirmFail2banUnban(document.getElementById('btn-f2b-unban'), jail, ip) && ipEl.value.trim() === ip) ipEl.value = '';
  };

