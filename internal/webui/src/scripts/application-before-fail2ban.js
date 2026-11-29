  document.getElementById('btn-certs').onclick = () => { loadCertDashboard(); };

  function csOut(obj) {
    document.getElementById('crowdsec-out').textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  }

  async function loadCrowdsecDecisionsTable() {
    const wrap = document.getElementById('cs-decisions-table-wrap');
    const msg = document.getElementById('cs-decisions-msg');
    if (!wrap) return;
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    tableState(wrap, 'loading');
    const r = await fetch('/api/v1/integrations/crowdsec/decisions', { headers: hdr() });
    if (r.status === 401 || r.status === 403) {
      if (r.status === 401) setTok('');
      refreshSession();
      return;
    }
    if (!r.ok) {
      tableState(wrap, 'error', { message: await apiMessage(r) });
      return;
    }
    const txt = await r.text();
    let arr = [];
    try {
      const j = JSON.parse(txt);
      if (Array.isArray(j)) arr = j;
      else if (j && Array.isArray(j.data)) arr = j.data;
    } catch (_) {
      tableState(wrap, 'error', { message: 'Invalid JSON from decisions API' });
      return;
    }
    if (!arr.length) {
      tableState(wrap, 'empty', { message: 'No active decisions (or LAPI not connected).' });
      return;
    }
    const rows = arr.map((d) => {
      const id = d.id != null ? String(d.id) : '';
      const ip = d.value != null ? String(d.value) : '';
      const typ = esc(d.type || '');
      const typRaw = (d.type || '').toLowerCase();
      const isWL = typRaw === 'whitelist';
      const btnLabel = isWL ? 'Remove' : 'Unban';
      const scen = esc(d.scenario || '');
      const dur = esc(d.duration || d.decision || '');
      const exp = esc(formatHostTime(d.expires_at || d.until));
      return (
        '<tr><td><code>' + esc(id) + '</code></td><td><code>' + esc(ip) + '</code></td><td>' + typ + '</td><td>' + scen +
        '</td><td>' + dur + '</td><td>' + exp + '</td><td><button type="button" class="secondary cs-unban" data-id="' +
        esc(id) + '" data-ip="' + esc(ip) + '" data-wl="' + (isWL ? '1' : '0') + '">' + btnLabel + '</button></td></tr>'
      );
    }).join('');
    wrap.innerHTML =
      '<table><thead><tr><th>ID</th><th>Value (IP)</th><th>Type</th><th>Scenario</th><th>Duration</th><th>Expires</th><th></th></tr></thead><tbody>' +
      rows +
      '</tbody></table>';
  }

