  function certStatusPillHTML(status, title) {
    const cls = status === 'valid' ? 'status-valid'
      : status === 'expiring' ? 'status-expiring'
        : (status === 'expired' || status === 'failed') ? 'status-expired' : 'status-pending';
    const t = title ? ' title="' + esc(title) + '"' : '';
    return '<span class="status-pill ' + cls + '"' + t + '>' + esc(status) + '</span>';
  }

  function certFailedTitle(c) {
    if (c.status !== 'failed') return '';
    let t = c.last_error || 'ACME issuance failed';
    if (c.next_attempt_at) t += ' — automatic retry at ' + formatHostTime(c.next_attempt_at);
    return t;
  }

  let certInventoryGeneration = 0;
  async function loadCertDashboard() {
    const generation = ++certInventoryGeneration;
    const msg = document.getElementById('cert-dash-msg');
    const tbody = document.getElementById('cert-table-body');
    const freshness = document.getElementById('certs-loaded-at');
    if (!msg || !tbody) return;
    freshness.textContent = 'Loading…';
    const showState = (state, message) => {
      tbody.innerHTML = '<tr><td colspan="6">' + stateView(state, message) + '</td></tr>';
    };
    setStatusMessage(msg, 'Loading certificate inventory…', 'info');
    const counters = {total: 'total', valid: 'valid', expiring: 'expiring_soon', expired: 'expired'};
    for (const id of Object.keys(counters)) document.getElementById('cert-sum-' + id).textContent = '—';
    showState('loading', 'Loading certificate inventory…');
    let j;
    try {
      const r = await fetch('/api/v1/certificates/summary', { headers: hdr(), cache: 'no-store' });
      if (generation !== certInventoryGeneration) return;
      if (r.status === 401) {
        setTok('');
        refreshSession();
        return;
      }
      if (!r.ok) throw new Error(await apiMessage(r));
      j = await r.json();
      if (!Array.isArray(j?.certificates) || j.total !== j.certificates.length ||
          !Object.values(counters).every(key => Number.isSafeInteger(j[key]) && j[key] >= 0) ||
          !j.certificates.every(row => typeof row?.id === 'string' && row.id.length > 0)) {
        throw new Error('Invalid certificate summary.');
      }
    } catch (err) {
      if (generation !== certInventoryGeneration) return;
      freshness.textContent = 'Not loaded';
      const message = 'Certificate inventory unavailable. Use Refresh inventory to retry.' +
        (err instanceof SyntaxError ? '' : ' ' + err.message);
      showState('error', message);
      setStatusMessage(msg, message, 'error');
      return;
    }
    if (generation !== certInventoryGeneration) return;
    freshness.textContent = 'Loaded at ' + formatHostTime(Date.now());
    for (const [id, key] of Object.entries(counters)) {
      document.getElementById('cert-sum-' + id).textContent = String(j[key]);
    }
    const rows = j.certificates;
    tbody.innerHTML = '';
    if (rows.length === 0) {
      showState('empty', 'No certificates yet.');
      setStatusMessage(msg, '');
      return;
    }
    setStatusMessage(msg, '');
    rows.forEach((c) => {
      const actions = [];
      if (c.status === 'pending') {
        actions.push('<button type="button" data-cert-action="issue">Request issue</button>');
      }
      if (c.status === 'failed') {
        actions.push('<button type="button" data-cert-action="issue">Retry now</button>');
      }
      if (c.status === 'expiring' || c.status === 'expired') {
        actions.push('<button type="button" data-cert-action="renew">Renew now</button>');
      }
      actions.push('<button type="button" class="danger" data-cert-action="delete">Delete</button>');
      const tr = document.createElement('tr');
      tr.innerHTML =
        '<td><code>' + esc(c.primary_domain || '') + '</code></td>' +
        '<td><code>' + esc(c.mode || '') + '</code></td>' +
        '<td>' + certStatusPillHTML(c.status || '', certFailedTitle(c)) + '</td>' +
        '<td><code>' + esc(formatHostTime(c.not_after)) + '</code></td>' +
        '<td class="numeric-cell">' + (c.days_remaining == null ? '—' : esc(String(c.days_remaining))) + '</td>' +
        '<td class="row row--table-actions">' + actions.join(' ') + '</td>';
      tbody.appendChild(tr);
      tr.querySelectorAll('[data-cert-action]').forEach(button => {
        button.onclick = () => runCertificateAction(button, c);
      });
    });
  }

  async function runCertificateAction(button, certificate) {
    if (button.disabled) return;
    const action = button.dataset.certAction;
    const removing = action === 'delete';
    const name = certificate.primary_domain || certificate.id;
    await withBusy(button, async () => {
      if (removing && !await confirmDialog('Delete the certificate for ' + name + '?', {danger: true, okLabel: 'Delete certificate'})) return;
      const path = '/api/v1/certificates/' + encodeURIComponent(certificate.id);
      let response;
      try {
        response = await fetch(removing ? path : path + '/request-issue', removing ?
          {method: 'DELETE', headers: hdr()} : {method: 'POST', headers: hdr(), body: '{}'});
      } catch (_) { /* The server may already have processed the request. */ }
      if (!response || response.status >= 500) {
        toast('Could not confirm the result for ' + name + '. Checking the certificate inventory again.', 'warn');
      } else if (!response.ok) {
        const message = await apiMessage(response);
        const status = document.getElementById('cert-dash-msg');
        setStatusMessage(status, message, 'error');
        toast(message, 'err');
        return;
      } else {
        const outcome = removing ? 'Certificate deleted' : action === 'renew' ? 'Renewal queued' : 'Issuance queued';
        toast(outcome + ' for ' + name + '.', 'ok');
      }
      await loadCertDashboard();
    });
  }

  function decisionsCount(sample) {
    if (Array.isArray(sample)) return sample.length;
    if (Array.isArray(sample?.data)) return sample.data.length;
    if (sample === null || sample?.data === null) return 0;
    return null;
  }

  let dashStatsTimer = null;
  let dashboardController = null;

