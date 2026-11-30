  document.getElementById('btn-apps-refresh').onclick = async () => {
    await Promise.all([loadApps(), loadProfileSelect(), loadCertOptionsForApps(), refreshEdgeStatus()]);
  };

  document.getElementById('apply').onclick = async () => {
    const btn = document.getElementById('apply');
    await withBusy(btn, async () => {
      const r = await fetch('/api/v1/apply', { method: 'POST', headers: hdr(), body: JSON.stringify({ label: 'ui' }) });
      if (r.ok) {
        toast('HAProxy config applied', 'ok');
        await refreshEdgeStatus();
        if (panelFromHash() === 'config') loadRevisions();
      } else {
        toast(await apiMessage(r), 'err');
      }
    });
  };

  function shortSha(full) {
    if (!full || full.length < 12) return full || '';
    return full.slice(0, 12);
  }

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
  }

  async function loadRevisions(preserveMessage = false) {
    const msg = document.getElementById('revisions-msg');
    const box = document.getElementById('revisions-table');
    if (!msg || !box) return false;
    if (!preserveMessage) setStatusMessage(msg, '');
    tableState(box, 'loading');
    let r, rows;
    try {
      r = await fetch('/api/v1/revisions?limit=50', { headers: hdr() });
      if (r.status === 403) { refreshSession(); return false; }
      if (!r.ok) {
        tableState(box, 'error', { message: await apiMessage(r) });
        return false;
      }
      rows = await r.json();
    } catch (_) {
      tableState(box, 'error', { message: 'Could not load revisions. Use Refresh to retry.' });
      return false;
    }
    if (!Array.isArray(rows)) {
      tableState(box, 'error', { message: 'The revisions API returned an invalid response.' });
      return false;
    }
    if (rows.length === 0) {
      tableState(box, 'empty', { message: 'No revisions yet. Run Apply after adding an application.' });
      return true;
    }
    const head = '<thead><tr><th>SHA</th><th>Created</th><th>Status</th><th>Preview</th><th></th></tr></thead>';
    const body = rows.map((row) => {
      const st = row.is_current ? 'current' : 'previous';
      const rb = row.is_current ? '' : `<button type="button" class="secondary btn-rollback" data-id="${row.id}" data-sha="${esc(row.sha)}">Rollback</button>`;
      const prev = esc((row.config_snippet_preview || '').slice(0, 120));
      const dt = esc(formatHostTime(row.created_at));
      const shaFull = row.sha || '';
      return `<tr><td><code>${esc(shortSha(shaFull))}</code> ${copyBtn(shaFull)}</td><td>${dt}</td><td>${st}</td><td style="font-size:11px;max-width:14rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(row.config_snippet_preview || '')}">${prev}</td><td>${rb}</td></tr>`;
    }).join('');
    box.innerHTML = `<table>${head}<tbody>${body}</tbody></table>`;
    box.querySelectorAll('.btn-rollback').forEach((btn) => {
      btn.onclick = async () => {
        const id = btn.getAttribute('data-id');
        const sha = btn.getAttribute('data-sha');
        const okRb = await confirmDialog('Restore edge revision ' + shortSha(sha) + '?\n\nSaved applications and settings are unchanged. A later Apply or restart can replace this configuration. Review saved settings after rollback.', { danger: true, okLabel: 'Rollback' });
        if (!okRb) return;
        setStatusMessage(msg, '');
        const rr = await fetch(`/api/v1/revisions/${encodeURIComponent(id)}/rollback`, { method: 'POST', headers: hdr() });
        if (rr.ok) {
          toast('Previous edge configuration restored.', 'ok');
          markPendingApply(null);
          await refreshEdgeStatus();
          setStatusMessage(msg, 'Previous edge configuration restored. Saved applications and settings are unchanged. Their relationship to the restored edge is unknown until Apply or startup reconciliation.', 'warning');
        } else {
          { const __m = await apiMessage(rr); toast(__m, 'err'); setStatusMessage(msg, __m, 'error'); }
        }
        await loadRevisions(true);
      };
    });
    return true;
  }

  async function loadEdgeChanges() {
    const freshness = document.getElementById('edge-loaded-at');
    freshness.textContent = 'Loading…';
    const [revisions, edge] = await Promise.all([loadRevisions(), refreshEdgeStatus()]);
    const loaded = Number(revisions === true) + Number(Boolean(edge));
    freshness.textContent = loaded === 2 ? 'Loaded at ' + formatHostTime(Date.now()) :
      loaded === 1 ? 'Partial data at ' + formatHostTime(Date.now()) : 'Not loaded';
  }

  document.getElementById('btn-edge-refresh').onclick = () => loadEdgeChanges();
  document.getElementById('btn-revisions-refresh').onclick = () => loadRevisions();

