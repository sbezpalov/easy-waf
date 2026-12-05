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
      const rb = row.is_current ? '' : `<button type="button" class="danger btn-rollback" data-id="${row.id}" data-sha="${esc(row.sha)}">Rollback</button>`;
      const prev = esc((row.config_snippet_preview || '').slice(0, 120));
      const dt = esc(formatHostTime(row.created_at));
      const shaFull = row.sha || '';
      return `<tr><td><code>${esc(shortSha(shaFull))}</code> ${copyBtn(shaFull)}</td><td>${dt}</td><td>${st}</td><td class="revision-preview" title="${esc(row.config_snippet_preview || '')}">${prev}</td><td>${rb}</td></tr>`;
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

  async function exportConfigBundle() {
    const btn = document.getElementById('btn-config-export');
    const msg = document.getElementById('config-bundle-msg');
    if (!btn || !msg) return;
    await withBusy(btn, async () => {
      setStatusMessage(msg, 'Exporting configuration…', 'info');
      let r;
      try {
        r = await fetch('/api/v1/config/export', { headers: hdr() });
      } catch (e) {
        setStatusMessage(msg, e && e.message ? e.message : 'Export failed.', 'error');
        return;
      }
      if (r.status === 401) { setTok(''); refreshSession(); return; }
      if (!r.ok) {
        const message = await apiMessage(r);
        setStatusMessage(msg, message, 'error');
        toast(message, 'err');
        return;
      }
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'easy-waf-config.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setStatusMessage(msg, 'Export downloaded (secrets stripped).', 'success');
    });
  }

  async function runConfigImport(dryRun) {
    const input = document.getElementById('config-import-json');
    const msg = document.getElementById('config-bundle-msg');
    const diffEl = document.getElementById('config-bundle-diff');
    const btn = document.getElementById(dryRun ? 'btn-config-dryrun' : 'btn-config-import');
    if (!input || !msg || !btn) return;
    const raw = input.value.trim();
    if (!raw) {
      setStatusMessage(msg, 'Paste a declarative JSON bundle first.', 'warning');
      return;
    }
    if (!dryRun) {
      const ok = await confirmDialog(
        'Import and apply this declarative configuration bundle? This updates settings, applications, IP lists, and User-Agent rules, then applies HAProxy.',
        { danger: true, okLabel: 'Import & apply' }
      );
      if (!ok) return;
    }
    await withBusy(btn, async () => {
      setStatusMessage(msg, dryRun ? 'Validating bundle…' : 'Applying bundle…', 'info');
      if (diffEl) { diffEl.textContent = ''; diffEl.classList.add('hidden'); }
      let r;
      try {
        r = await fetch('/api/v1/config/import?dry_run=' + (dryRun ? 'true' : 'false'), {
          method: 'POST', headers: hdr(), body: raw
        });
      } catch (e) {
        setStatusMessage(msg, e && e.message ? e.message : 'Import request failed.', 'error');
        return;
      }
      if (r.status === 401) { setTok(''); refreshSession(); return; }
      if (!r.ok) {
        const message = await apiMessage(r);
        setStatusMessage(msg, message, 'error');
        toast(message, 'err');
        return;
      }
      const res = await r.json().catch(() => null);
      if (!res || !res.diff) {
        setStatusMessage(msg, 'Unexpected response from the server.', 'error');
        return;
      }
      const d = res.diff;
      const lines = [
        'Settings changed: ' + (d.settings_changed ? 'yes' : 'no'),
        'Applications: create ' + d.applications.create + ', update ' + d.applications.update + ', unchanged ' + d.applications.unchanged,
        'IP blacklist: create ' + d.ipbl_local.create + ', update ' + d.ipbl_local.update + ', unchanged ' + d.ipbl_local.unchanged,
        'IPBL feeds: create ' + d.ipbl_sources.create + ', update ' + d.ipbl_sources.update + ', unchanged ' + d.ipbl_sources.unchanged,
        'IP allowlist: create ' + d.ipwl_local.create + ', update ' + d.ipwl_local.update + ', unchanged ' + d.ipwl_local.unchanged,
        'Blocked User-Agents: create ' + d.blocked_user_agents.create + ', update ' + d.blocked_user_agents.update + ', unchanged ' + d.blocked_user_agents.unchanged
      ];
      if (Array.isArray(res.warnings) && res.warnings.length) {
        lines.push('', 'Warnings:', ...res.warnings.map((w) => '- ' + w));
      }
      if (diffEl) {
        diffEl.textContent = lines.join('\n');
        diffEl.classList.remove('hidden');
      }
      if (dryRun) {
        setStatusMessage(msg, res.warnings && res.warnings.length ? 'Dry-run validated with warnings.' : 'Dry-run valid. No changes applied.', res.warnings && res.warnings.length ? 'warning' : 'success');
      } else {
        setStatusMessage(msg, 'Configuration bundle imported and applied.', 'success');
        toast('Configuration imported', 'ok');
        void refreshEdgeStatus();
        if (typeof loadRevisions === 'function') void loadRevisions();
      }
    });
  }

  const btnConfigExport = document.getElementById('btn-config-export');
  if (btnConfigExport) btnConfigExport.onclick = () => { void exportConfigBundle(); };
  const btnConfigDryRun = document.getElementById('btn-config-dryrun');
  if (btnConfigDryRun) btnConfigDryRun.onclick = () => { void runConfigImport(true); };
  const btnConfigImport = document.getElementById('btn-config-import');
  if (btnConfigImport) btnConfigImport.onclick = () => { void runConfigImport(false); };

