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

