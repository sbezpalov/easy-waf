  document.getElementById('btn-geoip-settings-save').onclick = async () => {
    const geoMsg = document.getElementById('security-geo-msg');
    if (geoMsg) geoMsg.textContent = '';
    if (!cachedSettings) {
      const t = 'Load saved settings on this page before saving.';
      if (geoMsg) geoMsg.textContent = t;
      return;
    }
    const patch = {
      geoip_enabled: document.getElementById('geoip-enabled').checked,
      geoip_provider: document.getElementById('geoip-provider').value.trim().toLowerCase(),
      geoip_default_policy: document.getElementById('geoip-policy').value.trim().toLowerCase(),
      geoip_country_list: parseCountryListText(document.getElementById('geoip-countries').value),
      geoip_mmdb_path: document.getElementById('geoip-mmdb-path') ? document.getElementById('geoip-mmdb-path').value.trim() : ''
    };
    const r = await fetch('/api/v1/settings', { method: 'PATCH', headers: hdr(), body: JSON.stringify(patch) });
    if (r.ok) {
      cachedSettings = await r.json();
      loadGeoIPFromSettings();
      markPendingApply(true);
      if (geoMsg) {
        geoMsg.textContent = 'GeoIP settings saved.';
        geoMsg.className = 'ok';
      }
    } else {
      const err = await r.text();
      if (geoMsg) {
        geoMsg.textContent = err;
        geoMsg.className = 'warn';
      }
    }
  };

  const geoipProviderEl = document.getElementById('geoip-provider');
  if (geoipProviderEl) geoipProviderEl.addEventListener('change', () => { syncGeoIPMaxMindRow(); });

  document.getElementById('btn-geoip-validate-mm').onclick = async () => {
    const out = document.getElementById('geoip-lookup-out');
    out.textContent = '';
    const pathEl = document.getElementById('geoip-mmdb-path');
    const path = pathEl ? pathEl.value.trim() : '';
    if (!path) {
      out.textContent = 'Enter MMDB path first.';
      return;
    }
    const q =
      'ip=' +
      encodeURIComponent('8.8.8.8') +
      '&nocache=1&probe_mmdb_path=' +
      encodeURIComponent(path);
    const r = await fetch('/api/v1/geoip/lookup?' + q, { headers: hdr() });
    const txt = await r.text();
    try {
      out.textContent = JSON.stringify(JSON.parse(txt), null, 2);
    } catch {
      out.textContent = txt;
    }
  };

  document.getElementById('btn-geoip-upload').onclick = async () => {
    const out = document.getElementById('geoip-lookup-out');
    const msg = document.getElementById('security-geo-msg');
    const input = document.getElementById('geoip-mmdb-file');
    const btn = document.getElementById('btn-geoip-upload');
    const file = input && input.files && input.files[0];
    out.textContent = '';
    if (!file) { msg.textContent = 'Choose a .mmdb or .tar.gz file first.'; return; }

    const mb = (file.size / (1024 * 1024)).toFixed(1);
    msg.textContent = 'Uploading ' + file.name + ' (' + mb + ' MB)…';
    btn.disabled = true;
    try {
      // Raw body, not multipart: the server detects .mmdb vs .tar.gz from the
      // content and never trusts the file name.
      const r = await fetch('/api/v1/geoip/database', {
        method: 'POST',
        headers: hdr({ 'Content-Type': 'application/octet-stream' }),
        body: file,
      });
      const txt = await r.text();
      let data = null;
      try { data = JSON.parse(txt); } catch { /* keep raw text */ }
      out.textContent = data ? JSON.stringify(data, null, 2) : txt;
      if (!r.ok) {
        msg.textContent = 'Upload rejected — the previous database is still active.';
        return;
      }
      const pathEl = document.getElementById('geoip-mmdb-path');
      if (pathEl && data && data.path) pathEl.value = data.path;
      msg.textContent =
        'Installed ' + (data && data.database_type ? data.database_type : 'database') +
        (data && data.reloaded
          ? ' — live now, lookup cache cleared.'
          : ' — press "Save GeoIP settings" to activate this path.');
      input.value = '';
      await refreshGeoIPProvidersNote();
    } catch (e) {
      msg.textContent = 'Upload failed: ' + e;
    } finally {
      btn.disabled = false;
    }
  };

  document.getElementById('btn-geoip-lookup').onclick = async () => {
    const ip = document.getElementById('geoip-lookup-ip').value.trim();
    const out = document.getElementById('geoip-lookup-out');
    out.textContent = '';
    if (!ip) { out.textContent = 'Enter an IP'; return; }
    const r = await fetch('/api/v1/geoip/lookup?ip=' + encodeURIComponent(ip), { headers: hdr() });
    const txt = await r.text();
    try { out.textContent = JSON.stringify(JSON.parse(txt), null, 2); } catch { out.textContent = txt; }
  };

