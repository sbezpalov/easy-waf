  function setAppFormCollapsed(collapsed) {
    const panel = document.getElementById('app-form-panel');
    if (panel) panel.classList.toggle('hidden', collapsed);
  }

  function setAppFormTitle(name) {
    const title = document.getElementById('app-form-title');
    if (!title) return;
    title.textContent = name ? ('Edit: ' + name) : 'Add or update application';
  }

  const MIB = 1048576;

  function fillBodyPolicy(sec) {
    const max = sec.max_body_bytes_override;
    document.getElementById('body-max-mib').value = max == null ? '' : String(max / MIB);
    const block = sec.block_multipart_override;
    document.getElementById('body-multipart').value = block == null ? '' : (block ? 'block' : 'allow');
    document.getElementById('body-mp-paths').value = (sec.multipart_allowed_paths || []).join('\n');
  }

  // Returns sec with the form's body settings; empty fields fall back to the profile.
  function withBodyPolicy(sec) {
    const out = { ...sec };
    delete out.max_body_bytes_override;
    delete out.block_multipart_override;
    delete out.multipart_allowed_paths;
    const mib = document.getElementById('body-max-mib').value.trim();
    if (mib !== '') out.max_body_bytes_override = Math.round(parseFloat(mib) * MIB);
    const multipart = document.getElementById('body-multipart').value;
    if (multipart) out.block_multipart_override = multipart === 'block';
    const paths = document.getElementById('body-mp-paths').value.split('\n').map((p) => p.trim()).filter(Boolean);
    if (paths.length) out.multipart_allowed_paths = paths;
    return out;
  }

  function formatBackendServers(list) {
    return (Array.isArray(list) ? list : []).map((s) => s.host + ':' + s.port + (s.backup ? ' backup' : '')).join('\n');
  }

  // "host:port [backup]" per line; the last colon splits, so IPv6 needs [brackets].
  function parseBackendServers(text) {
    const out = [];
    const lines = String(text || '').split('\n').map((l) => l.trim()).filter(Boolean);
    for (const line of lines) {
      const m = /^(\S+):(\d{1,5})(\s+backup)?$/i.exec(line);
      if (!m) throw new Error('Backend server "' + line + '": use host:port, optionally followed by backup');
      out.push({ host: m[1], port: parseInt(m[2], 10), backup: !!m[3] });
    }
    return out;
  }

