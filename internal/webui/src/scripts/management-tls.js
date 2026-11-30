  let managementTLSGeneration = 0;
  function clearManagementTLSForm() {
    managementTLSGeneration++;
    clearSystemIdentity();
    document.getElementById('tls-cert').value = '';
    document.getElementById('tls-key').value = '';
    setStatusMessage(document.getElementById('tls-msg'), '');
    document.getElementById('btn-tls-save').disabled = false;
  }

  document.getElementById('btn-tls-save').onclick = async (event) => {
    const button = event.currentTarget;
    if (button.disabled) return;
    const generation = managementTLSGeneration;
    const cert = document.getElementById('tls-cert');
    const key = document.getElementById('tls-key');
    const msg = document.getElementById('tls-msg');
    const body = {certificate_pem: cert.value, private_key_pem: key.value};
    setStatusMessage(msg, 'Installing management certificate…', 'info');
    button.disabled = true;
    try {
      const r = await fetch('/api/v1/settings/management-tls', {method: 'PUT', headers: hdr(), body: JSON.stringify(body)});
      if (!r.ok) {
        const reason = await apiMessage(r);
        if (generation === managementTLSGeneration) setStatusMessage(msg, reason, 'error');
        return;
      }
      if (generation !== managementTLSGeneration) return;
      if (cert.value === body.certificate_pem) cert.value = '';
      if (key.value === body.private_key_pem) key.value = '';
      setStatusMessage(msg, 'Management certificate installed. Reconnect over HTTPS to verify it.', 'success');
    } catch (_) {
      if (generation === managementTLSGeneration) setStatusMessage(msg, 'Could not confirm installation. Check the certificate over HTTPS before retrying.', 'error');
    } finally {
      if (generation === managementTLSGeneration) button.disabled = false;
    }
  };

