  document.getElementById('btn-pu-create').onclick = () => {
    const button = document.getElementById('btn-pu-create');
    return withFocusableBusy(button, async () => {
      const username = document.getElementById('pu-new-name').value.trim();
      const role = document.getElementById('pu-new-role').value;
      const r = await fetch('/api/v1/panel-users', { method: 'POST', headers: hdr(), body: JSON.stringify({ username, role }) });
      if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
      const j = await r.json();
      if (!j || typeof j.temporary_password !== 'string') { toast('The server returned an invalid temporary password response.', 'err'); return; }
      document.getElementById('pu-new-name').value = '';
      await oneTimeCredentialDialog(j.username, j.temporary_password, button);
      j.temporary_password = '';
      await loadPanelUsers();
      button.focus();
    });
  };

