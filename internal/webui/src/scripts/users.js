  async function loadPanelUsers() {
    const box = document.getElementById('pu-table');
    if (!box) return false;
    tableState(box, 'loading', {message: 'Loading panel users…'});
    let r;
    try {
      r = await fetch('/api/v1/panel-users', { headers: hdr() });
    } catch (_) {
      tableState(box, 'error', {message: 'Could not load panel users. Try again.'});
      return false;
    }
    if (!r.ok) {
      tableState(box, 'error', {message: await apiMessage(r)});
      return false;
    }
    const raw = await r.json().catch(() => null);
    if (!Array.isArray(raw)) {
      tableState(box, 'error', {message: 'The panel users API returned an invalid response.'});
      return false;
    }
    const list = raw;
    if (!list.length) {
      tableState(box, 'empty', {message: 'No panel users found.'});
      return true;
    }
    box.innerHTML = '<table><thead><tr><th>User</th><th>Role</th><th>Status</th><th></th></tr></thead><tbody>' +
      list.map((u) => '<tr><td>' + esc(u.username) + '</td><td><select name="panel_user_role" class="pu-role" aria-label="Role for ' + esc(u.username) + '" data-user="' + esc(u.username) + '">' +
        '<option value="admin"' + (u.role === 'admin' ? ' selected' : '') + '>admin</option>' +
        '<option value="viewer"' + (u.role === 'viewer' ? ' selected' : '') + '>viewer</option></select></td><td>' +
        (u.must_change_password ? 'must change password' : 'active') + (u.totp_enabled ? ', 2FA on' : '') + '</td><td>' +
        (u.totp_enabled ? '<button type="button" class="secondary pu-2fa" data-user="' + esc(u.username) + '">Reset 2FA</button> ' : '') +
        '<button type="button" class="secondary pu-reset" data-user="' + esc(u.username) + '">Reset password</button> ' +
        '<button type="button" class="secondary pu-del" data-user="' + esc(u.username) + '">Delete</button></td></tr>').join('') +
      '</tbody></table>';
    box.querySelectorAll('.pu-role').forEach((sel) => {
      sel.onchange = async () => {
        const r = await fetch('/api/v1/panel-users/' + encodeURIComponent(sel.dataset.user), { method: 'PATCH', headers: hdr(), body: JSON.stringify({ role: sel.value }) });
        if (!r.ok) toast(await apiMessage(r), 'err'); else toast('Role updated.', 'ok');
        loadPanelUsers();
      };
    });
    box.querySelectorAll('.pu-reset').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        const username = btn.dataset.user;
        if (!(await confirmDialog(
          'Reset the password of ' + username + '?\n\nTheir current password stops working and all sessions end. A new temporary password is shown once; reset it again if it is lost.',
          { title: 'Reset panel password', danger: true, okLabel: 'Reset password' }
        ))) return;
        const r = await fetch('/api/v1/panel-users/' + encodeURIComponent(username) + '/reset-password', { method: 'POST', headers: hdr() });
        if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
        const j = await r.json();
        if (!j || typeof j.temporary_password !== 'string') { toast('The server returned an invalid temporary password response.', 'err'); return; }
        await oneTimeCredentialDialog(j.username, j.temporary_password, btn);
        j.temporary_password = '';
        await loadPanelUsers();
        const replacement = Array.from(box.querySelectorAll('.pu-reset')).find((candidate) => candidate.dataset.user === username);
        if (replacement) replacement.focus();
      });
    });
    box.querySelectorAll('.pu-2fa').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        if (!(await confirmDialog(
          'Turn off two-factor sign-in for ' + btn.dataset.user + '?\n\nTheir next sign-in will require only the password. They can set up two-factor sign-in again after signing in.',
          { title: 'Reset two-factor sign-in', danger: true, okLabel: 'Reset 2FA' }
        ))) return;
        const r = await fetch('/api/v1/panel-users/' + encodeURIComponent(btn.dataset.user) + '/totp', { method: 'DELETE', headers: hdr() });
        if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
        await loadPanelUsers();
        document.getElementById('btn-pu-create').focus();
      });
    });
    box.querySelectorAll('.pu-del').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, async () => {
        if (!(await confirmDialog(
          'Delete panel user ' + btn.dataset.user + '?\n\nTheir sessions end and they can no longer sign in. Recreate the account to restore access.',
          { title: 'Delete panel user', danger: true, okLabel: 'Delete user' }
        ))) return;
        const r = await fetch('/api/v1/panel-users/' + encodeURIComponent(btn.dataset.user), { method: 'DELETE', headers: hdr() });
        if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
        await loadPanelUsers();
        document.getElementById('btn-pu-create').focus();
      });
    });
    return true;
  }

