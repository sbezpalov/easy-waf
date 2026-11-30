  const HOST_CRITICAL_UNITS = ['easy-waf-api.service', 'haproxy.service', 'postgresql.service'];
  const HOST_SERVICE_ACTIONS = ['start', 'stop', 'restart', 'reload', 'enable', 'disable'];
  const HOST_ROLLBACK_STORAGE_KEY = 'easy-waf.host-rollback-capability.v1';
  let hostRollback = { kind: null, token: null, operationID: null, commitUrl: null, phase: null, timer: null, statusRetry: null, deadline: 0, polling: false, statusUnknown: true, statusWarned: false, expiryNotified: false };

  const HOST_PROTECTED_USERNAMES = ['root', 'easy-waf'];
  const HOST_USERNAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/;

  function sshKeysEditorDialog(username, initialKeys) {
    return modalDialog({
      title: 'SSH keys for ' + String(username || ''),
      message: 'One OpenSSH public key per line (ssh-ed25519, ssh-rsa, …). Empty lines and lines beginning with # are ignored.',
      cancelValue: null,
      wide: true,
      render: ({ content, actions, addFocusable, close }) => {
        const label = document.createElement('label');
        label.setAttribute('for', 'ssh-keys-editor');
        label.textContent = 'Public keys';
        const ta = document.createElement('textarea');
        ta.id = 'ssh-keys-editor';
        ta.rows = 10;
        ta.style.width = '100%';
        ta.style.fontFamily = 'ui-monospace, monospace';
        ta.style.fontSize = '12px';
        ta.value = Array.isArray(initialKeys) ? initialKeys.join('\n') : '';
        const cancel = document.createElement('button');
        cancel.type = 'button';
        cancel.className = 'secondary';
        cancel.textContent = 'Cancel';
        const save = document.createElement('button');
        save.type = 'button';
        save.textContent = 'Save keys';
        cancel.onclick = () => close(null);
        save.onclick = () => {
          const keys = ta.value.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
          close(keys);
        };
        content.appendChild(label);
        content.appendChild(ta);
        actions.appendChild(cancel);
        actions.appendChild(save);
        addFocusable(ta);
        addFocusable(cancel);
        addFocusable(save);
        return ta;
      }
    });
  }

  async function loadUsersTable() {
    const box = document.getElementById('users-table');
    if (!box) return false;
    tableState(box, 'loading');
    let r, j;
    try {
      r = await fetch('/api/v1/host/users', { headers: hdr() });
      if (!r.ok) {
        tableState(box, 'error', { message: await apiMessage(r) });
        return false;
      }
      j = await r.json();
    } catch (_) {
      tableState(box, 'error', { message: 'Could not load local users. Use Refresh to retry.' });
      return false;
    }
    if (!j || typeof j !== 'object' || Array.isArray(j) || !Array.isArray(j.users)) {
      tableState(box, 'error', { message: 'The local users API returned an invalid response.' });
      return false;
    }
    const list = j.users;
    if (!list.length) {
      tableState(box, 'empty', { message: 'No local users found.' });
      return true;
    }
    list.sort((a, b) => String(a.username).localeCompare(String(b.username)));
    const rows = list.map((u) => {
      const name = String(u.username || '');
      const keys = Array.isArray(u.ssh_keys) ? u.ssh_keys : [];
      const keyLabel = keys.length ? keys.length + ' key' + (keys.length === 1 ? '' : 's') : '—';
      const protectedUser = HOST_PROTECTED_USERNAMES.includes(name);
      const delBtn = protectedUser
        ? '<span class="dash-note" title="Protected account">—</span>'
        : `<button type="button" class="secondary users-del" data-user="${esc(name)}">Delete</button>`;
      return `<tr>
        <td><code>${esc(name)}</code></td>
        <td>${esc(u.uid || '—')}</td>
        <td><code>${esc(u.home || '—')}</code></td>
        <td><code>${esc(u.shell || '—')}</code></td>
        <td>${esc(keyLabel)}</td>
        <td class="row" style="gap:0.25rem;flex-wrap:wrap">
          <button type="button" class="secondary users-ssh" data-user="${esc(name)}">SSH keys</button>
          ${delBtn}
        </td>
      </tr>`;
    }).join('');
    box.innerHTML = `<table><thead><tr><th>User</th><th>UID</th><th>Home</th><th>Shell</th><th>Keys</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table>`;
    box.querySelectorAll('.users-ssh').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, () => editUserSSHKeys(btn.getAttribute('data-user')));
    });
    box.querySelectorAll('.users-del').forEach((btn) => {
      btn.onclick = () => withFocusableBusy(btn, () => deleteHostUser(btn.getAttribute('data-user')));
    });
    return true;
  }

  async function editUserSSHKeys(username) {
    if (!username) return;
    const r = await fetch('/api/v1/host/users', { headers: hdr() });
    if (!r.ok) {
      toast(await apiMessage(r), 'err');
      return;
    }
    const j = await r.json().catch(() => ({}));
    const list = Array.isArray(j.users) ? j.users : [];
    const ac = list.find((u) => u.username === username);
    const keys = ac && Array.isArray(ac.ssh_keys) ? ac.ssh_keys : [];
    const newKeys = await sshKeysEditorDialog(username, keys);
    if (newKeys === null) return;
    const msg = document.getElementById('users-msg');
    const put = await fetch('/api/v1/host/users/' + encodeURIComponent(username) + '/ssh-keys', {
      method: 'PUT',
      headers: hdr(),
      body: JSON.stringify({ keys: newKeys })
    });
    if (!put.ok) {
      const err = await apiMessage(put);
      toast(err, 'err');
      setStatusMessage(msg, err, 'error');
      return;
    }
    toast('SSH keys updated for ' + username, 'ok');
    setStatusMessage(msg, 'SSH keys saved for ' + username + '.', 'success');
    await loadUsersTable();
  }

  async function deleteHostUser(username) {
    if (!username || HOST_PROTECTED_USERNAMES.includes(username)) return;
    const ok = await confirmDialog(
      'Delete local user ' + username + '?\n\nTheir SSH access ends and the home directory is removed. Recreate the account and restore its files from backup to recover it.',
      { title: 'Delete local user and home', danger: true, okLabel: 'Delete user' }
    );
    if (!ok) return;
    const msg = document.getElementById('users-msg');
    const r = await fetch('/api/v1/host/users/' + encodeURIComponent(username), {
      method: 'DELETE',
      headers: hdr()
    });
    if (!r.ok) {
      const err = await apiMessage(r);
      toast(err, 'err');
      setStatusMessage(msg, err, 'error');
      return;
    }
    toast('User ' + username + ' deleted', 'ok');
    setStatusMessage(msg, 'User ' + username + ' deleted.', 'success');
    await loadUsersTable();
  }

  async function loadUsersTab() {
    const freshness = document.getElementById('users-loaded-at');
    freshness.textContent = 'Loading…';
    const loads = [loadUsersTable()];
    if (!document.body.classList.contains('role-viewer')) loads.push(loadPanelUsers());
    const results = await Promise.all(loads);
    const loaded = results.filter(result => result === true).length;
    freshness.textContent = loaded === results.length ? 'Loaded at ' + formatHostTime(Date.now()) :
      loaded > 0 ? 'Partial data at ' + formatHostTime(Date.now()) : 'Not loaded';
  }

  document.getElementById('btn-users-refresh').onclick = () => loadUsersTab();

  document.getElementById('btn-users-create').onclick = async () => {
    const input = document.getElementById('users-new-name');
    const msg = document.getElementById('users-msg');
    const name = (input && input.value ? input.value : '').trim().toLowerCase();
    if (!HOST_USERNAME_RE.test(name)) {
      toast('Invalid username (use lowercase letters, digits, _ - ; start with letter or _)', 'err');
      setStatusMessage(msg, 'Invalid username.', 'warning');
      return;
    }
    if (HOST_PROTECTED_USERNAMES.includes(name)) {
      toast('That username is reserved', 'err');
      return;
    }
    const ok = await confirmDialog('Create local user ' + name + '?', { okLabel: 'Create' });
    if (!ok) return;
    await withBusy(document.getElementById('btn-users-create'), async () => {
      const r = await fetch('/api/v1/host/users', {
        method: 'POST',
        headers: hdr(),
        body: JSON.stringify({ username: name })
      });
      if (!r.ok) {
        const err = await apiMessage(r);
        toast(err, 'err');
        setStatusMessage(msg, err, 'error');
        return;
      }
      if (input) input.value = '';
      toast('User ' + name + ' created', 'ok');
      setStatusMessage(msg, 'User ' + name + ' created.', 'success');
      await loadUsersTable();
    });
  };

