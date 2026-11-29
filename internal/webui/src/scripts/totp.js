  document.getElementById('btn-totp-setup').onclick = async () => {
    const generation = ++totpGeneration;
    const r = await fetch('/api/v1/auth/totp/setup', { method: 'POST', headers: hdr() });
    if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
    const j = await r.json();
    if (generation !== totpGeneration) return;
    clearTOTPSecrets();
    document.getElementById('totp-secret').textContent = j.secret;
    document.getElementById('totp-uri').href = j.otpauth_uri;
    document.getElementById('totp-setup-box').classList.remove('hidden');
  };
  document.getElementById('btn-totp-enable').onclick = async () => {
    const generation = totpGeneration;
    const code = document.getElementById('totp-code').value.trim();
    const r = await fetch('/api/v1/auth/totp/enable', { method: 'POST', headers: hdr(), body: JSON.stringify({ code }) });
    if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
    const j = await r.json();
    if (generation !== totpGeneration) return;
    clearTOTPSecrets();
    renderTOTPStatus(true);
    const pre = document.getElementById('totp-recovery');
    pre.textContent = 'Recovery codes: each works once instead of a code. Store them now; they are not shown again.\n\n' + j.recovery_codes.join('\n');
    pre.classList.remove('hidden');
    document.getElementById('btn-totp-dismiss').classList.remove('hidden');
  };
  document.getElementById('btn-totp-dismiss').onclick = () => {
    clearTOTPSecrets();
    document.getElementById('btn-totp-disable').focus();
  };
  document.getElementById('btn-totp-disable').onclick = async () => {
    const generation = totpGeneration;
    if (!(await confirmDialog('Turn off two-factor sign-in?', { danger: true, okLabel: 'Turn off' })) || generation !== totpGeneration) return;
    const r = await fetch('/api/v1/auth/totp/disable', { method: 'POST', headers: hdr() });
    if (!r.ok) { toast(await apiMessage(r), 'err'); return; }
    if (generation !== totpGeneration) return;
    clearTOTPSecrets();
    renderTOTPStatus(false);
  };

