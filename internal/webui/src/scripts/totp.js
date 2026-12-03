  let totpGeneration = 0;
  function clearTOTPSecrets() {
    totpGeneration++;
    document.getElementById('totp-secret').textContent = '';
    document.getElementById('totp-uri').removeAttribute('href');
    document.getElementById('totp-code').value = '';
    document.getElementById('totp-setup-box').classList.add('hidden');
    const recovery = document.getElementById('totp-recovery');
    recovery.textContent = '';
    recovery.classList.add('hidden');
    document.getElementById('btn-totp-dismiss').classList.add('hidden');
  }

  function renderTOTPStatus(on) {
    const st = document.getElementById('totp-status');
    if (!st) return;
    setStatusMessage(st, on ? 'On: sign-in asks for a code from your authenticator app.' : 'Off: sign-in needs only the password.', on ? 'success' : 'info');
    document.getElementById('btn-totp-setup').classList.toggle('hidden', on);
    document.getElementById('btn-totp-disable').classList.toggle('hidden', !on);
    document.getElementById('totp-setup-box').classList.add('hidden');
  }

