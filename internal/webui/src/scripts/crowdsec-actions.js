  document.getElementById('btn-cs-ping').onclick = async () => {
    const r = await fetch('/api/v1/integrations/crowdsec', { headers: hdr() });
    csOut(await r.json().catch(() => ({})));
  };
  document.getElementById('btn-cs-dec').onclick = () => {
    void loadCrowdsecDecisionsTable();
  };

  (function bindCrowdsecDecisionActions() {
    const wrap = document.getElementById('cs-decisions-table-wrap');
    if (!wrap) return;
    wrap.addEventListener('click', async (ev) => {
      const btn = ev.target && ev.target.closest && ev.target.closest('button.cs-unban');
      if (!btn) return;
      const id = btn.getAttribute('data-id');
      const ip = btn.getAttribute('data-ip') || '';
      if (!id) return;
      const isWL = btn.getAttribute('data-wl') === '1';
      const verb = isWL ? 'whitelist entry' : 'ban';
      const okRm = await confirmDialog('Remove ' + verb + ' for ' + ip + '? Decision ID: ' + id, { danger: true, okLabel: 'Remove' });
      if (!okRm) return;
      const msg = document.getElementById('cs-decisions-msg');
      if (msg) {
        msg.textContent = '';
        msg.className = 'warn';
      }
      await withBusy(btn, async () => {
        const r = await fetch('/api/v1/integrations/crowdsec/decisions/' + encodeURIComponent(id), {
          method: 'DELETE',
          headers: hdr()
        });
        if (!r.ok) {
          { const __m = await apiMessage(r); toast(__m, 'err'); if (msg) msg.textContent = __m; }
          return;
        }
        toast('Decision removed.', 'ok');
        await loadCrowdsecDecisionsTable();
      });
    });
  })();

  document.getElementById('btn-cs-allow').onclick = async () => {
    const msg = document.getElementById('cs-allow-msg');
    const ipEl = document.getElementById('cs-allow-ip');
    const reasonEl = document.getElementById('cs-allow-reason');
    if (msg) {
      msg.textContent = '';
      msg.className = 'warn';
    }
    const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
    if (!ip) {
      if (msg) msg.textContent = 'Enter an IP address.';
      return;
    }
    const reason = reasonEl && reasonEl.value.trim() ? reasonEl.value.trim() : 'manual allowlist from UI';
    const body = { ip: ip, type: 'whitelist', duration: 'permanent', reason: reason };
    const r = await fetch('/api/v1/integrations/crowdsec/decisions', {
      method: 'POST',
      headers: hdr(),
      body: JSON.stringify(body)
    });
    if (!r.ok) {
      if (msg) msg.textContent = await apiMessage(r);
      return;
    }
    if (msg) {
      msg.textContent = 'Whitelist submitted.';
      msg.className = 'ok';
    }
    if (ipEl) ipEl.value = '';
    if (reasonEl) reasonEl.value = '';
    await loadCrowdsecDecisionsTable();
  };

  document.getElementById('btn-cs-ban').onclick = async () => {
    const banBtn = document.getElementById('btn-cs-ban');
    await withBusy(banBtn, async () => {
      const msg = document.getElementById('cs-ban-msg');
      const ipEl = document.getElementById('cs-ban-ip');
      const durEl = document.getElementById('cs-ban-duration');
      const reasonEl = document.getElementById('cs-ban-reason');
      if (msg) {
        msg.textContent = '';
        msg.className = 'warn';
      }
      const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
      if (!ip) {
        if (msg) msg.textContent = 'Enter an IP address.';
        return;
      }
      const duration = durEl ? durEl.value : '24h';
      const reason = reasonEl && reasonEl.value.trim() ? reasonEl.value.trim() : 'manual ban from UI';
      const body = { ip: ip, type: 'ban', duration: duration, reason: reason };
      const r = await fetch('/api/v1/integrations/crowdsec/decisions', {
        method: 'POST',
        headers: hdr(),
        body: JSON.stringify(body)
      });
      if (!r.ok) {
        { const __m = await apiMessage(r); toast(__m, 'err'); if (msg) msg.textContent = __m; }
        return;
      }
      toast('Ban submitted.', 'ok');
      if (msg) {
        msg.textContent = 'Ban submitted.';
        msg.className = 'ok';
      }
      if (ipEl) ipEl.value = '';
      if (reasonEl) reasonEl.value = '';
      await loadCrowdsecDecisionsTable();
    });
  };

