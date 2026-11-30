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
      setStatusMessage(msg, '');
      await withBusy(btn, async () => {
        const r = await fetch('/api/v1/integrations/crowdsec/decisions/' + encodeURIComponent(id), {
          method: 'DELETE',
          headers: hdr()
        });
        if (!r.ok) {
          { const __m = await apiMessage(r); toast(__m, 'err'); setStatusMessage(msg, __m, 'error'); }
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
    setStatusMessage(msg, '');
    const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
    if (!ip) {
      setStatusMessage(msg, 'Enter an IP address.', 'warning');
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
      setStatusMessage(msg, await apiMessage(r), 'error');
      return;
    }
    setStatusMessage(msg, 'Whitelist submitted.', 'success');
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
      setStatusMessage(msg, '');
      const ip = ipEl && ipEl.value ? ipEl.value.trim() : '';
      if (!ip) {
        setStatusMessage(msg, 'Enter an IP address.', 'warning');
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
        { const __m = await apiMessage(r); toast(__m, 'err'); setStatusMessage(msg, __m, 'error'); }
        return;
      }
      toast('Ban submitted.', 'ok');
      setStatusMessage(msg, 'Ban submitted.', 'success');
      if (ipEl) ipEl.value = '';
      if (reasonEl) reasonEl.value = '';
      await loadCrowdsecDecisionsTable();
    });
  };
