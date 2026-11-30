  async function reportApplicationSaved(response, subject) {
    const applied = response.headers.get('X-Easy-Waf-Applied') === 'true';
    markPendingApply(!applied);
    toast(subject + (applied ? ' applied.' : ' saved. Select Apply HAProxy in Edge changes to activate.'), 'ok');
    await refreshEdgeStatus();
  }

  function copyBtn(value) {
    return '<button type="button" class="secondary copy-btn" data-copy="' + esc(value) + '" title="Copy to clipboard">⧉</button>';
  }

  document.addEventListener('click', (e) => {
    const btn = e.target && e.target.closest && e.target.closest('.copy-btn');
    if (!btn) return;
    const v = btn.getAttribute('data-copy');
    if (!v) return;
    navigator.clipboard.writeText(v).then(
      () => toast('Copied', 'ok', 2000),
      () => toast('Copy failed', 'err')
    );
  });

