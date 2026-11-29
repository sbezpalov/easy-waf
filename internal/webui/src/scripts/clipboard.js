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

