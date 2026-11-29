  async function reportApplicationSaved(response, subject) {
    const applied = response.headers.get('X-Easy-Waf-Applied') === 'true';
    markPendingApply(!applied);
    toast(subject + (applied ? ' applied.' : ' saved. Select Apply HAProxy in Edge changes to activate.'), 'ok');
    await refreshEdgeStatus();
  }

