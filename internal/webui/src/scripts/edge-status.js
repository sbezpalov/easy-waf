  function markPendingApply(on, status) {
    pendingApply = on === true;
    const dot = document.getElementById('nav-config-pending');
    if (dot) dot.classList.toggle('hidden', on === false);
    const banner = document.getElementById('apps-pending-banner');
    if (banner) {
      banner.classList.toggle('hidden', on === false);
      banner.dataset.state = on === true ? 'pending' : 'unknown';
    }
    let message;
    if (on === true) {
      message = status ? 'Saved generation ' + status.saved_generation + ' is pending. The applied configuration is generation ' + status.applied_generation + '.' : 'Saved changes are waiting to be applied.';
    } else if (on === false) {
      message = status ? 'The applied configuration matches saved generation ' + status.saved_generation + '.' : 'Saved configuration applied.';
    } else {
      message = 'The applied generation is unknown. ' + (status ? 'The saved configuration is generation ' + status.saved_generation + '.' : 'Edge status is unavailable.');
    }
    for (const id of ['apps-edge-state', 'config-edge-state']) {
      const el = document.getElementById(id);
      setStatusMessage(el, message, on === false ? 'success' : 'warning');
    }
  }

  function renderPersistentEdgeStatus(status) {
    const pending = status && status.pending;
    const applied = status && status.applied_generation;
    const relationshipIsValid = pending === null ? applied === null :
      pending === false ? Number.isSafeInteger(applied) && applied === status.saved_generation :
      pending === true ? Number.isSafeInteger(applied) && applied !== status.saved_generation : false;
    if (!status || typeof status !== 'object' || !Number.isSafeInteger(status.saved_generation) ||
        !Object.prototype.hasOwnProperty.call(status, 'pending') || !relationshipIsValid) {
      edgeStatusCache = null;
      markPendingApply(null, null);
      return false;
    }
    edgeStatusCache = status;
    markPendingApply(status.pending === true ? true : status.pending === false ? false : null, status);
    return true;
  }

  async function refreshEdgeStatus() {
    let response;
    try {
      response = await fetch('/api/v1/edge/status', { headers: hdr(), cache: 'no-store' });
    } catch (_) {
      renderPersistentEdgeStatus(null);
      return null;
    }
    if (!response.ok) {
      renderPersistentEdgeStatus(null);
      return null;
    }
    const status = await response.json().catch(() => null);
    return renderPersistentEdgeStatus(status) ? status : null;
  }

