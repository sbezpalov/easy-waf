  let systemPanelGeneration = 0;

  async function loadSystemTab() {
    const generation = ++systemPanelGeneration;
    const freshness = document.getElementById('system-loaded-at');
    freshness.textContent = 'Loading…';
    const loads = [
      loadSystemIdentity(),
      loadHostTimezone(),
      loadBackupStatus(),
      loadSystemServicesTable(),
      loadHostDiskPanel()
    ];
    const aptOut = document.getElementById('sys-apt-output');
    if (aptOut && !aptOut.textContent) aptOut.textContent = 'Start a package action or show the saved package log.';
    void tryAttachRunningAptUpgrade();
    const results = await Promise.all(loads.map(load => load.catch(() => false)));
    if (generation !== systemPanelGeneration) return;
    const loaded = results.filter(result => result === true).length;
    freshness.textContent = loaded === results.length ? 'Loaded at ' + formatHostTime(Date.now()) :
      loaded > 0 ? 'Partial data at ' + formatHostTime(Date.now()) : 'Not loaded';
  }
  document.getElementById('btn-system-refresh').onclick = loadSystemTab;

