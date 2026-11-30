  async function loadSystemTab() {
    void loadSystemIdentity();
    void loadHostTimezone();
    void loadBackupStatus();
    await loadSystemServicesTable();
    const aptOut = document.getElementById('sys-apt-output');
    if (aptOut && !aptOut.textContent) aptOut.textContent = 'Start a package action or show the saved package log.';
    void loadHostDiskPanel();
    void tryAttachRunningAptUpgrade();
  }

