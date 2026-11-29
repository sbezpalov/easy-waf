  const HOST_CRITICAL_UNITS = ['easy-waf-api.service', 'haproxy.service', 'postgresql.service'];
  const HOST_SERVICE_ACTIONS = ['start', 'stop', 'restart', 'reload', 'enable', 'disable'];
  const HOST_ROLLBACK_STORAGE_KEY = 'easy-waf.host-rollback-capability.v1';
  let hostRollback = { kind: null, token: null, operationID: null, commitUrl: null, phase: null, timer: null, statusRetry: null, deadline: 0, polling: false, statusUnknown: true, statusWarned: false, expiryNotified: false };

