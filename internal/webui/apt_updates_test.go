// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"bytes"
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestAptUpdatesControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute apt updates regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", aptUpdatesControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Apt updates control: %v\n%s", err, output)
	}
}

const aptUpdatesControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  let aptStatusRevision = 0;');
const end = page.indexOf('  document.getElementById(\'btn-sys-shutdown\').onclick', start);
assert.ok(start >= 0 && end > start, 'apt updates region is missing');
const regionEnd = page.indexOf('  };', end) + '  };'.length;
const elements = {};
const requests = [], toasts = [], states = [], confirms = [], disks = [];
let confirmNext = true;
const services = {services: [
  {unit: 'haproxy.service', active_state: 'active', enabled_state: 'enabled'},
  {unit: 'foo.service', active_state: 'inactive', enabled_state: 'disabled'},
]};
const api = {services, failServices: false, updates: {output: '2 packages can be upgraded.'},
  gate: null, upgradeStatus: {active: false, exit_code: 0}};
const makeNode = tag => ({tagName: tag, style: {}, dataset: {}, attrs: {},
  textContent: '', value: '', defaultValue: '', disabled: false, hidden: false,
  scrollHeight: 100, scrollTop: 0, clientHeight: 100,
  setAttribute(n, v) {this.attrs[n] = v}, removeAttribute(n) {delete this.attrs[n]},
  getAttribute(n) {return this.attrs[n]}, click() {},
  querySelectorAll() {return []}});
const el = id => elements[id] ||= makeNode('div');
const enc = new TextEncoder();
const readerFor = lines => {
  let i = 0;
  return {read: () => {
    if (api.gate && i === lines.length) return api.gate;
    return Promise.resolve(i < lines.length ? {value: enc.encode(lines[i++] + '\n'), done: false} : {value: undefined, done: true});
  }, cancel: async () => {}, releaseLock() {}};
};
const streamResp = {ok: true, status: 200, body: {getReader: () => readerFor(api.streamLines || [])}};
const context = {
  getTok: () => 'token',
  HOST_CRITICAL_UNITS: ['easy-waf-api.service', 'haproxy.service', 'postgresql.service'],
  HOST_SERVICE_ACTIONS: ['start', 'stop', 'restart', 'reload', 'enable', 'disable'],
  tableState: (box, state, opts) => states.push([box === el('sys-services-table'), state, opts]),
  esc: s => String(s),
  formatBytes: n => n + 'B',
  loadHostDiskPanel: async () => disks.push('disk'),
  hdr: (extra) => Object.assign({'X-Test': '1'}, extra || {}),
  apiMessage: async r => 'api-msg:' + r.status,
  toast: (m, kind, ms) => toasts.push([m, kind, ms]),
  withBusy: (btn, fn) => fn(),
  confirmDialog: async (msg, opts) => {confirms.push([msg, opts]); return confirmNext},
  TextDecoder, TextEncoder,
  fetch: (url, opts = {}) => {
    const method = opts.method || 'GET';
    requests.push({url, method, body: opts.body});
    const ok = r => Promise.resolve({ok: true, status: 200, json: async () => r,
      text: async () => typeof r === 'string' ? r : JSON.stringify(r), body: null});
    const stream = () => Promise.resolve(streamResp);
    const bad = () => Promise.resolve({ok: false, status: 400, json: async () => null,
      text: async () => '"bad"', body: null});
    if (url === '/api/v1/host/services' && method === 'GET') {
      if (api.failServices === 'network') return Promise.reject(new Error('fixture network failure'));
      return api.failServices ? bad() : ok(api.services);
    }
    if (url.startsWith('/api/v1/host/services/') && method === 'POST') return ok({});
    if (url === '/api/v1/host/updates/upgrade/status') return ok(api.upgradeStatus);
    if (url === '/api/v1/host/updates' && method === 'GET') return ok(api.updates);
    if (url === '/api/v1/host/updates/upgrade/log') return ok('SAVED-LOG');
    if (url === '/api/v1/host/updates/clean' && method === 'POST') return ok({freed_bytes: 2048});
    if (url === '/api/v1/host/disk') return ok({mounts: []});
    if (url === '/api/v1/host/power/reboot' || url === '/api/v1/host/power/shutdown') return ok({});
    if (url.endsWith('/stream') && method === 'POST') return stream();
    return bad();
  },
  document: {getElementById: id => el(id), createElement: makeNode},
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
vm.runInContext(page.slice(start, regionEnd), context);

async function run() {
  assert.equal(await context.loadSystemServicesTable(), true);
  assert.deepEqual(states[states.length - 1], [true, 'loading', undefined], 'services table enters loading');
  const box = el('sys-services-table');
  assert.ok(box.innerHTML.includes('<div class="table-scroll"><table class="host-services-table">'),
    'services table keeps unit names and actions readable in a narrow scroll container');
  assert.ok(box.innerHTML.includes('haproxy.service'), 'unit row renders');
  assert.ok(box.innerHTML.includes('data-action="restart"'), 'action buttons render');
  api.failServices = true;
  assert.equal(await context.loadSystemServicesTable(), false);
  assert.deepEqual(states[states.length - 1][1], 'error');
  api.failServices = false;
  api.services = {};
  assert.equal(await context.loadSystemServicesTable(), false);
  assert.equal(states[states.length - 1][1], 'error');
  assert.equal(states[states.length - 1][2].message, 'The host services API returned an invalid response.');
  api.services = {services: []};
  assert.equal(await context.loadSystemServicesTable(), true);
  assert.equal(states[states.length - 1][1], 'empty');
  assert.equal(states[states.length - 1][2].message, 'No services.');
  api.failServices = 'network';
  assert.equal(await context.loadSystemServicesTable(), false);
  assert.equal(states[states.length - 1][1], 'error');
  assert.equal(states[states.length - 1][2].message, 'Could not load host services. Use Refresh to retry.');
  api.failServices = false;
  api.services = services;
  assert.equal(await context.loadSystemServicesTable(), true);

  confirmNext = true;
  requests.length = 0;
  await context.runHostServiceAction('foo.service', 'restart');
  assert.equal(requests[0].url, '/api/v1/host/services/foo.service/restart');
  assert.equal(requests[0].body, '{}');
  assert.equal(JSON.stringify(confirms[confirms.length - 1]),
    JSON.stringify(['restart foo.service?', {danger: true, okLabel: 'restart'}]));
  assert.deepEqual(toasts[toasts.length - 1][0], 'foo.service: restart OK');

  await context.runHostServiceAction('haproxy.service', 'stop');
  assert.ok(confirms[confirms.length - 1][0].includes('may take down the management UI'),
    'critical unit warns about the management UI');
  assert.equal(confirms[confirms.length - 1][1].danger, true);

  requests.length = 0;
  confirmNext = false;
  await context.runHostServiceAction('foo.service', 'enable');
  assert.equal(requests.length, 0, 'declined confirm sends no request');
  confirmNext = true;

  api.streamLines = ['{"type":"line","data":"Reading package lists…"}', '{"type":"exit","code":0}'];
  requests.length = 0;
  await elements['btn-sys-apt-check'].onclick();
  assert.equal(requests[0].url, '/api/v1/host/updates/update/stream');
  assert.equal(el('sys-apt-msg').textContent, 'Package indexes refreshed.');
  assert.equal(el('sys-apt-msg').getAttribute('data-state'), 'success');
  assert.equal(el('sys-apt-msg').getAttribute('role'), 'status');
  assert.ok(el('sys-apt-output').textContent.includes('Reading package lists…'), 'stream line lands in the log');
  assert.equal(el('sys-apt-packages').textContent, '2 packages can be upgraded.');
  assert.deepEqual(toasts[toasts.length - 1], ['Update check complete', 'ok', undefined]);

  let gateResolve;
  api.gate = new Promise(r => gateResolve = r);
  api.streamLines = [];
  const pending = context.runAptStream('/api/v1/host/updates/upgrade/stream', {});
  await new Promise(r => setTimeout(r, 0));
  const busy = await context.runAptStream('/api/v1/host/updates/autoremove/stream', {});
  assert.equal(JSON.stringify(busy), JSON.stringify({exitCode: -1, exitErr: 'Another package interaction is already in progress.'}));
  assert.equal(el('btn-sys-apt-check').disabled, true, 'buttons disabled during the interaction');
  gateResolve({value: enc.encode('{"type":"exit","code":0}\n'), done: false});
  const finished = await pending;
  assert.equal(JSON.stringify(finished), JSON.stringify({exitCode: 0, exitErr: ''}), 'gated stream finishes after the exit event');
  api.gate = null;
  api.streamLines = ['{"type":"exit","code":2,"error":"boom"}'];
  const failed = await context.runAptStream('/api/v1/host/updates/upgrade/stream',
    {startMsg: 'Upgrade running…', successMsg: 'Upgrade finished.', successToast: 'Upgrade complete'});
  assert.equal(failed.exitCode, 2);
  assert.equal(el('sys-apt-msg').textContent, 'boom');
  assert.equal(el('sys-apt-msg').getAttribute('data-state'), 'error');
  assert.equal(el('sys-apt-msg').getAttribute('role'), 'alert');
  assert.deepEqual(toasts[toasts.length - 1], ['boom', 'err', 10000]);

  requests.length = 0;
  await elements['btn-sys-apt-last-log'].onclick();
  assert.equal(requests[0].url, '/api/v1/host/updates/upgrade/log');
  assert.equal(el('sys-apt-output').textContent, 'SAVED-LOG');

  requests.length = 0;
  await elements['btn-sys-apt-clean'].onclick();
  assert.equal(requests[0].url, '/api/v1/host/updates/clean');
  assert.deepEqual(toasts[toasts.length - 1][0], 'Freed 2048B');
  assert.equal(el('sys-apt-msg').textContent, 'Apt cache cleaned.');
  assert.equal(el('sys-apt-msg').getAttribute('data-state'), 'success');
  assert.deepEqual(disks[disks.length - 1], 'disk', 'clean reloads the disk panel');

  api.upgradeStatus = {active: false, exit_code: 0};
  await context.tryAttachRunningAptUpgrade();
  assert.equal(el('sys-apt-packages').textContent, '2 packages can be upgraded.',
    'inactive upgrade status refreshes the package list');
  api.upgradeStatus = ['invalid'];
  await context.tryAttachRunningAptUpgrade();
  assert.equal(el('sys-apt-msg').textContent,
    'Cannot verify package status. Refresh status or check the saved package log.');
  assert.equal(el('sys-apt-msg').getAttribute('data-state'), 'warning');
  api.upgradeStatus = {active: true, run_id: 'not-hex'};
  await context.tryAttachRunningAptUpgrade();
  assert.equal(el('sys-apt-msg').textContent,
    'Automatic reconnect is unavailable. Check the saved package log.');
  assert.equal(el('sys-apt-msg').getAttribute('data-state'), 'warning');
  api.upgradeStatus = {active: false, exit_code: 2};
  await context.tryAttachRunningAptUpgrade();
  assert.match(el('sys-apt-msg').textContent, /exited with code 2/);
  assert.equal(el('sys-apt-msg').getAttribute('data-state'), 'error');
  assert.equal(el('sys-apt-msg').getAttribute('role'), 'alert');

  requests.length = 0;
  confirmNext = true;
  const powerFetch = context.fetch;
  await elements['btn-sys-reboot'].onclick();
  assert.equal(requests[0].url, '/api/v1/host/power/reboot');
  assert.deepEqual(toasts[toasts.length - 1], ['Rebooting…', 'warn', 10000]);
  assert.equal(el('sys-power-msg').textContent, 'Rebooting…');
  assert.equal(el('sys-power-msg').getAttribute('data-state'), 'warning');
  assert.equal(el('sys-power-msg').getAttribute('role'), 'status');

  context.fetch = async () => ({ok: false, status: 500});
  await elements['btn-sys-reboot'].onclick();
  assert.equal(el('sys-power-msg').textContent, 'api-msg:500');
  assert.equal(el('sys-power-msg').getAttribute('data-state'), 'error');
  assert.equal(el('sys-power-msg').getAttribute('role'), 'alert');

  context.fetch = powerFetch;
  await elements['btn-sys-shutdown'].onclick();
  assert.equal(el('sys-power-msg').textContent, 'Shutting down…');
  assert.equal(el('sys-power-msg').getAttribute('data-state'), 'warning');
  requests.length = 0;
  confirmNext = false;
  await elements['btn-sys-shutdown'].onclick();
  assert.equal(requests.length, 0, 'declined shutdown sends no request');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
