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

func TestSystemPanelControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute system panel regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", systemPanelControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("System panel control: %v\n%s", err, output)
	}
}

const systemPanelControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  let hostTimezoneLoadGeneration = 0;');
const regionEnd = page.indexOf('  let aptStatusRevision = 0;', start);
assert.ok(start >= 0 && regionEnd > start, 'system panel region is missing');
const elements = {};
const requests = [], journals = [];
let timezoneSupported = true;
const timezone = {timezone: 'Europe/Moscow', available: ['UTC', 'Europe/Berlin']};
const disk = {mounts: [{path: '/', used_percent: 50, used_bytes: 1073741824,
  total_bytes: 2147483648, free_bytes: 1073741824}], cache_bytes: 536870912, removable_count: 3};
const api = {timezone, disk, backup: {state: 'running'}, failTimezone: false, failDisk: false, failBackup: false};
const Option = class {constructor(text, value) {this.text = text; this.value = value; this.disabled = false}};
const makeNode = tag => ({tagName: tag, style: {}, dataset: {}, attrs: {},
  textContent: '', value: '', defaultValue: '', disabled: false, hidden: false,
  scrollHeight: 100, scrollTop: 0, clientHeight: 100, options: [], children: [],
  innerHTML: '',
  setAttribute(n, v) {this.attrs[n] = v}, removeAttribute(n) {delete this.attrs[n]},
  getAttribute(n) {return this.attrs[n]},
  replaceChildren(...items) {this.children = items; this.options = items},
  add(o) {this.options.push(o)}});
const el = id => elements[id] ||= makeNode('div');
const context = {
  Option,
  aptInteraction: null,
  aptCacheSmall: false,
  formatHostTime: s => 'FT[' + s + ']',
  setHostTimezone: () => timezoneSupported,
  esc: s => String(s),
  clearHostJournalSnapshot: (msg) => journals.push(msg),
  withFocusableBusy: (btn, fn) => fn(),
  hdr: () => ({'X-Test': '1'}),
  apiMessage: async r => 'api-msg:' + r.status,
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    const ok = r => Promise.resolve({ok: true, status: 200, json: async () => r, text: async () => JSON.stringify(r)});
    const bad = () => Promise.resolve({ok: false, status: 400, json: async () => null, text: async () => '"bad"'});
    if (url === '/api/v1/host/timezone') {
      if (opts.method === 'PUT') return ok({timezone: 'UTC'});
      return api.failTimezone ? bad() : ok(api.timezone);
    }
    if (url === '/api/v1/host/disk') return api.failDisk ? bad() : ok(api.disk);
    if (url === '/api/v1/host/backup/status') return api.failBackup ? bad() : ok(api.backup);
    return bad();
  },
  document: {getElementById: id => el(id), createElement: makeNode},
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
const stateViewStart = page.indexOf('  function stateView(');
assert.ok(stateViewStart >= 0, 'stateView helper is missing');
vm.runInContext(page.slice(stateViewStart, page.indexOf('\n  }', stateViewStart) + 4), context);
vm.runInContext(page.slice(start, regionEnd), context);

async function run() {
  // Backup status states render through the host clock and expose their semantics.
  api.backup = {state: 'succeeded', finished_at: '2030-05-01'};
  await context.loadBackupStatus();
  assert.equal(el('system-backup-status').textContent,
    'Last backup service run succeeded at FT[2030-05-01].');
  assert.equal(el('system-backup-status').attrs['data-state'], 'success');
  assert.equal(el('system-backup-status').attrs.role, 'status');
  api.backup = {state: 'failed', finished_at: '2030-05-02'};
  await context.loadBackupStatus();
  assert.equal(el('system-backup-status').textContent,
    'Last backup service run failed at FT[2030-05-02]. Check the appliance journal.');
  assert.equal(el('system-backup-status').attrs['data-state'], 'error');
  assert.equal(el('system-backup-status').attrs.role, 'alert');
  api.backup = {state: 'running'};
  await context.loadBackupStatus();
  assert.equal(el('system-backup-status').textContent, 'Backup service is running.');
  assert.equal(el('system-backup-status').attrs['data-state'], 'info');
  api.backup = {state: 'weird'};
  await context.loadBackupStatus();
  assert.equal(el('system-backup-status').textContent,
    'Backup service result unavailable. Check the appliance journal for earlier runs.');
  assert.equal(el('system-backup-status').attrs['data-state'], 'warning');
  api.failBackup = true;
  await context.loadBackupStatus();
  assert.equal(el('system-backup-status').textContent,
    'Backup service result unavailable. Check the appliance journal for earlier runs.');
  assert.equal(el('system-backup-status').attrs['data-state'], 'warning');
  api.failBackup = false;

  // Timezone load fills the sorted select and clears the status on success.
  await context.loadHostTimezone();
  const select = el('system-timezone');
  assert.deepEqual(select.options.map(o => o.value), ['Europe/Berlin', 'Europe/Moscow', 'UTC'],
    'zones are sorted and deduplicated');
  assert.equal(select.value, 'Europe/Moscow');
  assert.equal(select.disabled, false);
  assert.equal(el('system-timezone-status').textContent, '');
  assert.equal(el('system-timezone-status').attrs['data-state'], undefined);
  assert.equal(el('system-timezone-status').attrs.role, 'status');
  timezoneSupported = false;
  await context.loadHostTimezone();
  assert.equal(el('system-timezone-status').textContent,
    'This browser displays panel times in UTC for the selected zone.');
  assert.equal(el('system-timezone-status').attrs['data-state'], 'warning');
  timezoneSupported = true;

  api.failTimezone = true;
  await context.loadHostTimezone();
  assert.equal(el('system-timezone-status').textContent, 'api-msg:400');
  assert.equal(el('system-timezone-status').attrs['data-state'], 'error');
  assert.equal(el('system-timezone-status').attrs.role, 'alert');
  api.failTimezone = false;
  await context.loadHostTimezone();
  assert.equal(select.disabled, false, 'successful load re-enables the select');

  // Save submit PUTs the selected zone and clears the journal snapshot.
  requests.length = 0;
  select.value = 'UTC';
  await el('system-timezone-form').onsubmit({preventDefault() {}});
  assert.equal(requests[0].method, 'PUT');
  assert.equal(requests[0].body, '{"timezone":"UTC"}');
  assert.equal(el('system-timezone-status').textContent, 'Host time zone set to UTC.');
  assert.equal(el('system-timezone-status').attrs['data-state'], 'success');
  assert.equal(journals.length, 1, 'journal snapshot cleared after the change');

  // Disk panel exposes loading, mount, empty and error states without stale cleanup facts.
  const diskLoading = context.loadHostDiskPanel();
  assert.match(el('sys-disk-mounts').innerHTML, /data-state="loading">Loading disk information/);
  assert.equal(el('sys-disk-mounts').attrs.role, 'status');
  assert.equal(el('btn-sys-apt-clean').disabled, true, 'cleanup stays disabled while disk facts load');
  await diskLoading;
  const mounts = el('sys-disk-mounts').innerHTML;
  assert.ok(mounts.includes('Disk /: 1.0 GB used of 2.0 GB (50%) · 1.0 GB free'),
    'mount usage line renders');
  assert.ok(mounts.includes('<progress class="disk-bar" max="100" value="50" aria-label="Disk / usage">50%</progress>'),
    'usage bar renders as an accessible progress element without inline styles');
  assert.equal(el('sys-disk-mounts').attrs.role, 'status');
  assert.equal(el('sys-disk-reclaim').textContent,
    'Package cache: 512.0 MB · Removable packages: 3');
  assert.equal(el('btn-sys-apt-clean').disabled, false);
  assert.equal(el('btn-sys-apt-clean').title,
    'Remove downloaded .deb files from /var/cache/apt/archives');

  api.disk = {mounts: [], cache_bytes: 0};
  await context.loadHostDiskPanel();
  assert.match(el('sys-disk-mounts').innerHTML, /data-state="empty">No disk mount information/);
  assert.equal(el('sys-disk-mounts').attrs.role, 'status');
  assert.equal(el('btn-sys-apt-clean').disabled, true);

  api.disk = Object.assign({}, disk, {cache_bytes: 1024});
  await context.loadHostDiskPanel();
  assert.equal(el('btn-sys-apt-clean').disabled, true, 'small cache disables the clean button');
  assert.equal(el('btn-sys-apt-clean').title, 'Package cache is already small');
  api.disk = disk;
  await context.loadHostDiskPanel();

  api.failDisk = true;
  await context.loadHostDiskPanel();
  assert.match(el('sys-disk-mounts').innerHTML, /data-state="error">Disk info unavailable/);
  assert.equal(el('sys-disk-mounts').attrs.role, 'alert');
  assert.equal(el('sys-disk-reclaim').textContent, '', 'failed reload clears stale reclaim hints');
  assert.equal(el('btn-sys-apt-clean').disabled, true, 'unknown cache state cannot enable cleanup');
  assert.equal(el('btn-sys-apt-clean').title, 'Disk information is unavailable');

  api.failDisk = false;
  api.disk = null;
  await context.loadHostDiskPanel();
  assert.match(el('sys-disk-mounts').innerHTML, /data-state="error">Disk info unavailable/);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`

func TestSystemPanelRefresh(t *testing.T) {
	runVersionUI(t, systemPanelRefreshTest)
}

const systemPanelRefreshTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  let systemPanelGeneration = 0;');
const binding = "  document.getElementById('btn-system-refresh').onclick = loadSystemTab;";
const end = page.indexOf(binding, start) + binding.length;
assert.ok(start >= 0 && end > start, 'system panel refresh region is missing');
const freshness = {textContent: 'Not loaded'};
const aptOutput = {textContent: ''};
const refresh = {};
const elements = {
  'system-loaded-at': freshness,
  'sys-apt-output': aptOutput,
  'btn-system-refresh': refresh,
};
const names = ['identity', 'timezone', 'backup', 'services', 'disk'];
const calls = [], requests = [];
let outcomes = [true, true, true, true, true];
let errors = [false, false, false, false, false];
let gates = [null, null, null, null, null];
let attachments = 0;
const makeLoader = index => () => {
  calls.push(names[index]);
  if (errors[index]) return Promise.reject(new Error(names[index] + ' failed'));
  const outcome = outcomes[index];
  return (gates[index] || Promise.resolve()).then(() => outcome);
};
const context = vm.createContext({
  document: {getElementById: id => elements[id]},
  formatHostTime: value => 'T(' + value + ')',
  Date: {now: () => 12345},
  loadSystemIdentity: makeLoader(0),
  loadHostTimezone: makeLoader(1),
  loadBackupStatus: makeLoader(2),
  loadSystemServicesTable: makeLoader(3),
  loadHostDiskPanel: makeLoader(4),
  tryAttachRunningAptUpgrade: async () => {attachments++;},
  fetch: (...args) => {requests.push(args); return Promise.reject(new Error('unexpected direct request'));},
});
vm.runInContext(page.slice(start, end), context);

async function run() {
  const initial = refresh.onclick();
  assert.equal(freshness.textContent, 'Loading…');
  assert.deepEqual(calls, names, 'all read-only loaders start together');
  assert.equal(attachments, 1, 'only an existing package operation may be attached');
  await initial;
  assert.equal(freshness.textContent, 'Loaded at T(12345)');
  assert.equal(aptOutput.textContent, 'Start a package action or show the saved package log.');
  assert.equal(requests.length, 0, 'combined refresh performs no direct or mutating request');

  aptOutput.textContent = 'existing package log';
  outcomes = [true, false, true, false, true];
  await context.loadSystemTab();
  assert.equal(freshness.textContent, 'Partial data at T(12345)');
  assert.equal(aptOutput.textContent, 'existing package log');

  outcomes = [false, false, false, false, false];
  errors = [false, true, false, false, false];
  await context.loadSystemTab();
  assert.equal(freshness.textContent, 'Not loaded', 'rejected loaders are included as failures');

  let releaseOld;
  const oldGate = new Promise(resolve => {releaseOld = resolve;});
  outcomes = [true, true, true, true, true];
  errors = [false, false, false, false, false];
  gates = [oldGate, null, null, null, null];
  const oldLoad = context.loadSystemTab();
  assert.equal(freshness.textContent, 'Loading…');
  outcomes = [false, false, false, false, false];
  gates = [null, null, null, null, null];
  await context.loadSystemTab();
  assert.equal(freshness.textContent, 'Not loaded');
  releaseOld();
  await oldLoad;
  assert.equal(freshness.textContent, 'Not loaded', 'stale refresh cannot replace newer freshness');
  assert.equal(requests.length, 0);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
