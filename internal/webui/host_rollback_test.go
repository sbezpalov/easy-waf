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

func TestHostRollbackControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute host rollback regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", hostRollbackControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Host rollback control: %v\n%s", err, output)
	}
}

const hostRollbackControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  function updateHostRollbackApplyButtons() {');
const end = page.indexOf('  let mcpConnectionsGeneration = 0;', start);
assert.ok(start >= 0 && end > start, 'host rollback region is missing');
const elements = {};
const requests = [], confirms = [], toasts = [], intervals = [], timeouts = [];
const networkLoads = [], zabbixLoads = [];
let confirmResult = true, tickFn = null, retryFn = null;
let pendingChanges = [];
let applyResponse = {ok: true, status: 200, json: async () => null};
const storage = new Map();
const sessionStorage = {
  getItem: k => storage.has(k) ? storage.get(k) : null,
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: k => storage.delete(k),
};
const makeClassList = () => {
  const classes = new Set();
  return {add: c => classes.add(c), remove: c => classes.delete(c),
    toggle: (c, force) => {const on = force === undefined ? !classes.has(c) : force;
      if (on) classes.add(c); else classes.delete(c); return on},
    contains: c => classes.has(c), _classes: classes};
};
const el = id => elements[id] ||= {textContent: '', value: '', innerHTML: '', className: '',
  disabled: false, setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];},
  classList: makeClassList()};
el('tab-settings').classList.add('active');
const context = {
  hostRollback: { kind: null, token: null, operationID: null, commitUrl: null, phase: null,
    timer: null, statusRetry: null, deadline: 0, polling: false, statusUnknown: true,
    statusWarned: false, expiryNotified: false },
  HOST_ROLLBACK_STORAGE_KEY: 'easy-waf.host-rollback-capability.v1',
  sessionStorage,
  setInterval: fn => {intervals.push(fn); tickFn = fn; return intervals.length},
  clearInterval: () => {tickFn = null},
  setTimeout: fn => {timeouts.push(fn); retryFn = fn; return timeouts.length},
  clearTimeout: () => {retryFn = null},
  toast: (m, kind) => toasts.push([m, kind]),
  hdr: () => ({'X-Test': '1'}),
  apiMessage: async r => 'api-msg:' + r.status,
  confirmDialog: async (m, o) => {confirms.push([m, o]); return confirmResult},
  loadNetworkTab: async opts => {networkLoads.push(opts)},
  loadZabbixFirewallStatus: async () => {zabbixLoads.push(1)},
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    if ((opts.method || 'GET') === 'POST') return Promise.resolve(applyResponse);
    return Promise.resolve({ok: true, status: 200, headers: {get: () => null},
      json: async () => ({changes: pendingChanges})});
  },
  document: {getElementById: id => el(id)},
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
vm.runInContext(page.slice(start, end), context);
const rb = context.hostRollback;

async function run() {
  const cap = {kind: 'netplan', token: 'tok-1', operation_id: 'op-1',
    expires_at: new Date(Date.now() + 60000).toISOString(), commit_url: '/api/v1/host/changes/op-1/commit'};
  sessionStorage.setItem(context.HOST_ROLLBACK_STORAGE_KEY, JSON.stringify(cap));
  assert.equal(JSON.stringify(context.readHostRollbackCapability()), JSON.stringify(cap),
    'capability round-trips');
  sessionStorage.setItem(context.HOST_ROLLBACK_STORAGE_KEY, '{"kind":"netplan"}');
  assert.equal(context.readHostRollbackCapability(), null, 'incomplete capability is rejected');
  sessionStorage.setItem(context.HOST_ROLLBACK_STORAGE_KEY, 'not-json');
  assert.equal(context.readHostRollbackCapability(), null, 'corrupt capability is rejected');
  context.clearHostRollbackCapability();
  assert.equal(sessionStorage.getItem(context.HOST_ROLLBACK_STORAGE_KEY), null);

  const future = new Date(Date.now() + 30000).toISOString();
  const shown = context.showHostRollbackBanner(
    {kind: 'netplan', operation_id: 'op-1', phase: 'pending', expires_at: future, confirmable: true, total: 1}, cap);
  assert.equal(shown, true, 'pending future deadline is confirmable');
  assert.equal(rb.kind, 'netplan');
  assert.equal(rb.token, 'tok-1', 'matching capability yields the confirmation token');
  assert.ok(!el('host-rollback-banner').classList.contains('hidden'));
  assert.ok(!el('btn-host-rollback-keep').classList.contains('hidden'));
  assert.ok(el('host-rollback-message').textContent.includes('Netplan will auto-revert in'),
    'countdown message renders');
  assert.ok(el('btn-net-netplan-apply').disabled, 'apply buttons lock while safety window is active');

  const warnToasts = toasts.filter(t => t[1] === 'warn').length;
  tickFn();
  assert.equal(toasts.filter(t => t[1] === 'warn').length, warnToasts,
    'tick before expiry stays silent');

  context.hideHostRollbackBanner(true);
  assert.equal(rb.kind, null);
  assert.equal(tickFn, null, 'timer cleared');
  assert.ok(el('host-rollback-banner').classList.contains('hidden'));
  assert.ok(el('btn-net-netplan-apply').disabled,
    'apply buttons stay locked until the status poll succeeds');

  const past = new Date(Date.now() - 1000).toISOString();
  pendingChanges = [{kind: 'firewall', operation_id: 'op-2', phase: 'expired'}];
  const expired = context.showHostRollbackBanner(
    {kind: 'firewall', operation_id: 'op-2', phase: 'pending', expires_at: past, confirmable: true, total: 2}, null);
  assert.equal(expired, false, 'past deadline is not confirmable');
  assert.equal(rb.phase, 'expired');
  assert.equal(rb.token, null, 'foreign capability never yields a token');
  assert.ok(el('btn-host-rollback-keep').classList.contains('hidden'));
  assert.ok(el('host-rollback-message').textContent.includes('1 other change also active'),
    'extra active change is mentioned');
  assert.deepEqual(toasts[toasts.length - 1],
    ['Safety window expired — verifying the server-confirmed rollback state.', 'warn']);
  pendingChanges = [];
  await new Promise(r => setTimeout(r, 0));
  context.hideHostRollbackBanner(true);

  requests.length = 0; networkLoads.length = 0; zabbixLoads.length = 0;
  pendingChanges = [];
  await context.refreshHostRollbackStatus(true);
  assert.equal(requests[0].url, '/api/v1/host/changes/pending');
  assert.equal(rb.statusUnknown, false);
  assert.ok(!el('btn-net-netplan-apply').disabled, 'apply buttons unlock after a successful poll');
  assert.deepEqual(networkLoads, [], 'settle without active kind reloads nothing');

  context.showHostRollbackBanner(
    {kind: 'firewall', operation_id: 'op-1', phase: 'pending', expires_at: future, confirmable: true, total: 1}, cap);
  requests.length = 0; networkLoads.length = 0; zabbixLoads.length = 0;
  pendingChanges = [];
  await context.refreshHostRollbackStatus(true);
  assert.equal(JSON.stringify(networkLoads[networkLoads.length - 1]),
    JSON.stringify({skipRollbackStatus: true}),
    'settled change reloads the network tab without a status loop');
  assert.equal(zabbixLoads.length, 1, 'firewall-adjacent panel refreshes after settle');

  sessionStorage.setItem(context.HOST_ROLLBACK_STORAGE_KEY, JSON.stringify(cap));
  pendingChanges = [{kind: 'firewall', operation_id: 'op-x', phase: 'pending', expires_at: future}];
  requests.length = 0;
  await context.refreshHostRollbackStatus(false);
  assert.equal(sessionStorage.getItem(context.HOST_ROLLBACK_STORAGE_KEY), null,
    'stale capability is cleared when no change matches');

  const status503 = {status: 503, ok: false, headers: {get: () => '1'}};
  context.fetch = (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    return Promise.resolve(status503);
  };
  requests.length = 0;
  await context.refreshHostRollbackStatus(false);
  assert.equal(retryFn !== null, true, 'retry scheduled on 503');
  context.fetch = (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    return Promise.resolve({ok: true, status: 200, headers: {get: () => null},
      json: async () => ({changes: []})});
  };
  await retryFn();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(rb.polling, false, 'retry path completes');

  context.fetch = async () => ({ok: false, status: 500, headers: {get: () => null}});
  const errToasts = toasts.filter(t => t[1] === 'err').length;
  await context.refreshHostRollbackStatus(false);
  await context.refreshHostRollbackStatus(false);
  assert.equal(toasts.filter(t => t[1] === 'err').length, errToasts + 1,
    'connectivity warning renders once');

  context.fetch = (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    if ((opts.method || 'GET') === 'POST') return Promise.resolve(applyResponse);
    return Promise.resolve({ok: true, status: 200, headers: {get: () => null},
      json: async () => ({changes: pendingChanges})});
  };
  requests.length = 0;
  await el('btn-host-rollback-keep').onclick();
  assert.equal(requests.length, 0, 'keep without capability posts nothing');
  rb.token = 'tok-9';
  rb.commitUrl = '/api/v1/host/changes/op-9/commit';
  applyResponse = {ok: false, status: 409, json: async () => null};
  await el('btn-host-rollback-keep').onclick();
  assert.equal(requests[0].url, '/api/v1/host/changes/op-9/commit');
  assert.equal(requests[0].body, '{"token":"tok-9"}');
  assert.deepEqual(toasts[toasts.length - 1], ['api-msg:409', 'err']);

  rb.token = 'tok-9';
  rb.commitUrl = '/api/v1/host/changes/op-9/commit';
  rb.kind = 'netplan';
  applyResponse = {ok: true, status: 200, json: async () => ({})};
  requests.length = 0; networkLoads.length = 0;
  await el('btn-host-rollback-keep').onclick();
  assert.deepEqual(toasts[toasts.length - 1], ['Changes kept.', 'ok']);
  assert.equal(networkLoads.length, 1, 'keep reloads the network tab');
  assert.equal(rb.kind, null, 'banner state clears after keep');

  const msgEl = el('netplan-msg');
  requests.length = 0;
  confirmResult = false;
  await context.applyHostWithRollback({kind: 'netplan', applyUrl: '/apply', commitUrl: '/commit',
    body: {yaml: 'network:\n  version: 2'}, msgEl});
  assert.equal(requests.filter(r => r.method === 'POST').length, 0, 'cancelled apply posts nothing');
  confirmResult = true;
  assert.ok(confirms[confirms.length - 1][0].includes('Review the replacement configuration'));

  msgEl.textContent = '';
  await context.applyHostWithRollback({kind: 'netplan', applyUrl: '/apply', commitUrl: '/commit',
    body: {yaml: '   '}, msgEl});
  assert.equal(msgEl.textContent, 'Enter the Netplan configuration before applying.');
  assert.equal(msgEl['data-state'], 'warning');
  assert.equal(msgEl.role, 'status');
  assert.equal(requests.filter(r => r.method === 'POST').length, 0, 'empty preview posts nothing');

  requests.length = 0;
  pendingChanges = [{kind: 'netplan', operation_id: 'op-3', phase: 'pending', expires_at: future}];
  applyResponse = {ok: true, status: 200, json: async () => ({
    token: 'tok-3', operation_id: 'op-3', expires_at: new Date(Date.now() + 90000).toISOString()})};
  await context.applyHostWithRollback({kind: 'netplan', applyUrl: '/apply', commitUrl: '/commit',
    body: {yaml: 'network:\n  version: 2'}, msgEl});
  const post = requests.find(r => r.method === 'POST');
  assert.equal(post.url, '/apply');
  assert.equal(post.body, '{"yaml":"network:\\n  version: 2"}');
  const saved = JSON.parse(sessionStorage.getItem(context.HOST_ROLLBACK_STORAGE_KEY));
  assert.equal(saved.operation_id, 'op-3', 'capability persists across the safety window');
  assert.equal(msgEl.textContent, 'Applied. Click “Keep changes” before the timer ends.');
  assert.equal(msgEl['data-state'], 'warning');
  assert.equal(msgEl.role, 'status');

  context.hideHostRollbackBanner(true);
  rb.statusUnknown = false;
  requests.length = 0;
  applyResponse = {ok: true, status: 200, json: async () => ({token: 'tok-4', operation_id: 'op-4'})};
  await context.applyHostWithRollback({kind: 'firewall', applyUrl: '/apply2', commitUrl: '/commit2',
    body: {ruleset: 'nft add rule x'}, msgEl});
  assert.equal(msgEl.textContent,
    'Applied, but the confirmation capability could not be verified. Waiting for the server safety rollback.');
  assert.equal(msgEl['data-state'], 'warning');
  assert.equal(msgEl.role, 'status');

  context.hideHostRollbackBanner(true);
  rb.statusUnknown = false;
  applyResponse = {ok: false, status: 500, json: async () => null};
  await context.applyHostWithRollback({kind: 'firewall', applyUrl: '/apply2', commitUrl: '/commit2',
    body: {ruleset: 'nft add rule x'}, msgEl});
  assert.equal(msgEl.textContent, 'api-msg:500');
  assert.equal(msgEl['data-state'], 'error');
  assert.equal(msgEl.role, 'alert');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
