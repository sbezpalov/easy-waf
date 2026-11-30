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

func TestFail2BanControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute Fail2Ban regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", fail2BanControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Fail2Ban control: %v\n%s", err, output)
	}
}

const fail2BanControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  let fail2banGeneration = 0;');
const end = page.indexOf("  document.getElementById('btn-cs-ping').onclick", start);
assert.ok(start >= 0 && end > start, 'Fail2Ban region is missing');
const esc = value => String(value)
  .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
const elements = {};
const wrapListeners = {};
const states = [], requests = [], confirms = [];
let confirmResult = true, confirmSideEffect = null;
let responder = async () => ({ok: true, status: 200, json: async () => null});
const el = id => elements[id] ||= {textContent: '', value: '', innerHTML: '',
  disabled: false, className: '',
  setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];},
  addEventListener: (n, fn) => {wrapListeners[n] = fn}};
const context = {
  sessionGeneration: 7,
  esc, formatHostTime: () => '2026-11-30 12:00:00 UTC',
  tableState: (b, state, opts) => states.push([state, opts && opts.message]),
  confirmDialog: async (m, o) => {confirms.push([m, o]); if (confirmSideEffect) await confirmSideEffect(); return confirmResult},
  withFocusableBusy: (btn, fn) => fn(),
  hdr: () => ({'X-Test': '1'}),
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    return responder(url, opts.method || 'GET');
  },
  document: {getElementById: id => el(id)},
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
vm.runInContext(page.slice(start, end), context);
const jails = {status: {running: true, message: 'pong'}, jails: [
  {name: 'ssh', banned_ips: ['1.2.3.4', '5.6.7.8']},
  {name: 'nginx', banned_ips: []},
  {name: 'broken', unavailable: true},
]};

async function run() {
  responder = async () => ({ok: true, status: 200, json: async () => jails});
  await context.loadFail2banOverview();
  assert.equal(el('f2b-status-msg').textContent,
    'Daemon: running (pong) Some jail details are unavailable. Refresh jails to retry.');
  assert.equal(el('f2b-status-msg')['data-state'], 'warning');
  assert.equal(el('f2b-status-msg').role, 'status');
  assert.equal(el('f2b-loaded-at').textContent, 'Loaded at 2026-11-30 12:00:00 UTC');
  assert.ok(el('f2b-unban-jail').innerHTML.includes('value="ssh"'));
  assert.ok(!el('f2b-unban-jail').innerHTML.includes('broken'), 'unavailable jail is not selectable');
  assert.equal(el('f2b-unban-jail').disabled, false);
  assert.ok(el('f2b-jails-wrap').innerHTML.includes('f2b-unban-row'), 'unban buttons per IP');
  assert.ok(el('f2b-jails-wrap').innerHTML.includes('Unavailable'));

  responder = async () => ({ok: true, status: 200, json: async () => ({status: {running: false}, jails: []})});
  await context.loadFail2banOverview();
  assert.equal(el('f2b-status-msg').textContent, 'Daemon: not running');
  assert.equal(el('f2b-status-msg')['data-state'], 'warning');
  assert.equal(el('f2b-unban-jail').disabled, true);
  assert.deepEqual(states[states.length - 1], ['error', 'Jail details unavailable.']);

  responder = async () => ({ok: true, status: 200,
    json: async () => ({status: {running: true}, jails: []})});
  await context.loadFail2banOverview();
  assert.deepEqual(states[states.length - 1], ['empty', 'No jails configured.']);

  states.length = 0;
  responder = async () => ({ok: true, status: 200, json: async () => ({status: {running: true}})});
  await context.loadFail2banOverview();
  assert.equal(el('f2b-status-msg').textContent, 'Jail list unavailable. Select Refresh jails to retry.');
  assert.equal(el('f2b-status-msg')['data-state'], 'error');
  assert.equal(el('f2b-status-msg').role, 'alert');
  assert.equal(el('f2b-loaded-at').textContent, 'Not loaded');
  assert.deepEqual(states[states.length - 1], ['error', 'Invalid jail list']);

  el('f2b-status-msg').textContent = '';
  responder = async () => {context.sessionGeneration++; return {ok: true, status: 200, json: async () => jails}};
  await context.loadFail2banOverview();
  assert.equal(el('f2b-status-msg').textContent, 'Loading Fail2Ban jails…',
    'stale session renders nothing');
  assert.equal(el('f2b-status-msg')['data-state'], 'info');

  const btn = {getAttribute: n => n === 'data-jail' ? 'ssh' : '1.2.3.4'};
  responder = async (url, method) => method === 'POST'
    ? {ok: true, status: 200, text: async () => ''}
    : {ok: true, status: 200, json: async () => jails};
  requests.length = 0;
  await wrapListeners.click({target: {closest: s => s === 'button.f2b-unban-row' ? btn : null}});
  assert.deepEqual(confirms[0][0], 'Unban 1.2.3.4 from jail ssh?');
  assert.equal(JSON.stringify(confirms[0][1]), JSON.stringify({okLabel: 'Unban'}));
  const unban = requests.find(r => r.method === 'POST');
  assert.equal(unban.url, '/api/v1/integrations/fail2ban/unban');
  assert.equal(unban.body, '{"jail":"ssh","ip":"1.2.3.4"}');
  assert.equal(el('f2b-unban-msg').textContent, 'Unban OK.');
  assert.equal(el('f2b-unban-msg')['data-state'], 'success');
  assert.equal(el('f2b-unban-msg').role, 'status');

  requests.length = 0;
  confirmSideEffect = () => context.loadFail2banOverview();
  await wrapListeners.click({target: {closest: s => s === 'button.f2b-unban-row' ? btn : null}});
  confirmSideEffect = null;
  assert.equal(el('f2b-unban-msg').textContent,
    'The jail list changed. Review it before unbanning.');
  assert.equal(el('f2b-unban-msg')['data-state'], 'warning');
  assert.equal(requests.filter(r => r.method === 'POST').length, 0,
    'generation change blocks the unban post');

  requests.length = 0;
  el('f2b-unban-jail').value = 'ssh';
  el('f2b-unban-ip').value = ' 9.9.9.9 ';
  await el('btn-f2b-unban').onclick();
  assert.equal(JSON.parse(requests.find(r => r.method === 'POST').body).ip, '9.9.9.9');
  assert.equal(el('f2b-unban-ip').value, '', 'IP field resets after unban');

  requests.length = 0;
  el('f2b-unban-jail').value = '';
  await el('btn-f2b-unban').onclick();
  assert.equal(el('f2b-unban-msg').textContent, 'Select jail and enter IP.');
  assert.equal(el('f2b-unban-msg')['data-state'], 'warning');
  assert.equal(requests.filter(r => r.method === 'POST').length, 0);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
