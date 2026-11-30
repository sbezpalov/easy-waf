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

func TestCrowdSecControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if nil != err {
		t.Skip("Node.js is required to execute CrowdSec regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", crowdSecControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("CrowdSec control: %v\n%s", err, output)
	}
}

const crowdSecControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const esc = value => String(value)
  .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
const elements = {};
const wrapListeners = {};
const states = [], notices = [], requests = [], confirms = [], sessions = [];
let confirmResult = true;
let responder = async () => ({ok: true, status: 200, text: async () => '[]', json: async () => ({})});
const el = id => elements[id] ||= {textContent: '', value: '', innerHTML: '', className: '',
  setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];},
  addEventListener: (n, fn) => {wrapListeners[n] = fn}};
const context = {
  esc,
  setTok: v => context.tok = v,
  tok: 'x',
  refreshSession: () => sessions.push('refresh'),
  tableState: (b, state, opts) => states.push([state, opts && opts.message]),
  apiMessage: async r => 'api-error-' + r.status,
  formatHostTime: v => 'T(' + v + ')',
  csOut: undefined,
  loadCrowdsecDecisionsTable: undefined,
  confirmDialog: async (m, o) => {confirms.push([m, JSON.stringify(o)]); return confirmResult},
  withBusy: (btn, fn) => fn(),
  toast: (...a) => notices.push(a),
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
const statusStart = page.indexOf('  function csOut(obj) {');
const statusEnd = page.indexOf('  let fail2banGeneration = 0;', statusStart);
assert.ok(statusStart >= 0 && statusEnd > statusStart, 'crowdsec status region is missing');
vm.runInContext(page.slice(statusStart, statusEnd), context);
const actionsStart = page.indexOf("  document.getElementById('btn-cs-ping').onclick");
const actionsEnd = page.indexOf('  let managementTLSGeneration = 0;', actionsStart);
assert.ok(actionsStart >= 0 && actionsEnd > actionsStart, 'crowdsec actions region is missing');
vm.runInContext(page.slice(actionsStart, actionsEnd), context);
const decisions = [
  {id: 5, value: '1.2.3.4', type: 'whitelist', scenario: 'manual', duration: 'permanent', expires_at: 'never'},
  {id: 7, value: '9.9.9.9', type: 'Ban', scenario: 'ssh', duration: '4h', until: 'soon'},
];

async function run() {
  context.csOut({a: 1});
  assert.equal(el('crowdsec-out').textContent, '{\n  "a": 1\n}');
  context.csOut('plain');
  assert.equal(el('crowdsec-out').textContent, 'plain');

  responder = async () => ({ok: false, status: 401, text: async () => '', json: async () => null});
  await context.loadCrowdsecDecisionsTable();
  assert.equal(context.tok, '', '401 clears the token');
  assert.deepEqual(sessions, ['refresh']);

  sessions.length = 0;
  responder = async () => ({ok: false, status: 403, text: async () => '', json: async () => null});
  await context.loadCrowdsecDecisionsTable();
  assert.deepEqual(sessions, ['refresh']);
  assert.equal(context.tok, '', '403 keeps the token');

  responder = async () => ({ok: false, status: 500, text: async () => '', json: async () => null});
  await context.loadCrowdsecDecisionsTable();
  assert.deepEqual(states[states.length - 1], ['error', 'api-error-500']);

  responder = async () => ({ok: true, status: 200, text: async () => 'not json', json: async () => null});
  await context.loadCrowdsecDecisionsTable();
  assert.deepEqual(states[states.length - 1], ['error', 'Invalid JSON from decisions API']);

  responder = async () => ({ok: true, status: 200, text: async () => '[]', json: async () => null});
  await context.loadCrowdsecDecisionsTable();
  assert.deepEqual(states[states.length - 1], ['empty', 'No active decisions (or LAPI not connected).']);

  responder = async () => ({ok: true, status: 200,
    text: async () => JSON.stringify({data: decisions}), json: async () => null});
  await context.loadCrowdsecDecisionsTable();
  assert.ok(el('cs-decisions-table-wrap').innerHTML.includes('data-wl="1"'));
  assert.ok(el('cs-decisions-table-wrap').innerHTML.includes('>Remove<'));
  assert.ok(el('cs-decisions-table-wrap').innerHTML.includes('>Unban<'));
  assert.ok(el('cs-decisions-table-wrap').innerHTML.includes('T(never)'));

  requests.length = 0;
  responder = async () => ({ok: true, status: 200,
    text: async () => JSON.stringify(decisions), json: async () => ({pong: true})});
  await el('btn-cs-ping').onclick();
  assert.equal(requests[0].url, '/api/v1/integrations/crowdsec');
  assert.equal(el('crowdsec-out').textContent, '{\n  "pong": true\n}');

  requests.length = 0;
  await el('btn-cs-dec').onclick();
  assert.equal(requests.length, 1, 'refresh loads the decisions table');

  requests.length = 0; confirms.length = 0; notices.length = 0;
  const wlBtn = {getAttribute: n => n === 'data-id' ? '5' : n === 'data-wl' ? '1' : '1.2.3.4'};
  await wrapListeners.click({target: {closest: s => s === 'button.cs-unban' ? wlBtn : null}});
  assert.equal(confirms[0][0], 'Remove whitelist entry for 1.2.3.4? Decision ID: 5');
  assert.equal(confirms[0][1], JSON.stringify({danger: true, okLabel: 'Remove'}));
  const del = requests.find(r => r.method === 'DELETE');
  assert.equal(del.url, '/api/v1/integrations/crowdsec/decisions/5');
  assert.deepEqual(notices[0], ['Decision removed.', 'ok']);
  assert.ok(requests.some(r => r.method === 'GET'), 'table reloads after removal');

  requests.length = 0; confirms.length = 0;
  confirmResult = false;
  await wrapListeners.click({target: {closest: s => s === 'button.cs-unban' ? wlBtn : null}});
  confirmResult = true;
  assert.equal(requests.filter(r => r.method === 'DELETE').length, 0,
    'cancelled remove sends no delete');

  requests.length = 0; notices.length = 0;
  responder = async (url, method) => method === 'DELETE'
    ? {ok: false, status: 404, text: async () => '', json: async () => null}
    : {ok: true, status: 200, text: async () => JSON.stringify(decisions), json: async () => null};
  await wrapListeners.click({target: {closest: s => s === 'button.cs-unban' ? wlBtn : null}});
  assert.deepEqual(notices[0], ['api-error-404', 'err']);
  assert.equal(el('cs-decisions-msg').textContent, 'api-error-404');
  assert.equal(el('cs-decisions-msg')['data-state'], 'error');
  assert.equal(el('cs-decisions-msg').role, 'alert');

  requests.length = 0;
  await el('btn-cs-allow').onclick();
  assert.equal(el('cs-allow-msg').textContent, 'Enter an IP address.');
  assert.equal(el('cs-allow-msg')['data-state'], 'warning');
  assert.equal(el('cs-allow-msg').role, 'status');
  el('cs-allow-ip').value = ' 3.3.3.3 ';
  el('cs-allow-reason').value = '';
  responder = async (url, method) => method === 'POST'
    ? {ok: true, status: 200, text: async () => '', json: async () => null}
    : {ok: true, status: 200, text: async () => JSON.stringify(decisions), json: async () => null};
  await el('btn-cs-allow').onclick();
  const allow = requests.find(r => r.method === 'POST');
  assert.equal(allow.body, '{"ip":"3.3.3.3","type":"whitelist","duration":"permanent",' +
    '"reason":"manual allowlist from UI"}');
  assert.equal(el('cs-allow-msg').textContent, 'Whitelist submitted.');
  assert.equal(el('cs-allow-msg')['data-state'], 'success');
  assert.equal(el('cs-allow-ip').value, '', 'allow form resets');

  requests.length = 0; notices.length = 0;
  el('cs-ban-ip').value = '4.4.4.4';
  el('cs-ban-duration').value = '48h';
  el('cs-ban-reason').value = ' scanner ';
  await el('btn-cs-ban').onclick();
  const ban = requests.find(r => r.method === 'POST');
  assert.equal(ban.body, '{"ip":"4.4.4.4","type":"ban","duration":"48h","reason":"scanner"}');
  assert.deepEqual(notices[0], ['Ban submitted.', 'ok']);
  assert.equal(el('cs-ban-msg').textContent, 'Ban submitted.');
  assert.equal(el('cs-ban-msg')['data-state'], 'success');
  assert.equal(el('cs-ban-msg').role, 'status');
  assert.equal(el('cs-ban-ip').value, '', 'ban form resets');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
