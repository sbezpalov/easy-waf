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

func TestPanelUsersControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute panel users regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", panelUsersTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("panel users control: %v\n%s", err, output)
	}
}

const panelUsersTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  async function loadPanelUsers(');
const end = page.indexOf('  let totpGeneration = 0;', start);
assert.ok(start >= 0 && end > start, 'panel users region is missing');
const esc = value => String(value)
  .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
const users = [
  {username: 'admin', role: 'admin', totp_enabled: true},
  {username: 'a"<', role: 'viewer', must_change_password: true},
];
const groups = {'.pu-role': [], '.pu-reset': [], '.pu-2fa': [], '.pu-del': []};
const box = {innerHTML: '', textContent: '', attrs: {},
  setAttribute(name, value) {this.attrs[name] = value;},
  querySelectorAll: selector => groups[selector] || []};
const notices = [], otpCalls = [], focused = [], requests = [];
let confirmResult = true;
let responder = async () => ({ok: true, status: 200, json: async () => users});
const context = {
  esc,
  hdr: () => ({'X-Test': '1'}),
  toast: (...args) => notices.push(args),
  apiMessage: async r => 'api-error-' + r.status,
  confirmDialog: async (message, opts) => {confirmResult = true; return true},
  withFocusableBusy: (btn, fn) => fn(),
  oneTimeCredentialDialog: (...args) => otpCalls.push(args),
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    return responder(url, opts.method || 'GET');
  },
  document: {getElementById: id => {
    if (id === 'pu-table') return box;
    if (id === 'btn-pu-create') return {focus: () => focused.push('create')};
    return null;
  }},
};
vm.createContext(context);
const stateViewStart = page.indexOf('  function stateView(');
const tableStateEnd = page.indexOf('  // Semantic inline feedback', stateViewStart);
assert.ok(stateViewStart >= 0 && tableStateEnd > stateViewStart, 'state helpers are missing');
vm.runInContext(page.slice(stateViewStart, tableStateEnd), context);
vm.runInContext(page.slice(start, end), context);
const lastRequest = () => requests[requests.length - 1];

async function run() {
  const loading = context.loadPanelUsers();
  assert.match(box.innerHTML, /data-state="loading">Loading panel users/);
  assert.equal(box.attrs.role, 'status');
  await loading;
  assert.equal(requests.length, 1);
  assert.deepEqual([lastRequest().url, lastRequest().method],
    ['/api/v1/panel-users', 'GET']);
  assert.ok(box.innerHTML.includes('<td>a&quot;&lt;</td>'), 'username is escaped');
  assert.ok(box.innerHTML.includes('value="admin" selected'), 'admin role selected');
  assert.ok(box.innerHTML.includes('must change password'), 'must-change flag shown');
  assert.ok(box.innerHTML.includes(', 2FA on'), '2FA flag shown');
  assert.ok(box.innerHTML.includes('pu-2fa'), '2FA reset button rendered');

  responder = async () => ({ok: false, status: 403, json: async () => null});
  await context.loadPanelUsers();
  assert.match(box.innerHTML, /data-state="error">api-error-403/);
  assert.equal(box.attrs.role, 'alert');

  responder = async () => ({ok: true, status: 200, json: async () => []});
  await context.loadPanelUsers();
  assert.match(box.innerHTML, /data-state="empty">No panel users found/);
  assert.equal(box.attrs.role, 'status');

  responder = async () => ({ok: true, status: 200, json: async () => ({})});
  await context.loadPanelUsers();
  assert.match(box.innerHTML, /data-state="error">The panel users API returned an invalid response/);
  assert.equal(box.attrs.role, 'alert');

  responder = async () => {throw Error('offline')};
  await context.loadPanelUsers();
  assert.match(box.innerHTML, /data-state="error">Could not load panel users/);
  assert.equal(box.attrs.role, 'alert');
  responder = async () => ({ok: true, status: 200, json: async () => users});

  const sel = {dataset: {user: 'admin'}, value: 'viewer'};
  groups['.pu-role'] = [sel];
  await context.loadPanelUsers();
  requests.length = 0; notices.length = 0;
  await sel.onchange();
  const patch = requests.find(r => r.method === 'PATCH');
  assert.equal(patch.url, '/api/v1/panel-users/admin');
  assert.equal(patch.body, '{"role":"viewer"}');
  assert.deepEqual(notices[0], ['Role updated.', 'ok']);
  assert.ok(requests.some(r => r.method === 'GET'), 'table reloads after role change');

  responder = async () => ({ok: false, status: 400, json: async () => null});
  requests.length = 0; notices.length = 0;
  await sel.onchange();
  assert.deepEqual(notices[0], ['api-error-400', 'err']);
  responder = async () => ({ok: true, status: 200, json: async () => users});

  const replacement = {dataset: {user: 'bob'}, focus: () => focused.push('replacement')};
  const reset = {dataset: {user: 'bob'}};
  groups['.pu-reset'] = [replacement, reset];
  await context.loadPanelUsers();
  responder = async (url, method) => method === 'POST'
    ? {ok: true, status: 200, json: async () => ({username: 'bob', temporary_password: 'tmp-secret'})}
    : {ok: true, status: 200, json: async () => users};
  await reset.onclick();
  assert.deepEqual(otpCalls[0], ['bob', 'tmp-secret', reset]);
  assert.ok(focused.includes('replacement'), 'focus restored after reload');

  responder = async (url, method) => method === 'POST'
    ? {ok: true, status: 200, json: async () => ({username: 'bob'})}
    : {ok: true, status: 200, json: async () => users};
  requests.length = 0; notices.length = 0;
  await reset.onclick();
  assert.deepEqual(notices[0],
    ['The server returned an invalid temporary password response.', 'err']);
  assert.equal(requests.filter(r => r.method === 'POST').length, 1);

  const del = {dataset: {user: 'bob'}};
  groups['.pu-del'] = [del];
  await context.loadPanelUsers();
  responder = async () => ({ok: true, status: 200, json: async () => users});
  requests.length = 0; focused.length = 0;
  await del.onclick();
  const remove = requests.find(r => r.method === 'DELETE');
  assert.equal(remove.url, '/api/v1/panel-users/bob');
  assert.ok(focused.includes('create'), 'create button focused after delete');

  const twofa = {dataset: {user: 'admin'}};
  groups['.pu-2fa'] = [twofa];
  await context.loadPanelUsers();
  requests.length = 0;
  await twofa.onclick();
  assert.equal(requests.find(r => r.method === 'DELETE').url,
    '/api/v1/panel-users/admin/totp');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
