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

func TestUsersAdminControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute users admin regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", usersAdminTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("users admin control: %v\n%s", err, output)
	}
}

const usersAdminTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf("  document.getElementById('btn-pu-create').onclick");
const end = page.indexOf("  document.getElementById('btn-apps-refresh').onclick", start);
assert.ok(start >= 0 && end > start, 'users admin region is missing');
const elements = {};
const notices = [], otpCalls = [], requests = [], focused = [];
let reloads = 0;
let responder = async () => ({ok: true, status: 200, json: async () => null});
const el = id => elements[id] ||= {textContent: '', value: ''};
const createBtn = {focus: () => focused.push('create')};
const context = {
  loadPanelUsers: async () => {reloads++},
  oneTimeCredentialDialog: (...args) => otpCalls.push(args),
  withFocusableBusy: (btn, fn) => fn(),
  hdr: () => ({'X-Test': '1'}),
  toast: (...args) => notices.push(args),
  apiMessage: async r => 'api-error-' + r.status,
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    return responder(url, opts.method || 'GET');
  },
  document: {getElementById: id => {
    if (id === 'btn-pu-create') return createBtn;
    return el(id);
  }},
};
vm.createContext(context);
vm.runInContext(page.slice(start, end), context);
const create = () => context.document.getElementById('btn-pu-create');

async function run() {
  el('pu-new-name').value = '  alice  ';
  el('pu-new-role').value = 'viewer';
  responder = async () => ({ok: true, status: 200,
    json: async () => ({username: 'alice', temporary_password: 'tmp-pass'})});
  await create().onclick();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, '/api/v1/panel-users');
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].body, '{"username":"alice","role":"viewer"}',
    'username is trimmed before submit');
  assert.deepEqual(otpCalls[0], ['alice', 'tmp-pass', create()],
    'temporary password is shown once via the one-time dialog');
  assert.equal(el('pu-new-name').value, '', 'form resets after creation');
  assert.equal(reloads, 1, 'users table reloads after creation');
  assert.deepEqual(focused, ['create'], 'focus returns to the create button');

  requests.length = 0; notices.length = 0; otpCalls.length = 0; reloads = 0;
  responder = async () => ({ok: false, status: 409, json: async () => null});
  await create().onclick();
  assert.deepEqual(notices[0], ['api-error-409', 'err']);
  assert.equal(otpCalls.length, 0, 'no dialog on API error');
  assert.equal(reloads, 0, 'no reload on API error');

  requests.length = 0; notices.length = 0;
  responder = async () => ({ok: true, status: 200, json: async () => ({username: 'alice'})});
  await create().onclick();
  assert.deepEqual(notices[0],
    ['The server returned an invalid temporary password response.', 'err']);
  assert.equal(otpCalls.length, 0, 'no dialog on invalid response');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
