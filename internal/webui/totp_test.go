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

func TestTOTPSetupControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute TOTP setup regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", totpSetupTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("TOTP setup control: %v\n%s", err, output)
	}
}

const totpSetupTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf("  document.getElementById('btn-totp-setup').onclick");
const end = page.indexOf("  document.getElementById('btn-pu-create').onclick", start);
assert.ok(start >= 0 && end > start, 'TOTP setup region is missing');
const elements = {};
const focused = [], notices = [], calls = [], requests = [], confirms = [];
let confirmResult = true;
let responder = async () => ({ok: true, status: 200, json: async () => null});
const element = id => {
  const classes = new Set();
  return {
    classes, textContent: '', value: '', href: '',
    classList: {
      add: c => classes.add(c),
      remove: c => classes.delete(c),
      toggle: (c, on) => {(on === undefined ? !classes.has(c) : on) ? classes.add(c) : classes.delete(c)},
      contains: c => classes.has(c),
    },
    focus: () => focused.push(id),
    removeAttribute: name => {elements[id]['attr-' + name] = null},
  };
};
const context = {
  totpGeneration: 0,
  clearTOTPSecrets: () => {calls.push('clear'); context.totpGeneration++},
  renderTOTPStatus: on => calls.push('status:' + on),
  hdr: () => ({'X-Test': '1'}),
  toast: (...args) => notices.push(args),
  apiMessage: async r => 'api-error-' + r.status,
  confirmDialog: async (message, opts) => {confirms.push([message, opts]); return confirmResult},
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    return responder(url, opts.method || 'GET');
  },
  document: {getElementById: id => elements[id] ||= element(id)},
};
vm.createContext(context);
vm.runInContext(page.slice(start, end), context);
const last = () => requests[requests.length - 1];
const el = id => elements[id] ||= element(id);

async function run() {
  el('totp-setup-box').classes.add('hidden');
  responder = async () => ({ok: true, status: 200,
    json: async () => ({secret: 'SEC', otpauth_uri: 'otpauth://x'})});
  await context.document.getElementById('btn-totp-setup').onclick();
  assert.equal(last().url, '/api/v1/auth/totp/setup');
  assert.equal(last().method, 'POST');
  assert.equal(el('totp-secret').textContent, 'SEC');
  assert.equal(el('totp-uri').href, 'otpauth://x');
  assert.ok(!el('totp-setup-box').classes.has('hidden'));

  requests.length = 0; notices.length = 0; calls.length = 0;
  el('totp-setup-box').classes.add('hidden');
  responder = async () => ({ok: false, status: 400, json: async () => null});
  await context.document.getElementById('btn-totp-setup').onclick();
  assert.deepEqual(notices[0], ['api-error-400', 'err']);
  assert.ok(el('totp-setup-box').classes.has('hidden'), 'error leaves box hidden');
  assert.equal(calls.length, 0, 'error does not clear secrets');

  requests.length = 0; calls.length = 0;
  responder = async () => {context.totpGeneration++; return {ok: true, status: 200,
    json: async () => ({secret: 'STALE', otpauth_uri: 'otpauth://stale'})}};
  await context.document.getElementById('btn-totp-setup').onclick();
  assert.notEqual(el('totp-secret').textContent, 'STALE',
    'stale generation response is ignored');

  requests.length = 0; calls.length = 0;
  el('totp-code').value = ' 123456 ';
  el('totp-recovery').classes.add('hidden');
  el('btn-totp-dismiss').classes.add('hidden');
  responder = async () => ({ok: true, status: 200,
    json: async () => ({recovery_codes: ['c1', 'c2']})});
  await context.document.getElementById('btn-totp-enable').onclick();
  assert.equal(last().url, '/api/v1/auth/totp/enable');
  assert.equal(last().body, '{"code":"123456"}');
  assert.ok(calls.includes('clear'), 'enable clears the secrets');
  assert.ok(calls.includes('status:true'), 'enable renders TOTP status on');
  assert.ok(el('totp-recovery').textContent.startsWith('Recovery codes:'));
  assert.ok(el('totp-recovery').textContent.includes('c1\nc2'));
  assert.ok(!el('totp-recovery').classes.has('hidden'));
  assert.ok(!el('btn-totp-dismiss').classes.has('hidden'));

  calls.length = 0;
  responder = async () => {context.totpGeneration++; return {ok: true, status: 200,
    json: async () => ({recovery_codes: ['c1']})}};
  await context.document.getElementById('btn-totp-enable').onclick();
  assert.ok(!calls.includes('status:true'), 'stale enable response keeps status unchanged');

  calls.length = 0; focused.length = 0;
  await context.document.getElementById('btn-totp-dismiss').onclick();
  assert.ok(calls.includes('clear'), 'dismiss clears the secrets');
  assert.deepEqual(focused, ['btn-totp-disable'], 'dismiss focuses the disable button');

  requests.length = 0; calls.length = 0;
  confirmResult = false;
  await context.document.getElementById('btn-totp-disable').onclick();
  assert.equal(requests.length, 0, 'cancelled confirm sends no request');
  assert.equal(JSON.stringify(confirms[0][1]), JSON.stringify({danger: true, okLabel: 'Turn off'}));

  confirmResult = true;
  responder = async () => ({ok: true, status: 200, json: async () => null});
  await context.document.getElementById('btn-totp-disable').onclick();
  assert.equal(last().url, '/api/v1/auth/totp/disable');
  assert.ok(calls.includes('status:false'), 'disable renders TOTP status off');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
