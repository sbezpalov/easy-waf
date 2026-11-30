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

func TestSystemIdentityControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute system identity regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", systemIdentityControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("System identity control: %v\n%s", err, output)
	}
}

const systemIdentityControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  const identityField = id => document.getElementById(id);');
const end = page.indexOf('  refreshSession();', start) + '  refreshSession();'.length;
assert.ok(start >= 0 && end > start, 'system identity region is missing');
const elements = {};
const requests = [], confirms = [], sessions = [], created = [], revoked = [], clicked = [];
const location = {origin: 'https://waf.local'};
let confirmNext = true;
const identity = {hostname: 'waf.example.com', expires_at: '2031-01-01', sha256: 'abc123',
  certificate_pem: 'PEM-DATA'};
const api = {hostname: {hostname: 'waf-box'}, identity, failHostname: false, failIdentity: false};
const makeNode = tag => {
  const node = {tagName: tag, style: {}, dataset: {}, attrs: {},
    textContent: '', value: '', defaultValue: '', checked: false, disabled: false,
    hidden: false, href: '', className: '',
    setAttribute(n, v) {this.attrs[n] = v}, removeAttribute(n) {delete this.attrs[n]},
    click() {clicked.push(this)}};
  return node;
};
const el = id => elements[id] ||= makeNode('div');
URL.createObjectURL = blob => {created.push(blob); return 'blob:mock'};
URL.revokeObjectURL = url => revoked.push(url);
const context = {
  location, URL, URLSearchParams, setTimeout, clearTimeout,
  Blob: class Blob {constructor(parts, opts) {this.parts = parts; this.type = opts && opts.type}},
  managementTLSGeneration: 0,
  formatHostTime: s => 'FT[' + s + ']',
  hdr: (extra) => Object.assign({'X-Test': '1'}, extra || {}),
  apiMessage: async r => 'api-msg:' + r.status,
  confirmDialog: async (prompt, opts) => {confirms.push([prompt, opts]); return confirmNext},
  withBusy: (btn, fn) => fn(),
  refreshSession: () => sessions.push('refresh'),
  fetch: (url, opts = {}) => {
    const method = opts.method || 'GET';
    requests.push({url, method, body: opts.body, headers: opts.headers});
    const ok = r => Promise.resolve({ok: true, status: 200, json: async () => r, text: async () => JSON.stringify(r)});
    const bad = () => Promise.resolve({ok: false, status: 400, json: async () => null, text: async () => '"bad"'});
    if (url === '/api/v1/host/hostname' && method === 'GET') return api.failHostname ? bad() : ok(api.hostname);
    if (url === '/api/v1/host/hostname' && method === 'PUT') return ok({hostname: 'newbox'});
    if (url === '/api/v1/settings/management-identity' && method === 'GET') return api.failIdentity ? bad() : ok(api.identity);
    if (url === '/api/v1/settings/management-identity' && method === 'PUT') return ok(api.identity);
    if (url === '/api/v1/settings/management-identity' && method === 'DELETE') return ok({});
    return bad();
  },
  document: {getElementById: id => el(id), createElement: makeNode},
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
vm.runInContext(page.slice(start, end), context);

async function run() {
  assert.deepEqual(sessions, ['refresh'], 'region refreshes the session once at load');

  assert.equal(await context.loadSystemIdentity(), true);
  assert.equal(el('host-name').value, 'waf-box', 'hostname field filled');
  assert.equal(el('host-name').defaultValue, 'waf-box');
  assert.equal(el('host-name-save').disabled, false);
  assert.equal(el('mgmt-name').value, 'waf.example.com', 'management name filled');
  assert.equal(el('mgmt-identity-details').hidden, false, 'identity details shown');
  assert.equal(el('mgmt-identity-link').href, 'https://waf.example.com/');
  assert.equal(el('mgmt-identity-link').textContent, 'https://waf.example.com');
  assert.equal(el('mgmt-identity-mcp').textContent, 'https://waf.example.com/mcp');
  assert.equal(el('mgmt-identity-summary').textContent,
    'Expires FT[2031-01-01] · SHA-256 abc123');
  assert.equal(el('host-name-status').attrs['data-state'], undefined);
  assert.equal(el('host-name-status').attrs.role, 'status');
  assert.equal(el('mgmt-name-status').attrs['data-state'], undefined);

  api.failHostname = true;
  assert.equal(await context.loadSystemIdentity(), false, 'one failed identity request makes the combined load partial');
  assert.equal(el('host-name-status').textContent,
    'Could not load the current configuration. api-msg:400');
  assert.equal(el('host-name-status').attrs['data-state'], 'error');
  assert.equal(el('host-name-status').attrs.role, 'alert');
  assert.equal(el('mgmt-name-status').textContent, '', 'parallel identity load still succeeds');
  api.failHostname = false;
  assert.equal(await context.loadSystemIdentity(), true);
  assert.equal(el('host-name-save').disabled, false, 'successful load re-enables the save button');
  assert.equal(el('host-name-status').attrs['data-state'], undefined);

  el('host-name').value = ' NEWBOX ';
  confirmNext = true;
  requests.length = 0;
  await el('host-name-form').onsubmit({preventDefault() {}});
  assert.equal(requests[0].method, 'PUT');
  assert.equal(requests[0].url, '/api/v1/host/hostname');
  assert.equal(requests[0].body, '{"hostname":"newbox"}');
  assert.ok(confirms[confirms.length - 1][0].includes('Rename the Ubuntu host to newbox?'));
  assert.equal(el('host-name-status').textContent, 'Current Ubuntu hostname: newbox');
  assert.equal(el('host-name-status').attrs['data-state'], 'success');
  assert.equal(el('host-name').defaultValue, 'newbox');

  requests.length = 0;
  confirmNext = false;
  await el('host-name-form').onsubmit({preventDefault() {}});
  assert.equal(requests.length, 0, 'declined confirm sends no request');

  requests.length = 0;
  confirmNext = true;
  el('mgmt-name-form').onsubmit({preventDefault() {}});
  await new Promise(r => setTimeout(r, 0));
  assert.equal(requests[0].method, 'PUT');
  assert.equal(requests[0].url, '/api/v1/settings/management-identity');
  assert.equal(requests[0].headers['X-Identity-SHA256'], 'abc123');
  assert.equal(requests[0].body, '{"hostname":"waf.example.com","renew":false}');
  assert.equal(el('mgmt-name-status').textContent,
    'Certificate ready. Download it and configure trust on each connecting client.');
  assert.equal(el('mgmt-name-status').attrs['data-state'], 'success');
  assert.equal(el('mgmt-name-status').attrs.role, 'status');

  requests.length = 0;
  await el('mgmt-identity-renew').onclick();
  assert.equal(requests[0].body, '{"hostname":"waf.example.com","renew":true}');

  requests.length = 0;
  el('mgmt-identity-download').onclick();
  assert.equal(created.length, 1);
  assert.equal(created[0].parts[0], 'PEM-DATA');
  assert.equal(clicked[clicked.length - 1].download, 'waf.example.com.crt');
  await new Promise(r => setTimeout(r, 1100));
  assert.deepEqual(revoked, ['blob:mock'], 'object URL revoked after the download');

  requests.length = 0;
  await el('mgmt-identity-remove').onclick();
  assert.equal(requests[0].method, 'DELETE');
  assert.equal(requests[0].body, undefined);
  assert.equal(el('mgmt-identity-details').hidden, true, 'details hidden after removal');
  assert.equal(el('mgmt-name-status').textContent, 'DNS identity removed.');
  assert.equal(el('mgmt-name-status').attrs['data-state'], 'success');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
