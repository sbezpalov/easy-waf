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

func TestMCPPanelControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute MCP panel regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", mcpPanelControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("MCP panel control: %v\n%s", err, output)
	}
}

const mcpPanelControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  let mcpConnectionsGeneration = 0;');
const end = page.indexOf('  async function loadSystemTab()', start);
assert.ok(start >= 0 && end > start, 'mcp region is missing');
const elements = {};
const requests = [], toasts = [], replaced = [];
const location = {hash: '#tab-mcp', protocol: 'https:', origin: 'https://waf.local',
  replace: u => replaced.push(u)};
let currentRole = 'admin';
const api = {
  grants: {rows: []}, identity: {hostname: null}, decision: {redirect: null},
  settings: {mcp_allow_remote: true}, settingsPatch: {mcp_allow_remote: true},
  status: {active_state: 'active'},
};
const makeNode = tag => {
  const node = {tagName: tag, children: [], style: {}, dataset: {}, attrs: {},
    textContent: '', value: '', checked: false, disabled: false, hidden: false,
    className: '', type: '', onclick: null, onchange: null,
    setAttribute(n, v) {this.attrs[n] = v}, removeAttribute(n) {delete this.attrs[n]},
    getAttribute(n) {return this.attrs[n]},
    appendChild(c) {this.children.push(c); return c},
    append(...items) {for (const i of items) this.children.push(i)},
    prepend(...items) {this.children.unshift(...items)},
    replaceChildren() {this.children.length = 0},
    cloneNode() {return makeNode(this.tagName)},
    focus() {}};
  return node;
};
const el = id => elements[id] ||= makeNode('div');
const findButton = (root, text) => {
  const stack = [...root.children];
  while (stack.length) {
    const n = stack.shift();
    if (n && typeof n === 'object') {
      if (n.textContent === text && n.tagName === 'button') return n;
      stack.push(...(n.children || []));
    }
  }
  return null;
};
const context = {
  location, URL, URLSearchParams, esc: String,
  get currentRole() {return currentRole},
  formatHostTime: s => 'FT[' + s + ']',
  hdr: () => ({'X-Test': '1'}),
  apiMessage: async r => 'api-msg:' + r.status,
  toast: (m, kind) => toasts.push([m, kind]),
  withBusy: (btn, fn) => fn(),
  fetch: (url, opts = {}) => {
    const method = opts.method || 'GET';
    requests.push({url, method, body: opts.body});
    const ok = r => Promise.resolve({ok: true, status: 200, json: async () => r, text: async () => JSON.stringify(r)});
    const bad = () => Promise.resolve({ok: false, status: 400, json: async () => null, text: async () => '"bad"'});
    if (url === '/api/v1/integrations/mcp/grants' && method === 'GET') return api.grants.rows ? ok(api.grants.rows) : bad();
    if (url === '/api/v1/settings/management-identity') return ok(api.identity);
    if (url.startsWith('/api/v1/integrations/mcp/approve') || url.startsWith('/api/v1/integrations/mcp/deny')) {
      return api.decision.redirect ? ok({redirect: api.decision.redirect}) : bad();
    }
    if (url.startsWith('/api/v1/integrations/mcp/grants/')) return ok({});
    if (url === '/api/v1/settings' && method === 'PATCH') return ok(api.settingsPatch);
    if (url === '/api/v1/settings') return api.settings ? ok(api.settings) : bad();
    if (url === '/api/v1/integrations/mcp/status') return api.status ? ok(api.status) : bad();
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
vm.runInContext(page.slice(start, end), context);

async function run() {
  location.protocol = 'http:';
  await context.loadMCPConnections();
  assert.equal(el('mcp-connect-help').textContent, 'Open the panel over trusted HTTPS to connect a Gateway.');
  assert.match(el('mcp-grants').innerHTML, /data-state="empty">Approved connections require trusted HTTPS/);
  assert.equal(el('mcp-grants').attrs.role, 'status');
  location.protocol = 'https:';

  currentRole = 'viewer';
  await context.loadMCPConnections();
  assert.equal(el('mcp-connect-help').textContent, 'An administrator can approve and revoke diagnostic access.');
  assert.match(el('mcp-grants').innerHTML, /data-state="empty">Approved connections are available to administrators/);
  assert.equal(el('mcp-grants').attrs.role, 'status');
  currentRole = 'admin';

  api.grants = {rows: [{id: 'g1', name: 'OpenClaw', issuer: 'issuer-a',
    redirect_uri: 'https://gw.example/cb', approved_by: 'admin', status: 'connected',
    valid_until: '2030-01-01', last_used: '2029-06-01'}]};
  api.identity = {hostname: 'waf.example.com'};
  await context.loadMCPConnections();
  assert.equal(el('mcp-endpoint').textContent, 'https://waf.example.com/mcp',
    'management identity overrides the endpoint hostname');
  assert.ok(!el('mcp-copy').hidden);
  const textOf = n => typeof n === 'string' ? n : (n.textContent || '');
  const grantsText = el('mcp-grants').children.map(c => {
    if (typeof c === 'string') return c;
    return [c.textContent, ...(c.children || []).map(textOf)].join(' ');
  }).join(' ');
  assert.ok(grantsText.includes('OpenClaw'), 'grant row renders');
  assert.ok(grantsText.includes('Expires FT[2030-01-01]'), 'validity renders through the host clock');
  assert.ok(grantsText.includes('Connected'), 'status label renders');
  assert.ok(grantsText.includes('Last used FT[2029-06-01]'), 'last-used renders');
  const revoke = findButton(el('mcp-grants'), 'Revoke access');
  assert.ok(revoke, 'connected grant offers revocation');
  requests.length = 0;
  await revoke.onclick();
  assert.equal(requests[0].method, 'DELETE');
  assert.equal(requests[0].url, '/api/v1/integrations/mcp/grants/g1');
  assert.deepEqual(toasts[toasts.length - 1], ['Access revoked for OpenClaw.', 'ok']);

  location.hash = '#tab-mcp?client_name=OpenClaw&redirect_uri=https%3A%2F%2Fgw.example%2Fcb';
  api.decision = {redirect: 'https://gw.example/cb?code=abc'};
  await context.loadMCPConnections();
  assert.ok(!el('mcp-consent').hidden, 'consent panel opens for the callback query');
  assert.ok(el('mcp-consent-detail').textContent.includes('OpenClaw requests read-only access'));
  requests.length = 0;
  await el('mcp-approve').onclick();
  assert.equal(requests[0].url, '/api/v1/integrations/mcp/approve');
  assert.equal(requests[0].body,
    '{"query":"client_name=OpenClaw&redirect_uri=https%3A%2F%2Fgw.example%2Fcb","lifetime":"30d"}');
  assert.deepEqual(replaced[replaced.length - 1], 'https://gw.example/cb?code=abc',
    'approval redirects the gateway client');

  await context.loadMCPConnections();
  requests.length = 0;
  await el('mcp-deny').onclick();
  assert.equal(requests[0].url, '/api/v1/integrations/mcp/deny');
  assert.equal(requests[0].body,
    '{"query":"client_name=OpenClaw&redirect_uri=https%3A%2F%2Fgw.example%2Fcb"}');
  location.hash = '#tab-mcp';

  api.settings = {mcp_allow_remote: true};
  await context.loadMCPNetwork();
  assert.equal(el('mcp-local-only').checked, false, 'remote allowed leaves local-only unchecked');
  assert.equal(el('mcp-save-network').disabled, true, 'save stays disabled while unchanged');
  assert.equal(el('mcp-network-status').attrs['data-state'], undefined);
  assert.equal(el('mcp-network-status').attrs.role, 'status');
  el('mcp-local-only').checked = true;
  el('mcp-local-only').onchange();
  assert.equal(el('mcp-save-network').disabled, false, 'toggling enables save');
  api.settingsPatch = {mcp_allow_remote: false};
  requests.length = 0;
  await el('mcp-save-network').onclick();
  assert.equal(requests[0].method, 'PATCH');
  assert.equal(requests[0].body, '{"mcp_allow_remote":false}');
  assert.equal(el('mcp-local-only').checked, true, 'saved local-only sticks');
  assert.equal(el('mcp-network-status').textContent, 'Network access saved.');
  assert.equal(el('mcp-network-status').attrs['data-state'], 'success');

  api.settings = null;
  await context.loadMCPNetwork();
  assert.equal(el('mcp-network-status').textContent, 'Could not load network access. Reopen MCP to retry.');
  assert.equal(el('mcp-network-status').attrs['data-state'], 'error');
  assert.equal(el('mcp-network-status').attrs.role, 'alert');

  api.status = {active_state: 'active'};
  await context.loadMCPStatus();
  assert.equal(el('mcp-service-status').textContent, 'Running');
  assert.equal(el('mcp-service-status').attrs['data-state'], 'success');
  assert.equal(el('mcp-service-status').attrs.role, 'status');
  api.status = null;
  await context.loadMCPStatus();
  assert.equal(el('mcp-service-status').textContent, 'Could not check the service. Try refreshing.');
  assert.equal(el('mcp-service-status').attrs['data-state'], 'error');
  assert.equal(el('mcp-service-status').attrs.role, 'alert');
  el('mcp-service-status').textContent = 'sentinel';
  el('mcp-refresh').disabled = true;
  await context.loadMCPStatus();
  assert.equal(el('mcp-service-status').textContent, 'sentinel', 'busy refresh is a no-op');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
