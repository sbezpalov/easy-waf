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

func TestNetworkTabControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute network tab regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", networkTabControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Network tab control: %v\n%s", err, output)
	}
}

const networkTabControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  function formatNetOverview(ov) {');
const end = page.indexOf('  document.getElementById(\'btn-net-firewall-apply\').onclick', start);
assert.ok(start >= 0 && end > start, 'network tab region is missing');
const regionEnd = page.indexOf('  };', end) + '  };'.length;
const elements = {};
const requests = [], applies = [], rollbacks = [], updates = [];
const hostRollback = {kind: null, statusUnknown: false};
const net = {hostname: 'waf-box', ntp_synced: 'yes', dns: ['10.0.0.2'],
  links: [{ifname: 'ens18', operstate: 'up'}],
  addresses: [{ifname: 'ens18', addr_info: [{local: '192.168.1.2', family: 'inet', prefixlen: 24}]}],
  routes: [{dst: '', gateway: '192.168.1.1', dev: 'ens18'}],
  netplan_files: [{path: '/etc/netplan/99-easy-waf.yaml', content: 'NETPLAN-YAML'}],
  managed_netplan_state: 'present'};
const firewall = {managed_ruleset: 'FIREWALL-RULES'};
const api = {net, firewall, failNet: false, failFirewall: false, absentNetplan: false};
const makeNode = tag => ({tagName: tag, style: {}, dataset: {}, attrs: {},
  textContent: '', value: '', defaultValue: '', disabled: false, hidden: false,
  setAttribute(n, v) {this.attrs[n] = v}, removeAttribute(n) {delete this.attrs[n]},
  getAttribute(n) {return this.attrs[n]}});
const el = id => elements[id] ||= makeNode('div');
const context = {
  hostRollback,
  formatHostTime: s => 'FT[' + s + ']',
  hdr: () => ({'X-Test': '1'}),
  apiMessage: async r => 'api-msg:' + r.status,
  toast: () => {},
  withBusy: (btn, fn) => fn(),
  confirmDialog: async () => true,
  refreshHostRollbackStatus: async () => {rollbacks.push('refresh')},
  updateHostRollbackApplyButtons: () => updates.push('update'),
  applyHostWithRollback: async (opts) => {applies.push(opts)},
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET'});
    const ok = r => Promise.resolve({ok: true, status: 200, json: async () => r, text: async () => JSON.stringify(r)});
    const bad = () => Promise.resolve({ok: false, status: 400, json: async () => null, text: async () => '"bad"'});
    if (url === '/api/v1/host/network') return api.failNet ? bad() : ok(api.net);
    if (url === '/api/v1/host/firewall') return api.failFirewall ? bad() : ok(api.firewall);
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
  await context.loadNetworkTab();
  const overview = el('net-overview').textContent;
  assert.ok(overview.includes('Hostname: waf-box'), 'hostname line renders');
  assert.ok(overview.includes('DNS: 10.0.0.2'), 'dns line renders');
  assert.ok(overview.includes('Interface ens18: up'), 'link line renders');
  assert.ok(overview.includes('ens18 inet 192.168.1.2/24'), 'address line renders');
  assert.ok(overview.includes('Route: default via 192.168.1.1 dev ens18'), 'route line renders');
  assert.equal(el('net-overview').getAttribute('data-state'), undefined);
  assert.equal(el('net-netplan-yaml').value, 'NETPLAN-YAML', 'managed netplan fills the editor');
  assert.equal(el('net-netplan-yaml').defaultValue, 'NETPLAN-YAML');
  assert.equal(el('net-netplan-source').textContent, '');
  assert.equal(el('net-netplan-source').getAttribute('data-state'), undefined);
  assert.equal(el('net-firewall-rules').value, 'FIREWALL-RULES', 'managed ruleset fills the editor');
  assert.equal(el('net-firewall-load-status').textContent, '');
  assert.equal(el('net-firewall-load-status').getAttribute('data-state'), undefined);
  assert.match(el('network-loaded-at').textContent, /^Loaded at /);
  assert.deepEqual(updates, ['update'], 'apply buttons refreshed after the load');

  api.absentNetplan = true;
  api.net = Object.assign({}, net, {netplan_files: [], managed_netplan_state: 'absent'});
  await context.loadNetworkTab();
  assert.equal(el('net-netplan-source').textContent,
    'The managed file does not exist yet. Applying creates it.');
  assert.equal(el('net-netplan-source').getAttribute('data-state'), 'info');
  api.absentNetplan = false;
  api.net = net;

  api.failNet = true;
  await context.loadNetworkTab();
  assert.equal(el('net-overview').textContent,
    'Network configuration could not be loaded. api-msg:400');
  assert.equal(el('net-overview').getAttribute('data-state'), 'error');
  assert.equal(el('net-overview').getAttribute('role'), 'alert');
  assert.match(el('network-loaded-at').textContent, /^Partial data at /);
  api.failNet = false;

  api.failFirewall = true;
  await context.loadNetworkTab();
  assert.equal(el('net-firewall-load-status').textContent,
    'Firewall configuration could not be loaded. api-msg:400');
  assert.equal(el('net-firewall-load-status').getAttribute('data-state'), 'error');
  assert.equal(el('net-firewall-load-status').getAttribute('role'), 'alert');
  api.failFirewall = false;

  api.firewall = {};
  await context.loadNetworkTab();
  assert.equal(el('net-firewall-load-status').textContent,
    'The current managed firewall file could not be read. The editor may show an earlier configuration.');
  assert.equal(el('net-firewall-load-status').getAttribute('data-state'), 'warning');
  assert.equal(el('net-firewall-load-status').getAttribute('role'), 'status');
  api.firewall = firewall;

  hostRollback.kind = 'netplan';
  applies.length = 0;
  const netplanBtn = elements['btn-net-netplan-apply'];
  await netplanBtn.onclick();
  assert.equal(applies.length, 0, 'pending rollback blocks the netplan apply');
  hostRollback.kind = null;
  hostRollback.statusUnknown = true;
  await elements['btn-net-firewall-apply'].onclick();
  assert.equal(applies.length, 0, 'unknown rollback status blocks the firewall apply');
  hostRollback.statusUnknown = false;

  el('net-netplan-yaml').value = 'MY-NETPLAN';
  await netplanBtn.onclick();
  assert.equal(applies.length, 1);
  assert.equal(applies[0].kind, 'netplan');
  assert.equal(applies[0].applyUrl, '/api/v1/host/network/netplan/apply');
  assert.equal(applies[0].commitUrl, '/api/v1/host/network/netplan/commit');
  assert.equal(JSON.stringify(applies[0].body), JSON.stringify({yaml: 'MY-NETPLAN', rollback_seconds: 90}));
  assert.equal(applies[0].msgEl, el('net-netplan-msg'));

  el('net-firewall-rules').value = 'MY-RULES';
  await elements['btn-net-firewall-apply'].onclick();
  assert.equal(applies.length, 2);
  assert.equal(applies[1].kind, 'firewall');
  assert.equal(applies[1].applyUrl, '/api/v1/host/firewall/apply-rollback');
  assert.equal(applies[1].commitUrl, '/api/v1/host/firewall/commit');
  assert.equal(JSON.stringify(applies[1].body), JSON.stringify({ruleset: 'MY-RULES', rollback_seconds: 90}));
  assert.equal(applies[1].msgEl, el('net-firewall-msg'));
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
