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

func TestSecurityListsControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute security lists regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", securityListsControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Security lists control: %v\n%s", err, output)
	}
}

const securityListsControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf("  document.getElementById('btn-ipbl-fetch-cidrs-save').onclick");
const end = page.indexOf('  const listenModeEl = document.getElementById', start);
assert.ok(start >= 0 && end > start, 'security lists region is missing');
const elements = {};
const states = [], requests = [], confirms = [], toasts = [], pending = [];
const clicks = [], focuses = [], cidrsReloads = [], botReloads = [];
let confirmResult = true;
let responder = async () => ({ok: true, status: 200, json: async () => null, text: async () => ''});
const makeDelBtn = (idAttr, id, value) => ({getAttribute: n => n === idAttr ? id : value, onclick: null});
const ipblDelButtons = [makeDelBtn('data-ipbl-del', 'bl-1', '10.0.0.0/8')];
const uaDelButtons = [makeDelBtn('data-ua-del', 'ua-1', 'curl/8')];
const makeFeedEditBtn = id => ({getAttribute: n => n === 'data-feed-edit' ? id : '', onclick: null});
const feedEditButtons = [makeFeedEditBtn('f-disabled')];
const presetButton = {getAttribute: () => '1'};
const el = id => elements[id] ||= {textContent: '', value: '', innerHTML: '', className: '',
  disabled: false, checked: false,
  setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];},
  click: () => clicks.push(id), focus: () => focuses.push(id),
  querySelectorAll: sel => sel === '[data-ipbl-del]' ? ipblDelButtons
    : sel === '[data-ua-del]' ? uaDelButtons
    : sel === '[data-preset]' ? [presetButton]
    : sel === '[data-feed-edit]' ? feedEditButtons : []};
const context = {
  cachedSettings: null,
  parseIpblFetchCIDRsTextarea: () => ['10.0.0.0/8', '192.168.0.0/16'],
  loadIpblFetchCIDRsFromSettings: () => cidrsReloads.push(1),
  loadBotProtectionFromSettings: () => botReloads.push(1),
  tableState: (b, state, opts) => states.push([state, opts && opts.message]),
  statusBadge: (text, kind) => '[' + kind + ':' + text + ']',
  confirmProtectiveRuleChange: async (kind, value) => {confirms.push([kind, value]); return confirmResult},
  withFocusableBusy: (btn, fn) => fn(),
  markPendingApply: v => pending.push(v),
  toast: (m, kind) => toasts.push([m, kind]),
  hdr: () => ({'X-Test': '1'}),
  apiMessage: async r => 'api-msg:' + r.status,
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

async function run() {
  const blacklist = [
    {id: 'bl-1', cidr: '10.0.0.0/8', note: 'lab <b>', enabled: true},
    {id: 'bl-2', cidr: '203.0.113.0/24', note: 'spam', enabled: false},
  ];
  responder = async () => ({ok: true, status: 200, text: async () => JSON.stringify(blacklist)});
  await el('btn-ipbl-load').onclick();
  assert.equal(states[0][0], 'loading');
  assert.ok(el('ipbl-table').innerHTML.includes('10.0.0.0/8'));
  assert.ok(el('ipbl-table').innerHTML.includes('lab &lt;b>'), 'CIDR note is escaped');
  assert.ok(el('ipbl-table').innerHTML.includes('<td>no</td>'), 'disabled entry renders no');
  assert.ok(ipblDelButtons[0].onclick, 'delete button handler bound');

  requests.length = 0;
  await ipblDelButtons[0].onclick();
  assert.deepEqual(confirms[0], ['blacklist-delete', '10.0.0.0/8']);
  assert.equal(requests[0].method, 'DELETE');
  assert.equal(requests[0].url, '/api/v1/ipbl/local/bl-1');
  assert.deepEqual(pending[pending.length - 1], true);
  assert.ok(clicks.includes('btn-ipbl-load'), 'list reloads after delete');
  assert.ok(focuses.includes('btn-ipbl-load'));

  requests.length = 0;
  confirmResult = false;
  await ipblDelButtons[0].onclick();
  assert.equal(requests.filter(r => r.method === 'DELETE').length, 0, 'cancelled delete posts nothing');
  confirmResult = true;

  responder = async () => ({ok: false, status: 400, text: async () => '"nope"'});
  await ipblDelButtons[0].onclick();
  assert.equal(el('ipbl-msg').textContent, 'api-msg:400');
  assert.equal(el('ipbl-msg')['data-state'], 'error', 'delete failure is an error message');
  assert.equal(el('ipbl-msg').role, 'alert', 'errors use role=alert');
  assert.deepEqual(toasts[toasts.length - 1], ['api-msg:400', 'err']);

  requests.length = 0;
  el('ipbl-cidr').value = ' 192.0.2.0/24 ';
  el('ipbl-note').value = ' test ';
  responder = async () => ({ok: true, status: 200, text: async () => ''});
  await el('btn-ipbl-add').onclick();
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].url, '/api/v1/ipbl/local');
  assert.equal(requests[0].body, '{"cidr":"192.0.2.0/24","note":"test","enabled":true}');
  assert.equal(el('ipbl-cidr').value, '', 'CIDR field resets after add');

  el('ipbl-cidr').value = '198.51.100.0/24';
  responder = async () => ({ok: false, status: 409, text: async () => '"conflict"'});
  await el('btn-ipbl-add').onclick();
  assert.equal(el('ipbl-cidr').value, '198.51.100.0/24', 'rejected add keeps the field');
  assert.equal(el('ipbl-msg').textContent, 'api-msg:409');

  requests.length = 0;
  responder = async () => ({ok: true, status: 200, text: async () => ''});
  await el('btn-ipbl-sync').onclick();
  assert.equal(requests[0].url, '/api/v1/ipbl/sync');
  assert.equal(requests[0].body, '{}');
  assert.equal(el('ipbl-msg').textContent, 'Sync OK (map updated).');
  assert.equal(el('ipbl-msg')['data-state'], 'success', 'sync success is green, not amber');
  assert.equal(el('ipbl-msg').role, 'status');

  requests.length = 0;
  await el('btn-ipbl-fetch-cidrs-save').onclick();
  assert.equal(el('ipbl-fetch-cidrs-msg').textContent, 'Load saved settings on this page before saving.');
  assert.equal(requests.length, 0, 'save without loaded settings posts nothing');

  requests.length = 0;
  context.cachedSettings = {ipbl_fetch_allowed_cidrs: []};
  responder = async () => ({ok: true, status: 200, json: async () => ({saved: true}), text: async () => ''});
  await el('btn-ipbl-fetch-cidrs-save').onclick();
  assert.equal(requests[0].method, 'PATCH');
  assert.equal(requests[0].url, '/api/v1/settings');
  assert.equal(requests[0].body, '{"ipbl_fetch_allowed_cidrs":["10.0.0.0/8","192.168.0.0/16"]}');
  assert.equal(el('ipbl-fetch-cidrs-msg').textContent, 'Trusted CIDRs saved.');
  assert.equal(el('ipbl-fetch-cidrs-msg')['data-state'], 'success');
  assert.equal(el('ipbl-fetch-cidrs-msg').role, 'status');
  assert.equal(cidrsReloads.length, 1, 'textarea reloads from saved settings');

  requests.length = 0;
  el('ipwl-enabled').checked = true;
  await el('btn-ipwl-settings-save').onclick();
  assert.equal(requests[0].body, '{"ipwl_enabled":true}');
  assert.equal(el('ipwl-msg').textContent, 'Saved. Apply HAProxy to use new allowlist toggle.');

  states.length = 0;
  responder = async () => ({ok: true, status: 200, text: async () => '[]'});
  await el('btn-ipwl-load').onclick();
  assert.deepEqual(states[states.length - 1], ['empty', 'No allowlist entries. Add a trusted CIDR below.']);

  requests.length = 0;
  el('ipwl-cidr').value = '10.1.0.0/16';
  el('ipwl-comment').value = 'office';
  responder = async () => ({ok: true, status: 200, text: async () => ''});
  await el('btn-ipwl-add').onclick();
  assert.equal(requests[0].url, '/api/v1/ipwl/local');
  assert.equal(requests[0].body, '{"cidr":"10.1.0.0/16","comment":"office"}');

  requests.length = 0;
  el('ua-block-empty').checked = true;
  el('ua-blocklist-enabled').checked = false;
  context.cachedSettings = {block_empty_ua: false};
  responder = async () => ({ok: true, status: 200, json: async () => ({saved: true}), text: async () => ''});
  await el('btn-ua-settings-save').onclick();
  assert.equal(requests[0].body, '{"block_empty_ua":true,"blocked_user_agents_enabled":false}');
  assert.equal(el('ua-msg').textContent, 'Saved. Apply HAProxy to activate UA rules.');
  assert.equal(botReloads.length, 1, 'bot protection UI reloads from saved settings');

  const uaList = [{id: 'ua-1', pattern: 'curl/8', comment: 'cli'}];
  states.length = 0;
  responder = async () => ({ok: true, status: 200, text: async () => JSON.stringify(uaList)});
  await el('btn-ua-load').onclick();
  assert.equal(states[states.length - 1][0], 'loading', 'successful UA load only clears the loading state');
  assert.ok(el('ua-table').innerHTML.includes('curl/8'));

  requests.length = 0;
  await uaDelButtons[0].onclick();
  assert.deepEqual(confirms[confirms.length - 1], ['user-agent-delete', 'curl/8']);
  assert.equal(requests[0].method, 'DELETE');
  assert.equal(requests[0].url, '/api/v1/security/blocked-ua/ua-1');
  assert.deepEqual(pending[pending.length - 1], true);
  assert.ok(focuses.includes('btn-ua-load'), 'focus returns to the UA reload button');

  requests.length = 0;
  el('ua-pattern').value = ' python-requests/2 ';
  el('ua-comment').value = ' scripts ';
  responder = async () => ({ok: true, status: 200, text: async () => ''});
  await el('btn-ua-add').onclick();
  assert.equal(requests[0].url, '/api/v1/security/blocked-ua');
  assert.equal(requests[0].body, '{"pattern":"python-requests/2","comment":"scripts"}');
  assert.equal(el('ua-pattern').value, '', 'pattern field resets after add');

  // External blocklist feeds: global toggle, edit-preserves-enabled, sync reload, and network errors.
  requests.length = 0;
  context.cachedSettings = null;
  await el('btn-ipbl-external-save').onclick();
  assert.equal(el('ipbl-feeds-msg').textContent, 'Load saved settings on this page before saving.');
  assert.equal(requests.length, 0);

  context.cachedSettings = {ipbl_external_enabled: true};
  el('ipbl-external-enabled').checked = false;
  responder = async () => ({ok: true, status: 200, json: async () => ({ipbl_external_enabled: false}), text: async () => ''});
  await el('btn-ipbl-external-save').onclick();
  assert.equal(requests[0].method, 'PATCH');
  assert.equal(requests[0].url, '/api/v1/settings');
  assert.equal(requests[0].body, '{"ipbl_external_enabled":false}');
  assert.equal(el('ipbl-feeds-msg')['data-state'], 'success');

  const feedsList = [
    {id: 'f-disabled', name: 'Disabled Feed', url: 'https://feeds.example/disabled.txt', enabled: false, drop_private: true, auth_token_set: false, refresh_seconds: 1800},
  ];
  feedsList[0].cached_entries = 42;
  const catalog = {sources: feedsList, presets: [
    {name:'DROP', url:feedsList[0].url, enabled:true},
    {name:'HaGeZi TIF IPs', url:'https://feeds.example/tif.txt', enabled:false, refresh_seconds:43200, drop_private:true}
  ]};
  responder = async () => ({ok: true, status: 200, text: async () => JSON.stringify(catalog)});
  await el('btn-ipbl-feeds-load').onclick();
  assert.ok(el('ipbl-feeds-table').innerHTML.includes('42 cached entries'));
  assert.equal(el('ipbl-catalog').innerHTML.match(/Add and enable/g).length, 1);
  assert.ok(el('ipbl-catalog').innerHTML.includes('Disabled'));
  requests.length = 0;
  await presetButton.onclick();
  assert.deepEqual(JSON.parse(requests[0].body), {...catalog.presets[1], enabled:true});
  assert.ok(el('ipbl-feeds-table').innerHTML.includes('Disabled Feed'));
  assert.ok(feedEditButtons[0].onclick, 'feed edit button handler bound');

  feedEditButtons[0].onclick();
  el('ipbl-feed-name').value = 'Renamed Disabled Feed';
  requests.length = 0;
  await el('btn-ipbl-feed-save').onclick();
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].url, '/api/v1/ipbl/sources');
  assert.equal(JSON.parse(requests[0].body).enabled, false, 'editing a disabled feed must preserve enabled=false');
  assert.equal(JSON.parse(requests[0].body).name, 'Renamed Disabled Feed');
  assert.equal(requests[1].url, '/api/v1/ipbl/sources?catalog=1', 'saving feed reloads feeds table');

  // New feed after reset defaults enabled to true.
  el('btn-ipbl-feed-reset').onclick();
  el('ipbl-feed-name').value = 'Fresh Feed';
  el('ipbl-feed-url').value = 'https://feeds.example/fresh.txt';
  requests.length = 0;
  await el('btn-ipbl-feed-save').onclick();
  assert.equal(JSON.parse(requests[0].body).enabled, true, 'new feed defaults enabled=true');

  // Sync after feeds are loaded triggers background reload of feeds table.
  requests.length = 0;
  responder = async (url) => url === '/api/v1/ipbl/sources?catalog=1'
    ? ({ok: true, status: 200, text: async () => JSON.stringify(catalog)})
    : ({ok: true, status: 200, text: async () => ''});
  await el('btn-ipbl-sync').onclick();
  assert.equal(el('ipbl-msg').textContent, 'Sync OK (map updated).');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(requests[0].url, '/api/v1/ipbl/sync');
  assert.equal(requests[1].url, '/api/v1/ipbl/sources?catalog=1');

  // Sync network error surfaces gracefully on ipbl-msg.
  responder = async () => { throw new Error('network down'); };
  await el('btn-ipbl-sync').onclick();
  assert.equal(el('ipbl-msg')['data-state'], 'error');
  assert.equal(el('ipbl-msg').textContent, 'network down');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
