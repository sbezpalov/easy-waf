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

func TestHostUsersControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute host users regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", hostUsersControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Host users control: %v\n%s", err, output)
	}
}

const hostUsersControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf("  const HOST_PROTECTED_USERNAMES = ['root', 'easy-waf'];");
const end = page.indexOf('  function updateHostRollbackApplyButtons', start);
assert.ok(start >= 0 && end > start, 'host users region is missing');
const elements = {};
const states = [], requests = [], confirms = [], toasts = [], modals = [];
let confirmResult = true;
let dialogHarness = null;
let viewer = false, panelUsersResult = true, panelUserLoads = 0;
let responder = async () => ({ok: true, status: 200, json: async () => null, text: async () => ''});
const makeBtn = cls => ({className: cls, onclick: null, getAttribute: n => n === 'data-user' ? 'sergey' : null});
const sshButtons = [makeBtn('users-ssh')];
const delButtons = [makeBtn('users-del')];
const el = id => elements[id] ||= {textContent: '', value: '', innerHTML: '', className: '',
  disabled: false,
  setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];},
  querySelectorAll: sel => sel === '.users-ssh' ? sshButtons
    : sel === '.users-del' ? delButtons : []};
const makeNode = tag => ({tagName: tag, style: {}, children: [], textContent: '',
  setAttribute() {}, appendChild(c) {this.children.push(c)}});
const context = {
  modalDialog: opts => {
    modals.push(opts);
    const content = makeNode('div'), actions = makeNode('div');
    return new Promise(resolve => {
      const ta = opts.render({content, actions, addFocusable: () => {},
        close: v => resolve(v)});
      dialogHarness = {ta, actions, opts};
    });
  },
  document: {getElementById: id => el(id), createElement: makeNode,
    body: {classList: {contains: name => name === 'role-viewer' && viewer}}},
  tableState: (b, state, opts) => states.push([state, opts && opts.message]),
  fetch: (url, opts = {}) => {requests.push({url, method: opts.method || 'GET', body: opts.body});
    return responder(url, opts.method || 'GET')},
  hdr: () => ({'X-Test': '1'}),
  apiMessage: async r => 'api-msg:' + r.status,
  formatHostTime: value => 'T(' + value + ')',
  loadPanelUsers: async () => {panelUserLoads++; return panelUsersResult},
  esc: s => String(s ?? ''),
  withFocusableBusy: (btn, fn) => fn(),
  withBusy: (btn, fn) => fn(),
  toast: (m, kind) => toasts.push([m, kind]),
  confirmDialog: async (m, o) => {confirms.push([m, o]); return confirmResult},
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
vm.runInContext(page.slice(start, end), context);

async function run() {
  const users = {users: [
    {username: 'sergey', uid: 1000, home: '/home/sergey', shell: '/bin/bash', ssh_keys: ['k1', 'k2']},
    {username: 'root', uid: 0, home: '/root', shell: '/bin/bash', ssh_keys: []},
    {username: 'backup', uid: 1001, home: '/home/backup', shell: '/usr/sbin/nologin', ssh_keys: ['k3']},
  ]};
  responder = async () => ({ok: true, status: 200, json: async () => users, text: async () => JSON.stringify(users)});
  await context.loadUsersTable();
  assert.equal(states[0][0], 'loading');
  assert.equal(states[states.length - 1][0], 'loading', 'successful load leaves rendering to innerHTML');
  const html = el('users-table').innerHTML;
  assert.ok(html.indexOf('backup') < html.indexOf('sergey'), 'users sorted by name');
  assert.ok(html.includes('2 keys'), 'key count label pluralizes');
  assert.ok(html.includes('Protected account'), 'protected user has no delete button');
  assert.ok(sshButtons[0].onclick, 'SSH keys handler bound');

  states.length = 0;
  responder = async () => ({ok: false, status: 500, text: async () => '"boom"'});
  await context.loadUsersTable();
  assert.deepEqual(states[states.length - 1], ['error', 'api-msg:500']);

  states.length = 0;
  responder = async () => ({ok: true, status: 200, json: async () => ({users: []}), text: async () => '{"users":[]}'});
  await context.loadUsersTable();
  assert.deepEqual(states[states.length - 1], ['empty', 'No local users found.']);

  requests.length = 0;
  responder = async (url, method) => ({ok: true, status: 200,
    json: async () => users, text: async () => JSON.stringify(users)});
  const keysPromise = context.editUserSSHKeys('sergey');
  await new Promise(r => setTimeout(r, 0));
  assert.equal(modals.length, 1);
  assert.equal(modals[0].title, 'SSH keys for sergey');
  assert.equal(modals[0].cancelValue, null);
  dialogHarness.ta.value = 'ssh-ed25519 AAAA\n# comment\n\n ssh-rsa BBBB \n';
  const saveBtn = dialogHarness.actions.children.find(b => b.textContent === 'Save keys');
  saveBtn.onclick();
  await keysPromise;
  const put = requests.find(r => r.method === 'PUT');
  assert.equal(put.url, '/api/v1/host/users/sergey/ssh-keys');
  assert.equal(put.body, '{"keys":["ssh-ed25519 AAAA","ssh-rsa BBBB"]}',
    'empty lines and comments are stripped');
  assert.deepEqual(toasts[toasts.length - 1], ['SSH keys updated for sergey', 'ok']);
  assert.equal(el('users-msg').textContent, 'SSH keys saved for sergey.');
  assert.equal(el('users-msg')['data-state'], 'success');
  assert.equal(el('users-msg').role, 'status');

  requests.length = 0;
  const cancelPromise = context.editUserSSHKeys('sergey');
  await new Promise(r => setTimeout(r, 0));
  const cancelBtn = dialogHarness.actions.children.find(b => b.textContent === 'Cancel');
  cancelBtn.onclick();
  await cancelPromise;
  assert.equal(requests.filter(r => r.method === 'PUT').length, 0, 'cancelled dialog saves nothing');

  await context.deleteHostUser('root');
  assert.equal(requests.filter(r => r.method === 'DELETE').length, 0, 'protected user cannot be deleted');

  confirmResult = false;
  await context.deleteHostUser('sergey');
  assert.equal(requests.filter(r => r.method === 'DELETE').length, 0, 'cancelled delete posts nothing');
  assert.ok(confirms[confirms.length - 1][0].startsWith('Delete local user sergey?'));
  assert.deepEqual(JSON.stringify(confirms[confirms.length - 1][1]),
    JSON.stringify({title: 'Delete local user and home', danger: true, okLabel: 'Delete user'}));
  confirmResult = true;

  requests.length = 0;
  responder = async () => ({ok: true, status: 200, json: async () => users, text: async () => ''});
  await context.deleteHostUser('sergey');
  assert.equal(requests[0].method, 'DELETE');
  assert.equal(requests[0].url, '/api/v1/host/users/sergey');
  assert.equal(el('users-msg').textContent, 'User sergey deleted.');
  assert.equal(el('users-msg')['data-state'], 'success');

  requests.length = 0;
  el('users-new-name').value = 'Bad Name!';
  await el('btn-users-create').onclick();
  assert.equal(requests.length, 0, 'invalid username posts nothing');
  assert.equal(el('users-msg').textContent, 'Invalid username.');
  assert.equal(el('users-msg')['data-state'], 'warning');
  assert.equal(el('users-msg').role, 'status');
  assert.deepEqual(toasts[toasts.length - 1],
    ['Invalid username (use lowercase letters, digits, _ - ; start with letter or _)', 'err']);

  el('users-new-name').value = 'root';
  await el('btn-users-create').onclick();
  assert.equal(requests.length, 0, 'reserved username posts nothing');
  assert.deepEqual(toasts[toasts.length - 1], ['That username is reserved', 'err']);

  confirmResult = false;
  el('users-new-name').value = 'deploy_user2';
  await el('btn-users-create').onclick();
  assert.equal(requests.length, 0, 'cancelled create posts nothing');
  confirmResult = true;

  requests.length = 0;
  el('users-new-name').value = ' Deploy_User ';
  await el('btn-users-create').onclick();
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].url, '/api/v1/host/users');
  assert.equal(requests[0].body, '{"username":"deploy_user"}', 'name is trimmed and lowercased');
  assert.equal(el('users-new-name').value, '', 'input resets after create');
  assert.equal(el('users-msg').textContent, 'User deploy_user created.');
  assert.equal(el('users-msg')['data-state'], 'success');

  requests.length = 0;
  el('users-new-name').value = 'taken';
  responder = async (url, method) => method === 'POST'
    ? {ok: false, status: 409, json: async () => null, text: async () => ''}
    : {ok: true, status: 200, json: async () => users, text: async () => ''};
  await el('btn-users-create').onclick();
  assert.equal(el('users-msg').textContent, 'api-msg:409');
  assert.equal(el('users-msg')['data-state'], 'error');
  assert.equal(el('users-msg').role, 'alert');

  responder = async () => ({ok: true, status: 200, json: async () => users, text: async () => ''});
  panelUsersResult = true;
  panelUserLoads = 0;
  const refresh = el('btn-users-refresh').onclick();
  assert.equal(el('users-loaded-at').textContent, 'Loading…');
  await refresh;
  assert.match(el('users-loaded-at').textContent, /^Loaded at T\(/);
  assert.equal(panelUserLoads, 1, 'admin refresh loads both user lists');

  panelUsersResult = false;
  await context.loadUsersTab();
  assert.match(el('users-loaded-at').textContent, /^Partial data at T\(/);

  viewer = true;
  const adminOnlyLoads = panelUserLoads;
  await context.loadUsersTab();
  assert.match(el('users-loaded-at').textContent, /^Loaded at T\(/);
  assert.equal(panelUserLoads, adminOnlyLoads, 'viewer refresh skips the hidden admin-only list');

  viewer = false;
  panelUsersResult = true;
  responder = async () => {throw Error('offline')};
  await context.loadUsersTab();
  assert.match(el('users-loaded-at').textContent, /^Partial data at T\(/);
  assert.deepEqual(states.at(-1), ['error', 'Could not load local users. Use Refresh to retry.']);

  panelUsersResult = false;
  await context.loadUsersTab();
  assert.equal(el('users-loaded-at').textContent, 'Not loaded');

  responder = async () => ({ok: true, status: 200, json: async () => ({}), text: async () => '{}'});
  assert.equal(await context.loadUsersTable(), false);
  assert.deepEqual(states.at(-1), ['error', 'The local users API returned an invalid response.']);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
