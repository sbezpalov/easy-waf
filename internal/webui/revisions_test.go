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

func TestRevisionsControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute revisions regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", revisionsControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("revisions control: %v\n%s", err, output)
	}
}

const revisionsControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  function shortSha(full) {');
const end = page.indexOf('  let cachedSettings = null;', start);
assert.ok(start >= 0 && end > start, 'revisions region is missing');
const rows = [
  {id: 'r2', sha: 'abcdef1234567890', is_current: true, created_at: '2026-11-29',
    config_snippet_preview: 'current <cfg>'},
  {id: 'r1', sha: '0123456789abcdef', is_current: false, created_at: '2026-11-28',
    config_snippet_preview: 'previous cfg'},
];
const groups = {'.btn-rollback': []};
const msg = {textContent: '', className: '',
  setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];}};
const bundleMsg = {textContent: '', className: '',
  setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];}};
const bundleDiff = {textContent: '', classList: {add(){}, remove(){}}};
const importInput = {value: '{"schema_version":1}'};
const importBtn = {};
const box = {innerHTML: '', querySelectorAll: s => groups[s] || []};
const refreshBtn = {}, edgeRefreshBtn = {}, freshness = {textContent: ''};
const states = [], notices = [], requests = [], refreshed = [];
let confirmResult = true;
let edgeStatusResult = {};
let responder = async () => ({ok: true, status: 200, json: async () => rows});
const context = {
  withBusy: async (_b, fn) => fn(),
  tableState: (b, state, opts) => states.push([state, opts && opts.message]),
  refreshSession: () => refreshed.push('session'),
  apiMessage: async r => 'api-error-' + r.status,
  formatHostTime: v => 'T(' + v + ')',
  copyBtn: sha => '[copy:' + sha + ']',
  markPendingApply: v => notices.push(['pending', v]),
  refreshEdgeStatus: async () => { refreshed.push('edge'); return edgeStatusResult; },
  confirmDialog: async (m, o) => confirmResult,
  toast: (...a) => notices.push(a),
  hdr: () => ({'X-Test': '1'}),
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET'});
    return responder(url, opts.method || 'GET');
  },
  document: {getElementById: id => {
    if (id === 'revisions-msg') return msg;
    if (id === 'revisions-table') return box;
    if (id === 'btn-revisions-refresh') return refreshBtn;
    if (id === 'btn-edge-refresh') return edgeRefreshBtn;
    if (id === 'edge-loaded-at') return freshness;
    if (id === 'config-import-json') return importInput;
    if (id === 'config-bundle-msg') return bundleMsg;
    if (id === 'config-bundle-diff') return bundleDiff;
    if (id === 'btn-config-import') return importBtn;
    return null;
  }},
};
vm.createContext(context);
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
vm.runInContext(page.slice(start, end), context);

async function run() {
  assert.equal(context.shortSha('abcdef1234567890'), 'abcdef123456');
  assert.equal(context.shortSha('short'), 'short');
  assert.equal(context.shortSha(null), '');

  await context.loadRevisions();
  assert.deepEqual(states[0], ['loading', undefined]);
  assert.ok(box.innerHTML.includes('[copy:abcdef1234567890]'), 'copy button per row');
  assert.ok(box.innerHTML.includes('>current<'), 'current revision marked');
  assert.ok(box.innerHTML.includes('btn-rollback'), 'previous revision has rollback');
  assert.ok(box.innerHTML.includes('T(2026-11-29)'), 'creation time formatted');
  assert.ok(!box.innerHTML.includes('current cfg<'), 'previews are escaped');
  assert.ok(box.innerHTML.includes('current &lt;cfg>'), 'preview escapes the opening bracket');

  states.length = 0;
  responder = async () => ({ok: false, status: 403, json: async () => null});
  await context.loadRevisions();
  assert.deepEqual(refreshed, ['session'], '403 refreshes the session');
  assert.ok(!states.some(s => s[0] === 'error'));

  states.length = 0;
  responder = async () => ({ok: false, status: 500, json: async () => null});
  await context.loadRevisions();
  assert.deepEqual(states[1], ['error', 'api-error-500']);

  states.length = 0;
  responder = async () => ({ok: true, status: 200, json: async () => []});
  await context.loadRevisions();
  assert.deepEqual(states[1], ['empty', 'No revisions yet. Run Apply after adding an application.']);

  const btn = {getAttribute: n => n === 'data-id' ? 'r1' : '0123456789abcdef'};
  groups['.btn-rollback'] = [btn];
  responder = async () => ({ok: true, status: 200, json: async () => rows});
  requests.length = 0; notices.length = 0; refreshed.length = 0;
  await context.loadRevisions();
  requests.length = 0; notices.length = 0; refreshed.length = 0;
  await btn.onclick();
  assert.equal(requests.length, 2, 'rollback posts then reloads');
  assert.equal(requests[0].url, '/api/v1/revisions/r1/rollback');
  assert.equal(requests[0].method, 'POST');
  assert.deepEqual(notices[0], ['Previous edge configuration restored.', 'ok']);
  assert.deepEqual(notices[1], ['pending', null]);
  assert.ok(refreshed.includes('edge'), 'edge status refreshes');
  assert.equal(msg['data-state'], 'warning', 'restored edge still has an unknown saved-state relationship');
  assert.equal(msg.role, 'status');
  assert.ok(msg.textContent.includes('Previous edge configuration restored.'));

  requests.length = 0; notices.length = 0;
  confirmResult = false;
  await btn.onclick();
  assert.equal(requests.length, 0, 'cancelled rollback sends no request');

  confirmResult = true;
  responder = async (url, method) => method === 'POST'
    ? {ok: false, status: 409, json: async () => null}
    : {ok: true, status: 200, json: async () => rows};
  requests.length = 0; notices.length = 0; msg.textContent = '';
  await btn.onclick();
  assert.deepEqual(notices[0], ['api-error-409', 'err']);
  assert.equal(msg.textContent, 'api-error-409');
  assert.equal(msg['data-state'], 'error');
  assert.equal(msg.role, 'alert');

  responder = async () => ({ok: true, status: 200, json: async () => rows});
  requests.length = 0;
  await context.document.getElementById('btn-revisions-refresh').onclick();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, '/api/v1/revisions?limit=50');

  freshness.textContent = 'Not loaded';
  edgeStatusResult = {};
  const completeRefresh = context.document.getElementById('btn-edge-refresh').onclick();
  assert.equal(freshness.textContent, 'Loading…', 'combined refresh exposes its pending state');
  await completeRefresh;
  assert.match(freshness.textContent, /^Loaded at T\(/, 'both loaders succeeded');

  edgeStatusResult = null;
  await context.loadEdgeChanges();
  assert.match(freshness.textContent, /^Partial data at T\(/, 'only revisions loaded');

  states.length = 0;
  responder = async () => {throw Error('offline')};
  await context.loadEdgeChanges();
  assert.equal(freshness.textContent, 'Not loaded', 'neither loader succeeded');
  assert.deepEqual(states.at(-1), ['error', 'Could not load revisions. Use Refresh to retry.']);

  states.length = 0;
  edgeStatusResult = {};
  responder = async () => ({ok: true, status: 200, json: async () => ({invalid: true})});
  assert.equal(await context.loadRevisions(), false);
  assert.deepEqual(states.at(-1), ['error', 'The revisions API returned an invalid response.']);

  confirmResult = true;
  requests.length = 0;
  refreshed.length = 0;
  responder = async (url) => url.startsWith('/api/v1/config/import')
    ? {ok: true, status: 200, json: async () => ({
        diff: {
          settings_changed: true,
          applications: {create: 0, update: 1, unchanged: 0},
          ipbl_local: {create: 0, update: 0, unchanged: 0},
          ipbl_sources: {create: 0, update: 0, unchanged: 0},
          ipwl_local: {create: 0, update: 0, unchanged: 0},
          blocked_user_agents: {create: 0, update: 0, unchanged: 0},
        },
      })}
    : {ok: true, status: 200, json: async () => rows};
  await context.runConfigImport(false);
  await new Promise(r => setImmediate(r));
  assert.ok(refreshed.includes('edge'), 'live import refreshes edge status');
  assert.ok(requests.some(r => r.url === '/api/v1/revisions?limit=50'), 'live import reloads revisions');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
