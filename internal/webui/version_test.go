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

func TestApplicationVersionFeedback(t *testing.T) {
	runVersionUI(t, versionInteractionTest)
}

func TestAboutShowsVersionsAndAttribution(t *testing.T) {
	runVersionUI(t, aboutInteractionTest)
}

func TestHostTimezoneUpdatesPanelDates(t *testing.T) {
	runVersionUI(t, hostTimezoneInteractionTest)
}

const hostTimezoneInteractionTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
function feedbackElement() {
  return {attrs: {}, setAttribute(name, value) {this.attrs[name] = value;},
    removeAttribute(name) {delete this.attrs[name];}};
}
const form = {}, status = feedbackElement(), backup = feedbackElement();
const save = {getAttribute: () => null};
const select = {value: '', options: [], replaceChildren(...options) { this.options = options; }};
const elements = {'system-timezone-form': form, 'system-timezone': select,
  'system-timezone-status': status, 'btn-sys-timezone-save': save, 'system-backup-status': backup};
let snapshotsCleared = 0;
const context = vm.createContext({
  document: {getElementById: id => elements[id]},
  Option: function(text, value) { this.text = text; this.value = value; },
  hdr: () => ({}), withFocusableBusy: (_, run) => run(),
  clearHostJournalSnapshot: () => { snapshotsCleared++; },
  fetch: async (pathname, init) => {
    if (pathname === '/api/v1/host/backup/status') {
      return {ok: true, json: async () => ({state: 'succeeded', finished_at: '2026-01-15T12:00:00Z'})};
    }
    assert.equal(pathname, '/api/v1/host/timezone');
    if (init.method === 'PUT') {
      assert.deepEqual(JSON.parse(init.body), {timezone: 'America/New_York'});
      return {ok: true, json: async () => ({timezone: 'America/New_York'})};
    }
    return {ok: true, json: async () => ({timezone: 'Etc/UTC', available: ['America/New_York', 'Etc/UTC']})};
  }
});
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
function evaluate(start, end) {
  const first = page.indexOf(start), last = page.indexOf(end, first);
  assert.ok(first >= 0 && last > first);
  vm.runInContext(page.slice(first, last), context);
}
evaluate('  let hostTimeFormatter =', '  let aboutGeneration =');
evaluate('  let hostTimezoneLoadGeneration =', '  function formatBytes(');
async function run() {
  context.setHostTimezone('Europe/Berlin');
  await context.loadBackupStatus();
  assert.match(backup.textContent, /13:00:00 GMT\+1/);
  assert.equal(backup.attrs['data-state'], 'success');
  assert.equal(backup.attrs.role, 'status');
  await context.loadHostTimezone();
  assert.match(backup.textContent, /12:00:00 UTC/);
  assert.equal(status.textContent, '');
  assert.equal(status.attrs['data-state'], undefined);
  assert.equal(status.attrs.role, 'status');
  await context.loadBackupStatus();
  assert.match(backup.textContent, /12:00:00 UTC/);
  assert.equal(select.value, 'Etc/UTC');
  assert.equal(context.formatHostTime('2026-01-15T12:00:00Z'), '2026-01-15 12:00:00 UTC');
  select.value = 'America/New_York';
  await form.onsubmit({preventDefault() {}});
  assert.equal(status.textContent, 'Host time zone set to America/New_York.');
  assert.equal(status.attrs['data-state'], 'success');
  assert.match(backup.textContent, /07:00:00 GMT-5/);
  assert.equal(context.formatHostTime('2026-01-15T12:00:00Z'), '2026-01-15 07:00:00 GMT-5');
  assert.equal(context.formatHostTime('2026-07-15T12:00:00Z'), '2026-07-15 08:00:00 GMT-4');
  assert.equal(snapshotsCleared, 1);
  assert.equal(context.setHostTimezone('Unsupported/Future_Zone'), false);
  assert.equal(context.formatHostTime('2026-07-15T12:00:00Z'), '2026-07-15 12:00:00 UTC');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`

func runVersionUI(t *testing.T, script string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required for UI interaction tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", script)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("version UI interaction: %v\n%s", err, output)
	}
}

const versionInteractionTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  function renderApplicationVersion(');
const end = page.indexOf('  async function refreshSession(', start);
assert.ok(start >= 0 && end > start);
async function run() {
  for (const scenario of ['success', 'missing', 'malformed', 'rejected', 'offline']) {
    const elements = {'header-version': {textContent: 'vOLD'}, 'dash-version': {textContent: 'OLD'}, 'btn-about-refresh': {}};
    let calls = 0;
    const context = {document: {getElementById: id => elements[id]}, hdr: () => ({Authorization: 'fixture'}),
      fetch: async (path, init) => {
        calls++;
        assert.equal(path, '/api/v1/status');
        assert.equal(init.headers.Authorization, 'fixture');
        if (scenario === 'offline') throw Error('fixture network failure');
        return {ok: scenario !== 'rejected', json: async () => ({version:
          scenario === 'success' ? ' 9.8.7-rc.2 ' : scenario === 'malformed' ? {} : ''})};
      }};
    vm.createContext(context);
    vm.runInContext(page.slice(start, end), context);
    await context.loadApplicationVersion();
    assert.equal(calls, 1);
    assert.equal(elements['header-version'].textContent, scenario === 'success' ? 'v9.8.7-rc.2' : 'Version unavailable');
    assert.equal(elements['dash-version'].textContent, scenario === 'success' ? '9.8.7-rc.2' : 'Unknown');
  }
}
run().catch(error => {console.error(error); process.exitCode = 1});
`

const aboutInteractionTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
assert.ok(page.includes('href="#about"'));
assert.ok(page.includes("case 'about':\n        void loadAbout();"));
assert.ok(page.includes('Sergey Bezpalov and Easy Home WAF contributors'));
assert.ok(page.includes('<summary>Terms of use (Apache License 2.0)</summary>'));
const start = page.indexOf('  let hostTimeFormatter =');
const end = page.indexOf('  const VIEWER_SAFE_ACTIONS', start);
assert.ok(start >= 0 && end > start);
function element() {
  return {
    textContent: '', children: [], hidden: false, attrs: {},
    setAttribute(name, value) {this.attrs[name] = value;},
    removeAttribute(name) {delete this.attrs[name];},
    appendChild(node) { this.children.push(node); },
    replaceChildren() { this.children = []; this.innerHTML = ''; }
  };
}
async function run() {
  for (const scenario of ['success', 'no source date', 'empty', 'loading', 'offline']) {
    const elements = new Map();
    let release;
    const context = {document: {getElementById: id => {
      if (!elements.has(id)) {
        const node = element();
        node.classList = {toggle: (cls, on) => { if (cls === 'hidden') node.hidden = on; }};
        elements.set(id, node);
      }
      return elements.get(id);
    }, createElement: element}, hdr: () => ({Authorization: 'fixture'}), esc: String,
    fetch: async (path, init) => {
      assert.equal(path, '/api/v1/about');
      assert.equal(init.headers.Authorization, 'fixture');
      if (scenario === 'offline') throw Error('fixture network failure');
      const respond = () => ({ok: true, json: async () => ({
        version: '1.6.1', go_version: 'go1.27.4', platform: 'linux/amd64',
        revision: 'abc123', modified: true, license_text: 'Apache terms', notice: '<notice>',
        source_time: scenario === 'success' ? '2026-11-18T08:30:00Z' : undefined,
        components: scenario === 'empty' ? [] : [{name: 'HAProxy', version: '2.8.30', source: 'Installed package'},
          {name: 'PostgreSQL', source: 'Connected database'}]
      })});
      if (scenario === 'loading') return new Promise(resolve => {release = () => resolve(respond());});
      return respond();
    }};
    vm.createContext(context);
    const statusHelperStart = page.indexOf('  function setStatusMessage(');
    assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
    vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
    const stateViewStart = page.indexOf('  function stateView(');
    assert.ok(stateViewStart >= 0, 'stateView helper is missing');
    vm.runInContext(page.slice(stateViewStart, page.indexOf('\n  }', stateViewStart) + 4), context);
    vm.runInContext(page.slice(start, end), context);
    const loading = context.loadAbout();
    if (scenario === 'loading') {
      assert.match(elements.get('about-components').innerHTML, /data-state="loading">Loading component versions/);
      assert.equal(elements.get('about-loaded-at').textContent, 'Loading…');
      release();
    }
    await loading;
    if (scenario === 'offline') {
      assert.equal(elements.get('about-status').textContent, 'Could not load product information.');
      assert.equal(elements.get('about-status').attrs['data-state'], 'error');
      assert.equal(elements.get('about-status').attrs.role, 'alert');
      assert.match(elements.get('about-components').innerHTML, /data-state="error">Could not load product information/);
      assert.equal(elements.get('about-loaded-at').textContent, 'Not loaded');
      continue;
    }
    assert.match(elements.get('about-loaded-at').textContent, /^Loaded at /);
    assert.equal(elements.get('about-status').textContent, '');
    assert.equal(elements.get('about-status').attrs['data-state'], undefined);
    assert.equal(elements.get('about-status').attrs.role, 'status');
    assert.equal(elements.get('about-version').textContent, '1.6.1');
    assert.equal(elements.get('about-revision').textContent, 'abc123 (modified source)');
    const sourceTime = scenario === 'success' ? '2026-11-18T08:30:00Z' : '';
    assert.equal(elements.get('about-source-time').dateTime, sourceTime);
    assert.equal(elements.get('about-source-time').textContent, sourceTime ? '2026-11-18 08:30:00 UTC' : '—');
    assert.equal(elements.get('about-source-time-row').hidden, !sourceTime);
    assert.equal(elements.get('about-license').textContent, 'Apache terms');
    assert.equal(elements.get('about-notice').textContent, '<notice>');
    if (scenario === 'empty') {
      assert.match(elements.get('about-components').innerHTML, /data-state="empty">No component information available/);
      continue;
    }
    assert.doesNotMatch(elements.get('about-components').innerHTML, /state-view/);
    assert.deepEqual(elements.get('about-components').children.map(row => row.children.map(cell => cell.textContent)), [
      ['HAProxy', '2.8.30', 'Installed package'], ['PostgreSQL', 'Unavailable', 'Connected database']
    ]);
  }
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
