// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/easy-waf/easy-waf/internal/host/systemdallow"
)

func TestScopedJournalUIContract(t *testing.T) {
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, want := range []string{
		`class="panel panel--wide section-gap admin-only" id="host-journal-panel"`,
		`id="host-journal-unit"`,
		`id="host-journal-since"`,
		`id="host-journal-priority"`,
		`id="host-journal-lines"`,
		`id="host-journal-output" class="journal-output" tabindex="0"`,
		`The browser cannot request arbitrary units or journalctl flags.`,
		`/api/v1/host/journal?`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("scoped journal UI missing %q", want)
		}
	}
	unitStart := strings.Index(html, `id="host-journal-unit"`)
	if unitStart < 0 {
		t.Fatal("journal unit select is missing")
	}
	unitEnd := strings.Index(html[unitStart:], `</select>`)
	if unitEnd < 0 {
		t.Fatal("journal unit select is incomplete")
	}
	unitSelect := html[unitStart : unitStart+unitEnd]
	var journalUnits int
	for _, unit := range systemdallow.AllowedUnits {
		if !systemdallow.AllowedJournalUnit(unit) {
			continue
		}
		journalUnits++
		if !strings.Contains(unitSelect, `option value="`+unit+`"`) {
			t.Errorf("journal allowlisted unit missing %q", unit)
		}
	}
	if got, want := strings.Count(unitSelect, `<option value="`), journalUnits; got != want {
		t.Errorf("journal unit options = %d, want exactly %d allowlisted units", got, want)
	}
	if strings.Contains(html, `input id="host-journal-unit"`) {
		t.Fatal("journal unit must not be free-form input")
	}
}

func TestScopedJournalUIInteraction(t *testing.T) {
	runJournalInteraction(t, scopedJournalInteractionTest)
}

func TestEdgeJournalUIInteraction(t *testing.T) {
	runJournalInteraction(t, edgeJournalInteractionTest)
}

func runJournalInteraction(t *testing.T, script string) {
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
		t.Fatalf("journal interaction: %v\n%s", err, output)
	}
}

const edgeJournalInteractionTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  async function loadBlocked(');
const end = page.indexOf('  async function loadAuditPage(', start);
assert.ok(start >= 0 && end > start, 'missing edge journal functions');

function makeElement() {
  const attrs = {};
  return {textContent: '', innerHTML: '', value: '24h', disabled: false, attrs,
    replaceChildren() { this.innerHTML = ''; },
    setAttribute(name, value) {attrs[name] = value},
    removeAttribute(name) {delete attrs[name]},
    getAttribute(name) {return attrs[name]}};
}
const elements = Object.fromEntries([
  'blocked-err', 'blocked-tbody', 'blocked-period', 'blocked-total', 'blocked-rules',
  'blocked-ips', 'blocked-hosts', 'btn-blocked-more', 'policy-matches-tbody',
  'policy-matches-status', 'policy-matches-period'
].map(id => [id, makeElement()]));
const context = vm.createContext({
  document: {getElementById: id => elements[id]},
  panelFromHash: () => 'logs', hdr: () => ({}), esc: String,
  location: {hash:'#logs'}, URLSearchParams, BLOCKED_PAGE: 50,
  blockedRuleLabel: String, formatHostTime: String, blockedGen: 0, policyMatchesGen: 0,
  blockedShown: 0, blockedBeforeTime: '', blockedBeforeSeq: 0,
  apiMessage: response => response.text()
});
const statusHelperStart = page.indexOf('  function setStatusMessage(');
assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
const stateViewStart = page.indexOf('  function stateView(');
assert.ok(stateViewStart >= 0, 'stateView helper is missing');
vm.runInContext(page.slice(stateViewStart, page.indexOf('\n  }', stateViewStart) + 4), context);
vm.runInContext(page.slice(start, end), context);

const blocked = {
  summary: {total: 2, by_rule: [{key: 'geoip', count: 2}], top_ips: [{key: '192.0.2.1', count: 2}],
    top_hosts: [{key: 'example.test', count: 2}]},
  events: [{client_ip: '192.0.2.1', time: 'fixture', status: 403, rule: 'geoip'}]
};
const success = data => ({ok: true, status: 200, json: async () => data});
const httpError = text => ({ok: false, status: 503, text});

async function run() {
  context.fetch = async url => {
    assert.equal(url, '/api/v1/security/blocked?period=24h&limit=50');
    return success(blocked);
  };
  const initial = context.loadBlocked();
  assert.match(elements['blocked-tbody'].innerHTML, /data-state="loading">Loading blocked requests/);
  await initial;
  assert.match(elements['blocked-ips'].innerHTML, /Blacklist/);
  assert.match(elements['blocked-total'].textContent, /2 blocked/);
  assert.match(elements['blocked-total'].textContent, /Showing 1\./);
  assert.equal(elements['btn-blocked-more'].disabled, true);
  assert.equal(elements['blocked-err'].getAttribute('data-state'), undefined);

  let finishError, readingError;
  const errorRead = new Promise(resolve => { readingError = resolve; });
  const errorBody = new Promise(resolve => { finishError = resolve; });
  context.fetch = async () => httpError(() => { readingError(); return errorBody; });
  elements['blocked-period'].value = '1h';
  const superseded = context.loadBlocked();
  await errorRead;
  assert.equal(elements['blocked-total'].textContent, '');
  assert.match(elements['blocked-tbody'].innerHTML, /data-state="loading"/);
  for (const id of ['blocked-rules', 'blocked-ips', 'blocked-hosts']) {
    assert.equal(elements[id].innerHTML, '');
  }
  context.fetch = async () => success({summary: {total: 0}, events: []});
  await context.loadBlocked();
  finishError('superseded error');
  await superseded;
  assert.equal(elements['blocked-err'].textContent, '');
  assert.match(elements['blocked-tbody'].innerHTML, /data-state="empty">Nothing blocked in this period/);

  context.fetch = async () => success(blocked);
  await context.loadBlocked();
  context.fetch = async () => httpError(async () => 'Journal unavailable.');
  await context.loadBlocked();
  assert.equal(elements['blocked-err'].textContent, 'Journal unavailable.');
  assert.equal(elements['blocked-err'].getAttribute('data-state'), 'error');
  assert.equal(elements['blocked-err'].getAttribute('role'), 'alert');
  assert.equal(elements['blocked-total'].textContent, '');
  assert.equal(elements['blocked-ips'].innerHTML, '');
  assert.match(elements['blocked-tbody'].innerHTML, /data-state="error">Journal unavailable/);

  context.fetch = async () => success(null);
  await context.loadBlocked();
  assert.match(elements['blocked-tbody'].innerHTML, /data-state="error">Unexpected response/);
  context.fetch = async () => {throw Error('network unavailable')};
  await context.loadBlocked();
  assert.match(elements['blocked-tbody'].innerHTML, /data-state="error">Request failed: network unavailable/);

  elements['blocked-period'].value = '24h';
  context.fetch = async () => success({...blocked, has_more: true,
    next_before_time: '2026-11-30T00:00:00Z', next_before_seq: 1,
    events: [{client_ip: '192.0.2.1', time: 'fixture', host: 'first.example', status: 403, rule: 'geoip'}]});
  await context.loadBlocked();
  assert.equal(elements['btn-blocked-more'].disabled, false);
  const firstPage = elements['blocked-tbody'].innerHTML;
  let appendCalls = 0;
  context.fetch = async url => {
    appendCalls++;
    assert.equal(url, '/api/v1/security/blocked?period=24h&limit=50&before_time=2026-11-30T00%3A00%3A00Z&before_seq=1');
    if (appendCalls === 1) return httpError(async () => 'Page unavailable.');
    return success({summary: blocked.summary, has_more: false,
      events: [{client_ip: '192.0.2.2', time: 'older', host: 'second.example', status: 403, rule: 'other'}]});
  };
  await context.loadBlocked(false);
  assert.equal(elements['blocked-err'].textContent, 'Page unavailable.');
  assert.equal(elements['blocked-tbody'].innerHTML, firstPage);
  assert.equal(elements['btn-blocked-more'].disabled, false, 'failed append must remain retryable');
  await context.loadBlocked(false);
  assert.equal(appendCalls, 2);
  assert.match(elements['blocked-tbody'].innerHTML, /first\.example/);
  assert.match(elements['blocked-tbody'].innerHTML, /second\.example/);
  assert.equal(elements['blocked-total'].textContent, '2 blocked. Showing 2.');
  assert.equal(elements['blocked-err'].textContent, '');
  assert.equal(elements['btn-blocked-more'].disabled, true);
  await context.loadBlocked(false);
  assert.equal(appendCalls, 2, 'disabled pagination must not issue another request');

  context.fetch = async () => success({...blocked, has_more: true,
    next_before_time: '2026-11-30T00:00:00Z', next_before_seq: 0});
  await context.loadBlocked();
  assert.match(elements['blocked-tbody'].innerHTML, /data-state="error">Unexpected response/);

  context.fetch = async () => success({truncated: true, summary: {total: 0}, events: []});
  await context.loadBlocked();
  assert.match(elements['blocked-tbody'].innerHTML, /available journal sample/);

  context.location.hash='#logs?host=app.example';
  context.fetch = async url => {
    assert.equal(url,'/api/v1/security/policy-matches?period=24h&host=app.example');
    return success({truncated: true, events: []});
  };
  const matching = context.loadPolicyMatches();
  assert.match(elements['policy-matches-tbody'].innerHTML, /data-state="loading">Loading publication rule matches/);
  await matching;
  assert.match(elements['policy-matches-status'].textContent, /available journal sample/);
  assert.equal(elements['policy-matches-status'].getAttribute('data-state'), 'info');
  assert.match(elements['policy-matches-tbody'].innerHTML, /data-state="empty">No matches in the available journal sample/);
  context.location.hash='#logs';
  context.fetch = async url => {
    assert.equal(url,'/api/v1/security/policy-matches?period=24h');
    return success({truncated: false, events: []});
  };
  await context.loadPolicyMatches();
  assert.equal(elements['policy-matches-status'].textContent, 'No matches in this period.');
  assert.match(elements['policy-matches-tbody'].innerHTML, /data-state="empty">No matches in this period/);

  context.fetch = async () => success({events: [{time: 'fixture', host: 'app.example', status: 403,
    matches: [{id: 'rule', action: 'log'}]}]});
  await context.loadPolicyMatches();
  assert.match(elements['policy-matches-tbody'].innerHTML, /rule \(log\)/);
  assert.doesNotMatch(elements['policy-matches-tbody'].innerHTML, /state-view/);
  assert.equal(elements['policy-matches-status'].getAttribute('data-state'), 'success');

  context.fetch = async () => success({});
  await context.loadPolicyMatches();
  assert.match(elements['policy-matches-tbody'].innerHTML, /data-state="error">Unexpected response/);
  context.fetch = async () => httpError(async () => 'Matches unavailable.');
  await context.loadPolicyMatches();
  assert.equal(elements['policy-matches-status'].textContent, 'Matches unavailable.');
  assert.equal(elements['policy-matches-status'].getAttribute('data-state'), 'error');
  assert.equal(elements['policy-matches-status'].getAttribute('role'), 'alert');
  assert.match(elements['policy-matches-tbody'].innerHTML, /data-state="error">Matches unavailable/);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`

const scopedJournalInteractionTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  let hostJournalGen = 0;');
const end = page.indexOf('  function blockedRuleLabel(', start);
assert.ok(start >= 0 && end > start, 'missing scoped journal functions');

function makeOutput() {
  const attrs = {};
  return {textContent: 'Not loaded.', set innerHTML(_) {throw Error('journal output must use textContent')},
    setAttribute: (name, value) => {attrs[name] = value}, removeAttribute: name => {delete attrs[name]},
    getAttribute: name => attrs[name]};
}
function response(body, status = 200) {
  return {ok: status >= 200 && status < 300, status,
    text: async () => typeof body === 'string' ? body : JSON.stringify(body)};
}
function deferred() {
  let resolve, reject;
  const promise = new Promise((ok, fail) => {resolve = ok; reject = fail});
  return {promise, resolve, reject};
}

async function run() {
  const elements = {
    'host-journal-unit': {value: 'haproxy.service'},
    'host-journal-since': {value: '1h'},
    'host-journal-priority': {value: 'warning'},
    'host-journal-lines': {value: '200'},
    'btn-host-journal-load': {setAttribute: (name, value) => {elements['btn-host-journal-load'].attrs[name] = value},
      removeAttribute: name => {delete elements['btn-host-journal-load'].attrs[name]},
      getAttribute: name => elements['btn-host-journal-load'].attrs[name], attrs: {}},
    'host-journal-output': makeOutput(),
    'host-journal-status': {textContent: '', attrs: {},
      setAttribute(name, value) {this.attrs[name] = value},
      removeAttribute(name) {delete this.attrs[name]},
      getAttribute(name) {return this.attrs[name]}}
  };
  let calls = [], gate = deferred();
  const context = {console, URLSearchParams,
    document: {getElementById: id => elements[id]}, panelFromHash: () => 'logs', hdr: () => ({Authorization: 'fixture'}),
    fetch: path => {calls.push(path); return gate.promise}};
  vm.createContext(context);
  const statusHelperStart = page.indexOf('  function setStatusMessage(');
  assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
  vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
  vm.runInContext(page.slice(start, end), context);

  const first = context.loadHostJournal();
  assert.equal(elements['btn-host-journal-load'].getAttribute('aria-busy'), 'true', 'duplicate request must be blocked');
  assert.equal(elements['host-journal-status'].getAttribute('data-state'), 'info');
  await context.loadHostJournal();
  assert.equal(calls.length, 1, 'busy journal load must not start a duplicate request');
  assert.equal(elements['host-journal-output'].getAttribute('aria-busy'), 'true');
  assert.equal(elements['host-journal-output'].textContent, 'Not loaded.', 'previous snapshot stays visible while loading');
  gate.resolve(response({log: '<img src=x onerror=alert(1)>\nsecond line\n'}));
  await first;
  assert.equal(calls[0], '/api/v1/host/journal?unit=haproxy.service&since=1h&lines=200&priority=warning');
  assert.equal(elements['host-journal-output'].textContent, '<img src=x onerror=alert(1)>\nsecond line\n');
  assert.equal(elements['host-journal-output'].getAttribute('aria-busy'), undefined);
  assert.match(elements['host-journal-status'].textContent, /Loaded 2 lines from haproxy\.service/);
  assert.equal(elements['host-journal-status'].getAttribute('data-state'), 'success');
  assert.equal(elements['host-journal-status'].getAttribute('role'), 'status');

  gate = deferred();
  elements['host-journal-priority'].value = '';
  const empty = context.loadHostJournal();
  gate.resolve(response({log: ''}));
  await empty;
  assert.equal(elements['host-journal-output'].textContent, 'No journal entries matched these filters.');
  assert.match(elements['host-journal-status'].textContent, /no matching entries/);
  assert.equal(elements['host-journal-status'].getAttribute('data-state'), 'info');

  gate = deferred();
  const rejected = context.loadHostJournal();
  gate.resolve(response({error: 'journal unavailable'}, 500));
  await rejected;
  assert.equal(elements['host-journal-output'].textContent, 'Journal unavailable.');
  assert.equal(elements['host-journal-status'].textContent, 'journal unavailable');
  assert.equal(elements['host-journal-status'].getAttribute('data-state'), 'error');
  assert.equal(elements['host-journal-status'].getAttribute('role'), 'alert');

  context.fetch = async () => {throw Error('private network detail')};
  await context.loadHostJournal();
  assert.equal(elements['host-journal-output'].textContent, 'Journal unavailable.');
  assert.match(elements['host-journal-status'].textContent, /API is unavailable/);
  assert.doesNotMatch(elements['host-journal-status'].textContent, /private/);
  assert.equal(elements['host-journal-status'].getAttribute('data-state'), 'error');

  gate = deferred();
  context.fetch = path => {calls.push(path); return gate.promise};
  const stale = context.loadHostJournal();
  elements['host-journal-unit'].value = 'postgresql.service';
  context.markHostJournalFiltersChanged();
  assert.equal(elements['btn-host-journal-load'].getAttribute('aria-busy'), undefined);
  assert.match(elements['host-journal-status'].textContent, /Filters changed/);
  assert.equal(elements['host-journal-status'].getAttribute('data-state'), 'warning');
  gate.resolve(response({log: 'stale response'}));
  await stale;
  assert.notEqual(elements['host-journal-output'].textContent, 'stale response');

  elements['host-journal-output'].textContent = 'private previous-admin journal';
  context.clearHostJournalSnapshot('Administrator access is required.');
  assert.equal(elements['host-journal-output'].textContent, 'Not loaded.');
  assert.equal(elements['host-journal-status'].textContent, 'Administrator access is required.');
  assert.equal(elements['host-journal-status'].getAttribute('data-state'), 'warning');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`

func TestAuditFeedback(t *testing.T) {
	runJournalInteraction(t, auditFeedbackTest)
}

const auditFeedbackTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  async function loadAuditPage(');
const end = page.indexOf('  async function dashboardRequest(', start);
assert.ok(start >= 0 && end > start, 'audit loader is missing');
const attrs = {};
const errorElement = {textContent: '', setAttribute(name, value) {attrs[name] = value},
  removeAttribute(name) {delete attrs[name]}, getAttribute(name) {return attrs[name]}};
const elements = {
  'audit-err': errorElement,
  'audit-tbody': {innerHTML: ''},
  'btn-audit-more': {disabled: false},
  'audit-shown': {textContent: ''},
  'audit-filter-action': {value: 'all'},
  'btn-events-refresh': {},
  'events-loaded-at': {textContent: ''},
  'view-app': {classList: {contains: () => false}}
};
let responder, blockedResult = true, matchesResult = true;
let blockedLoads = 0, matchLoads = 0;
const context = {
  document: {getElementById: id => elements[id]}, panelFromHash: () => 'logs',
  hdr: () => ({}), URLSearchParams, AUDIT_PAGE: 50, esc: String,
  auditGen: 0, auditShown: 0, auditBeforeId: 0,
  formatHostTime: value => 'T(' + value + ')',
  loadBlocked: async () => {blockedLoads++; return blockedResult},
  loadPolicyMatches: async () => {matchLoads++; return matchesResult},
  apiMessage: response => response.text(), fetch: () => responder()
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
  responder = async () => ({ok: false, status: 503, text: async () => 'Audit unavailable.'});
  const loading = context.loadAuditPage(true);
  assert.match(elements['audit-tbody'].innerHTML, /data-state="loading">Loading audit entries/);
  await loading;
  assert.equal(errorElement.textContent, 'Audit unavailable.');
  assert.equal(errorElement.getAttribute('data-state'), 'error');
  assert.equal(errorElement.getAttribute('role'), 'alert');
  assert.match(elements['audit-tbody'].innerHTML, /data-state="error">Audit unavailable/);

  responder = async () => ({ok: true, status: 200, json: async () => null});
  await context.loadAuditPage(true);
  assert.equal(errorElement.textContent, 'Unexpected response from the server');
  assert.equal(errorElement.getAttribute('data-state'), 'error');
  assert.match(elements['audit-tbody'].innerHTML, /data-state="error">Unexpected response/);

  responder = async () => {throw Error('network unavailable')};
  await context.loadAuditPage(true);
  assert.equal(errorElement.textContent, 'Request failed: network unavailable');
  assert.equal(errorElement.getAttribute('data-state'), 'error');
  assert.match(elements['audit-tbody'].innerHTML, /data-state="error">Request failed: network unavailable/);

  responder = async () => ({ok: true, status: 200,
    json: async () => ({entries: [], has_more: false})});
  await context.loadAuditPage(true);
  assert.equal(errorElement.textContent, '');
  assert.equal(errorElement.getAttribute('data-state'), undefined);
  assert.equal(elements['audit-shown'].textContent, 'Showing 0');
  assert.match(elements['audit-tbody'].innerHTML, /data-state="empty">No audit entries yet/);

  blockedResult = matchesResult = true;
  blockedLoads = matchLoads = 0;
  const combined = elements['btn-events-refresh'].onclick();
  assert.equal(elements['events-loaded-at'].textContent, 'Loading…');
  await combined;
  assert.match(elements['events-loaded-at'].textContent, /^Loaded at T\(/);
  assert.equal(blockedLoads, 1);
  assert.equal(matchLoads, 1);

  responder = async () => ({ok: false, status: 503, text: async () => 'Audit unavailable.'});
  await context.loadEventsTab();
  assert.match(elements['events-loaded-at'].textContent, /^Partial data at T\(/);

  responder = async () => ({ok: true, status: 200,
    json: async () => ({entries: [], has_more: false})});
  blockedResult = false;
  await context.loadEventsTab();
  assert.match(elements['events-loaded-at'].textContent, /^Partial data at T\(/);

  matchesResult = false;
  responder = async () => {throw Error('network unavailable')};
  await context.loadEventsTab();
  assert.equal(elements['events-loaded-at'].textContent, 'Not loaded');

  context.currentRole = 'viewer';
  blockedResult = matchesResult = true;
  blockedLoads = matchLoads = 0;
  let auditFetchedForViewer = false;
  responder = async () => { auditFetchedForViewer = true; return {ok: false, status: 403}; };
  await context.loadEventsTab();
  assert.equal(auditFetchedForViewer, false, 'viewer must not fetch /api/v1/audit');
  assert.match(elements['events-loaded-at'].textContent, /^Loaded at T\(/);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
