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

func TestApplicationsControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute applications regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", applicationsControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Applications control: %v\n%s", err, output)
	}
}

const applicationsControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf("  const listenModeEl = document.getElementById('listen-mode');");
const end = page.indexOf('  const HOST_CRITICAL_UNITS', start);
assert.ok(start >= 0 && end > start, 'applications region is missing');
const elements = {};
const requests = [], pubErrors = [], confirms = [], toasts = [], collapsed = [];
const attrs = [], focuses = [], reviews = [];
let clearedFields = 0, clearedErrors = 0, loads = 0, reported = [];
let confirmResult = true, parseThrow = false;
let basicsDraft = {name: 'app', public_host: 'app.example.com', backend_host: '127.0.0.1',
  backend_port: 8080, listen_mode: 'dual', certificate_id: null};
let basicsValidation = {};
let responder = async () => ({ok: true, status: 200});
let panelHidden = true;
const el = id => elements[id] ||= (() => {
  const base = {textContent: '', value: '', checked: false, defaultValue: '',
    defaultChecked: false, dataset: {}, innerHTML: '', disabled: false,
    listeners: {}, addEventListener(n, fn) {this.listeners[n] = fn},
    setAttribute(n, v) {attrs.push([id, n, v])}, focus() {focuses.push(id)}};
  if (id === 'app-cert-create-panel') {
    base.classList = {contains: () => panelHidden, toggle: (cls, force) => {panelHidden = force}};
  }
  return base;
})();
el('backend-servers').value = '10.0.0.1:8080';
el('backend-balance').value = 'roundrobin';
el('app-health-path').value = '/health';
el('app-health-path').defaultValue = '/health';
el('host').value = 'App.Example.COM ';
const context = {
  withBusy: (btn, fn) => fn(),
  showPublicationErrors: (errors, message) => pubErrors.push([errors, message]),
  clearPublicationErrors: () => {clearedErrors++},
  readPublicationBasics: () => basicsDraft,
  validatePublicationBasics: (draft, cert) => basicsValidation,
  selectedPublicationCertificate: () => null,
  parseBackendServers: text => {if (parseThrow) throw new Error('Bad backend line 2.'); return ['10.0.0.1:8080']},
  collectRestrictedPaths: () => [],
  collectPathPolicy: () => null,
  collectPublicationRules: () => ['rule-1'],
  securityForPublication: (mode, existing) => ({mode}),
  withBodyPolicy: sec => sec,
  reportApplicationSaved: async (r, subject) => {reported.push(subject)},
  clearAppFormFields: () => {clearedFields++},
  setAppFormCollapsed: v => collapsed.push(v),
  loadApps: async () => {loads++},
  confirmDialog: async (m, o) => {confirms.push([m, o]); return confirmResult},
  apiMessage: async r => 'api-msg:' + r.status,
  toast: (m, kind) => toasts.push([m, kind]),
  hdr: () => ({'X-Test': '1'}),
  fetch: (url, opts = {}) => {requests.push({url, method: opts.method, body: opts.body}); return responder()},
  loadCertOptionsForApps: async () => {},
  createPublicationCertificate: async () => {},
  reviewPublicationDraft: () => {reviews.push(1)},
  syncListenModeUI: () => {}, syncPublicationCertificateUI: () => {},
  updatePublicationReview: () => {reviews.push(1)},
  syncSecurityModeHelp: () => {}, syncPublicationCertificateCreateFields: () => {},
  document: {getElementById: id => el(id)},
};
vm.createContext(context);
vm.runInContext(page.slice(start, end), context);

async function run() {
  el('app-edit-id').value = 'app-1';
  await el('save').onclick();
  assert.equal(pubErrors[pubErrors.length - 1][1],
    'Open the publication from the list to load its current settings before saving.');
  assert.equal(requests.length, 0, 'stale edit id posts nothing');
  el('app-edit-id').value = '';

  basicsValidation = {name: 'required'};
  await el('save').onclick();
  assert.deepEqual(pubErrors[pubErrors.length - 1][0], {name: 'required'});
  assert.equal(requests.length, 0);
  basicsValidation = {};

  parseThrow = true;
  await el('save').onclick();
  assert.equal(pubErrors[pubErrors.length - 1][1], 'Bad backend line 2. Nothing has been submitted.');
  assert.equal(requests.length, 0);
  parseThrow = false;

  requests.length = 0;
  responder = async () => ({ok: true, status: 200, json: async () => null});
  await el('save').onclick();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, '/api/v1/applications');
  assert.equal(requests[0].method, 'POST');
  const body = JSON.parse(requests[0].body);
  assert.equal(body.name, 'app');
  assert.equal(body.backend_servers[0], '10.0.0.1:8080');
  assert.deepEqual(body.policy_rules, ['rule-1']);
  assert.equal(body.enabled, true);
  assert.equal(body.health_path, '/health', 'new publication sends the health path');
  assert.ok(!('id' in body), 'new publication has no id');
  assert.deepEqual(reported[reported.length - 1], 'Application');
  assert.equal(clearedFields, 1, 'form clears after save');
  assert.deepEqual(collapsed[collapsed.length - 1], true);
  assert.equal(loads, 1, 'application list reloads after save');

  el('app-security-mode').value = 'reverse-proxy-only';
  requests.length = 0;
  confirmResult = false;
  await el('save').onclick();
  assert.equal(requests.length, 0, 'cancelled reverse-proxy-only save posts nothing');
  assert.equal(confirms.length, 1);
  assert.ok(confirms[0][0].includes('Save "app" as Reverse Proxy Only?'));
  assert.deepEqual(JSON.stringify(confirms[0][1]),
    JSON.stringify({danger: true, okLabel: 'Save without WAF layers'}));
  confirmResult = true;
  await el('save').onclick();
  assert.equal(requests.length, 1);
  assert.equal(JSON.parse(requests[0].body).security.mode, 'reverse-proxy-only');
  el('app-security-mode').value = 'balanced';

  responder = async () => ({ok: false, status: 409, text: async () => 'conflict'});
  const loadsBefore = loads;
  await el('save').onclick();
  assert.equal(pubErrors[pubErrors.length - 1][1],
    'This publication changed or was deleted. Your draft is still open. Review the current settings before saving.');
  assert.ok(loads > loadsBefore, 'conflict reloads the application list');

  responder = async () => ({ok: false, status: 400, text: async () => '"bad"'});
  await el('save').onclick();
  assert.equal(pubErrors[pubErrors.length - 1][1],
    'Application was not saved: api-msg:400. Your input is still available.');
  assert.deepEqual(toasts[toasts.length - 1], ['api-msg:400', 'err']);

  responder = async () => {throw new Error('down')};
  const fieldsBefore = clearedFields;
  await el('save').onclick();
  assert.equal(pubErrors[pubErrors.length - 1][1],
    'Application was not saved because the API is unavailable. Your input is still available.');
  assert.equal(clearedFields, fieldsBefore, 'failed save keeps the form');

  panelHidden = true;
  el('app-cert-domain').value = '';
  await el('btn-app-cert-create-toggle').onclick();
  assert.equal(panelHidden, false, 'toggle opens the create panel');
  assert.deepEqual(attrs[attrs.length - 1], ['btn-app-cert-create-toggle', 'aria-expanded', 'true']);
  assert.equal(el('app-cert-domain').value, 'app.example.com',
    'domain prefills from the host field lowercased');
  assert.ok(focuses.includes('app-cert-domain'));

  el('app-cert-domain').value = '';
  el('host').value = 'one.example.com';
  el('host').listeners.input();
  assert.equal(el('app-cert-domain').value, 'one.example.com', 'host input mirrors into the domain field');
  el('app-cert-domain').listeners.input({currentTarget: el('app-cert-domain')});
  assert.equal(el('app-cert-domain').dataset.edited, 'true');
  el('host').value = 'two.example.com';
  el('host').listeners.input();
  assert.equal(el('app-cert-domain').value, 'one.example.com',
    'edited domain is not overwritten by the host field');

  const reviewsBefore = reviews.length;
  await el('btn-app-review').onclick();
  assert.equal(reviews.length, reviewsBefore + 1, 'review button triggers the draft review');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
