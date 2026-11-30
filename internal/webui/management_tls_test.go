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

func TestManagementTLSInstall(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute management TLS regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", managementTLSInstallTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Management TLS install: %v\n%s", err, output)
	}
}

const managementTLSInstallTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  let managementTLSGeneration = 0;');
const end = page.indexOf("  document.getElementById('btn-ipbl-fetch-cidrs-save').onclick", start);
assert.ok(start >= 0 && end > start, 'management TLS region is missing');
const elements = {};
const requests = [];
let identities = 0;
let responder = async () => ({ok: true, status: 200});
const el = id => elements[id] ||= {textContent: '', value: '', disabled: false,
  setAttribute(key, value){this[key] = value;}, removeAttribute(key){delete this[key];}};
const context = {
  clearSystemIdentity: () => {identities++},
  hdr: () => ({'X-Test': '1'}),
  apiMessage: async r => 'rejected: ' + r.status,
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
const saveBtn = el('btn-tls-save');
const click = () => saveBtn.onclick({currentTarget: saveBtn});

async function run() {
  el('tls-cert').value = 'CERT-PEM';
  el('tls-key').value = 'KEY-PEM';
  await click();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, '/api/v1/settings/management-tls');
  assert.equal(requests[0].method, 'PUT');
  assert.equal(requests[0].body, '{"certificate_pem":"CERT-PEM","private_key_pem":"KEY-PEM"}');
  assert.equal(el('tls-cert').value, '', 'matching certificate field is cleared');
  assert.equal(el('tls-key').value, '', 'matching key field is cleared');
  assert.equal(el('tls-msg').textContent,
    'Management certificate installed. Reconnect over HTTPS to verify it.');
  assert.equal(el('tls-msg')['data-state'], 'success');
  assert.equal(el('tls-msg').role, 'status');
  assert.equal(saveBtn.disabled, false, 'button re-enabled in finally');

  requests.length = 0;
  el('tls-cert').value = 'CERT-PEM';
  el('tls-key').value = 'KEY-PEM';
  responder = async () => {el('tls-cert').value = 'CERT-PEM EDITED'; return {ok: true, status: 200}};
  await click();
  assert.equal(el('tls-cert').value, 'CERT-PEM EDITED',
    'edited certificate field is not cleared');
  assert.equal(el('tls-msg').textContent,
    'Management certificate installed. Reconnect over HTTPS to verify it.');

  requests.length = 0;
  responder = async () => ({ok: false, status: 400});
  el('tls-cert').value = 'CERT-PEM';
  await click();
  assert.equal(el('tls-msg').textContent, 'rejected: 400');
  assert.equal(el('tls-msg')['data-state'], 'error');
  assert.equal(el('tls-msg').role, 'alert');
  assert.equal(el('tls-cert').value, 'CERT-PEM', 'rejected install keeps the fields');
  assert.equal(saveBtn.disabled, false);

  requests.length = 0;
  responder = async () => {throw new Error('network down')};
  await click();
  assert.equal(el('tls-msg').textContent,
    'Could not confirm installation. Check the certificate over HTTPS before retrying.');
  assert.equal(el('tls-msg')['data-state'], 'error');
  assert.equal(el('tls-msg').role, 'alert');
  assert.equal(saveBtn.disabled, false, 'button re-enabled after network failure');

  el('tls-cert').value = 'CERT-PEM';
  el('tls-key').value = 'KEY-PEM';
  el('tls-msg').textContent = 'leftover';
  saveBtn.disabled = true;
  context.clearManagementTLSForm();
  assert.equal(identities, 1, 'clearManagementTLSForm resets the system identity section');
  assert.equal(el('tls-cert').value, '');
  assert.equal(el('tls-key').value, '');
  assert.equal(el('tls-msg').textContent, '');
  assert.equal(el('tls-msg')['data-state'], undefined);
  assert.equal(el('tls-msg').role, 'status');
  assert.equal(saveBtn.disabled, false);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
