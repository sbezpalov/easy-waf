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

func TestGeoIPSettingsControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute GeoIP settings regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", geoIPSettingsTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("GeoIP settings control: %v\n%s", err, output)
	}
}

const geoIPSettingsTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf("  document.getElementById('btn-geoip-settings-save').onclick");
const end = page.indexOf("  document.getElementById('btn-certs').onclick", start);
assert.ok(start >= 0 && end > start, 'GeoIP settings region is missing');
const elements = {};
const requests = [], calls = [], listeners = {};
let responder = async () => ({ok: true, status: 200, text: async () => '', json: async () => null});
const el = id => elements[id] ||= {
  textContent: '', value: '', checked: false, className: '', disabled: false,
  files: [], addEventListener: (n, fn) => {listeners[n] = fn},
};
const context = {
  cachedSettings: null,
  parseCountryListText: s => String(s || '').split(',').map(x => x.trim().toUpperCase()).filter(Boolean),
  syncGeoIPMaxMindRow: () => calls.push('sync-row'),
  refreshGeoIPProvidersNote: async () => calls.push('providers-note'),
  loadGeoIPFromSettings: () => calls.push('load-settings'),
  markPendingApply: v => calls.push('pending:' + v),
  hdr: (extra) => extra || {'X-Test': '1'},
  fetch: (url, opts = {}) => {
    requests.push({url, method: opts.method || 'GET', body: opts.body});
    return responder(url, opts.method || 'GET');
  },
  document: {getElementById: id => el(id)},
};
vm.createContext(context);
vm.runInContext(page.slice(start, end), context);
const save = el('btn-geoip-settings-save'), validate = el('btn-geoip-validate-mm'),
  upload = el('btn-geoip-upload'), lookup = el('btn-geoip-lookup');
const last = () => requests[requests.length - 1];

async function run() {
  await save.onclick();
  assert.equal(el('security-geo-msg').textContent,
    'Load saved settings on this page before saving.');
  assert.equal(requests.length, 0, 'save is blocked without cached settings');

  context.cachedSettings = {geoip_enabled: false};
  el('geoip-enabled').checked = true;
  el('geoip-provider').value = ' MaxMind ';
  el('geoip-policy').value = ' DENY ';
  el('geoip-countries').value = ' ru, by ,kz ';
  el('geoip-mmdb-path').value = ' /var/lib/mmdb.db ';
  responder = async () => ({ok: true, status: 200,
    text: async () => '', json: async () => ({geoip_enabled: true})});
  await save.onclick();
  assert.equal(last().url, '/api/v1/settings');
  assert.equal(last().method, 'PATCH');
  assert.equal(last().body, '{"geoip_enabled":true,"geoip_provider":"maxmind",' +
    '"geoip_default_policy":"deny","geoip_country_list":["RU","BY","KZ"],' +
    '"geoip_mmdb_path":"/var/lib/mmdb.db"}');
  assert.equal(JSON.stringify(context.cachedSettings), '{"geoip_enabled":true}');
  assert.ok(calls.includes('load-settings'));
  assert.ok(calls.includes('pending:true'));
  assert.equal(el('security-geo-msg').textContent, 'GeoIP settings saved.');
  assert.equal(el('security-geo-msg').className, 'ok');

  responder = async () => ({ok: false, status: 400,
    text: async () => 'bad request', json: async () => null});
  await save.onclick();
  assert.equal(el('security-geo-msg').textContent, 'bad request');
  assert.equal(el('security-geo-msg').className, 'warn');

  assert.equal(typeof listeners.change, 'function', 'provider change listener bound');
  calls.length = 0;
  listeners.change();
  assert.deepEqual(calls, ['sync-row']);

  requests.length = 0;
  el('geoip-mmdb-path').value = '';
  await validate.onclick();
  assert.equal(el('geoip-lookup-out').textContent, 'Enter MMDB path first.');
  el('geoip-mmdb-path').value = '/tmp/x.mmdb';
  responder = async () => ({ok: true, status: 200,
    text: async () => '{"country":"US"}', json: async () => null});
  await validate.onclick();
  assert.ok(last().url.startsWith('/api/v1/geoip/lookup?ip='));
  assert.ok(last().url.includes(encodeURIComponent('/tmp/x.mmdb')));
  assert.ok(last().url.includes('nocache=1'));
  assert.equal(el('geoip-lookup-out').textContent, '{\n  "country": "US"\n}');

  requests.length = 0; calls.length = 0;
  await upload.onclick();
  assert.equal(el('security-geo-msg').textContent, 'Choose a .mmdb or .tar.gz file first.');

  el('geoip-mmdb-file').files = [{name: 'db.mmdb', size: 2 * 1024 * 1024}];
  responder = async () => ({ok: true, status: 200,
    text: async () => '{"path":"/opt/db.mmdb","database_type":"GeoLite2-City","reloaded":true}',
    json: async () => null});
  await upload.onclick();
  const up = requests.find(r => r.method === 'POST');
  assert.equal(up.url, '/api/v1/geoip/database');
  assert.equal(up.body.name, 'db.mmdb', 'raw file body is uploaded');
  assert.equal(el('geoip-mmdb-path').value, '/opt/db.mmdb');
  assert.equal(el('security-geo-msg').textContent,
    'Installed GeoLite2-City — live now, lookup cache cleared.');
  assert.equal(el('geoip-mmdb-file').value, '', 'file input resets after upload');
  assert.ok(calls.includes('providers-note'), 'providers note refreshes after upload');
  assert.equal(el('btn-geoip-upload').disabled, false, 'button re-enables');

  el('geoip-mmdb-file').files = [{name: 'bad.bin', size: 10}];
  responder = async () => ({ok: false, status: 400,
    text: async () => 'not a database', json: async () => null});
  await upload.onclick();
  assert.equal(el('security-geo-msg').textContent,
    'Upload rejected — the previous database is still active.');
  assert.equal(el('geoip-lookup-out').textContent, 'not a database');

  requests.length = 0;
  await lookup.onclick();
  assert.equal(el('geoip-lookup-out').textContent, 'Enter an IP');
  el('geoip-lookup-ip').value = ' 8.8.8.8 ';
  responder = async () => ({ok: true, status: 200,
    text: async () => '{"city":"Mountain View"}', json: async () => null});
  await lookup.onclick();
  assert.equal(last().url, '/api/v1/geoip/lookup?ip=' + encodeURIComponent('8.8.8.8'));
  assert.equal(el('geoip-lookup-out').textContent, '{\n  "city": "Mountain View"\n}');
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
