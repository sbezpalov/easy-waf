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

func TestPublicationFormControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute publication form regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", publicationFormTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("publication form control: %v\n%s", err, output)
	}
}

const publicationFormTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  function setAppFormCollapsed(');
const end = page.indexOf('  async function loadPanelUsers(', start);
assert.ok(start >= 0 && end > start, 'publication form region is missing');
const elements = {};
const field = value => ({value});
const panel = {classes: new Set(), classList: {
  toggle: (name, on) => {on ? panel.classes.add(name) : panel.classes.delete(name)}
}};
const title = {textContent: ''};
const context = {
  document: {getElementById: id => {
    if (id === 'app-form-panel') return panel;
    if (id === 'app-form-title') return title;
    return elements[id] ||= field('');
  }},
};
vm.createContext(context);
vm.runInContext(page.slice(start, end), context);

context.setAppFormCollapsed(true);
assert.deepEqual([...panel.classes], ['hidden']);
context.setAppFormCollapsed(false);
assert.deepEqual([...panel.classes], []);

context.setAppFormTitle('ha');
assert.equal(title.textContent, 'Edit: ha');
context.setAppFormTitle('');
assert.equal(title.textContent, 'Add or update application');

const sec = {name: 'ha', max_body_bytes_override: 5 * 1048576, block_multipart_override: true,
  multipart_allowed_paths: ['/api/upload', '/webhook']};
context.fillBodyPolicy(sec);
assert.equal(elements['body-max-mib'].value, '5');
assert.equal(elements['body-multipart'].value, 'block');
assert.equal(elements['body-mp-paths'].value, '/api/upload\n/webhook');
sec.block_multipart_override = false;
context.fillBodyPolicy(sec);
assert.equal(elements['body-multipart'].value, 'allow');
context.fillBodyPolicy({max_body_bytes_override: null, block_multipart_override: null,
  multipart_allowed_paths: null});
assert.equal(elements['body-max-mib'].value, '');
assert.equal(elements['body-multipart'].value, '');
assert.equal(elements['body-mp-paths'].value, '');

const same = (actual, expected, message) =>
  assert.equal(JSON.stringify(actual), JSON.stringify(expected), message);
const merged = context.withBodyPolicy({name: 'ha', max_body_bytes_override: 1,
  block_multipart_override: false, multipart_allowed_paths: ['/stale']});
same(merged, {name: 'ha'}, 'empty fields fall back to the profile');
elements['body-max-mib'].value = '2.5';
elements['body-multipart'].value = 'allow';
elements['body-mp-paths'].value = ' /a \n\n/b ';
same(context.withBodyPolicy({name: 'ha'}), {name: 'ha',
  max_body_bytes_override: 2621440, block_multipart_override: false,
  multipart_allowed_paths: ['/a', '/b']});

const servers = [{host: '10.0.0.2', port: 8123, backup: false},
  {host: '10.0.0.3', port: 8123, backup: true}];
const text = context.formatBackendServers(servers);
assert.equal(text, '10.0.0.2:8123\n10.0.0.3:8123 backup');
same(context.parseBackendServers(text), servers);
assert.equal(context.parseBackendServers('').length, 0);
assert.throws(() => context.parseBackendServers('nohost'),
  /^Error: Backend server "nohost": use host:port, optionally followed by backup$/);
`
