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

func TestClipboardControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to execute clipboard regression tests")
	}
	page, err := Assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", clipboardControlTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clipboard control: %v\n%s", err, output)
	}
}

const clipboardControlTest = `
const assert = require('node:assert/strict');
const vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
const start = page.indexOf('  function copyBtn(');
const end = page.indexOf('  function setAppFormCollapsed(', start);
assert.ok(start >= 0 && end > start, 'clipboard region is missing');
const esc = value => String(value)
  .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
const listeners = {}, writes = [], notices = [];
let copySucceeds = true;
const context = {
  esc,
  document: {addEventListener: (name, handler) => {listeners[name] = handler}},
  navigator: {clipboard: {writeText: value => {
    writes.push(value);
    return copySucceeds ? Promise.resolve() : Promise.reject(new Error('denied'));
  }}},
  toast: (...args) => notices.push(args)
};
vm.createContext(context);
vm.runInContext(page.slice(start, end), context);
assert.equal(context.copyBtn('a"<&'),
  '<button type="button" class="secondary copy-btn" data-copy="a&quot;&lt;&amp;" title="Copy to clipboard">⧉</button>');
assert.equal(typeof listeners.click, 'function');
const button = value => ({
  getAttribute: name => name === 'data-copy' ? value : null
});
const event = value => ({target: {closest: selector => {
  assert.equal(selector, '.copy-btn');
  return button(value);
}}});
async function run() {
  listeners.click(event('revision-sha'));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(writes, ['revision-sha']);
  assert.deepEqual(notices[0], ['Copied', 'ok', 2000]);

  listeners.click(event(''));
  assert.equal(writes.length, 1, 'empty clipboard values are ignored');

  copySucceeds = false;
  listeners.click(event('protected-value'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(writes[1], 'protected-value');
  assert.deepEqual(notices[1], ['Copy failed', 'err']);
}
run().catch(error => {console.error(error); process.exitCode = 1});
`
