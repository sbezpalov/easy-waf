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

func TestACMEConfigurationFeedback(t *testing.T) {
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
	cmd := exec.CommandContext(ctx, node, "-e", acmeReadinessTest)
	cmd.Stdin = bytes.NewReader(page)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ACME configuration feedback: %v\n%s", err, output)
	}
}

const acmeReadinessTest = `
const assert = require('node:assert/strict'), vm = require('node:vm');
const page = require('node:fs').readFileSync(0, 'utf8');
function include(context, from, until) {
 const start = page.indexOf(from), end = page.indexOf(until, start);
 assert.ok(start >= 0 && end > start, 'missing production code: ' + from);
 vm.runInContext(page.slice(start, end), context);
}
function fixture() {
 const elements = {};
 const get = id => elements[id] ||= {textContent:'',className:'',value:'',checked:false,checkValidity:()=>true,
   getAttribute(key){return this[key];},setAttribute(key,value){this[key]=value;},removeAttribute(key){delete this[key];}};
 const context = {document:{getElementById:get,addEventListener(name,fn){this[name]=fn;}},sessionGeneration:1,cachedSettings:null,hdr:()=>({}),formatHostTime:()=> '2026-11-30 12:00:00 UTC',
  loadIpwlToggleFromSettings(){},loadBotProtectionFromSettings(){},loadEdgeNetworkFromSettings(){},
  loadGeoIPFromSettings(){},loadIpblFetchCIDRsFromSettings(){}};
 vm.createContext(context);
 const statusHelperStart = page.indexOf('  function setStatusMessage(');
 assert.ok(statusHelperStart >= 0, 'setStatusMessage helper is missing');
 vm.runInContext(page.slice(statusHelperStart, page.indexOf('\n  }', statusHelperStart) + 4), context);
 include(context, '  function renderACMEConfigurationStatus(', '  async function loadSettingsPanel(');
 include(context, '  async function loadSettingsPanel(', '  function loadIpwlToggleFromSettings(');
 include(context, '  const btnPromSave =', '  async function saveCredentialSettings(');
 include(context, "  document.getElementById('btn-acme-settings-save').onclick", "  document.getElementById('btn-cs-settings-save').onclick");
 const busyStart=page.indexOf('  async function withFocusableBusy(');
 vm.runInContext(page.slice(busyStart,page.indexOf('\n  }',busyStart)+4),context);
 include(context, '  async function saveCredentialSettings(', "  const btnNotifyTest =");
 include(context, "  document.getElementById('btn-cs-settings-save').onclick", "  document.getElementById('btn-waf-security-save').onclick");
 return {context,get};
}
async function run() {
 for (const [button,field,message] of [
   ['btn-cs-settings-save','cs-lapi-key','cs-settings-msg'],
   ['btn-notify-save','notify-telegram-token','settings-msg']]) {
  for (const mode of ['unchanged','edited','session-ended','offline']) {
   const {context:c,get}=fixture();
   c.cachedSettings={acme_staging:true};
   get(field).value='first-fixture';
   let finish, calls=0;
   c.fetch=(_url,options)=>{
    calls++;
    assert.equal(options.method,'PATCH');
    assert.ok(Object.values(JSON.parse(options.body)).includes('first-fixture'));
    return new Promise((resolve,reject)=>{finish=mode==='offline'?()=>reject(Error('offline')):
     ()=>resolve({ok:true,json:async()=>({acme_staging:false})});});
   };
   const saving=get(button).onclick();
   if(mode!=='unchanged')get(field).value='later-fixture';
   await get(button).onclick();
   assert.equal(calls,1);
   if(mode==='session-ended'){c.sessionGeneration++;c.cachedSettings=null;}
   finish();await saving;
   assert.equal(get(field).value,mode==='unchanged'?'':'later-fixture');
   const feedback=get(message).textContent;
   assert.doesNotMatch(feedback,/fixture/);
   if(mode==='session-ended'){assert.equal(c.cachedSettings,null);assert.equal(feedback,'');}
   if(mode==='offline')assert.match(feedback,/unknown/);
   if(mode==='edited')assert.match(feedback,/draft/);
   if(mode!=='session-ended') {
    assert.equal(get(message)['data-state'],mode==='offline'?'error':'success');
    assert.equal(get(message).role,mode==='offline'?'alert':'status');
   }
   assert.equal(get(button).getAttribute('aria-busy'),undefined);
  }
 }
 for(const scenario of ['missing','saved','rejected']) {
  const {context:c,get}=fixture();
  if(scenario!=='missing')c.cachedSettings={acme_staging:false,prometheus_enabled:false};
  get('prometheus-enabled').checked=true;
  let calls=0;
  c.fetch=async(path,init)=>{calls++;assert.equal(path,'/api/v1/settings');assert.equal(init.method,'PATCH');
   return {ok:scenario!=='rejected',json:async()=>({acme_staging:false,prometheus_enabled:true}),text:async()=>'fixture rejection'};};
  await get('btn-prometheus-save').onclick();
  const message=get('settings-msg');
  if(scenario==='missing') {
   assert.equal(calls,0);assert.match(message.textContent,/load from server/i);
   assert.equal(message['data-state'],'warning');assert.equal(message.role,'status');continue;
  }
  assert.equal(calls,1);
  assert.equal(message['data-state'],scenario==='rejected'?'error':'success');
  assert.equal(message.role,scenario==='rejected'?'alert':'status');
  if(scenario==='rejected')assert.equal(message.textContent,'fixture rejection');
  else {assert.equal(message.textContent,'Prometheus toggle saved.');assert.equal(c.cachedSettings.prometheus_enabled,true);}
 }
 assert.match(page, /id="acme-configuration-status"[^>]*aria-live="polite"/);
 {
  const {context:c,get}=fixture();
  c.fetch=async()=>{throw Error('offline');};
  await c.loadSettingsPanel();
  const field=get('acme-email');
  field.value='draft@example.test';
  field.matches=()=>true;
  c.document.input({target:field});
  c.fetch=()=>assert.fail('Save submitted before saved settings were available');
  await get('btn-acme-settings-save').onclick();
  c.fetch=async()=>({ok:true,json:async()=>({acme_email:'saved@example.test',acme_staging:true})});
  await c.loadSettingsPanel();
  assert.equal(field.value,'draft@example.test');
  assert.equal(get('acme-staging').checked,true);
  assert.equal(c.cachedSettings.acme_email,'saved@example.test');
  let finish;
  c.fetch=()=>new Promise(resolve=>{finish=resolve;});
  const old=c.loadSettingsPanel();
  c.fetch=async()=>({ok:true,json:async()=>({acme_email:'latest@example.test',acme_staging:false})});
  await c.loadSettingsPanel();
  finish({ok:false});
  await old;
  assert.equal(c.cachedSettings.acme_email,'latest@example.test');
  assert.equal(field.value,'draft@example.test');
  get('cs-lapi-key').value='fixture';
  get('notify-telegram-token').value='fixture';
  c.clearSettingsDrafts();
  assert.equal(get('cs-lapi-key').value,'');
  assert.equal(get('notify-telegram-token').value,'');
  assert.equal(c.cachedSettings,null);
 }
 for (const scenario of ['missing','staging','missing_staging','production','offline','rejected','malformed','incomplete']) {
  const {context:c,get}=fixture();
  const settings={acme_email:scenario.startsWith('missing')?'':'ops@example.test',acme_staging:scenario==='staging'||scenario==='missing_staging'};
  let resolve;
  c.cachedSettings={acme_email:'old@example.test',acme_staging:false};
  c.fetch=async(path,init)=>{
   assert.equal(path,'/api/v1/settings');assert.equal(init.method,undefined);
   await new Promise(r=>{resolve=r});
   if(scenario==='offline')throw Error('offline');
   return {ok:scenario!=='rejected',json:async()=>{if(scenario==='malformed')throw Error('bad JSON');return scenario==='incomplete'?{}:settings}};
  };
  const loading=c.loadSettingsPanel();
  assert.match(get('acme-configuration-status').textContent,/unknown|not loaded/i);
  assert.equal(get('security-settings-status')['data-state'],'info');
  for(const id of ['settings-loaded-at','security-loaded-at','crowdsec-loaded-at'])assert.equal(get(id).textContent,'Loading…');
  resolve();await loading;
  const status=get('acme-configuration-status');
  if(['offline','rejected','malformed','incomplete'].includes(scenario)) {
   assert.match(status.textContent,/unknown|not loaded/i);
   assert.equal(status['data-state'],'warning');
   assert.equal(status.role,'status');
   assert.match(get('certs-settings-msg').textContent,/could not load settings/i);
   assert.equal(get('certs-settings-msg')['data-state'],'error');
   assert.equal(get('certs-settings-msg').role,'alert');
   assert.match(get('settings-msg').textContent,/could not load settings/i);
   assert.equal(get('settings-msg')['data-state'],'error');
   assert.equal(get('settings-msg').role,'alert');
   assert.equal(get('cs-settings-msg')['data-state'],'error');
   assert.equal(get('cs-settings-msg').role,'alert');
   assert.equal(get('security-settings-status')['data-state'],'error');
   assert.equal(get('security-settings-status').role,'alert');
   for(const id of ['settings-loaded-at','security-loaded-at','crowdsec-loaded-at'])assert.equal(get(id).textContent,'Not loaded');
   continue;
  }
  for(const id of ['settings-loaded-at','security-loaded-at','crowdsec-loaded-at'])assert.equal(get(id).textContent,'Loaded at 2026-11-30 12:00:00 UTC');
  assert.equal(get('settings-msg')['data-state'],'success');
  assert.equal(get('settings-msg').role,'status');
  assert.equal(get('security-settings-status')['data-state'],undefined);
  assert.equal(get('acme-email').value,settings.acme_email);
  assert.equal(get('acme-staging').checked,settings.acme_staging);
  if(scenario.startsWith('missing'))assert.match(status.textContent,/issuance and renewal are paused.*email/i);
  if(settings.acme_staging)assert.match(status.textContent,/staging.*not.*trusted/i);
  if(scenario==='production') {assert.match(status.textContent,/production/i);assert.doesNotMatch(status.textContent,/healthy|running|paused/i);assert.equal(status['data-state'],'info');}
  else assert.equal(status['data-state'],'warning');
  assert.doesNotMatch(status.textContent,/@|<script/);
 }
 for(const scenario of ['production','staging','missing','rejected','invalid']) {
  const {context:c,get}=fixture();
  c.cachedSettings={acme_email:'ops@example.test',acme_staging:true};
  c.renderACMEConfigurationStatus(c.cachedSettings);
  get('acme-email').value=' ops@example.test ';get('acme-staging').checked=false;
  if(scenario==='invalid')get('acme-email').checkValidity=()=>false;
  const persisted={acme_email:scenario==='missing'?'':'ops@example.test',acme_staging:scenario==='staging'};
  let calls=0;
  c.fetch=async(path,init)=>{calls++;assert.equal(path,'/api/v1/settings');assert.equal(init.method,'PATCH');
   assert.deepEqual(JSON.parse(init.body),{acme_email:'ops@example.test',acme_staging:false});
   return {ok:scenario!=='rejected',json:async()=>persisted,text:async()=> 'fixture rejection'};};
  await get('btn-acme-settings-save').onclick();
  if(scenario==='invalid') {assert.equal(calls,0);assert.match(get('certs-settings-msg').textContent,/valid email/i);assert.equal(get('certs-settings-msg')['data-state'],'warning');continue;}
  assert.equal(calls,1);
  const status=get('acme-configuration-status');
  if(scenario==='rejected') {assert.match(get('certs-settings-msg').textContent,/fixture rejection/);assert.equal(get('certs-settings-msg')['data-state'],'error');assert.equal(get('certs-settings-msg').role,'alert');assert.match(status.textContent,/staging/i);continue;}
  assert.equal(get('certs-settings-msg').textContent,'ACME saved.');
  assert.equal(get('certs-settings-msg')['data-state'],'success');
  assert.equal(get('certs-settings-msg').role,'status');
  if(scenario==='missing')assert.match(status.textContent,/paused/i);
  else assert.match(status.textContent,scenario==='staging'?/staging/i:/production/i);
 }
}
run().catch(error=>{console.error(error);process.exitCode=1});
`
