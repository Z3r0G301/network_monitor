const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

function settings(payload) {
  const elements = new Map();
  const html = fs.readFileSync(path.join(__dirname,'../static/settings.html'),'utf8');
  for (const [,id] of html.matchAll(/id="([^"]+)"/g)) elements.set('#'+id,{textContent:'',value:'',addEventListener(type, fn){this[type]=fn;}});
  const context=vm.createContext({document:{querySelector:selector=>elements.get(selector)},Intl,Date,
    localStorage:{getItem:()=>null,setItem(){}}, fetch:async()=>({ok:true,json:async()=>payload})});
  const source=fs.readFileSync(path.join(__dirname,'../static/settings.js'),'utf8');
  vm.runInContext(source.slice(0,source.lastIndexOf('\nloadSettings();')),context);
  return {elements,run:code=>vm.runInContext(code,context)};
}
const administration={available:true,schema_version:1,desired_revision:2,applied_revision:1,status:'pending',runtime_matches_applied:false,
  last_event:{action:'configuration_requested',revision:2,timestamp_iso:'2026-11-26T01:00:00Z'}};

test('ISO event timestamps render without aborting the page',async()=>{
  const s=settings({network:'192.0.2.0/24',administration});
  await s.run('loadMonitorConfig()');
  assert.match(s.elements.get('#setting-last-event').textContent,/configuration_requested/);
  assert.match(s.elements.get('#settings-status').textContent,/Configuración efectiva cargada/);
  assert.equal(s.elements.get('#setting-runtime-match').textContent,'No');
});
test('missing or unavailable administration keeps its warning and clears old fields',async()=>{
  const s=settings({network:'192.0.2.0/24'});
  await s.run('loadMonitorConfig()');
  assert.match(s.elements.get('#settings-status').textContent,/administrativo no disponible/);
  s.run(`renderAdministration(${JSON.stringify(administration)})`);
  s.run('renderAdministration({available:false})');
  for(const selector of ['#setting-schema','#setting-desired-revision','#setting-applied-revision','#setting-last-event'])
    assert.equal(s.elements.get(selector).textContent,'—');
  assert.equal(s.elements.get('#setting-admin-status').textContent,'No disponible');
});
test('timestamps may be ISO or Date, with missing/invalid dates handled safely',()=>{
  const s=settings({});
  assert.equal(s.run(`formatTimestamp('2026-11-26T01:00:00Z')`),s.run(`formatTimestamp(new Date('2026-11-26T01:00:00Z'))`));
  for(const expression of ['null','undefined',"'invalid'","new Date('invalid')"])
    assert.equal(s.run(`formatTimestamp(${expression})`),'—');
});
test('timezone changes also reformat the last administrative event',async()=>{
  const s=settings({administration});
  s.run('loadSettings()');
  await s.run('loadMonitorConfig()');
  const before=s.elements.get('#setting-last-event').textContent;
  s.elements.get('#time-zone').change({target:{value:'America/Santiago'}});
  assert.notEqual(s.elements.get('#setting-last-event').textContent,before);
});
test('administrative action text is never interpreted as HTML',()=>{
  const s=settings({}), action='<img src=x onerror=alert(1)>';
  s.run(`renderAdministration(${JSON.stringify({...administration,last_event:{...administration.last_event,action}})})`);
  assert.ok(s.elements.get('#setting-last-event').textContent.startsWith(action));
  assert.equal(s.elements.get('#setting-last-event').innerHTML,undefined);
});

test('scope editing is replaced with a link to the Agents module',()=>{
  const html=fs.readFileSync(path.join(__dirname,'../static/settings.html'),'utf8');
  assert.doesNotMatch(html,/<textarea[^>]*id="scopes-editor"/);
  assert.doesNotMatch(html,/id="scopes-save"/);
  assert.match(html,/href="\/agents"/);
});

test('read-only runtime summary lists configured scopes and effective global worker count',async()=>{
  const s=settings({global_workers:12,retention_seconds:900,scopes:[
    {name:'Casa',cidr:'192.0.2.0/24',interface:'eth0',methods:['icmp','arp'],probe_profile:{interval_seconds:5,timeout_seconds:1,tcp_ports:[22]}},
    {name:'Oficina',cidr:'198.51.100.0/24',interface:'eth1',methods:['tcp'],probe_profile:{interval_seconds:15,timeout_seconds:2,tcp_ports:[443]}}
  ]});
  await s.run('loadMonitorConfig()');
  assert.equal(s.elements.get('#setting-network').textContent,'Casa (192.0.2.0/24) · Oficina (198.51.100.0/24)');
  assert.equal(s.elements.get('#setting-interface').textContent,'eth0, eth1');
  assert.match(s.elements.get('#setting-workers').textContent,/12 globales/);
  assert.equal(s.elements.get('#setting-methods').textContent,'ICMP · ARP · TCP (22, 443)');
  assert.match(s.elements.get('#settings-status').textContent,/Agentes/);
});
