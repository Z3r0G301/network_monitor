const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');

const source=fs.readFileSync(path.join(__dirname,'../static/agents.js'),'utf8');
const context=vm.createContext({crypto:{randomUUID:()=> '123e4567-e89b-42d3-a456-426614174000'}});
vm.runInContext(source.slice(0,source.indexOf('\ninitializeAgents();')),context);
const build=(form,scopes=[],existing=null)=>context.buildScope(form,scopes,existing);

test('new local-agent scope gets generated identity and is disabled by default',()=>{
  const scope=build({name:'Casa Oficina',cidr:'192.0.2.0/24',mode:'l2',interface:'eth0',methods:['icmp','arp'],tcpPorts:'22, 443'});
  assert.equal(scope.id,'123e4567-e89b-42d3-a456-426614174000');
  assert.equal(scope.slug,'casa-oficina');
  assert.equal(scope.collector_id,'local');
  assert.equal(scope.enabled,false);
  assert.deepEqual(Array.from(scope.methods),['icmp','arp']);
  assert.deepEqual(Array.from(scope.probe_profile.tcp_ports),[22,443]);
});

test('CIDR input is normalized to its network address and limited to 256 candidates',()=>{
  assert.equal(context.normalizeCidr('192.0.2.17/24'),'192.0.2.0/24');
  assert.throws(()=>context.normalizeCidr('192.0.2.0/23'),/256/);
  assert.throws(()=>context.normalizeCidr('999.0.2.0/24'),/IPv4/);
});

test('L3 scope cannot include ARP even if a stale form sends it',()=>{
  const scope=build({name:'Remota',cidr:'198.51.100.0/24',mode:'l3',interface:'eth0',methods:['icmp','arp','tcp'],tcpPorts:'443'});
  assert.deepEqual(Array.from(scope.methods),['icmp','tcp']);
});

test('invalid TCP port and retry entries are rejected instead of silently ignored',()=>{
  assert.throws(()=>build({name:'Bad ports',cidr:'192.0.2.0/24',mode:'l2',interface:'eth0',methods:['tcp'],tcpPorts:'443,nope'}),/puertos TCP/);
  assert.throws(()=>build({name:'Bad retries',cidr:'192.0.2.0/24',mode:'l2',interface:'eth0',methods:['icmp'],retryDelays:'0,1'}),/reintentos/);
});

test('editing a scope preserves internal identity, slug and enabled state',()=>{
  const old={id:'123e4567-e89b-42d3-a456-426614174000',slug:'legacy-name',name:'Antes',cidr:'192.0.2.0/24',mode:'l2',collector_id:'local',interface:'eth0',methods:['icmp'],enabled:true,
    probe_profile:{interval_seconds:5,timeout_seconds:1,retry_delays_seconds:[1,2],max_in_flight:4,discovery_rate_per_second:8,max_candidates:254,tcp_ports:[22]}};
  const edited=build({name:'Nombre nuevo',cidr:old.cidr,mode:'l2',interface:'eth0',methods:['icmp'],tcpPorts:'22'},[old],old);
  assert.equal(edited.id,old.id);
  assert.equal(edited.slug,old.slug);
  assert.equal(edited.enabled,true);
  assert.equal(edited.collector_id,'local');
});

test('changing an active scope target requires a separate re-enable action',()=>{
  const old={enabled:true,cidr:'192.0.2.0/24',mode:'l2',interface:'eth0'};
  assert.equal(context.scopeTargetChanged(old,{cidr:'198.51.100.0/24',mode:'l2',interface:'eth0'}),true);
  assert.equal(context.scopeTargetChanged(old,{cidr:old.cidr,mode:'l2',interface:'eth0'}),false);
});

test('runtime payload preserves global settings and all other agent scopes',()=>{
  const config={global_workers:48,retention_seconds:900,scopes:[{id:'one',collector_id:'local'},{id:'two',collector_id:'local'}]};
  const changed=[{...config.scopes[0],name:'Actualizado'},config.scopes[1]];
  const payload=context.buildRuntimePayload(config,changed);
  assert.equal(payload.global_workers,48);
  assert.equal(payload.retention_seconds,900);
  assert.equal(payload.scopes.length,2);
  assert.equal(payload.scopes[1].id,'two');
});

test('runtime save never writes without CSRF and never retries an expired session',async()=>{
  let calls=0;
  const absent=await context.sendRuntimeConfig({},null,async()=>{calls++;return {ok:true,json:async()=>({})};});
  assert.equal(absent.ok,false);
  assert.equal(calls,0);
  const expired=await context.sendRuntimeConfig({},'old-token',async()=>{calls++;return {ok:false,status:401,json:async()=>({error:'authentication required'})};});
  assert.equal(expired.unauthorized,true);
  assert.equal(calls,1);
});

test('generated slug is unique and names are rendered as text-safe HTML',()=>{
  assert.equal(context.makeSlug('Casa Oficina',['casa-oficina']),'casa-oficina-2');
  assert.equal(context.escapeAgentHtml('<img onerror=x>'),'&lt;img onerror=x&gt;');
});

test('agent method controls are addressable by the form reader',()=>{
  const html=fs.readFileSync(path.join(__dirname,'../static/agents.html'),'utf8');
  for(const method of ['icmp','arp','tcp']) assert.match(html,new RegExp(`id="method-${method}"[^>]*data-method`));
  assert.match(html,/id="add-scope"[^>]*disabled/);
});
