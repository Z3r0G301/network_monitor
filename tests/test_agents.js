const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');

const source=fs.readFileSync(path.join(__dirname,'../static/agent-scopes.js'),'utf8');
const context=vm.createContext({crypto:{randomUUID:()=> '123e4567-e89b-42d3-a456-426614174000'}});
vm.runInContext(source.slice(0,source.indexOf('\ninitializeAgents();')),context);
const build=(form,scopes=[],existing=null)=>context.buildScope(form,scopes,existing);

function agentPageHarness(initialConfig,confirm=()=>true) {
  const elements=new Map(), calls=[];
  const element=()=>({value:'',textContent:'',innerHTML:'',hidden:false,disabled:false,focus(){},reset(){}});
  const get=selector=>{if(!elements.has(selector))elements.set(selector,element());return elements.get(selector);};
  for(const selector of ['#scope-form-status','#scope-name','#scope-cidr','#scope-mode','#scope-interface','#tcp-ports','#profile-interval','#profile-timeout','#profile-workers','#profile-rate','#profile-candidates','#profile-retries','#scope-submit','#agents-status','#scope-editor-panel','#scope-form','#scope-list','#add-scope','#scope-count','#agent-revision','#local-agent-status'])get(selector);
  const methods=['icmp','arp','tcp'].map(value=>({value,checked:false}));
  const state={config:initialConfig};
  const harnessContext=vm.createContext({crypto:{randomUUID:()=> '123e4567-e89b-42d3-a456-426614174001'},
    document:{querySelector:get,querySelectorAll:selector=>selector.includes('data-method')?methods.filter(item=>item.checked):[]},
    window:{confirm},
    fetch:async(url,options={})=>{
      calls.push({url,options});
      if(url==='/api/agents/local/scopes'){
        const payload=JSON.parse(options.body);
        state.config={...state.config,...payload,revision:state.config.revision+1};
        return {ok:true,status:200,json:async()=>({revision:state.config.revision,applied:true})};
      }
      if(url==='/api/config')return {ok:true,status:200,json:async()=>state.config};
      if(url==='/api/agents/local')return {ok:true,status:200,json:async()=>({agent:{agent_id:'local',display_name:'Este servidor',desired_revision:state.config.revision},scopes:state.config.scopes})};
      throw new Error(`Unexpected request ${url}`);
    }});
  vm.runInContext(source.slice(0,source.indexOf('\ninitializeAgents();')),harnessContext);
  const run=expression=>vm.runInContext(expression,harnessContext);
  run(`agentPage.config=${JSON.stringify(initialConfig)};agentPage.csrfToken='csrf-token'`);
  return {run,get,calls,methods,state};
}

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

test('changing active scope methods or TCP ports also disables before saving',()=>{
  const existing={cidr:'192.0.2.0/24',mode:'l2',interface:'eth0',methods:['icmp'],enabled:true,probe_profile:{tcp_ports:[80,443]}};
  assert.equal(context.scopeTargetChanged(existing,{...existing,methods:['icmp','arp']}),true);
  assert.equal(context.scopeTargetChanged(existing,{...existing,probe_profile:{tcp_ports:[443,8080]}}),true);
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
  const html=fs.readFileSync(path.join(__dirname,'../static/agent-scopes.html'),'utf8');
  for(const method of ['icmp','arp','tcp']) assert.match(html,new RegExp(`id="method-${method}"[^>]*data-method`));
  assert.match(html,/id="add-scope"[^>]*disabled/);
});

test('remote-agent invitation note belongs to the agent directory, not a scope list',()=>{
  const scopes=fs.readFileSync(path.join(__dirname,'../static/agent-scopes.html'),'utf8');
  const directory=fs.readFileSync(path.join(__dirname,'../static/agents.html'),'utf8');
  assert.doesNotMatch(scopes,/¿Necesitas otro agente\?/);
  assert.match(directory,/¿Necesitas otro agente\?/);
});

test('agent directory renders only catalog records and links the local record to its context',()=>{
  const directory=fs.readFileSync(path.join(__dirname,'../static/agents.js'),'utf8');
  const sandbox=vm.createContext({formatAgentTimestamp:()=> 'hora local'});
  vm.runInContext(directory.slice(0,directory.indexOf('\ninitializeAgentDirectory();')),sandbox);
  const cards=sandbox.renderAgentCards([{agent_id:'local',display_name:'Este servidor',kind:'local',health:'UP',scope_count:2,enabled_scope_count:1}]);
  assert.match(cards,/href="\/agents\/local"/);
  assert.match(cards,/Este servidor/);
  assert.match(cards,/2 redes/);
  assert.doesNotMatch(cards,/remote/);
  const unsafe=sandbox.renderAgentCards([{agent_id:'<remote>',display_name:'<img onerror=x>',kind:'remote'}]);
  assert.doesNotMatch(unsafe,/<img onerror=x>/);
  assert.match(unsafe,/&lt;img onerror=x&gt;/);
});

test('agent navigation keeps the selected agent and scope on every destination',()=>{
  const shell=fs.readFileSync(path.join(__dirname,'../static/agent-shell.js'),'utf8');
  const sandbox=vm.createContext({});
  vm.runInContext(shell.slice(0,shell.indexOf('\ninitializeAgentShell();')),sandbox);
  const links=sandbox.buildAgentNavigation('local','hosts','scope-7');
  for(const view of ['overview','hosts','scopes','topology','events','configuration']) {
    const path=view === 'overview' ? '/agents/local' : `/agents/local/${view}`;
    assert.ok(links.includes(`${path}?scope_id=scope-7`));
  }
  assert.equal(sandbox.escapeAgentShellText('<script>'),'&lt;script&gt;');
});

test('agent summary keeps each scope contextual and labels recent activity',()=>{
  const shell=fs.readFileSync(path.join(__dirname,'../static/agent-shell.js'),'utf8');
  const sandbox=vm.createContext({formatAgentTimestamp:()=> 'hora local'});
  vm.runInContext(shell.slice(0,shell.indexOf('\ninitializeAgentShell();')),sandbox);
  const scopes=sandbox.renderAgentScopeSummary('local',[{id:'a',name:'Casa',cidr:'192.0.2.0/24',mode:'l2',methods:['icmp'],enabled:true},{id:'b',name:'Lab',cidr:'198.51.100.0/24',mode:'l3',methods:['tcp'],enabled:false}]);
  const events=sandbox.renderAgentRecentSummary('local',[{scope_id:'b',scope_name:'Lab',description:'Switch',timestamp_iso:'2026-12-06T10:00:00Z'}]);
  assert.match(scopes,/\/agents\/local\/hosts\?scope_id=a/);
  assert.match(scopes,/\/agents\/local\/hosts\?scope_id=b/);
  assert.match(events,/\/agents\/local\/events\?scope_id=b/);
  assert.match(events,/Lab/);
  assert.match(events,/hora local/);
  assert.match(shell,/setInterval\(\(\)=>refreshAgentShell\(route\),5000\)/);
});

test('agent event view renders scope attribution and uses shared time-zone formatting',()=>{
  const source=fs.readFileSync(path.join(__dirname,'../static/agent-events.js'),'utf8');
  const sandbox=vm.createContext({formatAgentTimestamp:()=> 'hora local'});
  vm.runInContext(source.slice(0,source.indexOf('\nasync function refreshAgentEvents')),sandbox);
  const html=sandbox.renderAgentEvents([{description:'Lámpara',ip:'192.0.2.4',scope_name:'Casa',old_status:'UP',new_status:'DOWN',timestamp_iso:'2026-12-06T10:00:00Z'}]);
  assert.match(html,/Casa/);
  assert.match(html,/UP → DOWN/);
  assert.match(html,/hora local/);
  assert.match(html,/data-stable-key/);
  assert.match(source,/reconcileStableMarkup\(document\.querySelector\('#agent-events'\)/);
  const metadata=sandbox.renderAgentEvents([{description:'Lámpara nueva',scope_name:'Casa',old_status:'METADATA',new_status:'METADATA',details:'description changed',timestamp_iso:'2026-12-06T10:00:00Z'}]);
  assert.match(metadata,/Descripción actualizada/);
  assert.match(metadata,/description changed/);
});

test('scope preference keys are isolated per agent and explicit URL choice wins',()=>{
  const source=fs.readFileSync(path.join(__dirname,'../static/agent-context.js'),'utf8');
  const sandbox=vm.createContext({URLSearchParams});
  vm.runInContext(source,sandbox);
  const data=new Map();
  const storage={getItem:key=>data.get(key)||null,setItem:(key,value)=>data.set(key,value),removeItem:key=>data.delete(key)};
  sandbox.saveAgentScopePreference(storage,'local','scope-a');
  sandbox.saveAgentScopePreference(storage,'branch','scope-b');
  assert.equal(sandbox.readAgentScopePreference(storage,'local'), 'scope-a');
  assert.equal(sandbox.readAgentScopePreference(storage,'branch'), 'scope-b');
  assert.equal(sandbox.readAgentScopePreference(storage,'local','scope-url'),'scope-url');
});

test('live refresh reuses the scope selector and agent navigation DOM when context is unchanged',()=>{
  const source=fs.readFileSync(path.join(__dirname,'../static/agent-context.js'),'utf8');
  let replacements=0, historyWrites=0;
  const nav={dataset:{},innerHTML:'',set innerHTML(value){this.value=value;replacements++;},get innerHTML(){return this.value||'';}};
  const selector={options:[],value:'',replaceChildren(...options){replacements++;this.options=options;}};
  const document={querySelector:key=>key==='#agent-context-nav'?nav:null,createElement:()=>({})};
  const window={location:{href:'https://example.test/agents/local/hosts?scope_id=scope-a'},history:{replaceState(){historyWrites++;}}};
  const sandbox=vm.createContext({document,window,URL,URLSearchParams,buildAgentNavigation:()=>'<a>Hosts</a>'});
  vm.runInContext(source,sandbox);
  const scopes=[{id:'scope-a',name:'Casa',cidr:'192.0.2.0/24'}];
  sandbox.syncAgentScopeOptions(selector,scopes,'scope-a',document);
  const original=selector.options[0];
  sandbox.syncAgentScopeOptions(selector,scopes,'scope-a',document);
  sandbox.syncAgentScopeContext('local','hosts','scope-a');
  sandbox.syncAgentScopeContext('local','hosts','scope-a');
  assert.equal(selector.options[0],original);
  assert.equal(replacements,2);
  assert.equal(historyWrites,0);
});

test('keyed live lists reuse focused links while updating and reordering rows',()=>{
  const source=fs.readFileSync(path.join(__dirname,'../static/agent-context.js'),'utf8');
  class FakeNode {
    constructor(attributes,innerHTML='') { this.map=new Map(attributes);this.innerHTML=innerHTML;this.dataset={stableKey:this.map.get('data-stable-key')}; }
    get attributes(){return [...this.map].map(([name,value])=>({name,value}));}
    hasAttribute(name){return this.map.has(name);}
    setAttribute(name,value){this.map.set(name,value);if(name==='data-stable-key')this.dataset.stableKey=value;}
    removeAttribute(name){this.map.delete(name);}
  }
  const parse=html=>[...html.matchAll(/<a([^>]*)>(.*?)<\/a>/g)].map(([,raw,body])=>{
    const attrs=[...raw.matchAll(/([\w-]+)="([^"]*)"/g)].map(([,name,value])=>[name,value]);
    return new FakeNode(attrs,body);
  });
  const document={createElement:()=>{const template={content:{children:[]}};Object.defineProperty(template,'innerHTML',{set(value){template.content.children=parse(value);}});return template;}};
  const sandbox=vm.createContext({document});vm.runInContext(source,sandbox);
  const first=new FakeNode([['data-stable-key','one'],['href','/one']],'old');first.focused=true;
  const second=new FakeNode([['data-stable-key','two'],['href','/two']],'second');
  const container={children:[first,second],insertBefore(node,reference){this.children=this.children.filter(item=>item!==node);const index=reference?this.children.indexOf(reference):-1;this.children.splice(index<0?this.children.length:index,0,node);},removeChild(node){this.children.splice(this.children.indexOf(node),1);},get lastElementChild(){return this.children.at(-1);}};
  sandbox.reconcileStableMarkup(container,'<a data-stable-key="two" href="/two">updated second</a><a data-stable-key="one" href="/one">updated first</a>',document);
  assert.equal(container.children[1],first);
  assert.equal(first.focused,true);
  assert.equal(first.innerHTML,'updated first');
});

test('global monitor has no IPAM and renders activity with agent and scope provenance',()=>{
  const page=fs.readFileSync(path.join(__dirname,'../static/index.html'),'utf8');
  const hostsPage=fs.readFileSync(path.join(__dirname,'../static/agent-hosts.html'),'utf8');
  assert.doesNotMatch(page,/ipam-grid|id="hosts"/);
  assert.match(hostsPage,/id="ipam-grid"/);
  const source=fs.readFileSync(path.join(__dirname,'../static/overview.js'),'utf8');
  const sandbox=vm.createContext({encodeURIComponent});
  vm.runInContext(source.slice(0,source.indexOf('\nrefreshOverview();')),sandbox);
  const rows=sandbox.overviewActivityRows([{agent_id:'local',scope_id:'scope-1',scope_name:'Casa',ip:'192.0.2.7',description:'Router',new_status:'UP',timestamp:1}]);
  assert.match(rows,/\/agents\/local\/events\?scope_id=scope-1/);
  assert.match(rows,/Casa/);
  assert.match(rows,/192\.0\.2\.7/);
  assert.match(rows,/data-stable-key/);
  assert.match(source,/reconcileStableMarkup\(document\.querySelector\('#overview-activity'\)/);
  assert.match(source,/setInterval\(refreshOverview, 5000\)/);
  const retry=sandbox.overviewActivityRows([{agent_id:'local',scope_id:'scope-1',scope_name:'Casa',ip:'192.0.2.7',old_status:'UP',new_status:'RETRYING',details:'icmp retry 1/2',timestamp:1}]);
  assert.match(retry,/icmp retry 1\/2/);
});

test('submitting the real scope form saves the new scope disabled and preserves the running one',async()=>{
  const existing={id:'existing',slug:'local',name:'Casa',cidr:'192.0.2.0/24',mode:'l2',collector_id:'local',interface:'eth0',methods:['icmp'],enabled:true,
    probe_profile:{interval_seconds:5,timeout_seconds:1,retry_delays_seconds:[1,2],max_in_flight:48,discovery_rate_per_second:16,max_candidates:256,tcp_ports:[22]}};
  const h=agentPageHarness({revision:2,global_workers:48,retention_seconds:900,scopes:[existing]});
  for(const [selector,value] of [['#scope-name','Laboratorio'],['#scope-cidr','198.51.100.7/24'],['#scope-mode','l3'],['#scope-interface','eth1'],['#tcp-ports','443']])h.get(selector).value=value;
  h.methods[0].checked=true;

  await h.run('saveScope({preventDefault(){}})');

  const write=h.calls.find(call=>call.url==='/api/agents/local/scopes');
  assert.ok(write);
  const payload=JSON.parse(write.options.body);
  assert.equal(payload.global_workers,48);
  assert.equal(payload.retention_seconds,900);
  assert.equal(payload.scopes[0].enabled,true);
  assert.equal(payload.scopes[1].cidr,'198.51.100.0/24');
  assert.equal(payload.scopes[1].enabled,false);
  assert.equal(h.calls.some(call=>call.url.includes('/api/probe')),false);
});

test('scope activation asks for confirmation and sends nothing when declined',async()=>{
  const scope={id:'scope-2',slug:'lab',name:'Laboratorio',cidr:'198.51.100.0/24',mode:'l3',collector_id:'local',interface:'eth1',methods:['icmp'],enabled:false,
    probe_profile:{interval_seconds:5,timeout_seconds:1,retry_delays_seconds:[1,2],max_in_flight:4,discovery_rate_per_second:4,max_candidates:254,tcp_ports:[443]}};
  let confirmed=false,confirmation='';
  const h=agentPageHarness({revision:2,global_workers:48,retention_seconds:900,scopes:[scope]},message=>{confirmation=message;return confirmed;});
  await h.run("toggleScope('scope-2')");
  assert.equal(h.calls.length,0);
  assert.match(confirmation,/198\.51\.100\.0\/24.*L3 enrutada.*ICMP/);

  confirmed=true;
  await h.run("toggleScope('scope-2')");
  const payload=JSON.parse(h.calls.find(call=>call.url==='/api/agents/local/scopes').options.body);
  assert.equal(payload.scopes[0].enabled,true);
});
