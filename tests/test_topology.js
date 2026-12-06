const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const context = vm.createContext({window:{}, Date, Math, Intl});
vm.runInContext(fs.readFileSync('static/topology.js', 'utf8'), context);

test('radial model cuts the agent links after a stale heartbeat', () => {
  const payload = {
    generated_at: 110,
    agent: {heartbeat_at: 100, stale_after_seconds: 5, scanning: false, recent_probes:[
      {ip:'192.0.2.2', method:'icmp', target:'192.0.2.2', started_at:109, finished_at:109.1, success:true},
      {ip:'192.0.2.2', method:'arp', target:'192.0.2.2', started_at:108.1, finished_at:108.2, success:false},
      {ip:'192.0.2.2', method:'tcp', target:'443', started_at:109, finished_at:109.1, success:true}
    ]},
    hosts: [{identity_key:'mac:a', ip:'192.0.2.2', status:'UP', methods:[
      {name:'icmp', target:'192.0.2.2', status:'UP', last_probe:109},
      {name:'arp', target:'192.0.2.2', status:'DOWN', last_probe:108},
      {name:'tcp', target:'443', status:'UP', last_probe:109}
    ]}]
  };
  const model = context.window.SocTopology.buildModel(payload, 110);
  assert.equal(model.agent.status, 'DOWN');
  assert.equal(model.hosts.length, 1);
  assert.equal(model.links[0].baseState, 'cut');
  assert.deepEqual(model.links[0].methods.map(link => link.kind), ['icmp', 'tcp:443']);
});

test('radial model preserves known methods and stable TCP colors', () => {
  const payload = {
    generated_at: 20,
    agent: {heartbeat_at: 20, stale_after_seconds: 10, scanning: true, recent_probes:[
      {ip:'192.0.2.3', method:'tcp', target:'22', started_at:19, finished_at:19.1, success:true},
      {ip:'192.0.2.3', method:'tcp', target:'443', started_at:19, finished_at:19.1, success:false}
    ]},
    hosts: [{identity_key:'ip:1', ip:'192.0.2.3', status:'RETRYING', methods:[
      {name:'tcp', target:'22', status:'UP'}, {name:'tcp', target:'443', status:'DOWN'}
    ]}, {identity_key:'ip:2', ip:'192.0.2.4', status:'DOWN', methods:[]}]
  };
  const model = context.window.SocTopology.buildModel(payload, 20);
  assert.equal(model.agent.status, 'UP');
  assert.equal(model.hosts.length, 2);
  assert.deepEqual(model.links[0].methods.map(link => link.kind), ['tcp:22']);
  assert.equal(context.window.SocTopology.tcpColor(22), context.window.SocTopology.tcpColor(22));
  assert.notEqual(context.window.SocTopology.tcpColor(22), context.window.SocTopology.tcpColor(443));
});

test('radial model shows only recent probes and distinguishes return pulses', () => {
  const payload = {
    agent: {heartbeat_at:100, stale_after_seconds:15, recent_probes:[
      {ip:'192.0.2.2', method:'icmp', target:'192.0.2.2', started_at:98.9, finished_at:99.1, success:true},
      {ip:'192.0.2.2', method:'arp', target:'192.0.2.2', started_at:99.2, finished_at:99.4, success:false},
      {ip:'192.0.2.2', method:'tcp', target:'443', started_at:95, finished_at:95.1, success:true}
    ]},
    hosts:[{identity_key:'ip:2', ip:'192.0.2.2', status:'UP', methods:[]}]
  };
  const model = context.window.SocTopology.buildModel(payload, 100);
  assert.deepEqual(model.links[0].methods.map(link => [link.kind, link.phase]), [['icmp','return']]);
});

test('radial model honors a client-side probe expiry over server clock skew', () => {
  const payload = {
    agent: {heartbeat_at:100, stale_after_seconds:15, recent_probes:[
      {probe_id:'skew', ip:'192.0.2.2', method:'icmp', target:'192.0.2.2', started_at:1, finished_at:1.1, received_started_at:99.7, expires_at:102}
    ]},
    hosts:[{identity_key:'ip:2', ip:'192.0.2.2', status:'UP', methods:[]}]
  };
  const model = context.window.SocTopology.buildModel(payload, 100);
  assert.deepEqual(model.links[0].methods.map(link => link.kind), ['icmp']);
});

test('radar model derives outbound wait and return pulses from real probe lifecycles', () => {
  const payload = {
    network: '192.0.2.0/24',
    agent: {heartbeat_at:100, stale_after_seconds:15, recent_probes:[
      {probe_id:'outbound', ip:'192.0.2.2', method:'icmp', target:'192.0.2.2', received_started_at:99.7, expires_at:102},
      {probe_id:'waiting', ip:'192.0.2.3', method:'arp', target:'192.0.2.3', received_started_at:99, expires_at:102},
      {probe_id:'returning', ip:'192.0.2.250', method:'tcp', target:'443', reason:'discovery', received_started_at:99, received_finished_at:99.05, success:true, expires_at:102},
      {probe_id:'failed', ip:'192.0.2.2', method:'tcp', target:'80', received_started_at:99, received_finished_at:99.05, success:false, expires_at:102}
    ]},
    hosts: [
      {identity_key:'ip:2', ip:'192.0.2.2', status:'UP', methods:[]},
      {identity_key:'ip:3', ip:'192.0.2.3', status:'UP', methods:[]}
    ]
  };

  const model = context.window.SocTopology.buildModel(payload, 100);
  assert.deepEqual(model.pulses.map(pulse => [pulse.probe_id, pulse.phase]), [
    ['outbound', 'outbound'], ['waiting', 'wait'], ['returning', 'return']
  ]);
  assert.equal(model.pulses.find(pulse => pulse.probe_id === 'outbound').status, 'SCANNING');
  assert.equal(model.pulses.find(pulse => pulse.probe_id === 'returning').status, 'UP');
  assert.equal(model.pulses.find(pulse => pulse.probe_id === 'returning').reason, 'discovery');
  assert.equal(model.hosts.find(host => host.ip === '192.0.2.250').observed, false);
  assert.ok(model.sectors.some(sector => sector.probe_id === 'returning'));
});

test('a temporary probe target does not move the observed radial map', () => {
  const hosts = Array.from({length:20}, (_, index) => ({
    identity_key:`ip:${index + 2}`, ip:`192.0.2.${index + 2}`, status:'UP', methods:[]
  }));
  const baseline = context.window.SocTopology.buildModel({network:'192.0.2.0/24', agent:{heartbeat_at:100}, hosts}, 100);
  const withTemporary = context.window.SocTopology.buildModel({
    network:'192.0.2.0/24',
    agent:{heartbeat_at:100, recent_probes:[{probe_id:'temporary', ip:'192.0.2.250', method:'tcp', target:'443', received_started_at:99.7, expires_at:102}]},
    hosts
  }, 100);

  const before = baseline.hosts.find(host => host.ip === '192.0.2.12');
  const after = withTemporary.hosts.find(host => host.ip === '192.0.2.12');
  assert.deepEqual([after.x, after.y], [before.x, before.y]);
  assert.deepEqual(withTemporary.stableHosts.map(host => host.ip), baseline.stableHosts.map(host => host.ip));
});

test('radial model supports an empty observation set', () => {
  const model = context.window.SocTopology.buildModel({agent:{heartbeat_at:null}, hosts:[]}, 100);
  assert.equal(model.hosts.length, 0);
  assert.equal(model.links.length, 0);
  assert.equal(model.agent.status, 'STARTING');
});

test('radial model adds usable unobserved addresses in numeric clockwise order on demand', () => {
  const payload = {
    network: '192.0.2.0/29',
    agent: {heartbeat_at:100, stale_after_seconds:15, recent_probes:[
      {probe_id:'unknown-icmp', ip:'192.0.2.3', method:'icmp', target:'192.0.2.3', started_at:99.5}
    ]},
    hosts: [
      {identity_key:'ip:5', ip:'192.0.2.5', status:'UP', methods:[]},
      {identity_key:'ip:2', ip:'192.0.2.2', status:'DOWN', methods:[]}
    ]
  };

  const observedOnly = context.window.SocTopology.buildModel(payload, 100);
  assert.deepEqual(Array.from(observedOnly.hosts, host => host.ip), ['192.0.2.2', '192.0.2.3', '192.0.2.5']);

  const expanded = context.window.SocTopology.buildModel(payload, 100, {showUnobserved:true});
  assert.deepEqual(Array.from(expanded.hosts, host => host.ip), [
    '192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5', '192.0.2.6'
  ]);
  assert.equal(expanded.hosts[0].observed, false);
  assert.equal(expanded.hosts[0].status, 'UNKNOWN');
  assert.equal(expanded.hosts[1].observed, true);
  assert.deepEqual(expanded.hosts[2].methods.map(method => [method.kind, method.phase]), [['icmp', 'outbound']]);
  assert.ok(expanded.hosts[0].y < expanded.center.y, 'the lowest IP starts at 12 o’clock');
  assert.ok(expanded.hosts[1].x > expanded.hosts[0].x, 'increasing IPs advance clockwise');
});

function topologyPage(savedPreference = null, EventSource = undefined) {
  const listeners = new Map();
  const toggle = {checked:false, addEventListener(type, listener) { listeners.set(type, listener); },
    fire(type) { listeners.get(type)?.({currentTarget:this}); }};
  const canvas = {};
  const status = {textContent:''};
  const values = new Map();
  const calls = [];
  const document = {querySelector(selector) {
    if (selector === '#topology-show-unobserved') return toggle;
    if (selector === '#topology-canvas') return canvas;
    if (selector === '[data-topology-status]') return status;
    return null;
  }};
  const storage = {getItem:key => key === 'soc-topology-show-unobserved' ? savedPreference : values.get(key) || null,
    setItem:(key, value) => values.set(key, value), removeItem:key => values.delete(key)};
  const context = vm.createContext({document, Date, console, URL, URLSearchParams, requestAnimationFrame:() => 1,
    currentAgentContext:()=>({agentId:'local',view:'topology',scopeId:null}),
    readAgentScopePreference:(store,agent,query)=>query || store.getItem(`soc-monitor-scope:${agent}`) || null,
    saveAgentScopePreference:(store,agent,scope)=>scope ? store.setItem(`soc-monitor-scope:${agent}`,scope) : store.removeItem(`soc-monitor-scope:${agent}`),
    localStorage:storage, window:{location:{href:'https://example.test/agents/local/topology'},history:{replaceState(){ }},SocTopology:{render(...args) { calls.push(args); }}}, setInterval() {}, EventSource});
  const source = fs.readFileSync('static/topology-page.js', 'utf8');
  // Keep the complete selector handler. Scope selection also refreshes the
  // page, so the first occurrence now lives inside that handler rather than
  // at the bootstrap boundary.
  vm.runInContext(source.slice(0, source.lastIndexOf('refreshTopology();')), context);
  return {calls, context, toggle, values, run:code => vm.runInContext(code, context)};
}

test('topology preference renders unobserved addresses locally without a refresh', () => {
  const page = topologyPage('true');
  assert.equal(page.toggle.checked, true);
  page.run("topologyState.payload={network:'192.0.2.0/29',agent:{},hosts:[]}; renderTopology()");
  assert.equal(page.calls.at(-1)[3].showUnobserved, true);

  page.toggle.checked = false;
  page.toggle.fire('change');
  assert.equal(page.values.get('soc-topology-show-unobserved'), 'false');
  assert.equal(page.calls.at(-1)[3].showUnobserved, false);
});

test('topology lifecycle records local start and finish receipt times', () => {
  const page = topologyPage();
  page.run("mergeProbe({event_id:1,type:'probe_started',probe_id:'tcp-live',ip:'192.0.2.2',method:'tcp',target:'443',started_at:1})");
  page.run("mergeProbe({event_id:2,type:'probe_finished',probe_id:'tcp-live',ip:'192.0.2.2',method:'tcp',target:'443',started_at:1,finished_at:1.01,success:true})");
  const probe = page.run("topologyState.probes.get('tcp-live')");

  assert.equal(typeof probe.received_started_at, 'number');
  assert.equal(typeof probe.received_finished_at, 'number');
  assert.ok(probe.received_finished_at >= probe.received_started_at);
});

test('topology lifecycle never regresses a finished probe when snapshots or late starts arrive', () => {
  const page = topologyPage();
  page.run("mergeProbe({event_id:1,type:'probe_started',probe_id:'ordered',ip:'192.0.2.2',method:'tcp',target:'443',started_at:1})");
  page.run("mergeProbe({event_id:2,type:'probe_finished',probe_id:'ordered',ip:'192.0.2.2',method:'tcp',target:'443',started_at:1,finished_at:1.01,success:true})");
  const finishedAt = page.run("topologyState.probes.get('ordered').received_finished_at");
  page.run("mergeProbe({event_id:'snapshot:ordered',probe_id:'ordered',ip:'192.0.2.2',method:'tcp',target:'443',started_at:1,finished_at:1.01,success:true})");
  page.run("mergeProbe({event_id:3,type:'probe_started',probe_id:'ordered',ip:'192.0.2.2',method:'tcp',target:'443',started_at:1,success:null})");
  const probe = page.run("topologyState.probes.get('ordered')");

  assert.equal(probe.success, true);
  assert.equal(probe.received_finished_at, finishedAt);
});

test('topology retains a pending probe until its real result arrives', () => {
  const page = topologyPage();
  page.run("mergeProbe({event_id:1,type:'probe_started',probe_id:'slow',ip:'192.0.2.2',method:'tcp',target:'443',started_at:1})");

  assert.equal(page.run("topologyState.probes.get('slow').expires_at"), null);
  page.run('pruneProbes(Number.MAX_SAFE_INTEGER)');
  assert.ok(page.run("topologyState.probes.has('slow')"));
});

test('topology ignores telemetry from another selected scope', () => {
  const page = topologyPage();
  page.run("topologyState.selectedScopeId='scope-b'");
  page.run("mergeProbe({event_id:1,scope_id:'scope-a',probe_id:'foreign',ip:'192.0.2.2',method:'icmp'})");

  assert.equal(page.run("topologyState.probes.size"), 0);
});

test('topology opens its telemetry stream for the selected scope and replaces it on change', () => {
  const streams = [];
  function FakeEventSource(url) {
    this.url = url;
    this.close = () => { this.closed = true; };
    this.addEventListener = () => {};
    streams.push(this);
  }
  const page = topologyPage(null, FakeEventSource);

  page.run("topologyState.selectedScopeId='scope-a'; connectProbeStream()");
  page.run("topologyState.selectedScopeId='scope-b'; connectProbeStream()");

  assert.equal(streams[0].url, '/api/probes/stream?agent_id=local&scope_id=scope-a');
  assert.equal(streams[0].closed, true);
  assert.equal(streams[1].url, '/api/probes/stream?agent_id=local&scope_id=scope-b');
});

test('topology state and telemetry use the agent-scoped contracts', () => {
  const source=fs.readFileSync('static/topology-page.js','utf8');
  assert.match(source,/\/api\/agents\/\$\{encodeURIComponent\(topologyState\.agentId\)\}\/state/);
  assert.match(source,/new URLSearchParams\(\{agent_id:topologyState\.agentId\}\)/);
  assert.match(source,/readAgentScopePreference\(localStorage,topologyContext\.agentId,topologyContext\.scopeId\)/);
  assert.match(source,/saveAgentScopePreference\(localStorage,topologyState\.agentId/);
});
