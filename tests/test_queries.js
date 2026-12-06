/* Behavioral regressions for the real query engine and dashboard handlers.
 * The small DOM adapter exercises events without installing browser packages.
 * It does not replace a browser accessibility/layout check.
 */
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const q = require('../static/query-engine.js');
const host = {ip:'192.0.2.2', status:'UP', description:'OR status:DOWN Ampolleta oficina',
  mac:'aa:bb:cc:dd:ee:ff', methods:[{name:'tcp', target:'443', status:'DOWN'}], events:[]};

test('quoted operators and quoted field expressions remain literal', () => {
  for (const query of ['"OR"', '"status:DOWN"', 'description:"Ampolleta oficina"']) {
    assert.equal(q.parseQuery(query).error, null, query);
    assert.equal(q.matchesHost(host, query), true, query);
  }
  assert.equal(q.matchesHost({...host, description:'elsewhere'}, '"status:DOWN"'), false);
});
test('incomplete field values cannot become broad negative filters', () => {
  for (const query of ['status:', 'NOT status:', 'NOT method:', 'NOT description:', 'status:UP OR', '()', '(status:UP']) {
    assert.ok(q.parseQuery(query).error, query);
    assert.equal(q.matchesHost(host, query), false, query);
  }
});
test('precedence, standalone negation and internal colons retain their meaning', () => {
  for (const query of ['status:DOWN OR status:UP method:tcp:443', 'NOT (status:DOWN OR method:icmp)', 'mac:aa:bb:cc:dd:ee:ff'])
    assert.equal(q.matchesHost(host, query), true, query);
  assert.equal(q.matchesHost(host, 'status:UP OR status:DOWN method:icmp'), true);
  assert.equal(q.matchesHost(host, 'method:tcp:443:extra'), false);
  assert.equal(q.matchesHost({...host, description:'vendor:foo'}, 'vendor:foo'), true);
});
test('quoted descriptions preserve escapes and operator words', () => {
  const value = 'Lámpara "OR" \\ oficina';
  assert.equal(q.matchesHost({...host, description:value}, `description:${JSON.stringify(value)}`), true);
});

test('method-specific status filters keep protocol and TCP port coupled', () => {
  const observed = {...host, methods:[
    {name:'icmp', target:'192.0.2.2', status:'UP'},
    {name:'arp', target:'192.0.2.2', status:'RETRYING'},
    {name:'tcp', target:'22', status:'UP'},
    {name:'tcp', target:'443', status:'DOWN'}
  ]};
  assert.equal(q.matchesHost(observed, 'icmp_status:UP'), true);
  assert.equal(q.matchesHost(observed, 'arp_status:RETRYING'), true);
  assert.equal(q.matchesHost(observed, 'tcp_status:UP'), true);
  assert.equal(q.matchesHost(observed, 'tcp_status:443:DOWN'), true);
  assert.equal(q.matchesHost(observed, 'tcp_status:22:UP'), true);
  assert.equal(q.matchesHost(observed, 'tcp_status:22:DOWN'), false);
  assert.equal(q.matchesHost(observed, 'tcp_status:80:UP'), false);
  assert.equal(q.matchesHost(observed, 'icmp_status:UP AND arp_status:RETRYING'), true);
});

test('invalid or partial method states cannot broaden NOT expressions', () => {
  for (const query of ['NOT tcp_status:443:', 'NOT tcp_status:443:d', 'NOT icmp_status:d',
    'arp_status:UNKNOWN', 'tcp_status::UP', 'tcp_status:0:DOWN', 'tcp_status:65536:UP',
    'tcp_status:-1:UP', 'tcp_status:4.5:UP', 'tcp_status:443:UP:extra']) {
    assert.ok(q.parseQuery(query).error, query);
    assert.equal(q.matchesHost(host, query), false, query);
  }
});

test('method filters preserve case, quoted literals, absence and boolean semantics', () => {
  const observed = {...host, methods:[{name:'icmp',status:'UP'}, {name:'tcp',target:'22',status:'UP'}, {name:'tcp',target:'443',status:'DOWN'}]};
  const absent = {...host, methods:[]};
  for (const query of ['ICMP_STATUS:up', 'TCP_STATUS:"443:down"', 'tcp_status:UP AND tcp_status:DOWN',
    'icmp_status:UP AND (tcp_status:22:UP OR tcp_status:443:UP)', 'NOT (icmp_status:DOWN OR tcp_status:22:DOWN)'])
    assert.equal(q.matchesHost(observed,query),true,query);
  for (const query of ['icmp_status:DOWN','arp_status:DOWN','tcp_status:DOWN','tcp_status:443:DOWN'])
    assert.equal(q.matchesHost(absent,query),false,query);
  assert.equal(q.matchesHost(absent,'NOT tcp_status:443:UP'),true);
  assert.equal(q.matchesHost(absent,'method:tcp:443 AND NOT tcp_status:443:UP'),false);
  assert.equal(q.matchesHost(observed,'tcp_status:22:DOWN AND tcp_status:443:UP'),false);
  assert.equal(q.matchesHost(observed,'tcp_status:00443:DOWN'),true);
  assert.equal(q.matchesHost({...host,methods:[{name:'tcp',target:'1',status:'UP'}]},'tcp_status:1:UP'),true);
  assert.equal(q.matchesHost({...host,methods:[{name:'tcp',target:'65535',status:'UP'}]},'tcp_status:65535:UP'),true);
  assert.equal(q.parseQuery('"icmp_status:DOWN"').ast.type,'term');
});

function dashboard() {
  const elements = new Map();
  const callbacks = [];
  let document;
  function element() {
    const listeners = new Map(), attrs = new Map(), classes = new Set();
    return {value:'', placeholder:'Buscar IP, MAC, descripción, estado, método o evento…', hidden:true, children:[], dataset:{}, selectionStart:0, selectionEnd:0,
      textContent:'', scrollLeft:0,
      addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
      fire(type, properties={}) {
        const event = {target:this, currentTarget:this, cancelable:true, defaultPrevented:false,
          preventDefault(){ this.defaultPrevented = true; }, ...properties};
        for (const fn of listeners.get(type) || []) fn(event);
        event.currentTarget = null;
        return event;
      },
      setAttribute(key, value) { attrs.set(key, String(value)); },
      getAttribute(key) { return attrs.get(key) ?? null; },
      removeAttribute(key) { attrs.delete(key); },
      classList:{toggle(name, active){ active ? classes.add(name) : classes.delete(name); }},
      replaceChildren(...nodes) { this.children = nodes; },
      querySelectorAll() { return this.children; },
      setSelectionRange(start, end) { this.selectionStart=start; this.selectionEnd=end; },
      setRangeText(text, start, end) { this.value=this.value.slice(0,start)+text+this.value.slice(end); this.setSelectionRange(start+text.length,start+text.length); },
      focus(){ document.activeElement=this; },
      closest(selector){ return selector === '.query-option' ? this : null; }
    };
  }
  document = {activeElement:null, querySelector(selector){ if (!elements.has(selector)) elements.set(selector, element()); return elements.get(selector); },
    createElement:element, addEventListener(){}};
  const source = fs.readFileSync(path.join(__dirname,'../static/app.js'),'utf8');
  const context = vm.createContext({document, window:{SocQuery:q,location:{pathname:'/agents/local/hosts',search:''},history:{replaceState(){}}}, localStorage:{getItem:()=>null,removeItem(){}}, URL, URLSearchParams,
    requestAnimationFrame:fn=>callbacks.push(fn), setTimeout:()=>{}, console});
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../static/agent-context.js'),'utf8'),context);
  // Run the actual helpers and registered input/menu handlers, excluding network,
  // card rendering and timers. render still uses the real suggestion renderer.
  vm.runInContext(source.slice(0, source.indexOf('/** Renderiza una entrada')) +
    '\nfunction render(){ renderQueryGhost(); }\n' +
    source.slice(source.indexOf('/* Los controles globales'),source.indexOf('const detailsToggle')), context);
  const state = vm.runInContext('state', context);
  state.payload={hosts:[host]};
  const input=document.querySelector('#search-input'), menu=document.querySelector('#query-menu');
  input.focus();
  function edit(value, cursor=value.length) {input.value=value; input.setSelectionRange(cursor,cursor); input.fire('input',{inputType:'insertText'});}
  const run = code => vm.runInContext(code,context);
  return {input, menu, state, document, edit, run, callbacks};
}

test('suggestions reject illegal operators/groups and recognize open groups', () => {
  const d=dashboard();
  d.edit('');
  let values=d.run('currentSuggestionCandidates(state.query).candidates');
  assert.ok(!values.includes('AND') && !values.includes('OR') && !values.includes(')'));
  assert.ok(values.includes('NOT') && values.includes('('));
  d.edit('(sta');
  assert.ok(d.run('currentSuggestionCandidates(state.query).candidates').includes('status:'));
  d.input.fire('keydown',{key:'Tab'});
  assert.equal(d.input.value,'(status:');
});
test('suggestions include method-specific status fields and TCP port states', () => {
  const d=dashboard();
  d.edit('icmp_s');
  assert.ok(d.run('currentSuggestionCandidates(state.query).candidates').includes('icmp_status:'));
  d.edit('tcp_status:4');
  assert.ok(d.run('currentSuggestionCandidates(state.query).candidates').includes('tcp_status:443:DOWN'));
});
test('every known TCP port offers all states even when none currently match', () => {
  const d=dashboard(); d.edit('tcp_status:443:');
  const values=d.run('currentSuggestionCandidates(state.query).candidates');
  for (const state of ['UP','RETRYING','DOWN']) assert.ok(values.includes('tcp_status:443:'+state));
  d.edit('tcp_status:443:u');
  assert.equal(d.run('provisionalQuery(state.query)'), 'tcp_status:443:UP');
  d.input.fire('keydown',{key:'Tab'});
  assert.equal(d.input.value,'tcp_status:443:UP');
  d.input.fire('keydown',{key:'Backspace'});
  assert.equal(d.input.value,'tcp_status:');
});
test('general TCP states remain visible when many port suggestions exist', () => {
  const d=dashboard();
  d.state.payload={hosts:[{...host,methods:[22,80,443,8080].map(port=>({name:'tcp',target:String(port),status:'UP'}))}]};
  d.edit('tcp_status:');
  const values=d.run('currentSuggestionCandidates(state.query).candidates');
  for (const status of ['UP','RETRYING','DOWN']) assert.ok(values.includes('tcp_status:'+status));
});
test('incomplete TCP port filters retain their accepted baseline through preview and polling', () => {
  const d=dashboard(); d.edit('status:UP'); d.run('queryView()');
  d.edit('NOT tcp_status:443:');
  let view=d.run('queryView()');
  assert.match(view.message,/último filtro válido/);
  assert.equal(q.evaluate({...host,status:'DOWN'},view.ast),false);
  d.input.fire('keydown',{key:'ArrowDown'});
  const preview=d.run('provisionalQuery(state.query)'), option=d.menu.children[0];
  d.state.payload={hosts:[{...host,methods:[{name:'tcp',target:'443',status:'UP'}]}]};
  d.run('renderQueryGhost()');
  assert.equal(d.run('provisionalQuery(state.query)'),preview);
  assert.equal(d.menu.children[0],option);
  assert.equal(d.input.value,'NOT tcp_status:443:');
  d.input.fire('keydown',{key:'Escape'});
  view=d.run('queryView()');
  assert.match(view.message,/último filtro válido/);
});
test('editing the middle replaces its token and preserves the right-hand query', () => {
  const d=dashboard();
  d.edit('sta method:arp',3);
  d.input.fire('keydown',{key:'Tab'});
  assert.equal(d.input.value,'status: method:arp');
});
test('quoted text never offers syntax operators', () => {
  const d=dashboard();
  d.edit('description:"Oficina OR ');
  const values=d.run('currentSuggestionCandidates(state.query).candidates');
  assert.ok(!values.includes('AND') && !values.includes('OR') && !values.includes(')'));
});
test('clear resets both the visible query and its provisional filter', () => {
  const d=dashboard();
  d.edit('status:'); d.input.fire('keydown',{key:'ArrowDown'});
  d.document.querySelector('#clear-search').fire('click');
  assert.equal(d.run('provisionalQuery(state.query)'), '');
  assert.equal(d.state.autoCompletion,null);
});
test('placeholder disappears while editing or showing suggestions', () => {
  const d = dashboard();
  d.edit('sta');
  assert.equal(d.input.placeholder, '');
  d.edit('');
  d.input.fire('focus');
  assert.equal(d.input.placeholder, '');
  d.input.fire('blur');
  assert.equal(d.input.placeholder, 'Buscar IP, MAC, descripción, estado, método o evento…');
});
test('escape dismisses preview until another user editing action', () => {
  const d=dashboard(); d.edit('status:d');
  assert.equal(d.run('provisionalQuery(state.query)'), 'status:DOWN');
  d.input.fire('keydown',{key:'Escape'});
  d.run('renderQueryGhost()');
  assert.equal(d.run('provisionalQuery(state.query)'), 'status:d');
  assert.equal(d.menu.hidden,true);
});
test('tab without acceptance and shift-tab retain search focus by project policy', () => {
  const d=dashboard(); d.edit('unmatched');
  assert.equal(d.input.fire('keydown',{key:'Tab'}).defaultPrevented,true);
  d.edit('sta');
  assert.equal(d.input.fire('keydown',{key:'Tab',shiftKey:true}).defaultPrevented,true);
});
test('reverse completion removes a value only at the accepted cursor', () => {
  const d=dashboard(); d.edit('status:d'); d.input.fire('keydown',{key:'Tab'});
  assert.equal(d.input.value,'status:DOWN');
  d.input.fire('keydown',{key:'Backspace'});
  assert.equal(d.input.value,'status:');
  d.edit('status:d'); d.input.fire('keydown',{key:'Tab'});
  d.input.setSelectionRange(2,2);
  assert.equal(d.input.fire('keydown',{key:'Backspace'}).defaultPrevented,false);
});
test('mouse acceptance shares reversible completion with keyboard', () => {
  const d=dashboard(); d.edit('status:d');
  d.menu.fire('mousedown',{target:d.menu.children[0]});
  assert.equal(d.input.value,'status:DOWN');
  d.input.fire('keydown',{key:'Backspace'});
  assert.equal(d.input.value,'status:');
});
test('polling preserves a suggestion session and stable menu nodes', () => {
  const d=dashboard(); d.edit('ip:192.0.2.');
  const before=d.run('provisionalQuery(state.query)'), option=d.menu.children[0];
  d.state.payload={hosts:[host,{ip:'192.0.2.20'}]};
  d.run('renderQueryGhost()');
  assert.equal(d.run('provisionalQuery(state.query)'),before);
  assert.equal(d.menu.children[0],option);
});
test('cursor movement invalidates preview and recomputes context', () => {
  const d=dashboard(); d.edit('sta method:a');
  d.input.setSelectionRange(3,3); d.input.fire('click');
  d.input.fire('keydown',{key:'Tab'});
  assert.equal(d.input.value,'status: method:a');
});
test('focus may leave voluntarily without asynchronous focus recovery', () => {
  const d=dashboard(); d.input.fire('focus'); d.input.fire('blur');
  assert.equal(d.callbacks.length,0);
});
test('composition does not accept suggestions with Enter', () => {
  const d=dashboard(); d.edit('sta');
  assert.equal(d.input.fire('keydown',{key:'Enter',isComposing:true}).defaultPrevented,false);
  assert.equal(d.input.value,'sta');
});
test('preview changes results without mutating text or the accepted baseline', () => {
  const d=dashboard(); d.edit('status:UP'); d.run('queryView()');
  d.edit('status:UP OR status:d');
  const before=d.input.value, view=d.run('queryView()');
  assert.equal(d.input.value,before);
  assert.equal(d.state.query,before);
  assert.equal(q.evaluate({...host,status:'DOWN'},view.ast),true);
  assert.match(view.message,/Vista previa/);
  assert.equal(d.state.lastValidQuery.query,before);
});
test('incomplete negative expressions retain the last valid filter', () => {
  const d=dashboard(); d.edit('status:UP'); d.run('queryView()');
  d.edit('status:UP AND NOT status:');
  const view=d.run('queryView()');
  assert.equal(q.evaluate(host,view.ast),true);
  assert.equal(q.evaluate({...host,status:'DOWN'},view.ast),false);
  assert.match(view.message,/último filtro válido/);
});
test('IPAM selection invalidates a stale arrow preview', () => {
  const d=dashboard(); d.edit('status:'); d.input.fire('keydown',{key:'ArrowDown'});
  const cell={dataset:{ip:host.ip},closest(){return this;}};
  d.document.querySelector('#ipam-grid').fire('click',{target:cell});
  assert.equal(d.input.value,`ip:${host.ip}`);
  assert.equal(d.run('provisionalQuery(state.query)'),`ip:${host.ip}`);
  assert.equal(d.state.previewSuggestion,null);
});
test('ArrowUp starts at the last option and hidden menus cannot be accepted', () => {
  const d=dashboard(); d.edit('status:');
  d.input.fire('keydown',{key:'ArrowUp'});
  assert.equal(d.state.suggestionIndex,d.menu.children.length-1);
  assert.equal(d.input.getAttribute('aria-activedescendant'),d.menu.children.at(-1).id);
  d.input.fire('keydown',{key:'Escape'});
  assert.equal(d.input.fire('keydown',{key:'Enter'}).defaultPrevented,false);
});
test('reversible TCP/MAC completions retain the field prefix, not the last colon', () => {
  const d=dashboard();
  for (const [typed, prefix] of [['method:tcp:4','method:'],['mac:aa:bb','mac:']]) {
    d.edit(typed); d.input.fire('keydown',{key:'Tab'});
    d.input.fire('beforeinput',{inputType:'deleteContentBackward'});
    assert.equal(d.input.value,prefix);
  }
});
test('selected text and noncancelable deletion keep normal browser behavior', () => {
  const d=dashboard(); d.edit('status:d'); d.input.fire('keydown',{key:'Tab'});
  d.input.setSelectionRange(0,11);
  assert.equal(d.input.fire('keydown',{key:'Backspace'}).defaultPrevented,false);
  d.input.setSelectionRange(11,11);
  assert.equal(d.input.fire('beforeinput',{inputType:'deleteContentBackward',cancelable:false}).defaultPrevented,false);
});
test('description suggestions escape quotes and parse back to the real value', () => {
  const d=dashboard(), description='Lámpara "OR" \\ oficina';
  d.state.payload={hosts:[{...host,description}]};
  d.edit('description:"Lám'); d.input.fire('keydown',{key:'Enter'});
  assert.equal(q.matchesHost({...host,description},d.input.value),true);
});
test('unbalanced or deeply nested input returns controlled errors', () => {
  assert.ok(q.parseQuery('('.repeat(70)+'status:UP'+')'.repeat(70)).error);
  assert.ok(q.parseQuery('x'.repeat(8193)).error);
  assert.ok(q.parseQuery('status:UP OR OR status:DOWN').error);
});
test('closing parentheses are offered only for groups still missing a closer', () => {
  const d=dashboard();
  d.edit('(status:UP ');
  assert.ok(d.run('currentSuggestionCandidates(state.query).candidates').includes(')'));
  d.edit('(status:UP )',11);
  assert.ok(!d.run('currentSuggestionCandidates(state.query).candidates').includes(')'));
});
