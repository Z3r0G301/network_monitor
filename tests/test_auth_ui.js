/* Exercise real browser handlers with simulated fetch/DOM; no real accounts. */
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');

function editor(responses) {
  const input={value:'Borrador sin guardar'},button={disabled:false,textContent:'Guardar'},status={textContent:''},link={hidden:true};
  const form={closest:()=>({dataset:{identity:'host-test'}}),querySelector:selector=>({button,input,'.description-status':status,'.description-login':link}[selector])};
  const calls=[],window={location:{href:'/'}};
  const context=vm.createContext({window,state:{drafts:new Map(),editingDescriptions:new Set(['host-test'])},refresh:async()=>{},
    fetch:async(url, options)=>{calls.push({url,options});const response=responses.shift(); return typeof response==='function'?response():response;},setTimeout:()=>{}});
  const source=fs.readFileSync(path.join(__dirname,'../static/app.js'),'utf8');
  vm.runInContext(source.slice(source.indexOf('async function saveDescription('),source.indexOf('/** Obtiene el snapshot')),context);
  return {input,button,status,link,window,calls,context,save:()=>context.saveDescription({preventDefault(){},currentTarget:form})};
}
test('missing session preserves draft and offers login without navigation',async()=>{
  const e=editor([{ok:true,json:async()=>({configured:true,authenticated:false})}]);
  await e.save();
  assert.equal(e.window.location.href,'/');
  assert.equal(e.context.state.drafts.get('host-test'),e.input.value);
  assert.equal(e.calls.length,1);
  assert.equal(e.link.hidden,false);
  assert.equal(e.button.disabled,false);
});
test('401/403 preserve drafts and never retry the write automatically',async()=>{
  for(const code of [401,403]) {
    const e=editor([{ok:true,json:async()=>({authenticated:true,csrf_token:'csrf'})},{ok:false,status:code}]);
    await e.save();
    assert.equal(e.context.state.drafts.get('host-test'),e.input.value);
    assert.equal(e.window.location.href,'/');
    assert.equal(e.link.hidden,false);
    assert.equal(e.calls.filter(c=>c.options?.method==='PUT').length,1);
  }
});
test('successful save does not discard text typed while the request was pending',async()=>{
  const e=editor([{ok:true,json:async()=>({authenticated:true,csrf_token:'csrf'})},()=>{
    e.input.value='Texto más nuevo';e.context.state.drafts.set('host-test',e.input.value);return {ok:true};
  }]);
  await e.save();
  assert.equal(e.context.state.drafts.get('host-test'),'Texto más nuevo');
  assert.equal(e.context.state.editingDescriptions.has('host-test'),true);
});

function settings(responses) {
  const nodes=new Map();
  const html=fs.readFileSync(path.join(__dirname,'../static/settings.html'),'utf8');
  for(const [,id] of html.matchAll(/id="([^"]+)"/g))nodes.set('#'+id,{value:'',textContent:'',hidden:false,disabled:false,addEventListener(t,fn){this[t]=fn;}});
  const calls=[];
  const context=vm.createContext({document:{querySelector:key=>nodes.get(key)},Intl,Date,localStorage:{getItem:()=>null},
    fetch:async(url,options)=>{calls.push({url,options});return responses.shift();}});
  const source=fs.readFileSync(path.join(__dirname,'../static/settings.js'),'utf8');
  vm.runInContext(source.slice(0,source.lastIndexOf('\nloadSettings();')),context);
  return {nodes,calls,run:s=>vm.runInContext(s,context)};
}
test('session expiration clears a previously loaded CSRF token',async()=>{
  const s=settings([{ok:true,json:async()=>({authenticated:true,csrf_token:'old-token'})},
                    {ok:true,json:async()=>({configured:true,authenticated:false})}]);
  await s.run('loadSession()'); await s.run('loadSession()');
  assert.equal(s.run('csrfToken'),null);
  assert.equal(s.nodes.get('#login-form').hidden,false);
});
test('login failures clear the password and reenable submission',async()=>{
  const s=settings([{ok:false,status:401,json:async()=>({error:'invalid credentials'})}]);
  s.nodes.get('#login-user').value='operator';s.nodes.get('#login-password').value='temporary-test-password';
  await s.nodes.get('#login-form').submit({preventDefault(){}});
  assert.equal(s.nodes.get('#login-password').value,'');
  assert.equal(s.nodes.get('#login-submit').disabled,false);
});
