/* Helpers de URL y preferencias para vistas pertenecientes a un agente. */
function agentScopeStorageKey(agentId) {
  return `soc-monitor-scope:${String(agentId || '')}`;
}

function readAgentScopePreference(storage, agentId, queryScopeId=null) {
  return queryScopeId || storage.getItem(agentScopeStorageKey(agentId)) || null;
}

function saveAgentScopePreference(storage, agentId, scopeId) {
  if (scopeId) storage.setItem(agentScopeStorageKey(agentId), scopeId);
  else storage.removeItem(agentScopeStorageKey(agentId));
}

function currentAgentContext(location=window.location) {
  const segments = location.pathname.split('/').filter(Boolean);
  return {agentId:segments[1] || '', view:segments[2] || '', scopeId:new URLSearchParams(location.search).get('scope_id')};
}

function syncAgentScopeContext(agentId, view, scopeId) {
  const url=new URL(window.location.href);
  if(scopeId) url.searchParams.set('scope_id',scopeId); else url.searchParams.delete('scope_id');
  const next=`${url.pathname}${url.search}${url.hash}`;
  const current=new URL(window.location.href);
  if(next!==`${current.pathname}${current.search}${current.hash}`) window.history.replaceState({},'',next);
  const nav=document.querySelector('#agent-context-nav');
  const key=JSON.stringify([agentId,view,scopeId || null]);
  if(nav && nav.dataset.agentContextKey !== key && typeof buildAgentNavigation === 'function') {
    nav.innerHTML=buildAgentNavigation(agentId,view,scopeId);
    nav.dataset.agentContextKey=key;
  }
}

function syncAgentScopeOptions(selector, scopes, selectedScopeId, documentRef=document) {
  const desired=(Array.isArray(scopes)?scopes:[]).map(scope=>({id:String(scope.id),label:`${scope.name} · ${scope.cidr}`}));
  const current=Array.from(selector.options || []).map(option=>({id:String(option.value),label:option.textContent}));
  if(JSON.stringify(current)!==JSON.stringify(desired)) {
    const options=desired.map(scope=>{const option=documentRef.createElement('option');option.value=scope.id;option.textContent=scope.label;return option;});
    selector.replaceChildren(...options);
  }
  const selected=selectedScopeId || '';
  if(selector.value!==selected) selector.value=selected;
}

/* Keeps keyed interactive rows attached while polling updates their contents. */
function reconcileStableMarkup(container, markup, documentRef=document) {
  const template=documentRef.createElement('template');
  template.innerHTML=markup;
  const desired=Array.from(template.content.children);
  const existing=new Map(Array.from(container.children)
    .filter(node=>node.dataset?.stableKey)
    .map(node=>[node.dataset.stableKey,node]));
  desired.forEach((fresh,index)=>{
    const key=fresh.dataset?.stableKey;
    let stable=key ? existing.get(key) : null;
    if(stable) {
      existing.delete(key);
      for(const attribute of Array.from(stable.attributes)) if(!fresh.hasAttribute(attribute.name)) stable.removeAttribute(attribute.name);
      for(const attribute of Array.from(fresh.attributes)) stable.setAttribute(attribute.name,attribute.value);
      if(stable.innerHTML!==fresh.innerHTML) stable.innerHTML=fresh.innerHTML;
    } else stable=fresh;
    const current=container.children[index] || null;
    if(current!==stable) container.insertBefore(stable,current);
  });
  while(container.children.length>desired.length) container.removeChild(container.lastElementChild);
}

function formatAgentTimestamp(iso) {
  if (!iso) return '—';
  let timeZone='UTC';
  try {
    const saved=JSON.parse(localStorage.getItem('soc-monitor-settings-v1') || '{}');
    if(['UTC','auto','America/Santiago'].includes(saved.timeZone)) timeZone=saved.timeZone;
  } catch (_) { /* use UTC when local preferences are absent or malformed */ }
  try { return new Intl.DateTimeFormat('es-CL',{dateStyle:'short',timeStyle:'medium',timeZone:timeZone==='auto'?undefined:timeZone}).format(new Date(iso)); }
  catch (_) { return iso; }
}
