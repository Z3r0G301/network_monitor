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
  window.history.replaceState({},'',`${url.pathname}${url.search}${url.hash}`);
  const nav=document.querySelector('#agent-context-nav');
  if(nav && typeof buildAgentNavigation === 'function') nav.innerHTML=buildAgentNavigation(agentId,view,scopeId);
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
